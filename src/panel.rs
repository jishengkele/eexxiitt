use super::*;
use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Instant,
};
use subtle::ConstantTimeEq;
fn token() -> String {
    let mut b = [0; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}
fn equal(digest: &[u8], s: &str) -> bool {
    bool::from(digest.ct_eq(&Sha256::digest(s.as_bytes())[..]))
}
// Build a finite set of HTTPS authorities once, never from request headers.
fn addresses(
    bind: std::net::Ipv4Addr,
    port: u16,
    public: &str,
    domain: &str,
    external: &str,
) -> Result<(Vec<String>, Vec<String>)> {
    ensure!(
        !bind.is_unspecified() && !bind.is_multicast() && !bind.is_broadcast(),
        "需要具体监听地址"
    );
    let mut hosts = vec![format!("{bind}:{port}")];
    let mut names = vec![bind.to_string()];
    if public.is_empty() && domain.is_empty() {
        ensure!(external.is_empty(), "外部端口缺少访问地址");
        return Ok((hosts, names));
    }
    ensure!(!bind.is_loopback(), "本机模式不能开放外部地址");
    let mapped = if external.is_empty() {
        port
    } else {
        external.parse::<u16>()?
    };
    ensure!(mapped > 0, "外部端口越界");
    if !public.is_empty() {
        let addr = public.parse::<std::net::Ipv4Addr>()?;
        ensure!(
            !addr.is_loopback()
                && !addr.is_unspecified()
                && !addr.is_multicast()
                && !addr.is_broadcast()
                && !addr.is_private()
                && !addr.is_link_local(),
            "公网 IPv4 无效"
        );
    }
    if !domain.is_empty() {
        ensure!(
            domain.len() <= 253
                && domain.contains('.')
                && domain.split('.').all(|s| {
                    (1..=63).contains(&s.len())
                        && !s.starts_with('-')
                        && !s.ends_with('-')
                        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
                && domain
                    .rsplit('.')
                    .next()
                    .unwrap()
                    .starts_with(|c: char| c.is_ascii_alphabetic()),
            "管理域名无效"
        );
    }
    for host in [public, domain].into_iter().filter(|h| !h.is_empty()) {
        let name = host.to_ascii_lowercase();
        let authority = if mapped == 443 {
            name.clone()
        } else {
            format!("{name}:{mapped}")
        };
        if !hosts.contains(&authority) {
            hosts.push(authority)
        }
        if !names.contains(&name) {
            names.push(name)
        }
    }
    Ok((hosts, names))
}
fn check_target(
    hosts: &[String],
    uri: &axum::http::Uri,
    h: &HeaderMap,
) -> std::result::Result<(), &'static str> {
    let header = h.get("host").map(|v| v.to_str().unwrap_or(""));
    let authority = uri.authority().map(|v| v.as_str());
    let host = authority.or(header).ok_or("panel_host")?;
    if h.get_all("host").iter().count() > 1
        || header.is_some_and(|v| v != host)
        || uri.scheme_str().is_some_and(|v| v != "https")
        || !hosts.iter().any(|v| v == host)
    {
        return Err("panel_host");
    }
    if h.get_all("origin").iter().count() != 1
        || h.get("origin").and_then(|v| v.to_str().ok()) != Some(format!("https://{host}").as_str())
        || !h.contains_key("x-shlii")
    {
        return Err("panel_origin");
    }
    Ok(())
}
struct Gate {
    until: Instant,
    hosts: Vec<String>,
    initial: Option<Vec<u8>>,
    session: Option<(IpAddr, String, Vec<u8>)>,
    bans: HashMap<IpAddr, Instant>,
}
type Shared = Arc<Mutex<Gate>>;
impl Gate {
    fn authorize(&self, ip: IpAddr, h: &HeaderMap) -> bool {
        self.session.as_ref().is_some_and(|(a, origin, b)| {
            a == &ip
                && h.get("origin").and_then(|v| v.to_str().ok()) == Some(origin.as_str())
                && h.get("cookie")
                    .and_then(|s| s.to_str().ok())
                    .unwrap_or("")
                    .split(';')
                    .any(|c| {
                        c.trim()
                            .strip_prefix("__Host-shlii=")
                            .is_some_and(|v| equal(b, v))
                    })
        })
    }
    fn login(&mut self, ip: IpAddr, origin: &str, s: &str, now: Instant) -> Option<String> {
        self.bans.retain(|_, v| *v > now);
        if self.until <= now || self.bans.contains_key(&ip) || self.initial.is_none() {
            return None;
        }
        if !equal(self.initial.as_ref()?, s) {
            if self.bans.len() < 4096 {
                self.bans.insert(ip, now + Duration::from_secs(600));
            }
            return None;
        }
        self.initial = None;
        let t = token();
        self.session = Some((ip, origin.to_owned(), Sha256::digest(&t).to_vec()));
        Some(t)
    }
}
async fn api(
    State(state): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    uri: axum::http::Uri,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Response {
    let now = Instant::now();
    let ip = peer.ip();
    let denied = || StatusCode::FORBIDDEN.into_response();
    let left = {
        let mut g = state.lock().unwrap();
        if now >= g.until {
            return denied();
        }
        if let Err(code) = check_target(&g.hosts, &uri, &h) {
            return (StatusCode::FORBIDDEN, Json(json!({"code":code}))).into_response();
        }
        let left = (g.until - now).as_secs();
        if v["op"] == "login" {
            let Some(t) = g.login(
                ip,
                h["origin"].to_str().unwrap(),
                v["token"].as_str().unwrap_or(""),
                now,
            ) else {
                return denied();
            };
            return ([(header::SET_COOKIE,format!("__Host-shlii={t}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={left}"))],Json(json!({"left":left}))).into_response();
        }
        if !g.authorize(ip, &h) {
            return denied();
        }
        if v["op"] == "close" {
            std::process::exit(0)
        }
        left
    };
    match tokio::task::spawn_blocking(move || rpc(&v)).await {
        Ok(Ok(mut x)) => {
            x["left"] = json!(left);
            Json(x).into_response()
        }
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
fn minutes(n: u64) -> Result<Duration> {
    ensure!((10..=60).contains(&n), "有效期 10–60 分钟");
    Ok(Duration::from_secs(60 * n))
}
#[tokio::main(flavor = "current_thread")]
pub async fn start(a: &[String]) -> Result<()> {
    ensure!(a.len() == 3, "panel IP PORT MINUTES");
    let ip: std::net::Ipv4Addr = a[0].parse()?;
    let port: u16 = a[1].parse()?;
    ensure!(port >= 1024, "端口越界");
    let ttl = minutes(a[2].parse()?)?;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let env = |key| std::env::var(key).unwrap_or_default();
    let (hosts, names) = addresses(
        ip,
        port,
        &env("PANEL_PUBLIC"),
        &env("PANEL_DOMAIN"),
        &env("PANEL_EXTERNAL"),
    )?;
    let cert = rcgen::generate_simple_self_signed(names)?;
    let fp = hex::encode(Sha256::digest(cert.cert.der()));
    let tls = axum_server::tls_rustls::RustlsConfig::from_der(
        vec![cert.cert.der().to_vec()],
        cert.key_pair.serialize_der(),
    )
    .await?;
    let addr = SocketAddr::new(ip.into(), port);
    let l = std::net::TcpListener::bind(addr)?;
    l.set_nonblocking(true)?;
    let t = token();
    let g = Gate {
        until: Instant::now() + ttl,
        hosts,
        initial: Some(Sha256::digest(&t).to_vec()),
        session: None,
        bans: HashMap::new(),
    };
    let urls = g
        .hosts
        .iter()
        .rev()
        .map(|h| format!("https://{h}"))
        .collect::<Vec<_>>()
        .join("\n");
    let state = Arc::new(Mutex::new(g));
    let admin = tokio::net::UnixDatagram::bind("/run/shlii-panel/unban")?;
    let access = state.clone();
    tokio::spawn(async move {
        let mut b = [0u8; 64];
        while let Ok(len) = admin.recv(&mut b).await {
            if let Ok(s) = std::str::from_utf8(&b[..len]) {
                let mut guard = access.lock().unwrap();
                if s == "all" {
                    guard.bans.clear();
                } else if let Ok(ip) = s.parse::<IpAddr>() {
                    guard.bans.remove(&ip);
                }
            }
        }
    });
    let app=Router::new().route("/",get(||async{Html(include_str!("../web/index.html"))}))
 .route("/app.js",get(||async{([(header::CONTENT_TYPE,"text/javascript; charset=utf-8")],include_str!("../web/dist/app.js"))}))
 .route("/api",post(api)).layer(DefaultBodyLimit::max(131072))
 .layer(axum::middleware::map_response(|mut r:Response|async move{
 let h=r.headers_mut();h.insert(header::CACHE_CONTROL,"no-store".parse().unwrap());
 h.insert(header::CONTENT_SECURITY_POLICY,"default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'".parse().unwrap());
 h.insert("x-content-type-options","nosniff".parse().unwrap());r
 })).with_state(state);
    let dir = "/run/shlii-panel";
    fs::write(
        format!("{dir}/new"),
        format!("{urls}\nSHA256 {fp}\nToken {t}\n"),
    )?;
    fs::rename(format!("{dir}/new"), format!("{dir}/ready"))?;
    tokio::select! {
    r=axum_server::from_tcp_rustls(l,tls).serve(app.into_make_service_with_connect_info::<SocketAddr>())=>{r?;Ok(())},
    _=tokio::time::sleep(ttl)=>std::process::exit(0),
    }
}
#[test]
fn auth() {
    for n in [0, 9, 61] {
        assert!(minutes(n).is_err())
    }
    for n in [10, 30, 60] {
        assert!(minutes(n).is_ok())
    }
    let now = Instant::now();
    let ip = "127.0.0.1".parse().unwrap();
    let mut g = Gate {
        until: now + minutes(30).unwrap(),
        hosts: vec![],
        initial: Some(Sha256::digest("secret").to_vec()),
        session: None,
        bans: HashMap::new(),
    };
    assert!(g.login(ip, "https://example.com", "bad", now).is_none());
    assert!(g
        .login(
            ip,
            "https://example.com",
            "secret",
            now + Duration::from_secs(599)
        )
        .is_none());
    let t = g
        .login(
            ip,
            "https://example.com",
            "secret",
            now + Duration::from_secs(600),
        )
        .unwrap();
    assert!(g
        .login(
            ip,
            "https://example.com",
            "secret",
            now + Duration::from_secs(601)
        )
        .is_none());
    let mut h = HeaderMap::new();
    h.insert("origin", "https://example.com".parse().unwrap());
    h.insert("cookie", format!("__Host-shlii={t}").parse().unwrap());
    assert!(g.authorize(ip, &h));
    assert!(!g.authorize("127.0.0.2".parse().unwrap(), &h));
}

#[test]
fn panel_addresses() {
    let bind = "172.26.40.22".parse().unwrap();
    let (hosts, names) = addresses(bind, 9477, "203.0.113.27", "SG.lab.test", "443").unwrap();
    assert_eq!(hosts, ["172.26.40.22:9477", "203.0.113.27", "sg.lab.test"]);
    assert_eq!(names, ["172.26.40.22", "203.0.113.27", "sg.lab.test"]);
    for name in [
        "*.test",
        "bad..test",
        "localhost",
        "https://sg.test",
        "sg.test:443",
        "sg.test/",
        "a.test@b.test",
        "-a.test",
        "127.1",
        "a.test\nFOO=1",
    ] {
        assert!(addresses(bind, 9477, "", name, "").is_err());
    }
    assert!(addresses("127.0.0.1".parse().unwrap(), 9477, "", "sg.lab.test", "").is_err());
    assert!(addresses(bind, 9477, "", "sg.lab.test", "0").is_err());
    let mut h = HeaderMap::new();
    for (k, v) in [
        ("host", "sg.lab.test"),
        ("origin", "https://sg.lab.test"),
        ("x-shlii", "1"),
    ] {
        h.insert(k, v.parse().unwrap());
    }
    let path = "/api".parse().unwrap();
    assert!(check_target(&hosts, &path, &h).is_ok());
    assert!(check_target(&hosts, &"https://203.0.113.27/api".parse().unwrap(), &h).is_err());
    h.append("origin", "https://sg.lab.test".parse().unwrap());
    assert!(check_target(&hosts, &path, &h).is_err());
}
