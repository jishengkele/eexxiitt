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
struct Gate {
    until: Instant,
    host: String,
    initial: Option<Vec<u8>>,
    session: Option<(IpAddr, Vec<u8>)>,
    bans: HashMap<IpAddr, Instant>,
}
type Shared = Arc<Mutex<Gate>>;
impl Gate {
    fn authorize(&self, ip: IpAddr, h: &HeaderMap) -> bool {
        self.session.as_ref().is_some_and(|(a, b)| {
            a == &ip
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
    fn login(&mut self, ip: IpAddr, s: &str, now: Instant) -> Option<String> {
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
        self.session = Some((ip, Sha256::digest(&t).to_vec()));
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
        if now >= g.until
            || uri
                .authority()
                .map(|s| s.as_str())
                .or_else(|| h.get("host").and_then(|s| s.to_str().ok()))
                != Some(g.host.as_str())
            || h.get("origin").and_then(|s| s.to_str().ok())
                != Some(format!("https://{}", g.host).as_str())
            || !h.contains_key("x-shlii")
        {
            return denied();
        }
        let left = (g.until - now).as_secs();
        if v["op"] == "login" {
            let Some(t) = g.login(ip, v["token"].as_str().unwrap_or(""), now) else {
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
    let cert = rcgen::generate_simple_self_signed(vec![ip.to_string()])?;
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
        host: addr.to_string(),
        initial: Some(Sha256::digest(&t).to_vec()),
        session: None,
        bans: HashMap::new(),
    };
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
        format!("https://{addr}\nSHA256 {fp}\nToken {t}\n"),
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
        host: String::new(),
        initial: Some(Sha256::digest("secret").to_vec()),
        session: None,
        bans: HashMap::new(),
    };
    assert!(g.login(ip, "bad", now).is_none());
    assert!(g
        .login(ip, "secret", now + Duration::from_secs(599))
        .is_none());
    let t = g
        .login(ip, "secret", now + Duration::from_secs(600))
        .unwrap();
    assert!(g
        .login(ip, "secret", now + Duration::from_secs(601))
        .is_none());
    let mut h = HeaderMap::new();
    h.insert("cookie", format!("__Host-shlii={t}").parse().unwrap());
    assert!(g.authorize(ip, &h));
    assert!(!g.authorize("127.0.0.2".parse().unwrap(), &h));
}
