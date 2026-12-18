//! DNS-over-HTTPS for TCP-only CONNECT exits. Never consult host DNS for the upstream.
use super::*;
use reqwest::blocking::Client;
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{LazyLock, Mutex},
    time::Instant,
};

// Only default newly submitted SOCKS5 exits. Persisted legacy entries
// without a doh flag keep their original DNS behavior, including on DDNS refresh.
pub fn prepare(e: &mut Value, previous: Option<&Value>) -> Result<()> {
    if e["kind"] == "socks5" {
        if let Some(flag) = e.get("doh") {
            ensure!(flag.is_boolean(), "加密 DNS 开关必须是布尔值");
        } else if previous.is_none_or(|old| old["kind"] != "socks5") {
            e["doh"] = json!(true);
        } else if let Some(flag) = previous.and_then(|old| old.get("doh")) {
            e["doh"] = flag.clone();
        }
    }
    Ok(())
}

#[test]
fn default_only_for_new_socks() {
    let legacy = json!({"kind":"socks5"});
    assert!(!needed(&legacy));
    let mut new = legacy.clone();
    prepare(&mut new,None).unwrap();
    assert!(needed(&new));
    for old in [legacy.clone(),new.clone(),json!({"kind":"socks5","doh":false})] {
        let mut replacement = legacy.clone();
        prepare(&mut replacement,Some(&old)).unwrap();
        assert_eq!(replacement,old);
    }
    let mut disabled=json!({"kind":"socks5","doh":false});
    prepare(&mut disabled,None).unwrap();
    assert!(!needed(&disabled));
    prepare(&mut disabled,Some(&new)).unwrap();
    assert!(!needed(&disabled));
    assert!(prepare(&mut json!({"kind":"socks5","doh":"false"}),None).is_err());
    let mut ss=json!({"kind":"ss"});
    prepare(&mut ss,None).unwrap();
    assert!(!needed(&ss));
}

pub fn needed(e: &Value) -> bool {
    matches!(e["kind"].as_str(), Some("http" | "https"))
        || (e["kind"] == "socks5" && e["doh"] == true)
}

struct Pool {
    index: String,
    client: Client,
    last: Instant,
}

static CLIENTS: LazyLock<Mutex<HashMap<u64, Pool>>> = LazyLock::new(Default::default);

fn client(slot: u64) -> Result<Client> {
    ensure!((1..=512).contains(&slot), "缺少落地接口");
    let dev = format!("sle{slot}");
    let index = fs::read_to_string(format!("/sys/class/net/{dev}/ifindex"))?;
    let mut pool = CLIENTS.lock().unwrap();
    pool.retain(|_, v| v.last.elapsed().as_secs() < 300);
    if let Some(row) = pool.get_mut(&slot) {
        if row.index == index {
            row.last = Instant::now();
            return Ok(row.client.clone());
        }
    }
    // Only called on a blocking worker. Bind before connecting, including the fallback.
    let client = Client::builder()
        .no_proxy()
        .interface(&dev)
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .resolve("cloudflare-dns.com", "1.1.1.1:443".parse()?)
        .resolve("dns.google", "8.8.8.8:443".parse()?)
        .timeout(Duration::from_millis(2200))
        .pool_idle_timeout(Duration::from_secs(45))
        .pool_max_idle_per_host(4)
        .build()?;
    pool.insert(
        slot,
        Pool {
            index,
            client: client.clone(),
            last: Instant::now(),
        },
    );
    Ok(client)
}

fn query(c: &Client, host: &str, q: &[u8]) -> Result<Vec<u8>> {
    let res = c
        .post(format!("https://{host}/dns-query"))
        .header("Accept", "application/dns-message")
        .header("Content-Type", "application/dns-message")
        .body(q.to_vec())
        .send()?;
    ensure!(
        res.status() == 200
            && res
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(';').next())
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/dns-message")),
        "DoH 响应无效"
    );
    let mut b = Vec::new();
    res.take(65536).read_to_end(&mut b)?;
    ensure!(
        (12..=65535).contains(&b.len()) && b[..2] == q[..2] && b[2] & 128 != 0 && b[3] & 15 != 2,
        "DoH 回答无效"
    );
    Ok(b)
}

pub fn exchange(slot: u64, q: &[u8], resolver: Option<Ipv4Addr>) -> Result<Vec<u8>> {
    ensure!((12..=4096).contains(&q.len()), "DNS 请求长度无效");
    let c = client(slot)?;
    match resolver {
        None => query(&c, "cloudflare-dns.com", q).or_else(|_| query(&c, "dns.google", q)),
        Some(a) if a == Ipv4Addr::new(1, 1, 1, 1) => query(&c, "cloudflare-dns.com", q),
        Some(a) if a == Ipv4Addr::new(8, 8, 8, 8) => query(&c, "dns.google", q),
        _ => bail!("指定解析器不支持自动 DoH"),
    }
}

pub fn probe(slot: u64) -> Result<Value> {
    let start = Instant::now();
    let mut q = b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01".to_vec();
    q[..2].copy_from_slice(&rand::random::<[u8; 2]>());
    let b = exchange(slot, &q, None)?;
    ensure!(
        b.len() > q.len()
            && b[3] & 15 == 0
            && b[4..6] == [0, 1]
            && b[6..8] != [0, 0]
            && b[12..q.len()] == q[12..],
        "DoH 无有效答案"
    );
    Ok(json!({"ms":start.elapsed().as_millis()}))
}

#[test]
fn no_direct_fallback() {
    assert!(exchange(0, &[0; 12], None).is_err());
    assert!(exchange(1, &[0; 11], None).is_err());
    assert!(needed(&json!({"kind":"https"})));
    assert!(!needed(&json!({"kind":"socks5"})));
}
