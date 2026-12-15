use super::*;
use std::net::Ipv4Addr;

pub fn resolve(host: &str, previous: &str) -> Result<String> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(ip.to_string());
    }
    ensure!(
        !host.starts_with('-')
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)),
        "无效域名"
    );
    let answers = run("timeout", &["4", "getent", "ahostsv4", host], "")?;
    choose(&answers, previous)
}
fn choose(answers: &str, previous: &str) -> Result<String> {
    let mut ips = answers
        .lines()
        .filter_map(|s| s.split_whitespace().next()?.parse::<Ipv4Addr>().ok());
    let first = ips.next().context("没有可用的 A 记录")?;
    if ips.any(|ip| ip.to_string() == previous) {
        return Ok(previous.into());
    }
    Ok(first.to_string())
}
pub fn probe(n: u64) -> Result<Value> {
    let dev = format!("sle{n}");
    // Never accept an arbitrary test URL over the web API.
    let url =
        std::env::var("SHLII_PROBE_URL").unwrap_or_else(|_| "https://1.1.1.1/cdn-cgi/trace".into());
    let now = std::time::Instant::now();
    let body = run(
        "curl",
        &[
            "-q",
            "-4",
            "--fail",
            "--silent",
            "--noproxy",
            "*",
            "--max-time",
            "5",
            "--max-filesize",
            "4096",
            "--interface",
            &format!("if!{dev}"),
            "--url",
            &url,
        ],
        "",
    )?;
    let ip = body
        .lines()
        .find_map(|l| l.strip_prefix("ip="))
        .unwrap_or(body.trim())
        .parse::<Ipv4Addr>()?;
    Ok(json!({"ip":ip.to_string(),"ms":now.elapsed().as_millis()}))
}
#[test]
fn rotation() {
    assert_eq!(
        choose("192.0.2.2 STREAM\n192.0.2.1 STREAM", "192.0.2.1").unwrap(),
        "192.0.2.1"
    );
    assert_eq!(
        choose("192.0.2.3 STREAM", "192.0.2.1").unwrap(),
        "192.0.2.3"
    );
    assert!(choose("", "").is_err());
}
