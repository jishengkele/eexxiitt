use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::net::ToSocketAddrs;
const SB: &str = "/usr/local/lib/shlii-exit/sing-box";
pub const WG_MTU: u16 = 1380;

fn public_cert(pem: &str) -> Result<&str> {
    let pem = pem.trim();
    ensure!(pem.len() <= 16384, "证书过长");
    let body = pem
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|s| s.strip_suffix("-----END CERTIFICATE-----"))
        .context("请仅粘贴一张 PEM 公共证书")?;
    let data: String = body.split_whitespace().collect();
    ensure!(
        !data.is_empty() && STANDARD.decode(data).is_ok(),
        "证书编码错误"
    );
    Ok(pem)
}
pub fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    let s = v[k].as_str().unwrap_or("");
    ensure!(
        !s.is_empty() && s.len() <= 512 && !s.chars().any(char::is_control),
        "字段无效 {k}"
    );
    Ok(s)
}
fn hostname(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
        || s.split('.').all(|p| {
            !p.is_empty()
                && p.len() <= 63
                && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}
// A missing public IPv6 route says nothing about a proxy's IPv6 egress.
// New Linux TUNs inherit conf/default, independently of existing guest NICs.
pub fn ipv6_stack() -> bool {
    std::path::Path::new("/proc/sys/net/ipv6/conf/default").exists()
}
fn new_link_v6() -> bool {
    fs::read_to_string("/proc/sys/net/ipv6/conf/default/disable_ipv6")
        .is_ok_and(|s| s.trim() == "0")
}
fn capability(e: &Value, link_v6: bool) -> bool {
    link_v6 && (e["kind"] != "wg" || e["address6"].as_str().is_some_and(|s| !s.is_empty()))
}
fn config(e: &Value, n: u64, link_v6: bool) -> Result<Value> {
    ensure!(e["check6"] != true || capability(e, link_v6),
        "已要求 IPv6 出网，但新隧道不支持 IPv6，请检查宿主机网卡默认设置和隧道配置");
    ensure!(link_v6 || e["kind"] != "wg" || !e["address6"].as_str().is_some_and(|s| !s.is_empty()),
        "宿主机对新网卡禁用了 IPv6，不能应用 WireGuard IPv6 地址");
    let server = endpoint(e)?;
    ensure!(hostname(server), "服务器格式错误");
    let port = e["port"].as_u64().unwrap_or(0);
    ensure!((1..=65535).contains(&port), "端口越界");
    let kind = field(e, "kind")?;
    let mut o = json!({"server":server,"server_port":port,"tag":"exit"});
    match kind {
        "wg" => {
            for k in ["private", "public"] {
                ensure!(
                    STANDARD.decode(field(e, k)?)?.len() == 32,
                    "WireGuard 密钥错误"
                )
            }
            let _: ipnet::Ipv4Net = field(e, "address")?.parse()?;
            if let Some(psk) = e["psk"].as_str().filter(|p| !p.is_empty()) {
                ensure!(STANDARD.decode(psk)?.len() == 32, "PSK 错误")
            }
            return Ok(Value::Null);
        }
        "ss" => {
            o["type"] = json!("shadowsocks");
            o["method"] = json!(field(e, "method")?);
            o["password"] = json!(field(e, "password")?)
        }
        "http" | "https" => {
            ensure!(e["check_udp"] != true, "HTTP CONNECT 不支持 UDP");
            o["type"] = json!("http");
            if e["username"].as_str().is_some_and(|x| !x.is_empty()) {
                let user = field(e, "username")?;
                let pass = field(e, "password")?;
                ensure!(
                    !user.contains(':') && !user.chars().chain(pass.chars()).any(char::is_control),
                    "代理凭据格式错误"
                );
                o["username"] = json!(user);
                o["password"] = json!(pass);
            } else {
                ensure!(
                    e["password"].as_str().unwrap_or("").is_empty(),
                    "请填写代理用户名"
                );
            }
            if kind == "https" {
                let sni = e["sni"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(field(e, "server")?);
                ensure!(hostname(sni), "TLS 名称错误");
                o["tls"] = json!({"enabled":true,"server_name":sni,"insecure":e["insecure"]==true});
            } else {
                ensure!(e["insecure"] != true, "HTTP 不使用 TLS");
            }
        }
        "socks5" => {
            o["type"] = json!("socks");
            o["version"] = json!("5");
            if e["username"].as_str().is_some_and(|s| !s.is_empty()) {
                ensure!(
                    field(e, "username")?.len() <= 255 && field(e, "password")?.len() <= 255,
                    "SOCKS5 用户名及密码各不超过 255 字节"
                );
                o["username"] = json!(field(e, "username")?);
                o["password"] = json!(field(e, "password")?)
            }
        }
        "vless" | "vless-ws" => {
            o["type"] = json!("vless");
            o["uuid"] = json!(field(e, "uuid")?);
            if kind == "vless-ws" {
                let sni = field(e, "sni")?;
                ensure!(hostname(sni), "TLS 名称错误");
                o["tls"] = json!({"enabled":true,"server_name":sni});
                if let Some(pem) = e.get("certificate") {
                    let pem = pem.as_str().context("证书格式错误")?;
                    if !pem.trim().is_empty() {
                        o["tls"]["certificate"] = json!(public_cert(pem)?);
                    }
                }
                o["transport"] = json!({"type":"ws","path":field(e,"path")?,"headers":{"Host":e["host"].as_str().filter(|h|!h.is_empty()).unwrap_or(sni)}});
            }
        }
        _ => bail!("不支持此协议"),
    }
    let dev = format!("sle{n}");
    let addr = format!("198.19.{}.{}/30", n / 64, n % 64 * 4 + 1);
    let mut addresses = vec![addr];
    if link_v6 {
        addresses.push(format!("fd72:736c:6500:{n:x}::1/126"));
    }
    // The IPv6 route can use a different uplink from the default IPv4 interface.
    let autodetect = server.parse::<std::net::Ipv6Addr>().is_err();
    Ok(
        json!({"log":{"level":"warn"},"dns":{"servers":[{"type":"local","tag":"local"}]},"inbounds":[{"type":"tun","tag":"in","interface_name":dev,"address":addresses,"mtu":1400,"stack":"system","auto_route":false}],"outbounds":[o],"route":{"auto_detect_interface":autodetect,"default_domain_resolver":"local","final":"exit"}}),
    )
}
fn ip(a: &[&str]) -> Result<String> {
    run("ip", a, "")
}
pub fn mark(n: u64) -> u64 {
    12000 + n
}
fn endpoint(e: &Value) -> Result<&str> {
    if e["resolved"].is_string() {
        field(e, "resolved")
    } else {
        field(e, "server")
    }
}
pub fn wg_port(e: &Value) -> Result<Option<u16>> {
    if e["listen_port"].is_null() {
        return Ok(None);
    }
    let p = e["listen_port"]
        .as_u64()
        .filter(|v| (1..=65535).contains(v))
        .context("WireGuard 本机监听端口应为 1 到 65535 的整数")?;
    Ok(Some(p as u16))
}

#[test]
fn wg_local_port_is_optional_and_numeric() {
    assert_eq!(wg_port(&json!({"port":51820})).unwrap(), None);
    for value in [1, 48516, 65535] {
        assert_eq!(wg_port(&json!({"listen_port":value})).unwrap(), Some(value));
    }
    for invalid in [
        json!(0),
        json!(-1),
        json!(65536),
        json!(1.5),
        json!("51820"),
        json!(true),
    ] {
        assert!(wg_port(&json!({"listen_port":invalid})).is_err());
    }
}

fn wg(e: &Value, dev: &str) -> Result<()> {
    let port = wg_port(e)?;
    let listen = port
        .map(|p| format!("ListenPort = {p}\n"))
        .unwrap_or_default();
    let dest = (endpoint(e)?, e["port"].as_u64().unwrap() as u16)
        .to_socket_addrs()?
        .next()
        .context("无法解析 WG 服务器")?;
    let extra = e["psk"]
        .as_str()
        .filter(|p| !p.is_empty())
        .map(|p| format!("PresharedKey = {p}\n"))
        .unwrap_or_default();
    let v6 = e["address6"].as_str().filter(|s| !s.is_empty());
    if let Some(s) = v6 {
        s.parse::<ipnet::Ipv6Net>()?;
    }
    let allowed = if v6.is_some() { ", ::/0" } else { "" };
    let conf=format!("[Interface]\n{listen}PrivateKey = {}\n[Peer]\nPublicKey = {}\n{extra}Endpoint = {dest}\nAllowedIPs = 0.0.0.0/0{allowed}\nPersistentKeepalive = 25\n",field(e,"private")?,field(e,"public")?);
    ip(&["link", "add", dev, "type", "wireguard"])?;
    run("wg", &["setconf", dev, "/dev/stdin"], &conf)?;
    ip(&[
        "address",
        "add",
        field(e, "address")?,
        "dev",
        dev,
        "noprefixroute",
    ])?;
    if let Some(s) = v6 {
        ip(&["-6", "addr", "add", s, "dev", dev, "nodad", "noprefixroute"])?;
    }
    let up = ip(&["link", "set", dev, "mtu", &WG_MTU.to_string(), "up"]);
    if let Some(p) = port {
        up.with_context(|| format!("WireGuard 启动失败，请检查本机 UDP {p} 是否已占用"))?;
        ensure!(
            run("wg", &["show", dev, "listen-port"], "")?.trim() == p.to_string(),
            "WireGuard 监听端口与配置不符"
        );
    } else {
        up?;
    }
    Ok(())
}
pub fn stop(n: u64, kind: &str) {
    relay::stop(n);
    let dev = format!("sle{n}");
    let t = mark(n).to_string();
    let _ = ip(&["rule", "del", "pref", &t, "oif", &dev, "lookup", &t]);
    let _ = ip(&["rule", "del", "pref", &t, "fwmark", &t, "lookup", &t]);
    if kind == "wg" {
        let _ = ip(&["link", "del", &dev]);
    } else {
        let _ = run("systemctl", &["stop", &format!("shlii-proxy@{n}")], "");
    }
    let _ = ip(&[
        "route",
        "del",
        "unreachable",
        "default",
        "metric",
        "32760",
        "table",
        &t,
    ]);
    let _ = ip(&["-6", "rule", "del", "pref", &t, "oif", &dev, "lookup", &t]);
    let _ = ip(&["-6", "rule", "del", "pref", &t, "fwmark", &t, "lookup", &t]);
    let _ = ip(&[
        "-6",
        "route",
        "del",
        "unreachable",
        "default",
        "metric",
        "32760",
        "table",
        &t,
    ]);
    let _ = fs::remove_file(format!("{DATA}/{n}.json"));
}
// Owned TUN only. Keep administrator-provided non-default queue sizes intact.
pub fn tune_queue(dev:&str){
    let base=format!("/sys/class/net/{dev}");
    if std::path::Path::new(&format!("{base}/tun_flags")).exists() &&
        fs::read_to_string(format!("{base}/tx_queue_len")).is_ok_and(|v|v.trim()=="500"){
        if let Err(err)=ip(&["link","set","dev",dev,"txqueuelen","1024"]){
            eprintln!("TUN queue {dev}: {err}");
        }
    }
}
pub fn repair(n: u64, e: &Value) -> Result<()> {
    let dev = format!("sle{n}");
    let table = mark(n).to_string();
    let p = format!("/proc/sys/net/ipv4/conf/{dev}/rp_filter");
    if !std::path::Path::new(&p).exists() {
        return Ok(());
    }
    if ipv6_stack() && ip(&["-6", "rule"])?
        .lines()
        .any(|l| l.starts_with(&format!("{table}:")))
    {
        let routes = ip(&["-6", "route", "show", "table", &table])?;
        ensure!(routes.contains("unreachable default"), "缺少 IPv6 阻断路由");
        if supports6(e) && !routes.lines().any(|l| l.starts_with("default dev ")) {
            ip(&[
                "-6", "route", "add", "default", "dev", &dev, "metric", "10", "table", &table,
            ])?;
        }
    }
    let routes = ip(&["route", "show", "table", &table])?;
    ensure!(routes.contains("unreachable default"), "缺少阻断路由");
    tune_queue(&dev);
    if routes.lines().any(|l| l.starts_with("default dev ")) {
        return Ok(());
    }
    fs::write(p, "2")?;
    ip(&[
        "route", "add", "default", "dev", &dev, "metric", "10", "table", &table,
    ])?;
    limits(&dev, e)?;
    Ok(())
}
pub fn supports6(e: &Value) -> bool {
    // The default may have changed since an existing dual-stack tunnel
    // started. In particular a per-device exception can keep IPv6 working.
    let mut enabled = new_link_v6();
    if let Some(n) = e["slot"].as_u64() {
        let dev = format!("sle{n}");
        let path = format!("/proc/sys/net/ipv6/conf/{dev}/disable_ipv6");
        if let Ok(flag) = fs::read_to_string(path) {
            enabled = flag.trim() == "0" && (enabled || fs::read_to_string("/proc/net/if_inet6")
                .is_ok_and(|data| data.lines().any(|line| {
                    let mut fields = line.split_whitespace();
                    fields.nth(3) == Some("00") && fields.nth(1) == Some(dev.as_str())
                })));
        }
    }
    capability(e, enabled)
}
// Only reuse the complete fail-closed policy left by a previously managed
// tunnel. Newly assigned slots still require completely unused tables.
fn detached(n: u64, rules: &str, routes: &str, six: bool) -> bool {
    let t = mark(n);
    let prefix = format!("{t}:");
    let mut expected = vec![
        format!("{t}: from all oif sle{n} [detached] lookup {t}"),
        format!("{t}: from all fwmark {t:#x} lookup {t}"),
    ];
    for rule in rules.lines().filter(|l| l.starts_with(&prefix)) {
        let line = rule.split_whitespace().collect::<Vec<_>>().join(" ");
        let Some(i) = expected.iter().position(|v| v == &line) else {
            return false;
        };
        expected.remove(i);
    }
    let guard = if six {
        "unreachable default dev lo metric 32760 pref medium"
    } else {
        "unreachable default metric 32760"
    };
    expected.is_empty() && routes.trim() == guard
}

#[test]
fn reuse_requires_exact_detached_policy() {
    let rules = "12001: from all oif sle1 [detached] lookup 12001\n12001: from all fwmark 0x2ee1 lookup 12001\n";
    let guard = "unreachable default metric 32760";
    assert!(detached(1, rules, guard, false));
    assert!(detached(1, rules, "unreachable default dev lo metric 32760 pref medium", true));
    assert!(!detached(1, rules, "", false));
    assert!(!detached(1, &rules.replace("sle1", "eth0"), guard, false));
    assert!(!detached(1, &format!("{rules}12001: from all lookup 12001"), guard, false));
    assert!(!detached(1, rules, &format!("{guard}\ndefault dev other"), false));
}

pub fn restore(n: u64, e: &Value) -> Result<()> {
    let t = mark(n).to_string();
    let rules = ip(&["rule"])?;
    if !rules.lines().any(|l| l.starts_with(&format!("{t}:"))) {
        return start(n, e);
    }
    ensure!(
        detached(n, &rules, &ip(&["route", "show", "table", &t])?, false)
            && (!ipv6_stack() || detached(n, &ip(&["-6", "rule"])?, &ip(&["-6", "route", "show", "table", &t])?, true)),
        "路由优先级冲突或阻断规则不完整"
    );
    launch(n, e, true)
}

pub fn start(n: u64, e: &Value) -> Result<()> {
    launch(n, e, false)
}

fn launch(n: u64, e: &Value, reuse: bool) -> Result<()> {
    let link_v6 = new_link_v6();
    let mut cfg = config(e, n, link_v6)?;
    let dev = format!("sle{n}");
    let t = mark(n).to_string();
    ensure!(
        !std::path::Path::new(&format!("/sys/class/net/{dev}")).exists(),
        "设备已存在"
    );
    if !reuse {
        ensure!(
            !ip(&["rule"])?
                .lines()
                .any(|l| l.starts_with(&format!("{t}:"))),
            "路由优先级冲突"
        );
        ensure!(
            ip(&["route", "show", "table", &t])
                .unwrap_or_default()
                .is_empty(),
            "路由表冲突"
        );
        ensure!(
            !ipv6_stack() || !ip(&["-6", "rule"])?
                .lines()
                .any(|l| l.starts_with(&format!("{t}:")))
                && ip(&["-6", "route", "show", "table", &t])
                    .unwrap_or_default()
                    .is_empty(),
            "IPv6 路由表冲突"
        );
    }
    let result = (|| -> Result<()> {
        if e["kind"] == "wg" {
            wg(e, &dev)?
        } else {
            let file = format!("{DATA}/{n}.json");
            if relay::enabled(e) {
                relay::setup(n, &mut cfg, false)?;
            }
            fs::write(&file, cfg.to_string())?;
            run(SB, &["check", "-c", &file], "")?;
            run("systemctl", &["start", &format!("shlii-proxy@{n}")], "")?;
            let expected4 = cfg["inbounds"][0]["address"][0].as_str().context("缺少 TUN IPv4 地址")?;
            let expected6 = cfg["inbounds"][0]["address"][1].as_str();
            let mut ready = false;
            for _ in 0..100 {
                if ip(&["-o", "link", "show", "dev", &dev, "up"]).is_ok_and(|r| !r.is_empty())
                    && ip(&["-4", "addr", "show", "dev", &dev])
                        .is_ok_and(|r| r.split_whitespace().any(|v| v == expected4))
                    && expected6.is_none_or(|addr| ip(&["-6", "addr", "show", "dev", &dev])
                        .is_ok_and(|r| r.split_whitespace().any(|v| v == addr)))
                {
                    ready = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            ensure!(ready, "{} 隧道 {dev} 未就绪，请检查 shlii-proxy@{n} 服务日志", if link_v6 {"双栈"} else {"IPv4"});
            tune_queue(&dev);
        }
        if reuse {
            ensure!(std::path::Path::new(&format!("/sys/class/net/{dev}")).exists(), "隧道未就绪");
            return repair(n, e);
        }
        fs::write(format!("/proc/sys/net/ipv4/conf/{dev}/rp_filter"), "2")?;
        ip(&[
            "route",
            "add",
            "unreachable",
            "default",
            "metric",
            "32760",
            "table",
            &t,
        ])?;
        ip(&[
            "route", "add", "default", "dev", &dev, "metric", "10", "table", &t,
        ])?;
        ip(&["rule", "add", "pref", &t, "oif", &dev, "lookup", &t])?;
        ip(&["rule", "add", "pref", &t, "fwmark", &t, "lookup", &t])?;
        // Keep the IPv6 deny route even for IPv4-only TUNs when the stack
        // exists. Marked traffic must never fall through to the host uplink.
        if ipv6_stack() {
            ip(&[
                "-6",
                "route",
                "add",
                "unreachable",
                "default",
                "metric",
                "32760",
                "table",
                &t,
            ])?;
            if capability(e, link_v6) {
                ip(&[
                    "-6", "route", "add", "default", "dev", &dev, "metric", "10", "table", &t,
                ])?;
            }
            ip(&["-6", "rule", "add", "pref", &t, "oif", &dev, "lookup", &t])?;
            ip(&["-6", "rule", "add", "pref", &t, "fwmark", &t, "lookup", &t])?;
        }
        limits(&dev, e)?;
        Ok(())
    })();
    if result.is_err() && !reuse {
        stop(n, field(e, "kind")?)
    }
    result
}
#[test]
fn tun_address_families_follow_new_link_settings() {
    let mut e = json!({"server":"example.org","port":443,"method":"aes-256-gcm","password":"test","uuid":"00000000-0000-0000-0000-000000000001","sni":"example.org","path":"/"});
    for kind in ["ss", "socks5", "vless", "vless-ws", "http", "https"] {
        e["kind"] = json!(kind);
        e["username"] = json!("lab");
        e["check6"] = json!(false);
        let v4 = config(&e, 65, false).unwrap();
        let dual = config(&e, 65, true).unwrap();
        assert_eq!(v4["inbounds"][0]["address"], json!(["198.19.1.5/30"]));
        assert_eq!(dual["inbounds"][0]["address"], json!(["198.19.1.5/30", "fd72:736c:6500:41::1/126"]));
        assert_eq!(v4["outbounds"], dual["outbounds"]);
        e["check6"] = json!(true);
        assert!(config(&e, 65, false).is_err());
        assert!(config(&e, 65, true).is_ok());
    }
}
#[test]
fn explicit_wireguard_ipv6_is_not_downgraded() {
    let mut e = json!({"kind":"wg","address6":"fd00::1/128"});
    assert!(capability(&e, true));
    assert!(!capability(&e, false));
    assert!(config(&e, 1, false).unwrap_err().to_string().contains("WireGuard"));
    e["address6"] = Value::Null;
    assert!(!capability(&e, true));
}

#[test]
fn ipv6_and_private_ca() {
    let mut e = json!({"kind":"vless-ws","server":"2001:db8::1","port":443,"uuid":"test","sni":"example.org","path":"/"});
    let pem = rcgen::generate_simple_self_signed(vec!["example.org".to_string()])
        .unwrap()
        .cert
        .pem();
    e["certificate"] = json!(pem);
    let c = config(&e, 1, true).unwrap();
    assert_eq!(c["route"]["auto_detect_interface"], false);
    assert_eq!(c["outbounds"][0]["tls"]["certificate"], pem.trim());
    e["certificate"] = json!(format!("{pem}-----BEGIN PRIVATE KEY-----"));
    assert!(config(&e, 1, true).is_err());
}
#[test]
fn policy_precedes_main() {
    for n in 1..=512 {
        assert!(mark(n) < 32766);
    }
}
#[test]
fn connect_tls() {
    let mut e =
        json!({"server":"192.0.2.1","port":443,"kind":"https","username":"u","password":"p"});
    let out = |e: &Value| config(e, 1, true).unwrap()["outbounds"][0].clone();
    assert_eq!(out(&e)["tls"]["insecure"], false);
    e["insecure"] = json!(true);
    assert_eq!(out(&e)["tls"]["insecure"], true);
    e["kind"] = json!("http");
    assert!(config(&e, 1, true).is_err());
    e["insecure"] = json!(false);
    assert!(out(&e)["tls"].is_null());
    e["check_udp"] = json!(true);
    assert!(config(&e, 1, true).is_err());
}
#[test]
fn protocol_scope() {
    let mut e = json!({"server":"example.org","port":443,"method":"aes-256-gcm","password":"test","uuid":"00000000-0000-0000-0000-000000000001","sni":"example.org","path":"/"});
    for kind in ["ss", "socks5", "vless", "vless-ws"] {
        e["kind"] = json!(kind);
        assert_eq!(config(&e, 1, true).unwrap()["route"]["final"], "exit")
    }
    e["kind"] = json!("other");
    assert!(config(&e, 1, true).is_err())
}
fn limits(dev: &str, e: &Value) -> Result<()> {
    for k in ["mbps", "down_mbps"] {
        ensure!(
            e[k].is_null() || e[k].as_u64().is_some_and(|r| r <= 100000),
            "限速必须为 0–100000 的整数"
        );
    }
    if let Some(rate) = e["down_mbps"].as_u64().filter(|r| *r > 0) {
        run(
            "tc",
            &["qdisc", "replace", "dev", dev, "handle", "ffff:", "ingress"],
            "",
        )?;
        run(
            "tc",
            &[
                "filter",
                "replace",
                "dev",
                dev,
                "parent",
                "ffff:",
                "protocol",
                "all",
                "pref",
                "10",
                "matchall",
                "action",
                "police",
                "rate",
                &format!("{rate}mbit"),
                "burst",
                &format!("{}kb", 64 + rate * 2),
                "drop",
            ],
            "",
        )?;
    }
    if let Some(rate) = e["mbps"].as_u64().filter(|r| *r > 0) {
        run(
            "tc",
            &[
                "qdisc",
                "replace",
                "dev",
                dev,
                "root",
                "tbf",
                "rate",
                &format!("{rate}mbit"),
                "burst",
                &format!("{}kb", 64 + rate * 2),
                "latency",
                "100ms",
            ],
            "",
        )?;
    }
    Ok(())
}
