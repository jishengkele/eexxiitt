use super::*;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};

pub fn resolve(host: &str, previous: &str, ipv6: bool) -> Result<String> {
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
    let answers = run(
        "timeout",
        &[
            "4",
            "getent",
            if ipv6 { "ahostsv6" } else { "ahostsv4" },
            host,
        ],
        "",
    )?;
    if ipv6 {
        let mut addresses = answers
            .lines()
            .filter_map(|s| {
                s.split_whitespace()
                    .next()?
                    .parse::<std::net::Ipv6Addr>()
                    .ok()
            })
            .filter(|a| a.to_ipv4_mapped().is_none());
        let first = addresses.next().context("没有可用的 AAAA 记录")?;
        if addresses.any(|a| a.to_string() == previous) {
            return Ok(previous.into());
        }
        return Ok(first.to_string());
    }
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
    trace(n, false)
}
fn trace(n: u64, six: bool) -> Result<Value> {
    trace_at(n, six, false).or_else(|err| {
        if std::env::var_os(if six {
            "SHLII_PROBE6_URL"
        } else {
            "SHLII_PROBE_URL"
        })
        .is_some()
        {
            Err(err)
        } else {
            let mut result = trace_at(n, six, true)?;
            result["primary_error"] = json!(primary_reason(&err));
            Ok(result)
        }
    })
}
// Only return fixed labels. Underlying errors may contain URLs.
fn primary_reason(err: &anyhow::Error) -> &'static str {
    if let Some(e) = err.downcast_ref::<reqwest::Error>() {
        if e.is_timeout() {return "请求超时";}
        if e.is_connect() {return "连接或 TLS 握手失败";}
        if e.is_status() {return "HTTP 状态异常";}
        return "HTTPS 请求失败";
    }
    if err.is::<std::net::AddrParseError>() {return "未返回有效 IP";}
    "响应校验或接口读取失败"
}
fn trace_client(slot:u64,dev:&str,url:&str)->Result<String>{
    use std::sync::{LazyLock,Mutex};
    use std::collections::HashMap;
    type Entry=(String,reqwest::blocking::Client,std::time::Instant);
    static POOL:LazyLock<Mutex<HashMap<u64,Entry>>>=LazyLock::new(Default::default);
    let index=fs::read_to_string(format!("/sys/class/net/{dev}/ifindex"))?;
    let client={
        let mut pool=POOL.lock().unwrap();
        pool.retain(|_,v|v.2.elapsed().as_secs()<120);
        if pool.get(&slot).is_none_or(|v|v.0!=index){
            let c=reqwest::blocking::Client::builder().no_proxy().interface(dev)
                .redirect(reqwest::redirect::Policy::none()).https_only(true)
                .pool_max_idle_per_host(0).timeout(Duration::from_secs(5)).build()?;
            pool.insert(slot,(index,c,std::time::Instant::now()));
        }
        let v=pool.get_mut(&slot).unwrap();
        v.2=std::time::Instant::now();
        v.1.clone()
    };
    perf::PROBES.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
    let mut body=String::new();
    client.get(url).send()?.error_for_status()?.take(4097).read_to_string(&mut body)?;
    ensure!(body.len()<=4096,"探测响应超长");
    Ok(body)
}
fn trace_at(n: u64, six: bool, secondary: bool) -> Result<Value> {
    let dev = format!("sle{n}");
    // Never accept an arbitrary test URL over the web API.
    let url = if six {
        std::env::var("SHLII_PROBE6_URL")
            .unwrap_or_else(|_| "https://[2606:4700:4700::1111]/cdn-cgi/trace".into())
    } else {
        std::env::var("SHLII_PROBE_URL").unwrap_or_else(|_| "https://1.1.1.1/cdn-cgi/trace".into())
    };
    let url = if secondary {
        if six {
            "https://api6.ipify.org".into()
        } else {
            "https://api.ipify.org".into()
        }
    } else {
        url
    };
    let now = std::time::Instant::now();
    let iface = format!("if!{dev}");
    let mut args = vec![
        "-q",
        if six { "-6" } else { "-4" },
        "--fail",
        "--silent",
        "--noproxy",
        "*",
        "--max-time",
        "5",
        "--max-filesize",
        "4096",
    ];
    if n != 0 {
        args.extend(["--interface", iface.as_str()]);
    }
    args.extend(["--url", &url]);
    // The built-in numeric trace does not need an external resolver. Share TLS
    // setup, never a live HTTP connection or a previous health result.
    let body = if !secondary && n!=0 && matches!(url.as_str(),"https://1.1.1.1/cdn-cgi/trace"|"https://[2606:4700:4700::1111]/cdn-cgi/trace"){
        trace_client(n,&dev,&url)?
    }else{run("curl", &args, "")?};
    let ip = body
        .lines()
        .find_map(|l| l.strip_prefix("ip="))
        .unwrap_or(body.trim())
        .parse::<IpAddr>()?;
    ensure!(ip.is_ipv6() == six, "出口地址族不符");
    Ok(json!({"ip":ip.to_string(),"fallback":secondary,"ms":now.elapsed().as_millis()}))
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

fn udp(n: u64, six: bool) -> Result<Value> {
    udp_at(n, six, false).or_else(|_| udp_at(n, six, true))
}
fn udp_at(n: u64, six: bool, other: bool) -> Result<Value> {
    let start = std::time::Instant::now();
    let sock = UdpSocket::bind(if six { "[::]:0" } else { "0.0.0.0:0" })?;
    guest::device(&sock, &format!("sle{n}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(3)))?;
    sock.connect(if other {
        if six {
            "[2001:4860:4860::8888]:53"
        } else {
            "8.8.8.8:53"
        }
    } else if six {
        "[2606:4700:4700::1111]:53"
    } else {
        "1.1.1.1:53"
    })?;
    let mut q =
        b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
            .to_vec();
    q[..2].copy_from_slice(&rand::random::<[u8; 2]>());
    if six {
        let end = q.len();
        q[end - 3] = 28;
    }
    sock.send(&q)?;
    let mut buf = [0u8; 1500];
    let len = sock.recv(&mut buf)?;
    ensure!(
        len > q.len()
            && buf[..2] == q[..2]
            && buf[2] & 128 != 0
            && buf[3] & 15 == 0
            && buf[4..6] == [0, 1]
            && buf[6..8] != [0, 0]
            && buf[12..q.len()] == q[12..],
        "DNS 无有效回答"
    );
    Ok(json!({"ms":start.elapsed().as_millis()}))
}
// Keep optional capabilities visible between samples. Only required checks
// affect failover and admission. Never carry samples across a slot change.
// Only classify the configured server. Keep logs and credentials on the host.
fn handshake_hint(log:&str)->Option<&'static str>{
    let text=log.to_ascii_lowercase();
    if ["authentication failed","authentication rejected","authentication required","status code: 407","status code 407","username/password authentication","invalid credentials"].iter().any(|v|text.contains(v)){
        Some("代理日志提示认证失败，请检查凭据")
    }else if ["certificate verify failed","x509:","tls handshake","tls: failed"].iter().any(|v|text.contains(v)){
        Some("代理日志提示 TLS 握手异常，请核对证书及 SNI")
    }else if ["handshake failed","unsupported socks","bad handshake","socks version","no acceptable authentication"].iter().any(|v|text.contains(v)){
        Some("代理日志提示协议握手失败")
    }else{None}
}
pub fn diagnose(n:u64,e:&Value,checks:&Value)->Value{
    use std::net::SocketAddr;
    use std::time::Instant;
    if checks["tcp4"].is_object() {
        if doh::needed(e) && !checks["doh"].is_object(){return json!({"stage":"doh","summary":"经落地出口的加密 DNS 失败"});}
        if e["check6"]==true && !checks["tcp6"].is_object(){return json!({"stage":"ipv6","summary":"IPv6 HTTPS 失败"});}
        if !passes(e,checks){return json!({"stage":"udp","summary":"必选 UDP DNS 失败"});}
        return json!({"stage":"https_ok","summary":"IPv4 HTTPS 已通过"});
    }
    if !std::path::Path::new(&format!("/sys/class/net/sle{n}")).exists(){
        return json!({"stage":"device","summary":"隧道接口不存在"});
    }
    if e["kind"]=="wg" {return json!({"stage":"wg","summary":"WireGuard 出网失败，请检查握手与路由"});}
    let server=e["resolved"].as_str().or(e["server"].as_str()).unwrap_or("");
    let Ok(ip)=resolve(server,"",e["aaaa"]==true).and_then(|x|Ok(x.parse::<IpAddr>()?)) else{
        return json!({"stage":"dns","summary":"宿主机无法解析落地域名"});
    };
    let addr=SocketAddr::new(ip,e["port"].as_u64().unwrap_or_default() as u16);
    let t=Instant::now();
    if let Err(err)=first_hop::connect(addr,Duration::from_millis(1200),"diagnosis"){
        let first_hop::Failure::Connect(kind)=err else {
            return json!({"stage":"skipped","summary":"无法安全绑定探测网卡或源端口，已跳过 TCP 诊断"});
        };
        let msg=match kind{
            std::io::ErrorKind::ConnectionRefused=>"落地 TCP 端口拒绝连接",
            std::io::ErrorKind::TimedOut=>"落地 TCP 连接超时",
            _=>"落地 TCP 不可达"
        };
        return json!({"stage":"tcp","summary":msg,"ms":t.elapsed().as_millis()});
    }
    let ms=t.elapsed().as_millis();
    let unit=format!("shlii-proxy@{n}.service");
      let invocation=run("systemctl",&["show","-p","InvocationID","--value",&unit],"").unwrap_or_default();
      let logs=if invocation.trim().len()!=32 {String::new()}else{run("timeout",&["2","journalctl","--no-pager",&format!("_SYSTEMD_INVOCATION_ID={}",invocation.trim()),"--since","15 seconds ago","-n","32","-o","cat"],"").unwrap_or_default()};
    if let Some(reason)=handshake_hint(&logs){
        return json!({"stage":"handshake","summary":reason,"ms":ms});
    }
    json!({"stage":"https","summary":"落地 TCP 可达，代理握手或后续 HTTPS 出网未通过","ms":ms,"endpoint":ip})
}
#[test]
fn classify_only_known_signals(){
 assert!(handshake_hint("outbound/http[exit]: authentication required").unwrap().contains("认证"));
 assert!(handshake_hint("TLS: failed").unwrap().contains("TLS"));
 assert_eq!(handshake_hint("i/o timeout"),None);
 let checks=json!({"tcp4":{},"udp4":false,"doh":false});
 assert_eq!(diagnose(0,&json!({"kind":"http"}),&checks)["stage"],"doh");
 assert_eq!(diagnose(0,&json!({"kind":"ss"}),&checks)["stage"],"https_ok");
 assert_eq!(diagnose(0,&json!({"kind":"ss","check_udp":true}),&checks)["stage"],"udp");
}

pub fn scheduled(n: u64, e: &Value, last: Option<&Value>, strict: bool) -> Value {
    let previous = last.filter(|r| r["slot"] == n);
    let at = previous.and_then(|r| r["sampled"].as_u64()).unwrap_or(0);
    let full = stamp().saturating_sub(at) >= 300;
    let mut checks=sample(n,e,full,full||strict);
    if !full {
        if let Some(r) = previous {
            for k in ["tcp6","udp4","udp6","dns_source"] {
                if checks[k].is_null() && !r["checks"][k].is_null() && !(strict && k=="dns_source") {
                    checks[k] = r["checks"][k].clone();
                }
            }
        }
    }
    let mut report=json!({"diagnosis":diagnose(n,e,&checks),"checks":checks,"slot":n,"sampled":if full{stamp()}else{at}});
    // Retain the last healthy bootstrap answer, not the public IP seen
    // through the tunnel (which can be behind a relay). Resolve off-thread.
    if let Some(host)=e["server"].as_str().filter(|h|h.parse::<IpAddr>().is_err()
        && e["monitor"]==true && e["ddns"]!=true && e["kind"]!="wg") {
        let old=previous.and_then(|r|r["bootstrap"].as_str());
        let mut baseline=old.map(str::to_owned);
        if checks["tcp4"].is_object() && (full || old.is_none()) {
            if let Ok(ip)=resolve(host,old.unwrap_or(""),e["aaaa"]==true) {
                baseline=Some(ip);
            }
        }
        report["bootstrap"]=json!(baseline);
    }
    report
}
pub fn sample(n:u64,e:&Value,full:bool,source:bool)->Value{
    // Run the optional diagnostic alongside the existing suite. The controller
    // must not wait indefinitely for an unsupported source query.
    let (tx,rx)=std::sync::mpsc::channel();
    if source {
        let node=e.clone();
        std::thread::spawn(move ||{let _=tx.send(split::source_check(n,&node));});
    }
    let mut checks = suite(n, e, full);
    if source && checks["tcp4"].is_object() {
        let observed=rx.recv_timeout(Duration::from_secs(3)).ok().flatten();
        checks["dns_source"]=json!({"ip":observed,"https":checks["tcp4"]["ip"],"at":stamp()});
    }
    checks
}
pub fn suite(n: u64, e: &Value, manual: bool) -> Value {
    let six = engine::supports6(e) && (manual || e["check6"] == true);
    let connect = doh::needed(e);
    let dns =
        (manual || e["check_udp"] == true) && !matches!(e["kind"].as_str(), Some("http" | "https"));
    std::thread::scope(|scope| {
        let encrypted = connect.then(|| scope.spawn(|| doh::probe(n)));
        let v6 = six.then(|| scope.spawn(|| trace(n, true)));
        let d4 = dns.then(|| scope.spawn(|| udp(n, false)));
        let d6 = (six && dns).then(|| scope.spawn(|| udp(n, true)));
        let mut v = json!({"tcp4":probe(n).unwrap_or(json!(false))});
        for (name, t) in [("tcp6", v6), ("udp4", d4), ("udp6", d6), ("doh", encrypted)] {
            if let Some(t) = t {
                v[name] = t.join().ok().and_then(Result::ok).unwrap_or(json!(false));
            }
        }
        v
    })
}
pub fn passes(e: &Value, t: &Value) -> bool {
    t["tcp4"].is_object()
        && (!doh::needed(e) || t["doh"].is_object())
        && (e["check6"] != true || t["tcp6"].is_object())
        && (e["check_udp"] != true
            || (t["udp4"].is_object() && (e["check6"] != true || t["udp6"].is_object())))
}
pub fn verify(n: u64, e: &Value) -> Result<()> {
    let checks=suite(n,e,false);
    ensure!(passes(e, &checks), "{}",diagnose(n,e,&checks)["summary"].as_str().unwrap_or("必选出网能力未通过"));
    Ok(())
}
pub fn state(e: &Value, report: Option<&Value>) -> &'static str {
    if !std::path::Path::new(&format!(
        "/sys/class/net/sle{}",
        e["slot"].as_u64().unwrap_or(0)
    ))
    .exists()
    {
        return "故障";
    }
    let Some(r) = report else { return "未检测" };
    if stamp().saturating_sub(r["checked"].as_u64().unwrap_or(0)) > 300 {
        return "已过期";
    }
    if r["failures"].as_u64().unwrap_or(0) >= r["threshold"].as_u64().unwrap_or(2) {
        return "故障";
    }
    if r["error"].is_string() {
        return "不稳定";
    }
    available_label(e, &r["checks"])
}
fn available_label(e: &Value, checks: &Value) -> &'static str {
    if matches!(e["kind"].as_str(), Some("http" | "https")) {
        "仅 TCP"
    } else if checks["udp4"] == false || checks["udp6"] == false || checks["tcp6"] == false {
        "TCP 可用"
    } else {
        "正常"
    }
}

#[test]
fn optional_udp_does_not_fail_a_tcp_exit() {
    let checks = json!({"tcp4":{},"udp4":false,"udp6":false,"tcp6":false,"doh":{}});
    let e = json!({"kind":"socks5","doh":true});
    assert!(passes(&e, &checks));
    assert_eq!(available_label(&e, &checks), "TCP 可用");
    assert_eq!(available_label(&json!({"kind":"http"}), &checks), "仅 TCP");
    assert!(!passes(&json!({"kind":"socks5","check_udp":true}), &checks));
}

#[test]
fn connect_requires_encrypted_dns_not_optional_ipv6() {
    let e = json!({"kind":"https"});
    let mut checks = json!({"tcp4":{},"tcp6":false,"doh":false});
    assert!(!passes(&e, &checks));
    checks["doh"] = json!({"ms":12});
    assert!(passes(&e, &checks));
    assert!(!passes(&json!({"kind":"https","check6":true}), &checks));
    assert!(!passes(&json!({"kind":"ss","check_udp":true}), &checks));
}
pub fn stamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
#[test]
fn required_capabilities() {
    let tests = json!({"tcp4":{},"tcp6":false,"udp4":{}});
    assert!(passes(&json!({"check_udp":true}), &tests));
    assert!(!passes(&json!({"check6":true}), &tests));
    assert!(!passes(
        &json!({"check6":true,"check_udp":true}),
        &json!({"tcp4":{},"tcp6":{},"udp4":{}})
    ));
}
