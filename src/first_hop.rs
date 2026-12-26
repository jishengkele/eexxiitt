//! Only for direct measurements of a configured endpoint. Tunnel health probes
//! still use their own TUN. Never fall back to an unbound TCP connect.
use super::*;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::Instant,
};

static HISTORY: Mutex<VecDeque<Value>> = Mutex::new(VecDeque::new());
pub fn history() -> Value {
    json!(HISTORY
        .lock()
        .unwrap()
        .iter()
        .rev()
        .take(32)
        .collect::<Vec<_>>())
}
fn note(
    addr: SocketAddr,
    dev: &str,
    port: Option<u16>,
    method: &str,
    result: &str,
    ms: Option<u64>,
) {
    let mut q = HISTORY.lock().unwrap();
    if q.len() >= 128 {
        q.pop_front();
    }
    let event = json!({"at":health::stamp(),"ip":addr.ip(),"port":addr.port(),"dev":dev,
        "source_port":port,"method":method,"result":result,"ms":ms});
    // Retain evidence of unsafe skips, throttle persistent writes globally.
    if result.ends_with("unavailable") {
        static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let now = health::stamp();
        use std::sync::atomic::Ordering::Relaxed;
        let last = LAST.load(Relaxed);
        if now.saturating_sub(last) >= 60
            && LAST.compare_exchange(last, now, Relaxed, Relaxed).is_ok()
        {
            metrics::record("探测保护", "", &event);
        }
    }
    q.push_back(event);
}
fn device(ip: IpAddr) -> Option<String> {
    if ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    let route = run(
        "timeout",
        &["2", "ip", "-j", "route", "get", &ip.to_string()],
        "",
    )
    .ok()?;
    let r: Value = serde_json::from_str(&route).ok()?;
    if r.as_array()?.len() != 1 || r[0]["multipath"].is_array() {
        return None;
    }
    let dev = r[0]["dev"].as_str()?;
    if dev.is_empty()
        || dev.starts_with("sle") && dev[3..].bytes().all(|c| c.is_ascii_digit())
        || dev == "lo" && !ip.is_loopback()
    {
        return None;
    }
    Some(dev.to_owned())
}
pub enum Failure {
    Unsafe,
    Connect(std::io::ErrorKind),
}

fn reserve(addr: SocketAddr, dev: &str) -> std::io::Result<Socket> {
    let s = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    // First reserve a wildcard port across devices. A device-specific bind
    // alone may overlook an existing connection on a different device.
    let any: SocketAddr = if addr.is_ipv4() {
        ([0; 4], 0).into()
    } else {
        ([0; 16], 0).into()
    };
    s.bind(&any.into())?;
    if s.local_addr()?.as_socket().is_none_or(|a| a.port() == 0) {
        return Err(std::io::Error::other("port unavailable"));
    }
    s.bind_device(Some(dev.as_bytes()))?;
    Ok(s)
}
pub fn connect(
    addr: SocketAddr,
    timeout: Duration,
    method: &str,
) -> std::result::Result<u64, Failure> {
    let Some(dev) = device(addr.ip()) else {
        note(addr, "", None, method, "route-unavailable", None);
        return Err(Failure::Unsafe);
    };
    let Ok(socket) = reserve(addr, &dev) else {
        note(addr, &dev, None, method, "bind-unavailable", None);
        return Err(Failure::Unsafe);
    };
    let port = socket
        .local_addr()
        .ok()
        .and_then(|a| a.as_socket())
        .map(|a| a.port());
    let start = Instant::now();
    let result = socket.connect_timeout(&addr.into(), timeout);
    let ms = (start.elapsed().as_millis() as u64).max(1);
    drop(socket);
    note(
        addr,
        &dev,
        port,
        method,
        if result.is_ok() {
            "ok"
        } else {
            "connect-failed"
        },
        Some(ms),
    );
    result.map(|_| ms).map_err(|e| Failure::Connect(e.kind()))
}

fn sample(line: &str) -> Option<u64> {
    let field = |prefix: &str| {
        line.split_ascii_whitespace()
            .find_map(|f| f.strip_prefix(prefix))
    };
    // No process scan. Require evidence of a managed proxy, a recent exchange
    // and a kernel RTT. Ignore retransmitting, idle and unrelated sockets.
    let name = field("cgroup:")?.rsplit('/').next()?;
    name.strip_prefix("shlii-proxy@")?
        .strip_suffix(".service")?
        .parse::<u16>()
        .ok()?;
    let age = field("lastack:")?.parse::<u64>().ok()?;
    if age > 15000 || field("retrans:").is_some_and(|r| !r.starts_with("0/")) {
        return None;
    }
    let rtt = field("rtt:")?.split('/').next()?.parse::<f64>().ok()?;
    (rtt > 0. && rtt < 60000.).then(|| (rtt.round() as u64).max(1))
}
pub fn passive(addr: SocketAddr) -> Option<u64> {
    // Filter in the kernel. No -p or -a, no process descriptors or payloads.
    let mut child = Command::new("timeout")
        .args([
            "2",
            "ss",
            "-HOnite",
            if addr.is_ipv4() { "-4" } else { "-6" },
            "state",
            "established",
            "dst",
            &addr.ip().to_string(),
            "dport",
            "=",
            &format!(":{}", addr.port()),
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn().ok()?;
    // Stop reading after the first 101 useful samples. Limit the number
    // of rows scanned even if this kernel omits cgroup information.
    let mut times: Vec<_> = BufReader::new(child.stdout.take()?)
        .lines()
        .map_while(std::io::Result::ok)
        .take(2048)
        .filter_map(|line|sample(&line))
        .take(101)
        .collect();
    child.wait().ok()?;
    if times.len() < 3 {
        return None;
    }
    times.sort_unstable();
    let ms = times[times.len() / 2];
    note(addr, "", None, "TCP RTT", "ok", Some(ms));
    Some(ms)
}
pub fn ping(addr: SocketAddr, ms: Option<u64>) {
    note(
        addr,
        "",
        None,
        "ICMP",
        if ms.is_some() { "ok" } else { "no-reply" },
        ms,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires a private loopback network namespace and fd limit >= 4096"]
    fn busy_loopback() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        assert_ne!(
            fs::read_link("/proc/self/ns/net").unwrap(),
            fs::read_link("/proc/1/ns/net").unwrap()
        );
        assert_eq!(
            run("ip", &["-o", "link", "show", "up"], "")
                .unwrap()
                .lines()
                .count(),
            1
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dst = listener.local_addr().unwrap();
        let mut live = Vec::new();
        let mut ports = std::collections::HashSet::new();
        for _ in 0..1024 {
            let s = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
            s.bind_device(Some(b"lo")).unwrap();
            s.connect(&dst.into()).unwrap();
            let (peer, addr) = listener.accept().unwrap();
            ports.insert(addr.port());
            let mut client = TcpStream::from(s);
            client
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            client.write_all(b"L").unwrap();
            live.push((client, peer));
        }
        for _ in 0..128 {
            assert!(connect(dst, Duration::from_secs(1), "TCP").is_ok());
            let (_, addr) = listener.accept().unwrap();
            assert!(!ports.contains(&addr.port()));
        }
        for (mut s, mut peer) in live {
            let mut b = [0];
            peer.read_exact(&mut b).unwrap();
            assert_eq!(b, [b'L']);
            peer.write_all(b"R").unwrap();
            s.read_exact(&mut b).unwrap();
            assert_eq!(b, [b'R']);
        }
        assert_eq!(history().as_array().unwrap().len(), 32);
    }
    #[test]
    fn only_recent_proxy_rtt() {
        let row = "cgroup:/system.slice/shlii-proxy@13.service rtt:4.82/1 lastack:67";
        assert_eq!(sample(row), Some(5));
        assert_eq!(sample(&row.replace("67", "20000")), None);
        assert_eq!(sample(&row.replace("shlii-proxy", "another")), None);
        assert_eq!(sample(&format!("{row} retrans:1/4")), None);
    }
    #[test]
    fn no_fallback_if_device_missing() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 80));
        assert!(reserve(addr, "bad-nic724").is_err());
        assert!(matches!(
            connect(([0, 0, 0, 0], 80).into(), Duration::from_secs(1), "test"),
            Err(Failure::Unsafe)
        ));
    }
}
