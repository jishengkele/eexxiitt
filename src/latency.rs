//! First hop only. No health, route or failover decision reads this cache.
use super::*;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{LazyLock, Mutex},
    time::Instant,
};

#[derive(Clone, Hash, PartialEq, Eq)]
struct Endpoint {
    host: String,
    port: u16,
    wg: bool,
    v6: bool,
}
impl Endpoint {
    fn from_exit(e: &Value) -> Option<Self> {
        Some(Self {
            host: e["resolved"]
                .as_str()
                .or_else(|| e["server"].as_str())?
                .into(),
            port: e["port"].as_u64()?.try_into().ok()?,
            wg: e["kind"] == "wg",
            v6: e["aaaa"] == true,
        })
    }
    fn address(&self) -> Option<IpAddr> {
        if let Ok(ip) = self.host.parse() {
            return Some(ip);
        }
        health::resolve(&self.host, "", self.v6)
            .or_else(|_| health::resolve(&self.host, "", !self.v6))
            .ok()?
            .parse()
            .ok()
    }
}
#[derive(Default)]
struct Window {
    started: Option<Instant>,
    running: bool,
    source: Option<(IpAddr, &'static str)>,
    samples: Vec<(Instant, u64)>,
    failed: bool,
    at: u64,
}
static CACHE: LazyLock<Mutex<HashMap<Endpoint, Window>>> = LazyLock::new(Default::default);
fn probe(k: &Endpoint) -> Option<(IpAddr, &'static str, u64)> {
    let ip = k.address()?;
    let addr = SocketAddr::new(ip, k.port);
    if !k.wg {
        if let Some(ms) = first_hop::passive(addr) {
            return Some((ip,"TCP RTT",ms));
        }
        if let Ok(ms) = first_hop::connect(addr,Duration::from_secs(1),"TCP") {
            return Some((ip, "TCP", ms));
        }
    }
    let result = ping(ip);
    first_hop::ping(addr,result);
    result.map(|ms|(ip,"ICMP",ms))
}
fn ping(ip:IpAddr)->Option<u64>{
    let text = run(
        "env",
        &[
            "LC_ALL=C",
            "ping",
            "-n",
            "-c",
            "1",
            "-W",
            "1",
            "-w",
            "2",
            &ip.to_string(),
        ],
        "",
    )
    .ok()?;
    let ms = text.split_whitespace().find_map(|w| {
        w.strip_prefix("time=")
            .or_else(|| w.strip_prefix("time<"))?
            .parse::<f64>()
            .ok()
    })?;
    Some(ms.round().max(1.) as u64)
}
impl Window {
    fn record(&mut self, result: Option<(IpAddr, &'static str, u64)>) {
        self.running = false;
        self.at = health::stamp();
        self.failed = result.is_none();
        if let Some((ip, method, ms)) = result {
            if self.source != Some((ip, method)) {
                self.samples.clear()
            }
            self.source = Some((ip, method));
            self.samples.push((Instant::now(), ms));
            if self.samples.len() > 3 {
                self.samples.remove(0);
            }
        }
    }
    fn view(&self) -> Value {
        let times: Vec<_> = self
            .samples
            .iter()
            .filter(|(t, _)| t.elapsed().as_secs() < 240)
            .map(|(_, v)| *v)
            .collect();
        if self.failed || times.is_empty() {
            return Value::Null;
        }
        let mut sorted = times.clone();
        sorted.sort_unstable();
        let n = sorted.len();
        let ms = (sorted[n / 2] + sorted[(n - 1) / 2]).div_ceil(2);
        let (ip, method) = self.source.unwrap();
        json!({"ms":ms,"samples":times,"method":method,"family":if ip.is_ipv4(){4}else{6},"at":self.at})
    }
}
pub fn read(e: &Value) -> Value {
    let Some(k) = Endpoint::from_exit(e) else {
        return Value::Null;
    };
    CACHE
        .lock()
        .unwrap()
        .get(&k)
        .map(Window::view)
        .unwrap_or_default()
}
// Reserve under lock, perform DNS and network I/O only after releasing it.
fn reserve(k: &Endpoint) -> bool {
    let mut cache = CACHE.lock().unwrap();
    if cache.values().filter(|w| w.running).count() >= 4 {
        return false;
    }
    let w = cache.entry(k.clone()).or_default();
    let interval = if fair::busy() { 120 } else { 60 };
    if w.running || w.started.is_some_and(|t| t.elapsed().as_secs() < interval) {
        return false;
    }
    w.started = Some(Instant::now());
    w.running = true;
    true
}
fn measure(k: Endpoint) {
    let result = probe(&k);
    if let Some(w) = CACHE.lock().unwrap().get_mut(&k) {
        w.record(result)
    }
}
pub fn schedule(c: &Value) {
    let Some(exits) = c["exits"].as_object() else {
        return;
    };
    let mut keys = exits
        .values()
        .filter_map(Endpoint::from_exit)
        .collect::<Vec<_>>();
    {
        let mut cache = CACHE.lock().unwrap();
        cache.retain(|_, w| w.running || w.started.is_some_and(|t| t.elapsed().as_secs() < 300));
        keys.sort_by_key(|k| cache.get(k).and_then(|w| w.started));
    }
    for k in keys {
        if reserve(&k) {
            let key = k.clone();
            if std::thread::Builder::new()
                .spawn(move || measure(key))
                .is_err()
            {
                CACHE.lock().unwrap().remove(&k);
            }
        }
    }
}
pub fn manual(e: &Value) -> Value {
    let Some(k) = Endpoint::from_exit(e) else {
        return Value::Null;
    };
    if reserve(&k) {
        measure(k)
    }
    let v = read(e);
    json!({"method":v["method"],"ms":v["samples"].as_array().cloned().unwrap_or_default(),"median":v["ms"],"at":v["at"]})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn median_expiry_and_address_changes() {
        let mut w = Window::default();
        let ip = "192.0.2.1".parse().unwrap();
        for n in [21, 928, 20] {
            w.record(Some((ip, "TCP", n)))
        }
        assert_eq!(w.view()["ms"], 21);
        w.record(None);
        assert!(w.view().is_null());
        w.record(Some((ip, "ICMP", 17)));
        assert_eq!(w.view()["samples"], json!([17]));
        w.record(Some(("2001:db8::1".parse().unwrap(), "ICMP", 9)));
        assert_eq!(w.view()["samples"], json!([9]));
        w.samples[0].0 -= Duration::from_secs(241);
        assert!(w.view().is_null());
    }
    #[test]
    fn cached_endpoint_is_shared_and_never_changes_health() {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let e = json!({"kind":"ss","server":"invalid.invalid","resolved":"127.0.0.1","port":port});
        let mut c = json!({"pairs":{"a":{"backup":"hidden","state":"backup"}},"exits":{"a":{"slot":9},"hidden":e},
        "bindings":{"x":{"target":"a"}},"clients":{"x":{"allowed":["a","hidden","direct"]}}});
        let reports = std::collections::BTreeMap::from([(
            "hidden".to_string(),
            json!({"result":{"ms":928}}),
        )]);
        assert!(guest::reply(&c, "x", &reports)["items"][0]["ms"].is_null());
        let t = Instant::now();
        std::thread::scope(|s| {
            for _ in 0..16 {
                s.spawn(|| {
                    for _ in 0..64 {
                        manual(&e);
                    }
                });
            }
        });
        println!("1024 concurrent cache requests took {:?}", t.elapsed());
        l.set_nonblocking(true).unwrap();
        assert!(l.accept().is_ok());
        assert!(l.accept().is_err());
        let r = guest::reply(&c, "x", &reports);
        assert_eq!(r["items"][0]["access_ms"], read(&e)["ms"]);
        assert!(r["items"][0]["access_ms"].is_number());
        assert!(!r.to_string().contains("hidden"));
        assert!(!health::passes(
            &e,
            &json!({"tcp4":false,"access_latency":read(&e)})
        ));
        assert!(health::passes(
            &e,
            &json!({"tcp4":{"ms":928},"access_latency":null})
        ));
        c["pairs"]["a"]["state"] = json!("primary");
        assert!(guest::reply(&c, "x", &reports)["items"][0]["access_ms"].is_null());
        let mut swapped = e.clone();
        swapped["resolved"] = json!("127.0.0.2");
        assert!(read(&swapped).is_null());
    }
    #[test]
    #[ignore = "requires IPv6 loopback and ping in the isolated lab"]
    fn dual_tcp_and_udp_only_icmp() {
        for ip in ["127.0.0.1", "::1"] {
            let l = std::net::TcpListener::bind((ip, 0)).unwrap();
            let mut k = Endpoint {
                host: ip.into(),
                port: l.local_addr().unwrap().port(),
                wg: false,
                v6: ip == "::1",
            };
            assert_eq!(probe(&k).unwrap().1, "TCP");
            k.wg = true;
            assert_eq!(probe(&k).unwrap().1, "ICMP");
            drop(l);
            k.wg = false;
            assert_eq!(probe(&k).unwrap().1, "ICMP");
        }
    }
}
