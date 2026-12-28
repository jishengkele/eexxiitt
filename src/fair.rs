//! Per-exit fairness. The worker never edits Incus NICs, routes, DNS or bindings.
//! Only the controller writes policy. The observer reads committed state.
use super::*;
use std::collections::{BTreeMap as Map, BTreeSet as Set, VecDeque};
use std::sync::{LazyLock, Mutex};
use std::time::Instant;
static VIEW: LazyLock<Mutex<Value>> = LazyLock::new(|| Mutex::new(Value::Null));
pub fn status() -> Value {
    VIEW.lock().unwrap().clone()
}
// Defer only optional first-hop refreshes. Neither health checks nor
// failover read pressure as evidence of an upstream failure.
pub fn busy() -> bool {
    let v = VIEW.lock().unwrap();
    v["ready"] == true
        && v["cpu"].as_f64().unwrap_or_default() >= 85.
        && health::stamp().saturating_sub(v["at"].as_u64().unwrap_or(0)) <= 10
        && v["lines"].as_object().is_some_and(|m| {
            m.values()
                .any(|r| r["level"].as_u64().unwrap_or(0) > 0 && r["budget"].is_array())
        })
}

#[derive(Clone, Debug, PartialEq)]
struct Plan {
    mode: String,
    up: u64,
    down: u64,
    min: u64,
    threshold: u64,
}
impl Plan {
    fn parse(v: &Value) -> Result<Self> {
        let mode = v["mode"].as_str().context("请选择保护模式")?;
        ensure!(
            matches!(
                mode,
                "off" | "monitor" | "fixed" | "fair" | "smart" | "custom"
            ),
            "保护模式无效"
        );
        let number = |k: &str, base: u64, lo: u64, hi: u64| -> Result<u64> {
            let x = match v.get(k) {
                None => base,
                Some(x) => x.as_u64().context("参数必须为正整数")?,
            };
            ensure!((lo..=hi).contains(&x), "{k} 超出范围 {lo}–{hi}");
            Ok(x)
        };
        let enabled = matches!(mode, "fair" | "smart" | "custom");
        let (up, down) = if mode == "fixed" {
            let r = (number("up", 0, 0, 100000)?, number("down", 0, 0, 100000)?);
            ensure!(r != (0, 0), "请至少设置一个方向，取消限速请选择仅监测");
            r
        } else if enabled {
            (number("up", 0, 1, 100000)?, number("down", 0, 1, 100000)?)
        } else {
            (0, 0)
        };
        let (min, threshold) = if mode == "custom" {
            (
                number("floor", 55, 25, 95)?,
                number("threshold", 85, 70, 95)?,
            )
        } else {
            (55, 85)
        };
        Ok(Self {
            mode: mode.into(),
            up,
            down,
            min,
            threshold,
        })
    }
    fn json(&self) -> Value {
        json!({"mode":self.mode,"up":self.up,"down":self.down,"floor":self.min,"threshold":self.threshold})
    }
    fn rate(&self, level: u8) -> (u64, u64) {
        let pct = match level {
            0 | 1 => 100,
            2 => 85,
            3 => 70,
            _ => self.min,
        }
        .max(self.min);
        let r = |v: u64| (v * pct).div_ceil(100);
        (r(self.up), r(self.down))
    }
}
pub fn configure(c: &mut Value, v: &Value) -> Result<()> {
    let name = v["name"].as_str().context("缺少出口范围")?;
    let inherit = v["settings"]["mode"] == "inherit";
    let value = if inherit {
        Value::Null
    } else {
        Plan::parse(&v["settings"])?.json()
    };
    if name.is_empty() {
        ensure!(
            !inherit && v.get("targets").is_none(),
            "全局不能继承或附带出口"
        );
        c["protection"]["default"] = value;
        return Ok(());
    }
    let mut names = Set::new();
    if let Some(items) = v.get("targets") {
        for item in items.as_array().context("无效的出口范围")? {
            let k = item["name"].as_str().context("缺少出口")?;
            let e = &c["exits"][k];
            if let Some(pair) = item.get("backup") {
                ensure!(pair == &c["pairs"][k]["backup"], "备用线路已变化，请刷新");
            }
            ensure!(
                e.is_object() && item["device"] == format!("sle{}", e["slot"]) && names.insert(k),
                "出口已变化，请刷新"
            );
            ensure!(
                item["mbps"] == e["mbps"] && item["down_mbps"] == e["down_mbps"],
                "原上限已变化，请刷新"
            );
        }
        ensure!(names.contains(name), "未选中当前出口");
    } else {
        ensure!(
            c["exits"][name].is_object() && !legacy(&c["exits"][name]),
            "请刷新后使用带宽管理确认原上限"
        );
        names.insert(name);
    }
    let mut migrations = Map::new();
    for &k in &names {
        let e = &c["exits"][k];
        if legacy(e) {
            let n = e["slot"].as_u64().context("出口未就绪")?;
            let d = format!("sle{n}");
            let index = idx(&d);
            if index != 0 {
                ensure!(!owned(n), "原出口队列状态冲突");
                let mut old = json!({"index":index,"boot":text("/proc/sys/kernel/random/boot_id"),"up":e["mbps"],"down":e["down_mbps"]});
                if e["down_mbps"].as_u64().unwrap_or(0) > 0 {
                    old["filter"] = json!(tc(&["filter", "show", "dev", &d, "parent", "ffff:"])?);
                }
                old["root"] = qdiscs(&d)?
                    .into_iter()
                    .find(|q| q["kind"] == "tbf" && q["root"] == true)
                    .map(|q| q["handle"].clone())
                    .unwrap_or_default();
                retire(n, &old, false)?;
                migrations.insert(k, old);
            }
        }
    }
    for k in names {
        let e = &mut c["exits"][k];
        if legacy(e) {
            if let Some(old) = migrations.remove(k) {
                e["retire_limits"] = old;
            }
            e["mbps"] = json!(0);
            e["down_mbps"] = json!(0);
        }
        if inherit {
            if let Some(m) = c["protection"]["exits"].as_object_mut() {
                m.remove(k);
            }
        } else {
            c["protection"]["exits"][k] = value.clone();
        }
    }
    Ok(())
}
// A committed transfer only retires the historical qdiscs on the original TUN.
fn retire(n: u64, old: &Value, apply: bool) -> Result<()> {
    let (d, _) = devices(n);
    if owned(n) || old["index"] != idx(&d) || old["boot"] != text("/proc/sys/kernel/random/boot_id")
    {
        return Ok(());
    }
    let q = qdiscs(&d)?;
    let up = old["up"].as_u64().unwrap_or(0);
    let down = old["down"].as_u64().unwrap_or(0);
    let root = q.iter().find(|x| x["root"] == true && x["handle"] != "0:");
    if let Some(r) = root {
        ensure!(
            up > 0
                && r["handle"] == old["root"]
                && r["kind"] == "tbf"
                && r["options"]["rate"] == up * 125000,
            "原发送队列不匹配，已保留"
        );
    }
    if q.iter().any(|x| x["kind"] == "ingress") {
        let filters = tc(&["filter", "show", "dev", &d, "parent", "ffff:"])?;
        ensure!(
            down > 0
                && old["filter"] == filters
                && filters.contains("police")
                && filters.contains("action drop")
                && filters
                    .lines()
                    .filter(|l| l.starts_with("filter "))
                    .all(|l| l.contains("pref 10 matchall "))
                && filters.matches("action order").count() == 1,
            "原接收队列不匹配，已保留"
        );
        if apply {
            tc(&["qdisc", "del", "dev", &d, "ingress"])?;
        }
    }
    if apply && root.is_some() {
        tc(&["qdisc", "del", "dev", &d, "root"])?;
    }
    Ok(())
}
fn legacy(e: &Value) -> bool {
    ["mbps", "down_mbps"]
        .iter()
        .any(|k| e[*k].as_u64().unwrap_or(0) > 0)
}
fn plan(c: &Value, name: &str) -> Plan {
    let p = &c["protection"];
    Plan::parse(p["exits"].get(name).unwrap_or(&p["default"]))
        .unwrap_or_else(|_| Plan::parse(&json!({"mode":"monitor"})).unwrap())
}

#[derive(Default)]
struct Guard {
    level: u8,
    bad: u64,
    good: u64,
}
impl Guard {
    fn step(&mut self, p: &Plan, seconds: u64, cpu: f64, local: bool, congested: bool) {
        if !matches!(p.mode.as_str(), "smart" | "custom") {
            *self = Self::default();
            return;
        }
        let hot = cpu >= p.threshold as f64;
        if local && cpu >= p.threshold as f64 - 10. && (congested || self.level < 2) {
            self.good = 0;
            self.level = self.level.max(1);
            if hot && congested {
                self.bad += seconds;
                if self.bad
                    >= if cpu >= p.threshold as f64 + 5. {
                        10
                    } else {
                        20
                    }
                {
                    self.level = (self.level + 1).min(4);
                    self.bad = 0;
                }
            } else {
                self.bad = 0;
            }
        } else {
            self.bad = 0;
            self.good += seconds;
            if self.good >= 30 {
                self.level = self.level.saturating_sub(1);
                self.good = 0
            }
        }
    }
}

fn text(file: &str) -> String {
    fs::read_to_string(file).unwrap_or_default()
}
fn idx(dev: &str) -> u64 {
    text(&format!("/sys/class/net/{dev}/ifindex"))
        .trim()
        .parse()
        .unwrap_or(0)
}
fn tc(args: &[&str]) -> Result<String> {
    run("tc", args, "")
}
fn ip(args: &[&str]) -> Result<String> {
    run("ip", args, "")
}
fn devices(n: u64) -> (String, String) {
    (format!("sle{n}"), format!("slei{n}"))
}
fn owner(n: u64) -> String {
    format!("shlii-exit-fair-{n}:")
}
fn alias(ifb: &str) -> String {
    text(&format!("/sys/class/net/{ifb}/ifalias")).trim().into()
}
fn owned(n: u64) -> bool {
    let (_, ifb) = devices(n);
    alias(&ifb)
        .strip_prefix(&owner(n))
        .and_then(|s| s.parse::<u64>().ok())
        .is_some_and(|ix| ix > 0)
}
fn reap(wanted: &Set<u64>) {
    for file in fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
    {
        let name = file.file_name();
        if let Some(n) = name
            .to_str()
            .and_then(|v| v.strip_prefix("slei"))
            .and_then(|s| s.parse::<u64>().ok())
        {
            if (1..=512).contains(&n) && !wanted.contains(&n) && owned(n) {
                let _ = clear(n);
            }
        }
    }
}
fn qdiscs(dev: &str) -> Result<Vec<Value>> {
    Ok(serde_json::from_str(&tc(&[
        "-s", "-j", "qdisc", "show", "dev", dev,
    ])?)?)
}
fn cake(dev: &str, change: bool, down: bool, rate: u64, fixed: bool) -> Result<()> {
    if rate == 0 {
        return Ok(());
    }
    let mut a = vec!["qdisc", if change { "change" } else { "add" }, "dev", dev];
    if down {
        a.push("root")
    } else {
        a.extend(["parent", "725:2"])
    }
    // Pace bounded bursts rather than arming a timer for every packet.
    // Keep the fair leaf in place when the guard changes the parent rate.
    let s = format!("{rate}mbit");
    let burst = format!("{}kb", (rate * 4).clamp(8, 512));
    a.extend([
        "handle", "727:", "tbf", "rate", &s, "burst", &burst, "latency", "50ms",
    ]);
    tc(&a)?;
    if !change && !fixed {
        tc(&[
            "qdisc",
            "add",
            "dev",
            dev,
            "parent",
            "727:1",
            "handle",
            "726:",
            "cake",
            "unlimited",
            "besteffort",
            if down { "dual-dsthost" } else { "dual-srchost" },
            "nat",
            "memlimit",
            "2mb",
        ])?;
    }
    Ok(())
}
fn clear(n: u64) -> Result<()> {
    let (d, f) = devices(n);
    if !owned(n) {
        return Ok(());
    }
    if idx(&d) != 0 && alias(&f) == format!("{}{}", owner(n), idx(&d)) {
        let q = qdiscs(&d)?;
        if q.iter()
            .any(|x| x["handle"] == "725:" && x["kind"] == "prio")
        {
            ensure!(
                q.iter().all(|x| x["parent"] != "725:2"
                    || x["handle"] == "0:"
                    || x["handle"] == "727:" && x["kind"] == "tbf"),
                "保护队列已被外部接管"
            );
            let filters = tc(&["filter", "show", "dev", &d, "parent", "725:"])?;
            ensure!(
                filters
                    .lines()
                    .filter(|l| l.starts_with("filter "))
                    .all(|l| l.contains(" fw ")),
                "出口存在其他分类规则"
            );
        }
        if q.iter().any(|x| x["kind"] == "ingress") {
            let filters = tc(&["filter", "show", "dev", &d, "parent", "ffff:"])?;
            ensure!(
                filters
                    .lines()
                    .filter(|l| l.starts_with("filter "))
                    .all(|l| l.contains("pref 725 matchall ")
                        || l.contains("pref 724 flower ")
                        || l.contains("pref 723 flower ")),
                "入口队列已有其他规则，保留现场"
            );
            tc(&["qdisc", "del", "dev", &d, "ingress"])?;
        }
        if q.iter()
            .any(|x| x["handle"] == "725:" && x["kind"] == "prio")
        {
            tc(&["qdisc", "del", "dev", &d, "root"])?;
        }
    }
    ip(&["link", "del", "dev", &f])?;
    Ok(())
}
fn setup(n: u64, index: u64, wg: bool, rates: (u64, u64), fixed: bool) -> Result<()> {
    let (d, f) = devices(n);
    ensure!(idx(&d) == index && index > 0, "出口设备已改变");
    ensure!(idx(&f) == 0, "整形设备重名");
    let orig = qdiscs(&d)?;
    ensure!(
        orig.iter()
            .all(|q| q["root"] == true && q["handle"] == "0:"),
        "已有独立队列，保留原配置"
    );
    // A separate IFB is needed because policing the TUN ingress cannot queue.
    if !std::path::Path::new("/sys/module/ifb").exists() {
        let _ = run("modprobe", &["ifb", "numifbs=0"], "");
    }
    ip(&["link", "add", "name", &f, "type", "ifb"])?;
    if let Err(e) = ip(&[
        "link",
        "set",
        "dev",
        &f,
        "alias",
        &format!("{}{}", owner(n), index),
    ]) {
        let _ = ip(&["link", "del", "dev", &f]);
        return Err(e);
    }
    let result = (|| -> Result<()> {
        ip(&["link", "set", "dev", &f, "up"])?;
        cake(&f, false, true, rates.1, fixed)?;
        ensure!(idx(&d) == index, "出口设备已改变");
        // system-stack TUN sends each TCP payload across the device twice.
        // Shape only forwarded, marked packets. Never throttle the internal peer.
        tc(&[
            "qdisc", "add", "dev", &d, "root", "handle", "725:", "prio", "bands", "2", "priomap",
            "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0",
        ])?;
        cake(&d, false, false, rates.0, fixed)?;
        tc(&[
            "filter",
            "add",
            "dev",
            &d,
            "parent",
            "725:",
            "protocol",
            "all",
            "handle",
            &engine::mark(n).to_string(),
            "fw",
            "classid",
            "725:2",
        ])?;
        tc(&["qdisc", "add", "dev", &d, "ingress"])?;
        if !wg {
            let peer = format!("198.19.{}.{}", n / 64, n % 64 * 4 + 2);
            tc(&[
                "filter", "add", "dev", &d, "parent", "ffff:", "protocol", "ip", "pref", "723",
                "flower", "src_ip", &peer, "action", "pass",
            ])?;
            tc(&[
                "filter",
                "add",
                "dev",
                &d,
                "parent",
                "ffff:",
                "protocol",
                "ipv6",
                "pref",
                "724",
                "flower",
                "src_ip",
                &format!("fd72:736c:6500:{n:x}::2"),
                "action",
                "pass",
            ])?;
        }
        tc(&[
            "filter", "add", "dev", &d, "parent", "ffff:", "protocol", "all", "pref", "725",
            "matchall", "action", "mirred", "egress", "redirect", "dev", &f,
        ])?;
        ensure!(idx(&d) == index, "出口设备已改变");
        Ok(())
    })();
    if result.is_err() {
        clear(n)?;
    }
    result
}

// Counters see real forwarding on the selected device, after DNAT and before
// SNAT. Neither the guest's unrelated direct traffic nor the proxy loop counts.
fn meter_rules(devices: &Set<u64>) -> String {
    let mut rules = "add table inet shlii_load\ndelete table inet shlii_load\n".to_string();
    if devices.is_empty() {
        return rules;
    }
    let names = devices
        .iter()
        .map(|n| format!("\"sle{n}\""))
        .collect::<Vec<_>>()
        .join(",");
    rules+="add table inet shlii_load\nadd chain inet shlii_load account { type filter hook forward priority 95; policy accept; }\n";
    for (dir, iface, ip) in [("tx", "oifname", "saddr"), ("rx", "iifname", "daddr")] {
        for (family, kind, suffix) in [("ip", "ipv4_addr", ""), ("ip6", "ipv6_addr", "6")] {
            rules+=&format!("add set inet shlii_load {dir}{suffix} {{ type ifname . {kind}; flags dynamic,timeout; timeout 90s; size 8192; }}\nadd rule inet shlii_load account {iface} {{ {names} }} update @{dir}{suffix} {{ {iface} . {family} {ip} counter }}\n");
        }
    }
    rules
}
type Meters = Map<(u64, String), [u64; 4]>;
fn meters(data: &str) -> Result<Meters> {
    let mut res = Meters::new();
    let v: Value = serde_json::from_str(data)?;
    for set in v["nftables"].as_array().context("计量表异常")? {
        let s = &set["set"];
        let i = match s["name"].as_str() {
            Some("tx" | "tx6") => 0,
            Some("rx" | "rx6") => 2,
            _ => continue,
        };
        for e in s["elem"].as_array().into_iter().flatten() {
            let f = &e["elem"];
            let key = &f["val"]["concat"];
            let counter = &f["counter"];
            if let (Some(n), Some(ip), Some(bytes), Some(packets)) = (
                key[0]
                    .as_str()
                    .and_then(|s| s.strip_prefix("sle"))
                    .and_then(|s| s.parse::<u64>().ok()),
                key[1].as_str(),
                counter["bytes"].as_u64(),
                counter["packets"].as_u64(),
            ) {
                let pair = res.entry((n, ip.to_string())).or_default();
                pair[i] = bytes;
                pair[i + 1] = packets;
            }
        }
    }
    Ok(res)
}
fn read_meters() -> Result<Meters> {
    meters(&run(
        "nft",
        &["-j", "list", "table", "inet", "shlii_load"],
        "",
    )?)
}
fn round(v: f64) -> f64 {
    (v * 100.).round() / 100.
}
fn delta<const N: usize>(a: &[u64; N], b: &[u64; N]) -> [u64; N] {
    std::array::from_fn(|i| b[i].saturating_sub(a[i]))
}
fn top(
    n: u64,
    prev: &Meters,
    next: &Meters,
    dt: f64,
    ids: &Map<String, String>,
) -> (Value, Option<String>) {
    let mut totals = Map::new();
    let mut bytes = 0;
    let mut pkts = 0;
    for (k, row) in next
        .range((n, String::new())..)
        .take_while(|(k, _)| k.0 == n)
    {
        let Some(old) = prev.get(k) else { continue };
        let [up, a, down, b] = delta(old, row);
        if up + down == 0 {
            continue;
        }
        bytes += up + down;
        pkts += a + b;
        let key = ids.get(&k.1).unwrap_or(&k.1);
        let t = totals.entry(key.as_str()).or_insert([0u64; 3]);
        t[0] += up;
        t[1] += down;
        t[2] += a + b;
    }
    let mut items = totals
        .into_iter()
        .map(|(name, [u, d, p])| (name, u, d, p))
        .collect::<Vec<_>>();
    let heavy = items
        .iter()
        .filter(|(_, u, d, p)| {
            (bytes as f64 >= dt * 1_250_000. && (u + d) * 10 >= bytes * 7)
                || (pkts as f64 >= dt * 3000. && p * 10 >= pkts * 8)
        })
        .max_by_key(|r| r.1 + r.2)
        .map(|r| r.0.to_string());
    items.sort_unstable_by_key(|r| std::cmp::Reverse(r.1 + r.2));
    let mut ranks = items.iter().take(8).collect::<Vec<_>>();
    if let Some(p) = items.iter().max_by_key(|r| r.3) {
        if !ranks.contains(&p) {
            ranks.push(p)
        }
    }
    let rates=ranks.into_iter().map(|(who,u,d,p)|json!({"name":who,"up":round(*u as f64*8./dt/1e6),"down":round(*d as f64*8./dt/1e6),
  "pps":round(*p as f64/dt),"share":round((u+d)as f64*100./bytes.max(1) as f64),"packetShare":round(*p as f64*100./pkts.max(1)as f64)})).collect::<Vec<_>>();
    (
        json!({"active":items.len(),"top":rates,"up":round(bytes_rate(items.iter().map(|x|x.1).sum(),dt)),"down":round(bytes_rate(items.iter().map(|x|x.2).sum(),dt))}),
        heavy,
    )
}
fn bytes_rate(v: u64, t: f64) -> f64 {
    v as f64 * 8. / t / 1e6
}
fn host() -> [u64; 5] {
    let s = text("/proc/stat");
    let a = s
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(|v| v.parse::<u64>().unwrap_or_default())
        .collect::<Vec<_>>();
    if a.len() != 8 {
        return [0; 5];
    }
    let psi = text("/proc/pressure/cpu")
        .lines()
        .next()
        .and_then(|s| s.split_once("total="))
        .and_then(|(_, n)| n.parse().ok())
        .unwrap_or(0);
    [
        a.iter().sum(),
        a[0] + a[1] + a[2] + a[5] + a[6],
        a[6],
        psi,
        a[7],
    ]
}
fn usage(n: u64) -> u64 {
    let path = format!(
        r"/sys/fs/cgroup/system.slice/system-shlii\x2dproxy.slice/shlii-proxy@{n}.service/cpu.stat"
    );
    text(&path)
        .lines()
        .find_map(|s| s.strip_prefix("usage_usec ")?.parse().ok())
        .unwrap_or(0)
}
fn links() -> Map<u64, [u64; 5]> {
    text("/proc/net/dev")
        .lines()
        .filter_map(|l| {
            let (dev, r) = l.split_once(':')?;
            let n = dev.trim().strip_prefix("sle")?.parse::<u64>().ok()?;
            let a = r
                .split_whitespace()
                .filter_map(|v| v.parse().ok())
                .collect::<Vec<u64>>();
            if a.len() < 12 {
                return None;
            }
            Some((n, [a[1], a[9], a[3], a[11], usage(n)]))
        })
        .collect()
}
#[derive(Default)]
struct Lane {
    fixed: bool,
    index: u64,
    raw: [u64; 5],
    plan: Option<Plan>,
    guard: Guard,
    dominant: Option<String>,
    concentrated: u64,
    history: VecDeque<(u64, u64, u64, u64, u64)>,
    applied: Option<(u64, u64)>,
    retry: u64,
    next_minute: u64,
    verify: u64,
    error: String,
    tc_drops: u64,
    backlog: u64,
}
impl Lane {
    fn queues(&mut self, n: u64, wg: bool, p: &Plan, now: u64) -> Result<()> {
        let (d, f) = devices(n);
        let rates = p.rate(self.guard.level);
        let fixed = p.mode == "fixed";
        if rates == (0, 0) {
            if owned(n) {
                clear(n)?
            }
            self.applied = None;
            self.tc_drops = 0;
            self.backlog = 0;
            return Ok(());
        }
        if self.applied.is_none() || now >= self.verify {
            self.verify = now + 30;
            let mut ok = false;
            if alias(&f) == format!("{}{}", owner(n), self.index) {
                let a = qdiscs(&d)?;
                let b = qdiscs(&f)?;
                let cakes = |x: &Vec<Value>| {
                    x.iter()
                        .any(|q| q["kind"] == "cake" && q["handle"] == "726:")
                };
                let valid = |rows: &Vec<Value>, rate: u64| {
                    cakes(rows) == !fixed
                        && rows
                            .iter()
                            .any(|q| q["kind"] == "tbf" && q["handle"] == "727:")
                            == (rate > 0)
                };
                ok = valid(&a, rates.0)
                    && valid(&b, rates.1)
                    && a.iter().any(|q| q["kind"] == "ingress")
                    && tc(&["filter", "show", "dev", &d, "parent", "ffff:"])?
                        .contains(&format!("device {f})"))
                    && tc(&["filter", "show", "dev", &d, "parent", "725:"])?.contains("725:2");
                if ok {
                    // Compare the actual parent rates as well as the handles after restart.
                    let actual = |rows: &[Value]| {
                        rows.iter()
                            .find(|q| q["kind"] == "tbf" && q["handle"] == "727:")
                            .and_then(|q| q["options"]["rate"].as_u64())
                            .map(|v| v / 125000)
                    };
                    if actual(&a).unwrap_or(0) != rates.0 || actual(&b).unwrap_or(0) != rates.1 {
                        self.applied = None;
                    }
                    self.tc_drops = a
                        .iter()
                        .chain(&b)
                        .filter(|q| q["kind"] == if fixed { "tbf" } else { "cake" })
                        .map(|q| q["drops"].as_u64().unwrap_or(0))
                        .sum();
                    self.backlog = a
                        .iter()
                        .chain(&b)
                        .filter(|q| q["kind"] == if fixed { "tbf" } else { "cake" })
                        .map(|q| q["backlog"].as_u64().unwrap_or(0))
                        .sum();
                }
            }
            if !ok {
                let previous = self.applied.map(|r| (r, self.fixed));
                clear(n)?;
                self.applied = None;
                self.backlog = 0;
                self.tc_drops = 0;
                if let Err(err) = setup(n, self.index, wg, rates, fixed) {
                    if let Some((prior, was_fixed)) = previous {
                        if idx(&d) == self.index
                            && setup(n, self.index, wg, prior, was_fixed).is_ok()
                        {
                            self.applied = Some(prior);
                            self.fixed = was_fixed;
                        }
                    }
                    return Err(err);
                }
                self.applied = Some(rates);
            }
        }
        if self.applied != Some(rates) {
            ensure!(
                alias(&f) == format!("{}{}", owner(n), idx(&d)),
                "出口已重建"
            );
            cake(&d, true, false, rates.0, fixed)?;
            if let Err(e) = cake(&f, true, true, rates.1, fixed) {
                if let Some(old) = self.applied {
                    let _ = cake(&d, true, false, old.0, fixed);
                }
                return Err(e);
            }
            self.applied = Some(rates);
        }
        self.fixed = fixed;
        Ok(())
    }
    fn loss(&self, since: u64) -> Value {
        let (mut rx, mut tx, mut rd, mut td) = (0, 0, 0, 0);
        for &(_, a, b, c, d) in self.history.iter().filter(|v| v.0 > since) {
            rx += a;
            tx += b;
            rd += c;
            td += d;
        }
        json!({"tx":td,"rx":rd,"txPct":round(td as f64*100./(td+tx).max(1)as f64),"rxPct":round(rd as f64*100./(rd+rx).max(1)as f64)})
    }
}

#[derive(Default)]
struct Watch {
    retired: Map<u64, Value>,
    prev: [u64; 5],
    sweep: u64,
    lanes: Map<u64, Lane>,
    active: Set<u64>,
    last: Meters,
    retry: u64,
    meter_error: String,
}
impl Watch {
    fn sample(&mut self, c: &Value, dt: f64, now: u64) -> (Value, bool) {
        let current = host();
        let [ticks, busy, soft, wait, steal] = delta(&self.prev, &current);
        let first = self.prev[0] == 0;
        self.prev = current;
        let pct = |n: u64| round(n as f64 * 100. / ticks.max(1) as f64);
        let cpu = pct(busy);
        let psi = round(wait as f64 / dt / 10000.);
        let mut view = json!({});
        let mut fast = false;
        let mut ids = Map::new();
        for (_, b) in c["bindings"].as_object().into_iter().flatten() {
            if let Some(name) = b["name"].as_str() {
                let label = match b["project"].as_str() {
                    Some(p) if p != "default" => format!("{p}/{name}"),
                    _ => name.to_string(),
                };
                for ip in [&b["ip"], &b["ip6"], &b["routed6"]["address"]]
                    .into_iter()
                    .filter_map(|ip| ip.as_str())
                {
                    if let Some(prev) = ids.insert(ip.to_string(), label.clone()) {
                        if prev != label {
                            ids.insert(ip.into(), format!("重叠地址 {ip}"));
                        }
                    }
                }
            }
        }
        let lines = links();
        let plans = c["exits"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(name, e)| {
                let n = e["slot"].as_u64().filter(|n| (1..=512).contains(n))?;
                Some((n, (name, e, plan(c, name))))
            })
            .collect::<Map<_, _>>();
        self.retired.retain(|n, _| plans.contains_key(n));
        let wanted = plans
            .iter()
            .filter(|(_, (_, _, p))| p.mode != "off")
            .map(|(n, _)| *n)
            .collect::<Set<_>>();
        if now >= self.sweep || (self.active != wanted && now >= self.retry) {
            reap(&wanted);
            self.sweep = now + 30;
        }
        if self.retry == 0
            && wanted.is_empty()
            && run("nft", &["list", "table", "inet", "shlii_load"], "").is_err()
        {
            self.retry = 1;
        }
        if now >= self.retry && (self.active != wanted || self.active.is_empty() && self.retry == 0)
        {
            match run("nft", &["-f", "-"], &meter_rules(&wanted)) {
                Ok(_) => {
                    self.active = wanted.clone();
                    self.last.clear();
                    self.retry = 1;
                    self.meter_error.clear();
                }
                Err(_) => {
                    self.retry = now + 60;
                    self.meter_error = "内核不支持动态计量或表更新失败".into();
                }
            }
        }
        let mut counts = Meters::new();
        if !wanted.is_empty() && self.active == wanted && now >= self.retry {
            match read_meters() {
                Ok(m) => {
                    counts = m;
                    self.meter_error.clear();
                }
                Err(_) => {
                    self.active.clear();
                    self.retry = now + 10;
                    self.meter_error = "等待计量恢复".into();
                }
            }
        }
        let seconds = (dt.round() as u64).clamp(1, 5);
        for (n, (name, e, mut p)) in plans {
            let wg = e["kind"] == "wg";
            if let Some(old) = e.get("retire_limits") {
                if self.retired.get(&n) != Some(old) {
                    if let Err(err) = retire(n, old, true) {
                        view[name] = json!({"mode":p.mode,"error":err.to_string()});
                        continue;
                    }
                    self.retired.insert(n, old.clone());
                }
            }
            if p.mode == "off" {
                let error = clear(n).err().map(|e| e.to_string()).unwrap_or_default();
                view[name] = json!({"mode":"off","error":error});
                continue;
            }
            let ix = idx(&format!("sle{n}"));
            let Some(raw) = lines.get(&n).filter(|_| ix > 0) else {
                view[name] = json!({"mode":p.mode,"error":"设备未就绪"});
                continue;
            };
            let mut note = "";
            if legacy(e) && (p.up > 0 || p.down > 0) {
                note = "已有出口共享上限，仅监测";
                p.up = 0;
                p.down = 0;
                p.mode = "monitor".into();
            }
            let l = self.lanes.entry(n).or_default();
            let reset = l.index != ix;
            if reset {
                *l = Lane {
                    index: ix,
                    raw: *raw,
                    ..Default::default()
                };
            }
            let [rx, tx, rd, td, cost] = delta(&l.raw, raw);
            l.raw = *raw;
            if l.plan.as_ref() != Some(&p) {
                l.plan = Some(p.clone());
                l.guard = Guard::default();
                l.retry = 0;
                l.verify = 0;
                l.concentrated = 0;
            }
            let (stats, heavy) = top(n, &self.last, &counts, dt, &ids);
            if heavy != l.dominant || dt >= 12. {
                l.concentrated = 0;
                l.dominant = heavy;
            }
            if let Some(who) = &l.dominant {
                let previous = l.concentrated;
                l.concentrated = l.concentrated.saturating_add(seconds);
                if previous < 30 && l.concentrated >= 30 {
                    metrics::record(
                        "出口集中",
                        name,
                        &json!({"instance":who,"active":stats["active"]}),
                    );
                }
            }
            l.history.push_back((now, rx, tx, rd, td));
            l.history.retain(|v| v.0 > now.saturating_sub(300));
            let proxy = round(cost as f64 / dt / 1e4);
            let pps = round((rx + tx) as f64 / dt);
            let loss = (td >= 10 && td * 200 >= tx + td) || (rd >= 10 && rd * 200 >= rx + rd);
            let demand = stats["up"].as_f64().unwrap_or(0.) + stats["down"].as_f64().unwrap_or(0.);
            let local = (pps >= 1500. || demand >= 10.)
                && (proxy >= 35. || pct(soft) >= 12. && pps >= 4000.);
            let congested =
                loss || (psi >= 40. && (proxy >= 55. || pct(soft) >= 20. && pps >= 8000.));
            let before = l.guard.level;
            if now >= l.next_minute {
                if !reset
                    && (before > 0
                        || l.history
                            .iter()
                            .any(|v| v.0 > now.saturating_sub(60) && (v.3 > 0 || v.4 > 0))
                        || l.concentrated >= 30)
                {
                    metrics::record(
                        "出口负载",
                        name,
                        &json!({"loss":l.loss(now.saturating_sub(60)),"level":before,"cpu":cpu,"proxy":proxy,"pps":pps,"up":stats["up"],"down":stats["down"]}),
                    );
                }
                l.next_minute = now + 60;
            }
            if !first && !reset && dt < 12. {
                l.guard.step(&p, seconds, cpu, local, congested);
            } else {
                l.guard.bad = 0;
                l.guard.good = 0;
            }
            if before != l.guard.level {
                metrics::record(
                    "出口压力",
                    name,
                    &json!({"level":l.guard.level,"cpu":cpu,"proxy":proxy,"pps":pps,"drops":td+rd}),
                );
            }
            fast |= p.up > 0 && (l.guard.level > 0 || local && cpu >= 75.);
            if now >= l.retry {
                match l.queues(n, wg, &p, now) {
                    Ok(()) => l.error.clear(),
                    Err(err) => {
                        l.error = format!("整形未确认，{}，稍后重试", err);
                        l.retry = now + 60;
                        l.verify = 0;
                    }
                }
            }
            view[name] = json!({"mode":p.mode,"note":note,"error":l.error,"level":l.guard.level,"budget":l.applied,"proxy":if wg{None}else{Some(proxy)},"pps":pps,"concentrated":l.concentrated,"dominant":l.dominant,
   "traffic":stats,"tcDrops":l.tc_drops,"backlog":l.backlog,
   "loss":[l.loss(now.saturating_sub(10)),l.loss(now.saturating_sub(60)),l.loss(now.saturating_sub(300))]});
        }
        self.last = counts;
        self.lanes.retain(|n, _| wanted.contains(n));
        (
            json!({"at":health::stamp(),"window":round(dt),"ready":!first,"cpu":cpu,"soft":pct(soft),"psi":psi,"steal":pct(steal),"error":self.meter_error,"lines":view}),
            fast,
        )
    }
}
fn config() -> Result<Value> {
    let db = rusqlite::Connection::open_with_flags(
        format!("{DATA}/state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let s: String = db.query_row("SELECT data FROM state WHERE id=1", [], |r| r.get(0))?;
    Ok(serde_json::from_str(&s)?)
}
pub fn start() {
    std::thread::spawn(|| {
        let mut w = Watch::default();
        let begin = Instant::now();
        let mut last = begin;
        loop {
            let t = Instant::now();
            let mut fast = false;
            match config() {
                Ok(c) => {
                    let (v, b) = w.sample(
                        &c,
                        t.duration_since(last).as_secs_f64().max(0.1),
                        begin.elapsed().as_secs() + 600,
                    );
                    *VIEW.lock().unwrap() = v;
                    last = t;
                    fast = b;
                }
                Err(_) => *VIEW.lock().unwrap() = json!({"error":"暂时无法读取策略"}),
            }
            std::thread::sleep(Duration::from_secs(if fast { 2 } else { 5 }));
        }
    });
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overload_and_recovery() {
        let p = Plan::parse(&json!({"mode":"smart","up":100,"down":60})).unwrap();
        let mut g = Guard::default();
        for _ in 0..20 {
            g.step(&p, 5, 99., false, true);
        }
        assert_eq!(g.level, 0);
        for _ in 0..7 {
            g.step(&p, 5, 92., true, true);
        }
        assert_eq!(p.rate(g.level), (55, 33));
        for _ in 0..24 {
            g.step(&p, 5, 50., false, false);
        }
        assert_eq!(g.level, 0);
        assert!(Plan::parse(&json!({"mode":"smart","up":0,"down":5})).is_err());
    }
    #[test]
    fn accounting_and_reset() {
        let mut first = Meters::new();
        first.insert((1, "10.0.0.1".into()), [0, 0, 0, 0]);
        let mut next = first.clone();
        next.insert((1, "10.0.0.1".into()), [12500000, 10, 0, 0]);
        next.insert((2, "10.0.0.1".into()), [8000000, 30, 40, 20]);
        let mut names = Map::new();
        names.insert("10.0.0.1".into(), "test".into());
        let (view, heavy) = top(1, &first, &next, 5., &names);
        assert_eq!(view["up"], 20.);
        names.insert("2001:db8::1".into(), "test".into());
        first.insert((1, "2001:db8::1".into()), [0, 0, 0, 0]);
        next.insert((1, "2001:db8::1".into()), [0, 0, 6250000, 10]);
        let both = top(1, &first, &next, 5., &names).0;
        assert_eq!(both["active"], 1);
        assert_eq!(both["top"][0]["down"], 10.);
        assert_eq!(heavy.as_deref(), Some("test"));
        assert_eq!(top(1, &next, &first, 5., &names).0["active"], 0);
        assert_eq!(top(2, &first, &next, 5., &names).0["active"], 0);
    }
    #[test]
    fn batch_limits() {
        let mut c =
            json!({"exits":{"a":{"slot":1},"b":{"slot":2}},"bindings":{"x":{"target":"a"}}});
        let mut v = json!({"name":"a","targets":[{"name":"a","device":"sle1"},{"name":"b","device":"sle3"}],"settings":{"mode":"fixed","up":0,"down":45}});
        let original = c.clone();
        assert!(configure(&mut c, &v).is_err());
        assert_eq!(original, c);
        v["targets"][1]["device"] = json!("sle2");
        configure(&mut c, &v).unwrap();
        for k in ["a", "b"] {
            assert_eq!(plan(&c, k).rate(0), (0, 45));
        }
        assert_eq!(c["bindings"], original["bindings"]);
        for bad in [json!(0), json!(-1), json!(100001), json!(1.5)] {
            v["settings"]["down"] = bad;
            assert!(configure(&mut c, &v).is_err());
        }
    }
    #[test]
    fn independent() {
        let mut c =
            json!({"exits":{"a":{"slot":1},"b":{"slot":2}},"bindings":{"x":{"target":"a"}}});
        let b = c["bindings"].clone();
        configure(
            &mut c,
            &json!({"name":"","settings":{"mode":"smart","up":40,"down":20}}),
        )
        .unwrap();
        configure(&mut c, &json!({"name":"a","settings":{"mode":"off"}})).unwrap();
        assert_eq!(plan(&c, "a").up, 0);
        assert_eq!(plan(&c, "b").up, 40);
        configure(&mut c, &json!({"name":"a","settings":{"mode":"inherit"}})).unwrap();
        assert_eq!(plan(&c, "a").up, 40);
        assert_eq!(c["bindings"], b);
    }
}
