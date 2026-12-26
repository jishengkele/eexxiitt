//! Reconcile only committed OUT slots. Never delete, replace or flush foreign routes.
use super::*;
use anyhow::Context;
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::Instant,
};

static DIRTY: AtomicBool = AtomicBool::new(true);
fn relevant(line: &str) -> bool {
    line.split_whitespace().any(|w| {
        let w = w.trim_end_matches(':');
        w.strip_prefix("sle")
            .is_some_and(|n| n.parse::<u64>().is_ok())
            || w.parse::<u64>().is_ok_and(|n| (12001..=28383).contains(&n))
    })
}
pub fn listen() {
    std::thread::spawn(|| loop {
        if let Ok(mut child) = Command::new("ip")
            .args(["-o", "monitor", "link", "address", "route", "rule"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
        {
            for line in BufReader::new(child.stdout.take().unwrap())
                .lines()
                .map_while(Result::ok)
            {
                if relevant(&line) {
                    DIRTY.store(true, Ordering::Release);
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        std::thread::sleep(Duration::from_secs(30));
    });
}

// Stateless, terse listings exclude counters and changing application map elements.
// The controller serializes commits and checks. Coalesce bursts of guest
// switches: never dump the complete tables in the guest request path.
struct Filter {
    bridge: bool,
    expected: [usize; 3],
    fingerprint: Option<u64>,
}
static FILTER: Mutex<Option<Filter>> = Mutex::new(None);
fn shape(text: &str) -> [usize; 3] {
    ["counter drop", "oifname !=", "meta mark set"].map(|needle| text.matches(needle).count())
}
fn digest(bridge: bool, expected: [usize; 3]) -> Result<u64> {
    let mut actual = [0usize; 3];
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut h = DefaultHasher::new();
    for (family, name) in [("inet", "shlii_exit"), ("bridge", "shlii_source")] {
        if !bridge && family == "bridge" {
            continue;
        }
        let text = run(
            "nft",
            &["-s", "-t", "-n", "list", "table", family, name],
            "",
        )?;
        ensure!(
            text.contains(if family == "inet" {
                "chain protect {"
            } else {
                "chain ingress {"
            }),
            "防护链缺失"
        );
        for (total, count) in actual.iter_mut().zip(shape(&text)) {
            *total += count;
        }
        text.hash(&mut h);
    }
    ensure!(actual == expected, "防护规则数量不匹配");
    Ok(h.finish())
}
pub fn applied(bridge: bool, text: &str) {
    *FILTER.lock().unwrap() = Some(Filter {
        bridge,
        expected: shape(text),
        fingerprint: None,
    });
}
pub fn protected() -> bool {
    let mut guard = FILTER.lock().unwrap();
    let Some(saved) = guard.as_mut() else {
        return false;
    };
    let Ok(current) = digest(saved.bridge, saved.expected) else {
        return false;
    };
    *saved.fingerprint.get_or_insert(current) == current
}

struct Family {
    af: &'static str,
    rules: String,
    routes: String,
}
#[derive(Debug, Default, PartialEq)]
struct Parts {
    alternate: bool,
    guard: bool,
    mark: bool,
    oif: bool,
    path: bool,
}
fn pair(s: &str, k: &str, v: &str) -> bool {
    let words = s.split_whitespace();
    words
        .clone()
        .zip(words.skip(1))
        .any(|(a, b)| a == k && b == v)
}
pub fn alternate(n: u64) -> String {
    (11000 + n).to_string()
}
impl Family {
    fn read(af: &'static str) -> Result<Self> {
        Ok(Self {
            af,
            rules: run("ip", &[af, "rule", "show"], "")?,
            routes: run("ip", &[af, "route", "show", "table", "all"], "")?,
        })
    }
    fn inspect(&self, n: u64, forward: bool) -> Result<Parts> {
        let mut p = Parts::default();
        let id = engine::mark(n);
        let t = id.to_string();
        let dev = format!("sle{n}");
        // An oif-only rule installed for the same tunnel does not match
        // forwarded marks. Never adopt its routes or delete the rule.
        let alt = alternate(n);
        let mut occupied = false;
        let mut related = false;
        let mut used = None;
        for l in self.rules.lines() {
            let Some((priority, body)) = l.split_once(':') else {
                continue;
            };
            let own = pair(body, "lookup", &t);
            if priority != t && priority != alt && !own {
                continue;
            }
            let rule = body.split_whitespace().collect::<Vec<_>>().join(" ");
            if !own && priority == alt {
                occupied = true;
                continue;
            }
            if !own && priority == t && self.af == "-6" {
                if let Some(other) = rule.strip_prefix(&format!("from all oif {dev} lookup ")) {
                    if other.parse::<u32>().is_ok_and(|v| v > 32767) && !related {
                        related = true;
                        continue;
                    }
                }
            }
            ensure!(
                (priority == t || priority == alt) && used.is_none_or(|v| v == priority),
                "{} 策略规则冲突，保留现场",
                self.af
            );
            used = Some(priority);
            if rule == format!("from all fwmark {id:#x} lookup {id}") && !p.mark {
                p.mark = true;
            } else if rule == format!("from all oif {dev} lookup {id}") && !p.oif {
                p.oif = true;
            } else {
                bail!("{} 策略规则冲突或网卡未就绪，保留现场", self.af)
            }
        }
        p.alternate = used.map_or(related, |v| v == alt);
        ensure!(
            !p.alternate || !occupied,
            "{} 备用优先级冲突，保留现场",
            self.af
        );
        for l in self.routes.lines().filter(|l| pair(l, "table", &t)) {
            let l = l.split_whitespace().collect::<Vec<_>>().join(" ");
            let l = l.replace(&format!(" table {t}"), "");
            let l = l.strip_suffix(" pref medium").unwrap_or(&l);
            if matches!(
                l,
                "unreachable default metric 32760" | "unreachable default dev lo metric 32760"
            ) && !p.guard
            {
                p.guard = true
            } else if forward
                && !p.path
                && (l == format!("default dev {dev} scope link metric 10")
                    || l == format!("default dev {dev} metric 10"))
            {
                p.path = true
            } else {
                bail!("{} 表 {t} 存在非预期路由，保留现场", self.af)
            }
        }
        Ok(p)
    }
    fn verify(&self, n: u64) -> Result<()> {
        let t = engine::mark(n).to_string();
        let dst = if self.af == "-4" {
            "1.1.1.1"
        } else {
            "2606:4700:4700::1111"
        };
        let s = run("ip", &[self.af, "route", "get", dst, "mark", &t], "")?;
        ensure!(
            pair(&s, "dev", &format!("sle{n}")) && pair(&s, "table", &t),
            "{} 标记路由未命中预期出口",
            self.af
        );
        Ok(())
    }
}

fn snapshot() -> Result<Vec<Family>> {
    let mut families = vec![Family::read("-4")?];
    if engine::ipv6_stack() {
        families.push(Family::read("-6")?);
    }
    Ok(families)
}
fn detached(n: u64, mut f: Family) -> Result<()> {
    // A rule referring to a disappeared link is shown with [detached].
    f.rules = f.rules.replace(
        &format!("oif sle{n} [detached] lookup"),
        &format!("oif sle{n} lookup"),
    );
    f.inspect(n, false)?;
    Ok(())
}
pub fn preflight(n: u64) -> Result<()> {
    let mut safe = false;
    for f in snapshot()? {
        match detached(n, f) {
            Ok(()) => safe = true,
            Err(err) => eprintln!("出口 {n} 启动前检查 {err}，保留冲突规则并独立核验各协议族"),
        }
    }
    ensure!(safe, "没有可安全恢复的地址族");
    Ok(())
}
pub fn reattach(n: u64, e: &Value) -> Result<()> {
    reconcile(n, e, &snapshot()?, &mut Row::default(), true)
}
fn identity(n: u64, e: &Value) -> Result<(u64, [bool; 2])> {
    let mut ready = [true; 2];
    let dev = format!("sle{n}");
    let base = format!("/sys/class/net/{dev}");
    let index = fs::read_to_string(format!("{base}/ifindex")).context("等待出口网卡")?;
    let flags = fs::read_to_string(format!("{base}/flags"))?;
    ensure!(
        u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)? & 1 != 0,
        "网卡未启用"
    );
    let addrs = run("ip", &["-o", "addr", "show", "dev", &dev], "")?;
    if e["kind"] == "wg" {
        ensure!(
            run("wg", &["show", &dev, "peers"], "")?.trim() == engine::field(e, "public")?,
            "WireGuard 身份不符"
        );
        for k in ["address", "address6"] {
            if let Some(a) = e[k].as_str().filter(|s| !s.is_empty()) {
                ready[usize::from(k == "address6")] = addrs.split_whitespace().any(|v| v == a);
            }
        }
    } else {
        let pid = run(
            "systemctl",
            &[
                "show",
                &format!("shlii-proxy@{n}.service"),
                "-p",
                "MainPID",
                "--value",
            ],
            "",
        )?
        .trim()
        .parse::<u32>()?;
        ensure!(
            pid > 0
                && fs::read_dir(format!("/proc/{pid}/fdinfo"))?
                    .flatten()
                    .any(|f| fs::read_to_string(f.path())
                        .is_ok_and(|v| v.lines().any(|l| pair(l, "iff:", &dev)))),
            "代理未持有预期 TUN"
        );
        let cfg: Value = serde_json::from_slice(&fs::read(format!("{DATA}/{n}.json"))?)?;
        let tun = &cfg["inbounds"][0];
        ensure!(tun["interface_name"] == dev, "TUN 名称不符");
        let addresses = tun["address"]
            .as_array()
            .filter(|a| !a.is_empty())
            .context("TUN 地址配置缺失")?;
        for value in addresses {
            let ip = value.as_str().context("TUN 地址格式错误")?;
            ready[usize::from(ip.contains(':'))] &= addrs.split_whitespace().any(|v| v == ip);
        }
    }
    Ok((index.trim().parse()?, ready))
}

fn reconcile(n: u64, e: &Value, families: &[Family], row: &mut Row, force: bool) -> Result<()> {
    let dev = format!("sle{n}");
    let t = engine::mark(n).to_string();
    let six = engine::supports6(e);
    let mut pending = Vec::new();
    let mut errors = Vec::new();
    row.alt = false;
    row.v6 = "内核未启用";
    row.v4 = "待核验";
    for f in families {
        let forward = f.af == "-4" || six;
        match f.inspect(n, forward) {
            Ok(p) => {
                row.alt |= p.alternate;
                if f.af == "-6" {
                    row.v6 = if six { "已验证" } else { "仅阻断" };
                } else {
                    row.v4 = "已验证";
                }
                if !p.guard || !p.mark || !p.oif || p.path != forward {
                    pending.push((f, p, forward));
                }
            }
            Err(err) => {
                if f.af == "-6" {
                    row.v6 = "冲突"
                } else {
                    row.v4 = "冲突"
                }
                errors.push(err.to_string());
            }
        }
    }
    let index = fs::read_to_string(format!("/sys/class/net/{dev}/ifindex"))
        .context("等待出口网卡")?
        .trim()
        .parse::<u64>()?;
    let replaced = row.index != Some(index);
    let verify = !errors.is_empty()
        || force
        || replaced
        || !pending.is_empty()
        || row
            .verified
            .is_none_or(|at| at.elapsed() >= Duration::from_secs(90));
    if !verify {
        return Ok(());
    }
    let (owner, ready) = identity(n, e)?;
    ensure!(owner == index, "网卡正在重建");
    for (i, status) in [&mut row.v4, &mut row.v6].into_iter().enumerate() {
        if !ready[i] && *status == "已验证" {
            *status = "等待地址";
            errors.push(format!("IPv{} 地址尚未就绪", if i == 0 { 4 } else { 6 }));
        }
    }
    pending.retain(|(f, _, forward)| !*forward || ready[usize::from(f.af == "-6")]);
    let repair = !pending.is_empty() || replaced && row.index.is_some();
    if repair {
        row.reason = if replaced && row.index.is_some() {
            "出口网卡重建"
        } else {
            "策略规则或路由缺失"
        }
        .into();
        row.unverified = true;
    }
    if repair || replaced {
        let rp = format!("/proc/sys/net/ipv4/conf/{dev}/rp_filter");
        if fs::read_to_string(&rp)?.trim() != "2" {
            fs::write(rp, "2")?;
        }
        engine::tune_queue(&dev);
        if replaced {
            engine::limits(&dev, e)?;
        }
    }
    for (f, p, forward) in &pending {
        let pref = if p.alternate { alternate(n) } else { t.clone() };
        let apply = || -> Result<()> {
            if !p.guard {
                run(
                    "ip",
                    &[
                        f.af,
                        "route",
                        "add",
                        "unreachable",
                        "default",
                        "metric",
                        "32760",
                        "table",
                        &t,
                    ],
                    "",
                )?;
            }
            if !p.mark {
                run(
                    "ip",
                    &[
                        f.af, "rule", "add", "pref", &pref, "fwmark", &t, "lookup", &t,
                    ],
                    "",
                )?;
            }
            if !p.oif {
                run(
                    "ip",
                    &[
                        f.af, "rule", "add", "pref", &pref, "oif", &dev, "lookup", &t,
                    ],
                    "",
                )?;
            }
            if *forward && !p.path {
                run(
                    "ip",
                    &[
                        f.af, "route", "add", "default", "dev", &dev, "metric", "10", "table", &t,
                    ],
                    "",
                )?;
            }
            Ok(())
        };
        if let Err(e) = apply() {
            errors.push(format!("{} {e}", f.af));
            if f.af == "-4" {
                row.v4 = "修复失败"
            } else {
                row.v6 = "修复失败"
            }
        }
    }
    for f in families {
        let status = if f.af == "-4" {
            &mut row.v4
        } else {
            &mut row.v6
        };
        if *status == "已验证" {
            if let Err(e) = f.verify(n) {
                *status = "选路异常";
                errors.push(e.to_string());
            }
        }
    }
    ensure!(errors.is_empty(), "{}", errors.join(" · "));
    ensure!(
        fs::read_to_string(format!("/sys/class/net/{dev}/ifindex"))?.trim() == index.to_string(),
        "出口网卡发生变化"
    );
    row.index = Some(index);
    row.verified = Some(Instant::now());
    row.v6 = if families.len() == 1 {
        "内核未启用"
    } else if six {
        "已验证"
    } else {
        "仅阻断"
    };
    Ok(())
}

#[derive(Default)]
struct Row {
    index: Option<u64>,
    verified: Option<Instant>,
    checked: u64,
    count: u64,
    last: u64,
    reason: String,
    error: String,
    retry: Option<Instant>,
    failures: u32,
    unverified: bool,
    v6: &'static str,
    v4: &'static str,
    alt: bool,
    packets: Option<u64>,
    delta: u64,
    streak: u32,
    forwarding: String,
    sample: Option<Instant>,
    affected: usize,
}
#[derive(Default)]
pub struct Watch {
    rows: BTreeMap<u64, Row>,
    last: Option<Instant>,
    manual: Option<Instant>,
    error: String,
    next: Option<Instant>,
    fails: u32,
    counters: Option<Instant>,
    active: Option<std::collections::HashSet<String>>,
}
fn delay(fails: u32) -> Duration {
    Duration::from_secs((2u64 << fails.min(5)).min(60))
}
// Only count packets rejected for leaving on the wrong device.
// DNS rejection, quarantine and explicit deny rules are unrelated.
fn drops(text: &str) -> BTreeMap<u64, u64> {
    let mut totals = BTreeMap::new();
    for line in text.lines() {
        let Some((_, tail)) = line.split_once("oifname != \"sle") else {
            continue;
        };
        let Some((slot, rest)) = tail.split_once("\" counter packets ") else {
            continue;
        };
        let Some(n) = slot.parse::<u64>().ok() else {
            continue;
        };
        let Some(p) = rest
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        if rest.trim_end().ends_with(" drop") {
            let v = totals.entry(n).or_insert(0u64);
            *v = v.saturating_add(p);
        }
    }
    totals
}
impl Row {
    fn measure(&mut self, current: Option<u64>) {
        self.delta = current
            .zip(self.packets)
            .map_or(0, |(new, old)| new.saturating_sub(old));
        self.streak = if self.delta > 0 {
            self.streak.saturating_add(1)
        } else {
            0
        };
        self.packets = current;
    }
}
// Ask the kernel as if a marked packet arrived via the guest bridge.
// Never send test packets or change a user's selected exit.
fn forward(n: u64, b: &Value) -> Result<()> {
    let src = b["ip"].as_str().context("缺少实例地址")?;
    let bridge = b["bridge"].as_str().context("缺少网桥")?;
    let t = engine::mark(n).to_string();
    let out = run(
        "ip",
        &[
            "-4", "route", "get", "1.1.1.1", "from", src, "iif", bridge, "mark", &t,
        ],
        "",
    )?;
    ensure!(
        pair(&out, "dev", &format!("sle{n}")) && pair(&out, "table", &t),
        "实例标记转发未命中出口"
    );
    Ok(())
}
impl Watch {
    pub fn inventory(&mut self, rows: Option<&Value>) {
        self.active = rows.and_then(Value::as_array).map(|rows| {
            rows.iter()
                .filter(|i| i["status"] == "Running")
                .filter_map(|i| i["id"].as_str().map(String::from))
                .collect()
        });
    }

    pub fn due(&self) -> bool {
        let elapsed = self.last.map(|v| v.elapsed()).unwrap_or(Duration::MAX);
        if elapsed < Duration::from_secs(2) {
            return false;
        }
        if let Some(at) = self.next {
            return Instant::now() >= at;
        }
        DIRTY.swap(false, Ordering::AcqRel)
            || elapsed >= Duration::from_secs(30)
            || self
                .rows
                .values()
                .any(|r| r.retry.is_some_and(|at| Instant::now() >= at))
    }
    pub fn status(&self, n: u64) -> Value {
        if !self.error.is_empty() {
            return json!({"error":self.error});
        }
        let Some(r) = self.rows.get(&n) else {
            return Value::Null;
        };
        json!({"error":r.error,"checked":r.checked,"repairs":r.count,"last":r.last,"reason":r.reason,"ipv6":r.v6,"ipv4":r.v4,"alternate":r.alt,"bindings":r.affected,
            "forwarding":r.forwarding,"drop_delta":r.delta,"drop_streak":r.streak,"sampled":r.packets.is_some(),
            "retry":r.retry.map(|at|at.saturating_duration_since(Instant::now()).as_secs())})
    }
    pub fn check(
        &mut self,
        c: &Value,
        force: bool,
        apply: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if force {
            ensure!(
                self.manual
                    .is_none_or(|v| v.elapsed() >= Duration::from_secs(5)),
                "请稍后再检查"
            );
            self.manual = Some(Instant::now());
        }
        self.last = Some(Instant::now());
        let result = self.scan(c, force, apply);
        if let Err(err) = &result {
            if self.error != err.to_string() {
                eprintln!("出口网络检查 {err}")
            }
            self.error = err.to_string();
            self.next = Some(Instant::now() + delay(self.fails));
            self.fails = self.fails.saturating_add(1);
        } else {
            self.next = None;
            self.fails = 0;
            self.error.clear();
        }
        result
    }
    fn scan(&mut self, c: &Value, force: bool, apply: impl FnOnce() -> Result<()>) -> Result<()> {
        let exits = c["exits"].as_object().context("出口清单无效")?;
        self.rows
            .retain(|n, _| exits.values().any(|e| e["slot"] == *n));
        if exits.is_empty() {
            return Ok(());
        }
        let restored = c["bindings"].as_object().is_some_and(|b| !b.is_empty()) && !protected();
        if restored {
            apply()?;
            ensure!(protected(), "无法确认 OUT 防护链，暂停路由修复");
        }
        let families = snapshot()?;
        let poll = force
            || self
                .counters
                .is_none_or(|v| v.elapsed() >= Duration::from_secs(30));
        let counts = if poll {
            self.counters = Some(Instant::now());
            run(
                "nft",
                &["-t", "-n", "list", "chain", "inet", "shlii_exit", "protect"],
                "",
            )
            .ok()
            .map(|v| drops(&v))
        } else {
            None
        };
        let mut groups: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
        for (id, b) in c["bindings"].as_object().into_iter().flatten() {
            if c["holds"][id].is_object()
                || !self.active.as_ref().is_some_and(|ids| ids.contains(id))
            {
                continue;
            }
            if b["held"] != true && b["ip"].is_string() && b["bridge"].is_string() {
                if let Some(target) = b["target"].as_str() {
                    groups.entry(target).or_default().push(b);
                }
            }
        }
        for (name, e) in exits {
            let n = e["slot"].as_u64().context("出口编号无效")?;
            let row = self.rows.entry(n).or_default();
            let users = groups.get(name.as_str());
            row.affected = users.map_or(0, |b| b.len());
            if poll {
                row.measure(counts.as_ref().map(|d| d.get(&n).copied().unwrap_or(0)));
            }
            if restored {
                row.reason = "防护规则恢复".into();
                row.unverified = true;
            }
            if !force
                && !restored
                && row.retry.is_some_and(|v| v > Instant::now())
                && !families.iter().any(|f| {
                    f.inspect(n, f.af == "-4" || engine::supports6(e))
                        .is_ok_and(|p| {
                            !p.guard
                                || !p.mark
                                || !p.oif
                                || (!p.path && (f.af == "-4" || engine::supports6(e)))
                        })
                })
            {
                continue;
            }
            let now = health::stamp();
            row.checked = now;
            let outcome = reconcile(n, e, &families, row, force || restored || row.failures > 0);
            if users.is_none() {
                row.forwarding.clear();
                row.sample = None;
            }
            if let Some(b) = users.and_then(|v| v.first()) {
                if force
                    || row.unverified
                    || (poll && (row.delta > 0 || row.forwarding == "转发选路异常"))
                    || row
                        .sample
                        .is_none_or(|v| v.elapsed() >= Duration::from_secs(90))
                {
                    row.sample = Some(Instant::now());
                    row.forwarding = if forward(n, b).is_ok() {
                        "抽检通过"
                    } else {
                        "转发选路异常"
                    }
                    .into();
                }
            }
            match outcome {
                Ok(()) => {
                    if row.unverified {
                        row.count += 1;
                        row.last = now;
                        row.unverified = false;
                        metrics::record("路由修复", name, &json!({"reason":row.reason}));
                        eprintln!("出口 {n} 路由恢复并验证通过");
                    }
                    row.retry = None;
                    row.failures = 0;
                    row.error.clear();
                }
                Err(err) => {
                    if row.error != err.to_string() {
                        eprintln!("出口 {n} 路由检查 {err}");
                    }
                    row.error = err.to_string();
                    row.retry = Some(Instant::now() + delay(row.failures));
                    row.failures = row.failures.saturating_add(1);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(af: &'static str) -> Family {
        let suffix = if af == "-4" {
            " scope link metric 10"
        } else {
            " metric 10 pref medium"
        };
        Family{af,rules:"12001:\tfrom all fwmark 0x2ee1 lookup 12001\n12001: from all oif sle1 lookup 12001".into(),
        routes:format!("unreachable default table 12001 metric 32760\ndefault dev sle1 table 12001{suffix}")}
    }
    #[test]
    fn missing_parts() {
        for af in ["-4", "-6"] {
            for bits in 0..16 {
                let mut f = sample(af);
                let keep = |s: &str, offset: u32| {
                    s.lines()
                        .enumerate()
                        .filter(|(i, _)| bits & (1 << (offset + *i as u32)) != 0)
                        .map(|(_, l)| l)
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                f.rules = keep(&f.rules, 0);
                f.routes = keep(&f.routes, 2);
                assert_eq!(
                    f.inspect(1, true).unwrap(),
                    Parts {
                        mark: bits & 1 != 0,
                        oif: bits & 2 != 0,
                        alternate: false,
                        guard: bits & 4 != 0,
                        path: bits & 8 != 0
                    }
                );
            }
        }
    }
    #[test]
    fn committed_detached_slot() {
        let mut f = sample("-4");
        f.routes.clear();
        f.rules = "12001: from all oif sle1 [detached] lookup 12001".into();
        assert!(detached(1, f).is_ok());
        let mut f = sample("-6");
        f.rules.clear();
        assert!(detached(1, f).is_err());
        let mut f = sample("-4");
        f.routes.clear();
        f.rules = "12001: from all oif eth0 [detached] lookup 12001".into();
        assert!(detached(1, f).is_err());
    }
    #[test]
    fn conflicts() {
        let mut f = sample("-4");
        f.rules.push_str("\n12001: from all lookup 90");
        assert!(f.inspect(1, true).is_err());
        let mut f = sample("-4");
        f.routes.push_str("\n10.0.0.0/8 dev eth0 table 12001");
        assert!(f.inspect(1, true).is_err());
        let mut f = sample("-6");
        assert!(f.inspect(1, false).is_err());
        f.routes = "unreachable default dev lo table 12001 metric 32760 pref medium".into();
        assert!(f.inspect(1, false).unwrap().guard);
    }
    #[test]
    fn related_and_foreign_priorities() {
        let mut f = sample("-6");
        let rule = "12001: from all oif sle1 lookup 902784572";
        f.rules = rule.into();
        assert!(f.inspect(1, true).unwrap().alternate);
        f.rules.push_str("\n11001: from all lookup 999");
        assert!(f.inspect(1, true).is_err());
        f.rules = rule.replace("sle1", "sle2");
        assert!(f.inspect(1, true).is_err());
        f.rules = format!("{}\n{}", sample("-6").rules, rule);
        assert!(!f.inspect(1, true).unwrap().alternate);
        f.rules = sample("-6").rules.replace("12001:", "11001:");
        assert!(f.inspect(1, true).unwrap().alternate);
        f.rules
            .push_str("\n12001: from all fwmark 0x2ee1 lookup 12001");
        assert!(f.inspect(1, true).is_err());
    }
    #[test]
    fn wrong_device_counter_reset() {
        let text = r#"ip saddr 10.0.0.1 oifname != "sle1" counter packets 12 bytes 500 drop
ip saddr 10.0.0.2 oifname != "sle1" counter packets 3 bytes 200 drop
meta nfproto ipv6 counter packets 30 bytes 50 drop"#;
        assert_eq!(drops(text)[&1], 15);
        let mut r = Row::default();
        for n in [15, 19, 30] {
            r.measure(Some(n));
        }
        assert_eq!((r.delta, r.streak), (11, 2));
        r.measure(Some(1));
        assert_eq!((r.delta, r.streak), (0, 0));
    }
    #[test]
    fn events_and_backoff() {
        assert!(relevant(
            "Deleted 12001: from all fwmark 0x2ee1 lookup 12001"
        ));
        assert!(relevant("Deleted 32: sle1: <UP>"));
        assert!(!relevant("default via 192.0.2.1 dev eth0"));
        assert_eq!(delay(100), Duration::from_secs(60));
    }

    // Only in a disposable Linux VM with a private /var/lib and a test
    // systemctl shim reporting this process as the tunnel owner.
    #[test]
    #[ignore = "requires a disposable VM with /dev/net/tun and iproute2"]
    fn isolated_kernel_recovery() -> Result<()> {
        use std::os::fd::AsRawFd;
        ensure!(
            std::env::var("SHLII_DISPOSABLE_VM").as_deref() == Ok("yes"),
            "test VM only"
        );
        ensure!(
            unsafe { libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS) } == 0,
            "network namespace required"
        );
        // A shared mount would otherwise hide the VM's live sysfs and
        // cgroup tree even after this test namespace exits.
        run("mount", &["--make-rprivate", "/"], "")?;
        run("mount", &["-t", "sysfs", "sysfs", "/sys"], "")?;
        run("mount", &["-t", "tmpfs", "tmpfs", DATA], "")?;
        let ip = |args: &str| run("ip", &args.split_whitespace().collect::<Vec<_>>(), "");
        ip("link set lo up")?;
        let create = || -> Result<fs::File> {
            let tun = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/net/tun")?;
            let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
            for (to, from) in ifr.ifr_name.iter_mut().zip(b"sle1") {
                *to = *from as libc::c_char;
            }
            ifr.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as i16;
            ensure!(
                unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNSETIFF, &mut ifr) } == 0,
                "TUN setup"
            );
            ip("addr add 198.19.0.5/30 dev sle1")?;
            ip("-6 addr add fd72:736c:6500:1::1/126 dev sle1 nodad")?;
            ip("link set sle1 up")?;
            Ok(tun)
        };
        let tun = create()?;
        let mut cfg = fs::File::create_new(format!("{DATA}/1.json"))?;
        writeln!(
            cfg,
            "{}",
            json!({"inbounds":[{"interface_name":"sle1","address":["198.19.0.5/30","fd72:736c:6500:1::1/126"]}]})
        )?;
        let e = json!({"slot":1,"kind":"ss"});
        let mut row = Row::default();
        let fix = |row: &mut Row| -> Result<()> {
            let f = [Family::read("-4")?, Family::read("-6")?];
            reconcile(1, &e, &f, row, true)?;
            for af in ["-4", "-6"] {
                let p = Family::read(af)?.inspect(1, true)?;
                assert!(p.guard && p.path && p.mark && p.oif);
            }
            Ok(())
        };
        fix(&mut row)?;
        fix(&mut row)?;
        for cmd in [
            "rule del pref 12001 fwmark 12001 lookup 12001",
            "-6 rule del pref 12001 oif sle1 lookup 12001",
            "route del unreachable default metric 32760 table 12001",
            "-6 route del default dev sle1 metric 10 table 12001",
        ] {
            ip(cmd)?;
            fix(&mut row)?;
        }
        ip("-6 addr del fd72:736c:6500:1::1/126 dev sle1")?;
        ip("rule del pref 12001 fwmark 12001 lookup 12001")?;
        assert!(fix(&mut row).is_err());
        Family::read("-4")?.verify(1)?;
        assert_eq!(row.v6, "等待地址");
        ip("-6 addr add fd72:736c:6500:1::1/126 dev sle1 nodad")?;
        fix(&mut row)?;
        let previous = row.index;
        drop(tun);
        preflight(1)?;
        assert!(fix(&mut row).is_err());
        let _new_tun = create()?;
        reattach(1, &e)?;
        fix(&mut row)?;
        assert_ne!(row.index, previous);
        let install = || -> Result<()> {
            run("nft",&["-f","-"],"add table inet shlii_exit\ndelete table inet shlii_exit\ntable inet shlii_exit {\nchain protect {\ntype filter hook forward priority -140; policy accept;\nmeta mark 12001 oifname != \"sle1\" counter drop\n}\n}\n")?;
            applied(false, "meta mark 12001 oifname != sle1 counter drop");
            Ok(())
        };
        install()?;
        ensure!(protected(), "new filter mismatch");
        let c = json!({"bindings":{"one":{"target":"uk"}},"exits":{"uk":e}});
        let mut watch = Watch::default();
        watch.check(&c, false, || bail!("unnecessary filter update"))?;
        listen();
        std::thread::sleep(Duration::from_millis(500));
        DIRTY.store(false, Ordering::Release);
        for af in ["-4", "-6"] {
            for op in [
                "rule del pref 12001 fwmark 12001 lookup 12001",
                "rule del pref 12001 oif sle1 lookup 12001",
                "route flush table 12001",
            ] {
                ip(&format!("{af} {op}"))?;
            }
        }
        std::thread::sleep(Duration::from_millis(500));
        ensure!(DIRTY.load(Ordering::Acquire), "no kernel notification");
        run(
            "nft",
            &["flush", "chain", "inet", "shlii_exit", "protect"],
            "",
        )?;
        assert!(!protected());
        applied(false, "meta mark 12001 oifname != sle1 counter drop");
        assert!(!protected());
        assert!(watch
            .check(&c, false, || bail!("guard unavailable"))
            .is_err());
        assert!(!Family::read("-4")?.inspect(1, true)?.path);
        watch.check(&c, false, install)?;
        assert_eq!(watch.status(1)["error"], "");
        assert_eq!(watch.status(1)["repairs"], 1);
        assert!(protected());
        fix(&mut row)?;
        ip("link add br723 type veth peer name guest723")?;
        ip("addr add 10.77.0.1/24 dev br723")?;
        ip("link set br723 up")?;
        fs::write("/proc/sys/net/ipv4/ip_forward", "1")?;
        let binding = json!({"bridge":"br723","ip":"10.77.0.2"});
        forward(1, &binding)?;
        ip("-6 rule del pref 12001 fwmark 12001 lookup 12001")?;
        ip("-6 rule del pref 12001 oif sle1 lookup 12001")?;
        ip("-6 route flush table 12001")?;
        ip("-6 route add default via fd72:736c:6500:1::2 dev sle1 table 902784572")?;
        ip("-6 rule add pref 12001 oif sle1 lookup 902784572")?;
        ip("rule del pref 12001 fwmark 12001 lookup 12001")?;
        ip("route flush table 12001")?;
        assert!(forward(1, &binding).is_err());
        fix(&mut row)?;
        assert!(row.alt);
        let traffic = json!({"bindings":{"one":{"target":"uk","bridge":"br723","ip":"10.77.0.2"}},"exits":{"uk":e}});
        watch.inventory(Some(&json!([{"id":"one","status":"Running"}])));
        watch.check(&traffic, true, install)?;
        assert_eq!(watch.status(1)["forwarding"], "抽检通过");
        assert_eq!(watch.status(1)["bindings"], 1);
        assert_eq!(watch.status(1)["alternate"], true);
        assert_eq!(watch.status(1)["sampled"], true);
        // Real forwarded packets: a higher-priority ingress rule can defeat
        // a host-only mark check even when both OUT tables are intact.
        run(
            "nft",
            &["-f", "-"],
            r#"table inet test723 {
chain stamp {
type filter hook prerouting priority -145; policy accept;
iifname "br723" meta mark set 12001
}
}
"#,
        )?;
        ip("link add wrong723 type dummy")?;
        ip("link set wrong723 up")?;
        ip("route add default dev wrong723 table 918")?;
        ip("rule add pref 499 iif br723 lookup 918")?;
        let send = || -> Result<()> {
            run(
                "bash",
                &[
                    "-ec",
                    r#"
unshare -n sleep 8 &
child=$!
trap 'kill "$child" 2>/dev/null || true; wait "$child" || true' EXIT
for i in {1..50};do
 if [[ $(readlink /proc/$child/ns/net) != $(readlink /proc/self/ns/net) ]];then break;fi
 sleep .02
done
ip link set guest723 netns "$child"
nsenter -t "$child" -n bash -ec '
ip addr add 10.77.0.2/24 dev guest723
ip link set guest723 up
ip route add default via 10.77.0.1
echo probe >/dev/udp/192.0.2.12/7230
sleep .2
ip link set guest723 netns "$1"
' _ $$
"#,
                ],
                "",
            )?;
            Ok(())
        };
        // The veth peer returns to the parent down; bring it up on every send.
        for step in 1..=2 {
            send()?;
            watch.counters = None;
            watch.check(&traffic, false, install)?;
            assert_eq!(watch.status(1)["drop_streak"], step);
            assert_eq!(watch.status(1)["forwarding"], "转发选路异常");
        }
        ip("rule del pref 499 iif br723 lookup 918")?;
        send()?;
        let mut pkt = [0u8; 4096];
        let mut delivered = false;
        for _ in 0..16 {
            let mut fds = libc::pollfd {
                fd: _new_tun.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            if unsafe { libc::poll(&mut fds, 1, 500) } <= 0 {
                break;
            }
            let len = std::io::Read::read(&mut &_new_tun, &mut pkt)?;
            if pkt[..len].ends_with(b"probe\n") {
                delivered = true;
                break;
            }
        }
        assert!(delivered);
        watch.counters = None;
        watch.check(&traffic, false, install)?;
        assert_eq!(watch.status(1)["drop_streak"], 0);
        assert_eq!(watch.status(1)["forwarding"], "抽检通过");
        ip("rule add pref 500 iif br723 unreachable")?;
        assert!(forward(1, &binding).is_err());
        ip("rule del pref 500 iif br723 unreachable")?;
        forward(1, &binding)?;
        fix(&mut row)?;
        assert_eq!(ip("-6 rule")?.matches("11001:").count(), 2);
        assert!(ip("-6 rule")?.contains("lookup 902784572"));
        ip("-6 rule add pref 11001 lookup 90")?;
        ip("rule del pref 12001 fwmark 12001 lookup 12001")?;
        assert!(fix(&mut row).is_err());
        forward(1, &binding)?;
        assert!(ip("-6 rule")?.contains("lookup 90"));
        ip("-6 rule del pref 11001 lookup 90")?;
        fix(&mut row)?;
        ip("rule add pref 12001 lookup 89")?;
        ip("-6 rule del pref 11001 fwmark 12001 lookup 12001")?;
        assert!(fix(&mut row).is_err());
        Family::read("-6")?.verify(1)?;
        assert!(fix(&mut row).is_err());
        assert!(ip("rule")?.contains("lookup 89"));
        Ok(())
    }
}
