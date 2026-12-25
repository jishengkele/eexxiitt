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
        let prefix = format!("{t}:");
        for l in self.rules.lines() {
            if !l.starts_with(&prefix) && !pair(l, "lookup", &t) {
                continue;
            }
            let l = l.split_whitespace().collect::<Vec<_>>().join(" ");
            if l == format!("{id}: from all fwmark {id:#x} lookup {id}") && !p.mark {
                p.mark = true
            } else if l == format!("{id}: from all oif {dev} lookup {id}") && !p.oif {
                p.oif = true
            } else {
                bail!("{} 策略规则冲突或网卡未就绪，保留现场", self.af)
            }
        }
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
    for f in snapshot()? {
        detached(n, f)?;
    }
    Ok(())
}
pub fn reattach(n: u64, e: &Value) -> Result<()> {
    reconcile(n, e, &snapshot()?, &mut Row::default(), true)
}
fn identity(n: u64, e: &Value) -> Result<u64> {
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
                ensure!(
                    addrs.split_whitespace().any(|v| v == a),
                    "WireGuard 地址不符"
                );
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
        ensure!(
            tun["interface_name"] == dev
                && tun["address"].as_array().is_some_and(|a| !a.is_empty()
                    && a.iter()
                        .all(|ip| addrs.split_whitespace().any(|v| Some(v) == ip.as_str()))),
            "TUN 地址尚未就绪"
        );
    }
    Ok(index.trim().parse()?)
}

fn reconcile(n: u64, e: &Value, families: &[Family], row: &mut Row, force: bool) -> Result<()> {
    let dev = format!("sle{n}");
    let t = engine::mark(n).to_string();
    let six = engine::supports6(e);
    let mut pending = Vec::new();
    for f in families {
        let forward = f.af == "-4" || six;
        let p = f.inspect(n, forward)?;
        if !p.guard || !p.mark || !p.oif || p.path != forward {
            pending.push((f, p, forward));
        }
    }
    let index = fs::read_to_string(format!("/sys/class/net/{dev}/ifindex"))
        .context("等待出口网卡")?
        .trim()
        .parse::<u64>()?;
    let replaced = row.index != Some(index);
    let verify = force
        || replaced
        || !pending.is_empty()
        || row
            .verified
            .is_none_or(|at| at.elapsed() >= Duration::from_secs(90));
    if !verify {
        return Ok(());
    }
    ensure!(identity(n, e)? == index, "网卡正在重建");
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
    for (f, p, _) in &pending {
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
    }
    for (f, p, _) in &pending {
        if !p.mark {
            run(
                "ip",
                &[f.af, "rule", "add", "pref", &t, "fwmark", &t, "lookup", &t],
                "",
            )?;
        }
        if !p.oif {
            run(
                "ip",
                &[f.af, "rule", "add", "pref", &t, "oif", &dev, "lookup", &t],
                "",
            )?;
        }
    }
    if repair || replaced || row.unverified {
        let rp = format!("/proc/sys/net/ipv4/conf/{dev}/rp_filter");
        if fs::read_to_string(&rp)?.trim() != "2" {
            fs::write(rp, "2")?;
        }
        engine::tune_queue(&dev);
        if replaced || row.unverified {
            engine::limits(&dev, e)?;
        }
    }
    for (f, p, forward) in &pending {
        if *forward && !p.path {
            run(
                "ip",
                &[
                    f.af, "route", "add", "default", "dev", &dev, "metric", "10", "table", &t,
                ],
                "",
            )?;
        }
    }
    for f in families {
        if f.af == "-4" || six {
            f.verify(n)?;
        }
    }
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
}
#[derive(Default)]
pub struct Watch {
    rows: BTreeMap<u64, Row>,
    last: Option<Instant>,
    manual: Option<Instant>,
    error: String,
    next: Option<Instant>,
    fails: u32,
}
fn delay(fails: u32) -> Duration {
    Duration::from_secs((2u64 << fails.min(5)).min(60))
}
impl Watch {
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
        json!({"error":r.error,"checked":r.checked,"repairs":r.count,"last":r.last,"reason":r.reason,"ipv6":r.v6,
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
        for (name, e) in exits {
            let n = e["slot"].as_u64().context("出口编号无效")?;
            let row = self.rows.entry(n).or_default();
            if restored {
                row.reason = "防护规则恢复".into();
                row.unverified = true;
            }
            if !force && !restored && row.retry.is_some_and(|v| v > Instant::now()) {
                continue;
            }
            let now = health::stamp();
            row.checked = now;
            match reconcile(n, e, &families, row, force || restored || row.failures > 0) {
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
        run("mount", &["-t", "sysfs", "sysfs", "/sys"], "")?;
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
        ip("rule add pref 12001 lookup 89")?;
        assert!(fix(&mut row).is_err());
        assert!(ip("rule")?.contains("lookup 89"));
        Ok(())
    }
}
