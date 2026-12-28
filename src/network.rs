use super::*;
use crate::engine::{self, field};
use rusqlite::Connection;
use std::{collections::BTreeSet, net::Ipv4Addr};
pub struct Manager {
    recovery: recovery::Watch,
    startup: startup::Progress,
    restore_after: std::collections::BTreeMap<u64,std::time::Instant>,
    db: Connection,
    reports: std::collections::BTreeMap<String, Value>,
    retries: std::collections::BTreeMap<String, Retry>,
    display_cache: Option<(std::time::Instant,Value)>,
    inventory: Option<(std::time::Instant,Value)>,
    cursor: usize,
    probes: std::collections::BTreeMap<String, (Value, std::thread::JoinHandle<Value>)>,
}
struct Retry {
    address: String,
    failures: u32,
    deadline: std::time::Instant,
}
// An unpinned domain can stay in sing-box's resolver cache after a dynamic
// line redials. Never infer a change from a failed DNS answer or a new
// public egress IP. Only consider a new, reachable bootstrap address after
// two consecutive HTTPS failures. Keep the admin's DDNS setting unchanged.
fn stale_domain<'a>(e:&Value,last:Option<&Value>,sample:&'a Value)->Option<&'a str>{
    let prev=last?;
    let ip=sample["diagnosis"]["endpoint"].as_str()?;
    let old=prev["bootstrap"].as_str()?;
    if e["monitor"]!=true || e["ddns"]==true || e["kind"]=="wg" ||
        e["resolved"].is_string() || e["server"].as_str()?.parse::<std::net::IpAddr>().is_ok() ||
        prev["slot"]!=e["slot"] || sample["slot"]!=e["slot"] ||
        prev["checks"]["tcp4"]!=false || sample["checks"]["tcp4"]!=false ||
        old==ip || ip.parse::<std::net::IpAddr>().is_err() {return None}
    Some(ip)
}
impl Retry {
    fn remaining(&self, address: &str, manual: bool, now: std::time::Instant) -> Option<Duration> {
        if manual || self.address != address || self.deadline <= now {
            return None;
        }
        Some(self.deadline - now)
    }
    fn failed(address: String, failures: u32, offline:bool) -> Self {
        let delay = if offline { (5u64 << failures.saturating_sub(1).min(3)).min(30) }
                    else { 15u64 << failures.saturating_sub(1).min(3) };
        Self {
            address,
            failures,
            deadline: std::time::Instant::now() + Duration::from_secs(delay),
        }
    }
}
pub fn check() -> Result<()> {
    println!("Incus: {}", list()?.as_array().unwrap().len());
    println!("{}", run("nft", &["list", "tables"], "")?);
    Ok(())
}
fn verify_pin(n: u64, e: &Value, pin: &Value) -> Result<()> {
    if let Some(ip) = pin.as_str() {
        let checks = health::suite(n, e, false);
        ensure!(
            health::passes(e, &checks) && checks["tcp4"]["ip"] == ip,
            "实际出口与锁定地址不符"
        );
        Ok(())
    } else {
        health::verify(n, e)
    }
}
fn slot(v: &Value) -> u64 {
    v["slot"].as_u64().unwrap_or_default()
}
pub(crate) fn valid(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 48
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}
// Exit labels never relax Linux bridge, project or interface validation.
pub(crate) fn exit_name(s: &str) -> bool {
    if s.is_empty() || s.trim() != s || s.chars().count() > 48
        || matches!(s, "direct" | "block" | "入口机直连" | "禁止出网" | "维护中") {
        return false;
    }
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ('🇦'..='🇿').contains(&ch) {
            if !matches!(chars.next(), Some('🇦'..='🇿')) { return false; }
        } else if !ch.is_ascii_alphanumeric() && !" ._-()（）[]【】".contains(ch)
            && !matches!(ch, '〇' | '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}' | '\u{f900}'..='\u{faff}' | '\u{20000}'..='\u{2ee5f}' | '\u{30000}'..='\u{323af}') {
            return false;
        }
    }
    true
}

#[test]
fn unicode_exits_only() {
    for n in ["越南动态家宽","🇭🇰 香港家寬（專線）[01]","日本 1G【A】","𠮷野"] {
        assert!(exit_name(n));
        assert!(!valid(n));
    }
    assert!(exit_name(&"線".repeat(48)));
    assert!(!exit_name(&"線".repeat(49)));
    for n in ["", " a", "a ", "a/b", "a\nb","a\u{202e}b","🇭","block","direct","入口机直连"] {
        assert!(!exit_name(n));
    }
}
fn rules(cfg: &Value) -> Result<String> {
    let (plans, _) = policy::compile(cfg)?;
    for g in cfg["clients"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(_, g)| g)
        .chain(cfg["enroll"].is_object().then_some(&cfg["enroll"]))
    {
        for n in g["allowed"].as_array().context("授权列表格式错误")? {
            let name = n.as_str().context("授权出口无效")?;
            ensure!(
                name == "direct"
                    || (slot(&cfg["exits"][name]) > 0 && access::public(&cfg["exits"][name])),
                "自助出口已删除或为专用出口"
            );
        }
    }
    let mut dns_mark = String::new();
    let mut dns_nat = String::new();
    let mut dns_guard = String::new();
    let mut dns_input = String::new();
    let mut pre = String::new();
    let mut forward = String::new();
    let mut nat = BTreeSet::new();
    let mut used = BTreeSet::new();
    for (id, b) in cfg["bindings"].as_object().unwrap() {
        let ip: Ipv4Addr = field(b, "ip")?.parse()?;
        let bridge = field(b, "bridge")?;
        let mac = field(b, "mac")?;
        ensure!(
            used.insert((bridge, ip))
                && valid(bridge)
                && mac.len() == 17
                && mac.split(':').count() == 6
                && mac
                    .split(':')
                    .all(|s| s.len() == 2 && u8::from_str_radix(s, 16).is_ok()),
            "网卡冲突或格式错误"
        );
        if b["held"] == true {
            if b["direct_only"] == true && b["port"].as_str().is_some_and(|p| !p.is_empty()) {
                let src=format!("iifname \"{bridge}\" ether saddr {mac}");
                pre+=&format!("{src} ip saddr {ip} meta mark set 0 return\n");
                forward+=&format!("{src} oifname \"sle*\" counter drop\n{src} ip saddr {ip} return\n{src} counter drop\n");
                continue;
            }
            // The earlier quarantine chain keeps DHCP and IPv6 neighbour discovery available.
            if b["port"].as_str().is_none_or(str::is_empty) {
                pre += &format!("iifname \"{bridge}\" ether saddr {mac} counter drop\n");
            }
            forward += &format!("iifname \"{bridge}\" ether saddr {mac} counter drop\n");
            continue;
        }
        // Preinstall out without changing native dual-stack forwarding.
        if b["native"] == true
            && b["target"] == "direct"
            && b["dns"].is_null()
            && b["rules"].as_array().is_none_or(Vec::is_empty)
            && !plans.contains_key(id)
        {
            continue;
        }
        let src = format!("iifname \"{bridge}\" ether saddr {mac}");
        let base = format!("{src} ip saddr {ip}");
        forward +=
            &format!("{src} meta nfproto ipv6 counter drop\n{src} ip saddr != {ip} counter drop\n");
        let mut paths = vec![];
        if let Some(a) = b["rules"].as_array() {
            ensure!(a.len() <= 128, "分流规则过多");
            for r in a {
                let cidr: ipnet::Ipv4Net = field(r, "cidr")?.parse()?;
                paths.push((
                    format!(" ip daddr {cidr}"),
                    ops::route(cfg, field(r, "target")?),
                ));
            }
        }
        let primary = field(b, "target")?;
        let actual = if let Some(backup) = b["backup"].as_str().filter(|s| !s.is_empty()) {
            ensure!(
                primary != backup
                    && slot(&cfg["exits"][primary]) > 0
                    && slot(&cfg["exits"][backup]) > 0,
                "主备出口必须存在且不同"
            );
            if b["failed_over"] == true {
                backup
            } else {
                primary
            }
        } else {
            primary
        };
        let actual = b["redirect"].as_str().unwrap_or(actual);
        if let Some(dns) = b["dns"].as_str().filter(|_| actual != "block") {
            let resolver: Ipv4Addr = dns.parse().context("DNS 需要 IPv4 地址")?;
            ensure!(
                !resolver.is_unspecified()
                    && !resolver.is_loopback()
                    && !resolver.is_multicast()
                    && !resolver.is_broadcast()
                    && !resolver.is_link_local(),
                "无效 DNS 地址"
            );
            let n = slot(&cfg["exits"][actual]);
            ensure!(n > 0 || actual == "direct", "禁用出口时请先清除 DNS");
            let key = format!("{base} meta l4proto {{ tcp, udp }} th dport 53");
            dns_mark += &format!(
                "{key} meta mark set {} counter return\n",
                if n == 0 { 0 } else { engine::mark(n) }
            );
            dns_nat += &format!("{key} counter dnat ip to {resolver}\n");
            dns_guard += &format!("{key} ip daddr != {resolver} counter drop\n");
            if n > 0 {
                dns_guard += &format!("{key} oifname != \"sle{n}\" counter drop\n");
            }
            dns_guard += &format!("{key} counter return\n");
            dns_input+=&format!("{src} meta l4proto {{ tcp, udp }} th dport 53 counter reject with icmpx type port-unreachable\n");
        }
        paths.push((String::new(), actual));
        for (cond, target) in paths {
            let key = format!("{base}{cond}");
            match target {
                "direct" => {
                    pre += &format!("{key} return\n");
                    forward += &format!("{key} return\n")
                }
                "block" => {
                    pre += &format!("{key} return\n");
                    forward += &format!("{key} counter drop\n")
                }
                _ => {
                    let n = slot(&cfg["exits"][target]);
                    ensure!(n > 0, "出口不存在或已被删除");
                    let m = engine::mark(n);
                    pre += &format!("{key} meta mark set {m} counter return\n");
                    forward += &format!("{key} oifname != \"sle{n}\" counter drop\n");
                    if cfg["exits"][target]["kind"] == "wg" {
                        let mss = engine::WG_MTU - 40;
                        forward += &format!("{key} tcp flags & (syn | rst) == syn tcp option maxseg size > {mss} counter tcp option maxseg size set {mss}\n");
                    }
                    forward += &format!("{key} return\n");
                    nat.insert(format!("oifname \"sle{n}\" meta mark {m} masquerade\n"));
                }
            }
        }
    }
    let mut text = "add table inet shlii_exit\ndelete table inet shlii_exit\n".to_string();
    text+=&format!("table inet shlii_exit {{\nchain classify {{\ntype filter hook prerouting priority -140; policy accept;\nct direction reply return\n{dns_mark}ct status dnat return\n{pre}}}\nchain protect {{\ntype filter hook forward priority -140; policy accept;\nct direction reply return\n{dns_guard}ct status dnat return\n{forward}}}\nchain translate {{\ntype nat hook postrouting priority 98; policy accept;\n{}}}\nchain dns_redirect {{\ntype nat hook prerouting priority -101; policy accept;\nct direction reply return\n{dns_nat}}}\nchain dns_local {{\ntype filter hook input priority -140; policy accept;\nct direction reply return\n{dns_input}}}\n}}\n",nat.into_iter().collect::<String>());
    Ok(text)
}
fn apply(c: &Value) -> Result<()> {
    let projected;
    let c=if c["pairs"].as_object().is_some_and(|m|!m.is_empty()){
        projected=failover::project(c)?;
        &projected
    }else{c};
    let r = rules(c)?;
    split::apply(c, r)
}
impl Manager {
    pub fn open() -> Result<Self> {
        let db = Connection::open(format!("{DATA}/state.db"))?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS state(id INTEGER PRIMARY KEY, data TEXT NOT NULL);INSERT OR IGNORE INTO state VALUES(1,'{\"exits\":{},\"bindings\":{}}');")?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at INTEGER, op TEXT, subject TEXT, success INTEGER);")?;
        metrics::start();
        let mut m = Self {
            recovery: Default::default(),
            startup: startup::Progress::new(),
            restore_after: Default::default(),
            db,
            reports: Default::default(),
            retries: Default::default(),
            display_cache: None,
            inventory: None,
            cursor: 0,
            probes: Default::default(),
        };
        let mut c = m.read()?;
        // Older versions could materialize a JSON null while clearing a
        // transient VM gate for an unmanaged instance. It has no route.
        if let Some(bindings) = c["bindings"].as_object_mut() {
            let count = bindings.len();
            bindings.retain(|_, b| !b.is_null());
            if count != bindings.len() {
                m.db.execute("UPDATE state SET data=? WHERE id=1", [c.to_string()])?;
            }
        }
        if c["bindings"]
            .as_object()
            .unwrap()
            .values()
            .any(|b| b["held"] == true)
        {
            guard::emergency(&c)?;
        }
        if !c["bindings"].as_object().unwrap().is_empty() {
            startup::prepare(&c, ||apply(&c))?;
        }
        for e in c["exits"].as_object().unwrap().values() {
            let n = slot(e);
            if !std::path::Path::new(&format!("/sys/class/net/sle{n}")).exists() {
                if let Err(err) = engine::restore(n, e) {
                    m.restore_after.insert(n,std::time::Instant::now()+Duration::from_secs(60));
                    eprintln!("出口 {n} 未恢复 {err}")
                }
            } else {
                engine::tune_queue(&format!("sle{n}"));
                relay::restore(n, e);
            }
        }
        if let Err(err) = m.reconcile() {
            eprintln!("初始同步异常 {err}");
        }
        Ok(m)
    }
    fn read(&self) -> Result<Value> {
        let raw: String = self
            .db
            .query_row("SELECT data FROM state WHERE id=1", [], |r| r.get(0))?;
        Ok(serde_json::from_str(&raw)?)
    }
    fn advance(&mut self) -> Result<()> {
        let old = self.read()?;
        let mut next = old.clone();
        let now = health::stamp();
        for (n, l) in old["limits"].as_object().into_iter().flatten() {
            if l["mode"] != "maintenance" || l["locked"] == true {
                continue;
            }
            if let Some(until) = l["until"].as_u64() {
                if until <= now
                    && self.reports.get(n).is_some_and(|r| {
                        r["successes"].as_u64().unwrap_or(0) >= 2
                            && r["checked"].as_u64().unwrap_or(0) >= until
                    })
                {
                    next["limits"][n]["mode"] = json!("normal");
                    next["limits"][n]["to"] = json!("block");
                    next["limits"][n]["until"] = Value::Null;
                    next["limits"][n]["waiting"] = Value::Null;
                }
                continue;
            }
            if let Some(wait) = l["waiting"].as_array().filter(|a| !a.is_empty()) {
                let dst = l["to"].as_str().unwrap_or("block");
                if dst != "block"
                    && (!self.reports.get(dst).is_some_and(|r| {
                        r["successes"].as_u64().unwrap_or(0) > 0
                            && now.saturating_sub(r["checked"].as_u64().unwrap_or(0)) < 300
                    }) || ops::mode(&old, dst) != "normal")
                {
                    continue;
                }
                let count = l["batch"].as_u64().unwrap_or(1) as usize;
                next["limits"][n]["waiting"] = json!(&wait[wait.len().min(count)..]);
            }
        }
        if next == old {
            return Ok(());
        }
        ops::refresh(&mut next);
        ops::validate(&old, &next)?;
        apply(&next)?;
        if let Err(e) = self
            .db
            .execute("UPDATE state SET data=? WHERE id=1", [next.to_string()])
        {
            apply(&old)?;
            return Err(e.into());
        }
        guest::sync(&next, false);
        metrics::record("维护推进", "", &json!({"at":now}));
        Ok(())
    }
    pub fn interval(&self)->Duration{
        if self.startup.active(){return Duration::from_secs(5)}
        // VMs lack the host /proc watcher. Keep their original safety interval.
        let steady=self.inventory.as_ref().is_some_and(|(_,v)|v.as_array().is_some_and(|rows|
            rows.iter().all(|r|r["kind"]=="container" && r["pending"]!=true && (r["status"]!="Running" || (r["observed"]==true && r["issues"].is_null() && r["ip"]!="")))));
        Duration::from_secs(if steady && guest::monitored(){30}else{10})
    }
    pub fn reconcile(&mut self) -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let t=std::time::Instant::now();
        let result=self.reconcile_once();
        let ms=t.elapsed().as_millis() as u64;
        perf::LAST.store(ms,Relaxed);
        perf::TOTAL_MS.fetch_add(ms,Relaxed);
        perf::PEAK.fetch_max(ms,Relaxed);
        perf::RUNS.fetch_add(1,Relaxed);
        if let Err(e)=&result{self.startup.error(e);self.inventory=None;perf::FAIL.fetch_add(1,Relaxed);}
        result
    }
    fn reconcile_once(&mut self) -> Result<()> {
        requests::flush();
        let loading=self.startup.loading()?;
        self.inventory=None;
        self.display_cache=None;
        let old = self.read()?;
        let mut c = old.clone();
        {
            let inventory = list()?;
            self.inventory=Some((std::time::Instant::now(),inventory.clone()));
            let rows = inventory.as_array().context("实例清单格式异常")?;
            ensure!(!self.startup.active() || !rows.is_empty() || c["bindings"].as_object().unwrap().is_empty(),"Incus 启动中，清单为空");
            address_watch::merge(&mut c);
            guard::scan(&mut c, rows);
            if c["holds"].as_object().into_iter().flatten().any(|(_,h)|h["lease_pending"].is_number()){
                address_watch::retry_lease();
            }
            metrics::sample(&c, rows);
            for (id, h) in c["holds"].as_object().into_iter().flatten() {
                if !old["holds"][id].is_object() {
                    let mut incident = h.clone();
                    incident["severity"] = json!(if c["bindings"][id].is_object() {
                        "高"
                    } else {
                        "中"
                    });
                    metrics::record("隔离", id, &incident);
                }
            }
            if old["vm_wait"]!=c["vm_wait"] || old["holds"] != c["holds"]
                || (old["roster"] != c["roster"]
                    && c["bindings"]
                        .as_object()
                        .unwrap()
                        .values()
                        .any(|b| b["held"] == true))
                || (c["bindings"]
                    .as_object()
                    .unwrap()
                    .values()
                    .any(|b| b["held"] == true)
                    != run("nft", &["list", "table", "inet", "shlii_emergency"], "").is_ok())
            {
                let result = guard::emergency(&c);
                for (id, h) in c["holds"].as_object().into_iter().flatten() {
                    if !old["holds"][id].is_object() {
                        let _=self.db.execute("INSERT INTO audit(at,op,subject,success) VALUES(unixepoch(),'isolate',?,?)",rusqlite::params![format!("{} {}",id,h["reason"].as_str().unwrap_or("网络异常")),result.is_ok()]);
                    }
                }
                c["pending_rules"] = json!(true);
                self.db
                    .execute("UPDATE state SET data=? WHERE id=1", [c.to_string()])?;
                address_watch::committed(&c);
                guest::sync(&c, false);
                if let Err(e) = result {
                    eprintln!("紧急隔离失败 {e}");
                }
            }
            access::sync(&mut c, rows, None)?;
            if let Some(project) = old["enroll"]["project"].as_str() {
                for row in rows
                    .iter()
                    .filter(|r| r["project"] == project && r["status"] == "Running")
                {
                    let Some(id) = row["id"].as_str().filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    if !c["bindings"][id].is_object()
                        && guard::ready(row)
                        && !c["holds"][id].is_object()
                        && ops::admit(&c, old["enroll"]["target"].as_str().unwrap_or("")).is_ok()
                        && c["excluded"][id] != true
                        && row["ip"]
                            .as_str()
                            .is_some_and(|s| s.parse::<Ipv4Addr>().is_ok())
                        && !row["mac"].as_str().unwrap_or("").is_empty()
                    {
                        c["bindings"][id] = row.clone();
                        c["bindings"][id]["target"] = old["enroll"]["target"].clone();
                        c["clients"][id] = json!({"allowed":old["enroll"]["allowed"],"key":hex::encode(rand::random::<[u8;32]>())});
                    }
                }
            }
            let index=inventory_index(rows);
            if !self.startup.active() && !rows.is_empty()
                && rows.iter().all(|r| {
                    r["pending"] != true && r["id"].as_str().is_some_and(|s| !s.is_empty())
                })
            {
                for k in ["holds", "vm_wait", "misses", "excluded", "switches", "verified_boot"] {
                    if let Some(map) = c[k].as_object_mut() {
                        map.retain(|id, _| index.contains_key(id.as_str()));
                    }
                }
                for id in old["bindings"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .filter(|id| !index.contains_key(id.as_str()))
                {
                    c["bindings"].as_object_mut().unwrap().remove(id);
                    if let Some(cl) = c["clients"].as_object_mut() {
                        cl.remove(id);
                    }
                }
            }
            for (id, b) in c["bindings"].as_object_mut().unwrap() {
                if let Some(i)=index.get(id.as_str()).filter(|r|r["status"]=="Running"){
                    // SLAAC can complete after the first IPv4 enrollment. Only learn
                    // a single, verified DNS source, never change dual-stack identity.
                    if b["dual"]!=true && b["held"]!=true && i["ip"]==b["ip"] && i["mac"]==b["mac"]
                        && i["bridge"]==b["bridge"] && guard::risk(i,b).is_none()
                        && i["ip6"].is_string() && i["actual6"].as_array().is_some_and(|a|a.len()==1 && a[0]==i["ip6"])
                        && (policy::actual(b)!="direct" || b["strict"]==true) {
                        b["ip6"]=i["ip6"].clone();
                    }
                    if i["routed6"].is_object() && b["routed6"]!=i["routed6"] && (!b["routed6"].is_object() || routed::same(&b["routed6"],&i["routed6"])){
                        b["routed6"]=i["routed6"].clone();
                    }
                    for key in ["port", "name", "project"] {
                        if i[key].as_str().is_some_and(|s| !s.is_empty()) {
                            b[key] = i[key].clone();
                        }
                    }
                }
            }
            if c["bindings"].as_object().unwrap().is_empty()
                && old["bindings"].as_object().unwrap().is_empty()
                && c["pending_rules"] != true
            {
                if old != c {
                    self.db
                        .execute("UPDATE state SET data=? WHERE id=1", [c.to_string()])?;
                }
            } else if old != c
                || c["pending_rules"] == true
                || split::expired()
                || (c["bindings"].as_object().unwrap().values().any(|b| {
                    b["held"] == true
                        || b["strict"] == true
                        || b["dual"] == true
                        || b["native"] != true
                        || b["target"] != "direct"
                }) && run("nft", &["list", "table", "bridge", "shlii_source"], "").is_err())
                || run("nft", &["list", "table", "inet", "shlii_exit"], "").is_err()
            {
                apply(&c)?;
                c.as_object_mut().unwrap().remove("pending_rules");
                if let Err(err) = self
                    .db
                    .execute("UPDATE state SET data=? WHERE id=1", [c.to_string()])
                {
                    apply(&old)?;
                    return Err(err.into());
                }
            }
        }
        if c["holds"] != old["holds"] {
            guard::emergency(&c)?;
            guest::refresh_resolvers(&old,&c);
        }
        if self.startup.active(){
            self.startup.commit(&c,self.inventory.as_ref().and_then(|(_,v)|v.as_array()).context("启动清单缺失")?,loading)?;
        }
        guest::sync(&c, false);
        if let Err(e) = self.advance() {
            eprintln!("维护暂停 {e}");
        }
        let exits = c["exits"].as_object().unwrap();
        if exits.is_empty() {
            return Ok(());
        }
        for e in exits.values() {
            let n = slot(e);
            relay::restore(n, e);
            if std::path::Path::new(&format!("/sys/class/net/sle{n}")).exists(){
                self.restore_after.remove(&n);
            } else if self.restore_after.get(&n).is_some_and(|at| *at<=std::time::Instant::now()){
                // Only boot failures qualify. Do not start intentionally stopped services.
                match engine::restore(n,e){
                    Ok(())=>{self.restore_after.remove(&n);}
                    Err(err)=>{
                        self.restore_after.insert(n,std::time::Instant::now()+Duration::from_secs(60));
                        eprintln!("出口 {n} 重新恢复失败 {err}");
                    }
                }
            }
        }
        Ok(())
    }
    pub fn check_routes(&mut self){
        if self.recovery.due(){
            if let Ok(c)=self.read(){
                self.recovery.inventory(self.inventory.as_ref().map(|(_,v)|v));
                let _=self.recovery.check(&c,false,|| apply(&c));
            }
        }
    }
    fn refresh_domain(&mut self,name:&str,e:&Value,sample:&mut Value)->bool{
        let Some(ip)=stale_domain(e,self.reports.get(name),sample).map(str::to_owned) else {
            if sample["checks"]["tcp4"].is_object(){self.retries.remove(name);}
            return false
        };
        let retry=self.retries.get(name).filter(|v|v.address==ip);
        if retry.is_some_and(|v|v.remaining(&ip,false,std::time::Instant::now()).is_some()){
            sample["dns"]=json!("候选地址等待重试");
            return false
        }
        let failures=retry.map_or(0,|r|r.failures);
        let since=self.reports.get(name).and_then(|r|r["since"].as_u64()).unwrap_or_else(health::stamp);
        // A parallel candidate with a fresh domain resolver is verified
        // before changing any routing. The saved endpoint stays a hostname.
        let changed=self.dispatch_with_address(json!({"op":"replace","name":name,"exit":e}),Some(&ip)).is_ok();
        let event=json!({"candidate":ip,"previous":sample["bootstrap"],"state":if changed{"域名刷新已验证"}else{"候选验证失败"},"seconds":health::stamp().saturating_sub(since)});
        metrics::record("DDNS",name,&event);
        if changed {
            metrics::record("出口恢复",name,&event);
        } else {
            sample["ddns"]=event;
            self.retries.insert(name.into(),Retry::failed(ip,failures.saturating_add(1),true));
        }
        changed
    }
    pub fn next_check(&mut self) -> Result<Duration> {
        let ready = self
            .probes
            .iter()
            .filter(|(_, (_, h))| h.is_finished())
            .map(|(n, _)| n.clone())
            .collect::<Vec<_>>();
        for name in ready {
            if let Some((e, h)) = self.probes.remove(&name) {
                if self.read()?["exits"][&name] == e {
                    if let Ok(mut sample) = h.join() {
                        if self.refresh_domain(&name,&e,&mut sample) {continue;}
                        let checks = sample["checks"].take();
                        sample["checked"] = json!(health::stamp());
                        self.finish_check(&name, sample, checks)?;
                    }
                }
            }
        }
        let state = self.read()?;
        latency::schedule(&state);
        let monitored: Vec<_> = state["exits"]
            .as_object()
            .unwrap()
            .iter()
            .filter(|(name, e)| {
                e["monitor"] == true
                    || state["limits"][name.as_str()]["pin"].is_string()
                    || state["limits"][name.as_str()]["until"].is_number()
                    || state["limits"]
                        .as_object()
                        .into_iter()
                        .flatten()
                        .any(|(_, l)| l["mode"] == "maintenance" && l["to"] == name.as_str())
                    || failover::member(&state,name) || policy::uses(&state, name)
                    || e["ddns"] == true
                    || state["bindings"].as_object().unwrap().values().any(|b| {
                        b["target"].as_str() == Some(name.as_str()) && b["backup"].is_string()
                    })
            })
            .collect();
        if !monitored.is_empty() {
            let (name, e) = monitored[self.cursor % monitored.len()];
            self.cursor = self.cursor.wrapping_add(1);
            if e["ddns"] == true {
                self.test_exit(name, e, false)?;
            } else if self.probes.len() < 8 && !self.probes.contains_key(name) {
                let strict=failover::expected(&state,name).is_some();
                let node = e.clone();
                let last = self.reports.get(name).cloned();
                self.probes.insert(
                    name.clone(),
                    (
                        e.clone(),
                        std::thread::spawn(move || {
                            health::scheduled(slot(&node), &node, last.as_ref(),strict)
                        }),
                    ),
                );
            }
        }
        Ok(check_interval(monitored.len()))
    }
    fn test_exit(&mut self, name: &str, e: &Value, manual: bool) -> Result<()> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let mut report = json!({"checked":stamp});
        if e["ddns"] == true {
            let previous = field(e, "resolved")?;
            match health::resolve(field(e, "server")?, previous, e["aaaa"] == true) {
                Err(_) => {
                report["dns"]=json!("解析失败，保留原地址");
                report["ddns"]=json!({"state":"解析失败","active":previous});
                },
                Ok(address) if address != previous => {
                    report["dns"] = json!(address);
                    report["ddns"]=json!({"state":"待验证","candidate":address,"active":previous});
                    let retry = self.retries.get(name).filter(|v| v.address == address);
                    let failures = retry.map_or(0, |v| v.failures);
                    if let Some(left) =
                        retry.and_then(|r| r.remaining(&address, manual, std::time::Instant::now()))
                    {
                        report["ddns"]["state"]=json!("等待重试");
                        report["ddns"]["failures"]=json!(failures);
                        report["ddns"]["retry_at"]=json!(stamp+left.as_secs()+1);
                        report["warning"] = json!(format!(
                            "候选地址连续失败 {failures} 次，至少 {} 秒后重试",
                            left.as_secs() + 1
                        ));
                    } else {
                        let update = if e["kind"] == "wg" {
                            let n = slot(e);
                            let dev = format!("sle{n}");
                            let key = field(e, "public")?;
                            let set = |a: &str| {
                                run(
                                    "wg",
                                    &[
                                        "set",
                                        &dev,
                                        "peer",
                                        key,
                                        "endpoint",
                                        &format!(
                                            "{}:{}",
                                            if a.contains(':') {
                                                format!("[{a}]")
                                            } else {
                                                a.to_owned()
                                            },
                                            e["port"]
                                        ),
                                    ],
                                    "",
                                )
                            };
                            let mut c = self.read()?;
                            c["exits"][name]["resolved"] = json!(address);
                            let switch = (|| -> Result<()> {
                                set(&address)?;
                                if failover::member(&c,name){failover::verify_target(&c,name,e)?}else{verify_pin(n, e, &c["limits"][name]["pin"])?;}
                                self.db.execute(
                                    "UPDATE state SET data=? WHERE id=1",
                                    [c.to_string()],
                                )?;
                                Ok(())
                            })();
                            if switch.is_err() {
                                set(previous)?;
                            }
                            switch
                        } else {
                            self.dispatch_with_address(
                                json!({"op":"replace","name":name,"exit":e}),
                                Some(&address),
                            )
                            .map(|_| ())
                        };
                        if let Err(err) = update {
                            report["ddns"]["state"]=json!("候选验证失败");
                            let message=err.to_string();
                            report["ddns"]["reason"]=json!(message.strip_prefix("候选出口未应用：").unwrap_or("候选配置或验证失败，保留原地址"));
                            report["ddns"]["failures"]=json!(failures+1);
                            let offline=self.reports.get(name).is_some_and(|r|r["checks"]["tcp4"]==false);
                            let retry=Retry::failed(address,failures.saturating_add(1),offline);
                            report["ddns"]["retry_at"]=json!(health::stamp()+retry.deadline.saturating_duration_since(std::time::Instant::now()).as_secs()+1);
                            self.retries.insert(name.to_owned(),retry);
                            eprintln!("DDNS {name} 更新未提交 {err}");
                            report["warning"] = json!("更新失败，保留原地址")
                        } else {
                            report["ddns"]=json!({"state":"已切换","previous":previous,"active":address});
                            self.retries.remove(name);
                        }
                    }
                }
                Ok(address) => {
                    self.retries.remove(name);
                    report["dns"] = json!(address);
                    report["ddns"]=json!({"state":"地址一致","active":address});
                }
            }
        }
        let live=self.read()?;
        let e=&live["exits"][name];
        let n = slot(e);
        if let Some(ddns)=report.get("ddns") {
            let old=&self.reports.get(name).map(|r|&r["ddns"]);
            if old.is_none_or(|r|r["state"]!=ddns["state"] || r["candidate"]!=ddns["candidate"] || r["failures"]!=ddns["failures"]) {
                metrics::record("DDNS",name,ddns);
            }
        }
        let mut sample =
            health::scheduled(n, e, if manual { None } else { self.reports.get(name) },failover::expected(&live,name).is_some());
        if sample["bootstrap"].is_string(){report["bootstrap"]=sample["bootstrap"].take();}
        report["slot"] = json!(n);
        report["diagnosis"]=sample["diagnosis"].take();
        report["sampled"] = sample["sampled"].take();
        let checks = sample["checks"].take();
        if manual {
            self.probes.remove(name);
        }
        self.finish_check(name, report, checks)
    }
    fn finish_check(&mut self, name: &str, mut report: Value, checks: Value) -> Result<()> {
        let state = self.read()?;
        let e = &state["exits"][name];
        if e["kind"] == "wg" {
            let dev = format!("sle{}", slot(e));
            for (key, arg) in [("handshake", "latest-handshakes"), ("transfer", "transfer")] {
                if let Ok(out) = run("wg", &["show", &dev, arg], "") {
                    report[key] = json!(out
                        .split_whitespace()
                        .skip(1)
                        .filter_map(|v| v.parse::<u64>().ok())
                        .collect::<Vec<_>>());
                }
            }
        }
        for family in ["tcp4", "tcp6"] {
            if let (Some(previous), Some(current)) = (
                self.reports
                    .get(name)
                    .and_then(|r| r["checks"][family]["ip"].as_str()),
                checks[family]["ip"].as_str(),
            ) {
                if previous != current {
                    metrics::record(
                        "地址变化",
                        name,
                        &json!({"before":previous,"after":current}),
                    );
                }
            }
        }
        let pin = state["limits"][name]["pin"].as_str();
        let mismatch = pin.is_some_and(|ip| checks["tcp4"]["ip"].as_str().is_some_and(|x| ip != x));
        let expected=failover::expected(&state,name);
        let drift=expected.is_some_and(|ip|[&checks["tcp4"]["ip"],&checks["dns_source"]["ip"]].iter().any(|v|v.as_str().is_some_and(|s|s!=ip)));
        let ok=failover::evidence(e,&checks,expected) && !mismatch;
        if mismatch && state["limits"][name]["locked"] != true {
            let mut locked = state.clone();
            locked["limits"][name]["locked"] = json!(true);
            ops::refresh(&mut locked);
            apply(&locked)?;
            self.db
                .execute("UPDATE state SET data=? WHERE id=1", [locked.to_string()])?;
            guest::sync(&locked, false);
            metrics::record(
                "地址锁定",
                name,
                &json!({"expected":pin,"actual":checks["tcp4"]["ip"]}),
            );
        }
        if !ok {
            report["cause"] = json!(if drift {"主备公网地址或 DNS 来源改变"} else if expected.is_some() && checks["tcp4"].is_object() && !checks["dns_source"]["ip"].is_string() {"无法确认 DNS 来源"} else if mismatch {
                "实际出口 IP 不符"
            } else if !std::path::Path::new(&format!("/sys/class/net/sle{}", slot(e))).exists() {
                "隧道接口不存在"
            } else if e["kind"] == "wg" && report["handshake"][0] == 0 {
                "无有效握手"
            } else if !checks["tcp4"].is_object() {
                report["diagnosis"]["summary"].as_str().unwrap_or("IPv4 HTTPS 失败")
            } else if doh::needed(e) && !checks["doh"].is_object() {
                "经落地出口的加密 DNS 失败"
            } else if e["check6"] == true && !checks["tcp6"].is_object() {
                "IPv6 HTTPS 失败"
            } else {
                "UDP DNS 失败"
            });
        }
        if checks["tcp4"].is_object() {
            report["result"] = checks["tcp4"].clone();
        }
        if !ok {
            report["error"] = json!("必选探测失败");
        }
        if ok && checks["dns_source"]["at"].as_u64().is_some_and(|at|health::stamp().abs_diff(at)<15)
            && checks["tcp4"]["ip"].is_string() && checks["tcp4"]["ip"]==checks["dns_source"]["ip"] {
            metrics::record("verified_route",name,&json!({"revision":failover::revision(e),"ip":checks["tcp4"]["ip"],
                "dns":checks["dns_source"]["ip"],"ipv6":checks["tcp6"]["ip"],"at":checks["dns_source"]["at"]}));
        }
        report["checks"] = checks;
        let previous=self.reports.get(name);
        if !ok {
            report["since"]=json!(previous.and_then(|v|v["since"].as_u64()).unwrap_or_else(health::stamp));
        }else if let Some(since)=previous.and_then(|v|v["since"].as_u64()){
            report["recovered"]=json!(health::stamp());
            metrics::record("出口恢复",name,&json!({"since":since,"seconds":health::stamp().saturating_sub(since)}));
        }else if let Some(prev)=previous{
            report["recovered"]=prev["recovered"].clone();
        }
        let count_key = if ok { "successes" } else { "failures" };
        let count = self
            .reports
            .get(name)
            .and_then(|r| r[count_key].as_u64())
            .unwrap_or(0)
            + 1;
        report[count_key] = json!(count);
        let pair=&state["pairs"][failover::owner(&state,name).unwrap_or(name)];
        report["threshold"] = json!(pair["fail"].as_u64().or(state["limits"][name]["fail"].as_u64()).unwrap_or(2));
        metrics::record("探测", name, &report);
        self.reports.insert(name.into(), report);
        let threshold = state["limits"][name][if ok { "recover" } else { "fail" }]
            .as_u64()
            .unwrap_or(2);
        if !ok && state["limits"][name]["until"].is_number() {
            let mut reset = self.read()?;
            reset["limits"][name]["until"] =
                json!(health::stamp() + state["limits"][name]["observe"].as_u64().unwrap_or(60));
            self.db
                .execute("UPDATE state SET data=? WHERE id=1", [reset.to_string()])?;
        }
        if failover::member(&state,name) {
            let old=self.read()?;
            let mut next=old.clone();
            if let Some(event)=failover::advance(&mut next,name,ok,count,drift||mismatch){
                apply(&next)?;
                if let Err(err)=self.db.execute("UPDATE state SET data=? WHERE id=1",[next.to_string()]){
                    apply(&old)?;return Err(err.into());
                }
                metrics::record("主备变化",name,&event);
                guest::sync(&next,false);
            }
        }
        if count >= threshold {
            let old = self.read()?;
            let mut c = old.clone();
            if policy::uses(&old, name) {
                c["bad"][name] = json!(!ok);
            }
            let mut extra = std::collections::BTreeMap::<String, u64>::new();
            let mut tested = std::collections::BTreeMap::new();
            for b in c["bindings"].as_object_mut().unwrap().values_mut() {
                if old["pairs"][name].is_object() || b["redirect"].is_string()
                    || b["target"] != name
                    || (b["failed_over"] == true) != ok
                {
                    continue;
                }
                if let Some(backup) = b["backup"].as_str() {
                    if !ok {
                        let cap = old["limits"][backup]["max"].as_u64().unwrap_or(0);
                        let delta = extra.entry(backup.to_string()).or_default();
                        if ops::mode(&old, backup) != "normal"
                            || cap > 0 && ops::used(&old, backup) + *delta >= cap
                        {
                            continue;
                        }
                        *delta += 1;
                    }
                    if !ok
                        && !*tested.entry(backup.to_owned()).or_insert_with(|| {
                            verify_pin(
                                slot(&old["exits"][backup]),
                                &old["exits"][backup],
                                &old["limits"][backup]["pin"],
                            )
                            .is_ok()
                        })
                    {
                        continue;
                    }
                    b["failed_over"] = json!(!ok);
                }
            }
            if old != c {
                apply(&c)?;
                if let Err(err) = self
                    .db
                    .execute("UPDATE state SET data=? WHERE id=1", [c.to_string()])
                {
                    apply(&old)?;
                    return Err(err.into());
                }
                guest::sync(&c, false);
                metrics::record("主备变化", name, &json!({"backup":!ok}));
                eprintln!("主备状态变化 {name} 使用备用 {}", !ok);
            }
        }
        Ok(())
    }
    pub fn dispatch(&mut self, v: Value) -> Result<Value> {
        if v["op"] == "load" {return Ok(json!({"sample":fair::status(),"resources":perf::resources()}))}
        self.dispatch_with_address(v, None)
    }
    fn dispatch_with_address(&mut self, v: Value, candidate: Option<&str>) -> Result<Value> {
        let op = v["op"].as_str().unwrap_or("").to_owned();
        let subject = if op == "rename" && exit_name(v["new_name"].as_str().unwrap_or("")) && exit_name(v["name"].as_str().unwrap_or("")) {
            format!("{} → {}", v["name"].as_str().unwrap(), v["new_name"].as_str().unwrap())
        } else if op == "guest" {
            v["id"].as_str().unwrap_or("").chars().take(48).collect()
        } else if let Some(ids) = v["ids"].as_array() {
            format!("{} 台实例", ids.len())
        } else {
            v["name"]
                .as_str()
                .filter(|s| exit_name(s))
                .unwrap_or("")
                .to_owned()
        };
        let subjects = v["ids"].as_array().cloned().unwrap_or_default();
        let action=if op=="isolation" && v["mode"]=="full" {"完全隔离"} else if op=="isolation" {"恢复入口直连"} else {&op};
        let lookup = op == "guest" && v["target"] == "";
        let result = self.execute(v, candidate);
        if op=="guest" && result.as_ref().is_ok_and(|v|v["unchanged"]==true){return result;}
        if matches!(op.as_str(), "isolation" | "release_hold" | "reidentify") {
            for id in &subjects {
                if let Some(id) = id.as_str() {
                    metrics::record("处置", id, &json!({"action":action,"ok":result.is_ok()}));
                }
            }
        }
        if matches!(
            op.as_str(),
            "failover" | "limits" | "allocate" | "rate" | "isolation" | "release_hold" | "reidentify" | "guest"
        ) && !lookup
        {
            metrics::record(&op, &subject, &json!({"ok":result.is_ok()}));
        }
        if lookup {
            return result;
        }
        if matches!(
            op.as_str(),
            "protection" | "failover" | "dns"
                | "default"
                | "create"
                | "replace"
                | "rename"
                | "bind"
                | "policy"
                | "delete"
                | "sync"
                | "clients"
                | "guest"
                | "govern"
                | "isolation" | "release_hold"
                | "reidentify"
                | "enroll"
                | "access"
        ) {
            if self
                .db
                .execute(
                    "INSERT INTO audit(at,op,subject,success) VALUES(unixepoch(),?1,?2,?3)",
                    rusqlite::params![op, subject, result.is_ok()],
                )
                .is_ok()
            {
                let _ = self.db.execute(
                    "DELETE FROM audit WHERE id <= (SELECT max(id)-1000 FROM audit)",
                    [],
                );
            } else {
                eprintln!("操作审计写入失败")
            }
        }
        result
    }
    fn switch_one(
        &self,
        old: &Value,
        c: &mut Value,
        v: &Value,
        inventory: &[Value],
        tested: &mut std::collections::BTreeMap<String, bool>,
    ) -> Result<Value> {
        let id = field(&v, "id")?;
        let exits = old["exits"].as_object().unwrap();
        let auth = &old["clients"][id];
        let b = &c["bindings"][id];
        ensure!(
            auth["key"].is_string() && auth["key"] == v["key"] && b["ip"] == v["ip"],
            "无权操作"
        );
        ensure!(b["held"]!=true && !old["holds"][id].is_object() && old["excluded"][id]!=true,"实例已隔离");
        if let Some(n) = v["test"].as_str() {
            return diagnostics::request(old, id, n, v["last"] == true);
        }
        if v["target"] == "" {
            return Ok(guest::reply(&old, id, &self.reports));
        }
        let t = field(&v, "target")?;
        ensure!(!failover::hidden(old,t),"未授权");
        let actual=failover::active(old,t);
        if b["target"] != t {
            ops::admit(c, t)?;
            ensure!(old["limits"][t]["manual"] != false, "禁止自选");
        }
        ensure!(
            auth["allowed"]
                .as_array()
                .context("未授权")?
                .contains(&v["target"])
                && b["target"] != "block",
            "未授权"
        );
        ensure!(
            inventory.iter().any(|i| i["id"] == id
                && guard::ready(i)
                && guard::risk(i, b).is_none()
                && i["ip"] == b["ip"]
                && i["mac"] == b["mac"]
                && i["bridge"] == b["bridge"]
                && i["status"] == "Running"),
            "实例已变化"
        );
        if t != "direct" {
            ensure!(
                access::public(&old["exits"][t]) && exits.get(actual).is_some_and(|e| ops::mode(old,actual)=="normal"
                    && health::state(e, self.reports.get(actual)) != "故障"
                    && std::path::Path::new(&format!("/sys/class/net/sle{}", slot(e))).exists()),
                "出口不可用"
            );
        }
        if b["target"] == t {
            return Ok(json!({"ok":true,"unchanged":true}));
        }
        // Check cooldown before launching any expensive verification. Commit
        // only the new timestamps after the check succeeds.
        let mut quota=json!({"rate":c["rate"],"switches":{(id):c["switches"][id]}});
        ops::throttle(&mut quota,id)?;
        if t != "direct" {
            let e=&old["exits"][actual];
            ensure!(
                *tested.entry(actual.to_string()).or_insert_with(|| {
                    if failover::member(old,actual){failover::verify_target(old,actual,e).is_ok()}
                    else{verify_pin(slot(e),e,&old["limits"][actual]["pin"]).is_ok()}
                }),
                "出口实际检测未通过"
            );
        }
        c["switches"][id]=quota["switches"][id].take();
        let b = &mut c["bindings"][id];
        b.as_object_mut().unwrap().remove("redirect");
        if b["backup"].is_string() {
            b["home"] = b["target"].clone();
            b["standby"] = b["backup"].clone();
        }
        b.as_object_mut().unwrap().remove("failed_over");
        b.as_object_mut().unwrap().remove("backup");
        if b["home"] == t {
            b["backup"] = b["standby"].clone();
        }
        b["target"] = json!(t);
        Ok(json!({"ok":true}))
    }
    fn execute(&mut self, v: Value, candidate: Option<&str>) -> Result<Value> {
        let old = self.read()?;
        let mut c = old.clone();
        let name = v["name"].as_str().unwrap_or("");
        let op = v["op"].as_str().unwrap_or("");
        let exits = old["exits"].as_object().unwrap();
        if matches!(op, "dns" | "default" | "policy") {
            for id in v["ids"].as_array().into_iter().flatten() {
                ensure!(
                    !old["holds"][id.as_str().unwrap_or("")].is_object(),
                    "实例网络隔离中"
                );
            }
        }
        let mut remove = None;
        match op {
            "protection" => fair::configure(&mut c, &v)?,
            "failover"=>{
                failover::configure(&mut c,&v)?;
                apply(&c)?;
                for n in [name,v["backup"].as_str().unwrap_or("")] {
                    self.probes.remove(n);
                    self.reports.remove(n);
                }
            }
            "history" => return metrics::query(&v),
            "activity" => return metrics::activity(),
            "case_note" => {
                let id = field(&v, "id")?;
                ensure!(id.len() <= 64, "实例标识错误");
                metrics::note(id, field(&v, "note")?)?;
                return Ok(json!({"ok":true}));
            }
            "rate" => {
                for k in ["seconds", "day", "hour"] {
                    ensure!(v[k].as_u64().is_some_and(|x| x <= 86400), "限制无效");
                }
                c["rate"] = json!({"seconds":v["seconds"],"hour":v["hour"],"day":v["day"]});
            }
            "limits" | "allocate" => {
                let mut check = BTreeSet::new();
                let mut changes = json!({});
                if op == "limits" {
                    ops::configure(&mut c, &v)?;
                    let l = &old["limits"][name];
                    let pin = v["pin"].as_str().unwrap_or("");
                    if !pin.is_empty() {
                        let ip = pin.parse::<Ipv4Addr>()?;
                        c["limits"][name]["pin"] = json!(ip.to_string());
                        if l["pin"] != pin || l["locked"] == true {
                            check.insert(name.to_string());
                        }
                    }
                    if l["locked"] == true {
                        check.insert(name.to_string());
                        ensure!(v["unlock"] == true, "请明确确认解除地址锁");
                    }
                    let observe = v["observe"].as_u64().unwrap_or(0).min(86400);
                    if l["mode"] == "maintenance" && v["mode"] == "normal" && observe > 0 {
                        c["limits"][name] = l.clone();
                        c["limits"][name]["until"] = json!(health::stamp() + observe);
                        c["limits"][name]["observe"] = json!(observe);
                        ops::refresh(&mut c);
                    }
                    let dst = ops::route(&c, name);
                    if dst != "block" && dst != name {
                        check.insert(dst.to_owned());
                    }
                    if ops::mode(&old, name) == "maintenance"
                        && ops::mode(&c, name) != "maintenance"
                    {
                        check.insert(name.to_owned());
                    }
                    let mut planned = c.clone();
                    planned["limits"][name]["waiting"] = Value::Null;
                    ops::refresh(&mut planned);
                    ops::validate(&old, &planned)?;
                    for (id, b) in planned["bindings"].as_object().unwrap() {
                        if policy::actual(b) != policy::actual(&old["bindings"][id]) {
                            changes[id] = json!(policy::actual(b));
                        }
                    }
                } else {
                    changes = ops::allocate(&mut c, &v, &self.reports)?;
                    for n in changes.as_object().unwrap().values() {
                        check.insert(n.as_str().unwrap().to_string());
                    }
                }
                ops::validate(&old, &c)?;
                rules(&c)?;
                let dependencies = c["bindings"]
                    .as_object()
                    .unwrap()
                    .values()
                    .filter(|b| {
                        b["backup"] == name
                            || b["rules"]
                                .as_array()
                                .is_some_and(|rs| rs.iter().any(|r| r["target"] == name))
                    })
                    .count();
                let refs = c["govern"]["rules"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|r| r["target"] == name || r["backup"] == name)
                    .count();
                if v["preview"] == true {
                    return Ok(
                        json!({"changes":changes,"refs":refs,"dependencies":dependencies,"destination":c["limits"][name]["to"]}),
                    );
                }
                ensure!(v["confirm"] == changes, "分配结果已变化，请重新预览");
                for n in check {
                    let e = &c["exits"][&n];
                    let checks = health::suite(slot(e), e, false);
                    ensure!(
                        health::passes(e, &checks)
                            && c["limits"][&n]["pin"]
                                .as_str()
                                .is_none_or(|p| checks["tcp4"]["ip"] == p),
                        "替代或恢复出口检测失败"
                    );
                }
                apply(&c)?;
            }
            "isolation" => {
                guard::set_mode(&mut c,&v)?;
                apply(&c)?;
            }
            "reidentify" => {
                guard::intervene(&mut c, &v)?;
                apply(&c)?;
            }
            "library" => return Ok(policy::library(&c)),
            "diagnose" => return policy::explain(&failover::project(&c)?, &v),
            "stats" => return Ok(json!({"hits":split::stats()})),
            "refresh_catalog" => {
                let script = std::env::var("SHLII_CATALOG")
                    .unwrap_or_else(|_| "/usr/local/lib/shlii-exit/catalog.py".into());
                run("python3", &[&script], "")?;
                return Ok(policy::library(&c));
            }
            "govern" | "preview" => {
                policy::configure(&mut c, &v)?;
                let (_, result) = policy::compile(&c)?;
                if op == "preview" {
                    return Ok(result);
                }
                apply(&c)?;
            }
            "repair_routes" => {
                self.recovery.inventory(self.inventory.as_ref().map(|(_,v)|v));
                self.recovery.check(&old,true,||apply(&old))?;
                let failed=exits.values().filter(|e|{
                    let path=self.recovery.status(slot(e));
                    path["error"].as_str().is_some_and(|s|!s.is_empty()) || path["forwarding"]=="转发选路异常"
                }).count();
                ensure!(failed==0,"{failed} 条出口未通过，请查看出口网络完整性");
                return Ok(json!({"ok":true}));
            }
            "probe" => {
                self.test_exit(name, exits.get(name).context("未知出口")?, true)?;
                return Ok(self.reports[name].clone());
            }
            "status" => {
                // Read-only requests share the latest display snapshot. Never use it for switching.
                let display=match self.display_cache.as_ref().or(self.inventory.as_ref()){
                    Some((at,rows)) if at.elapsed()<Duration::from_secs(8)=>{
                        perf::CACHE.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
                        rows.clone()
                    },
                    _=>{
                        let rows=list()?;
                        self.display_cache=Some((std::time::Instant::now(),rows.clone()));
                        rows
                    },
                };
                let mut out = vec![];
                for (name, e) in exits {
                    let n = slot(e);
                    out.push(json!({"name":name,"used":ops::used(&c,name),"kind":e["kind"],"dedicated":e["dedicated"]==true,"admin":e["admin"]==true,"method":e["method"],"insecure":e["insecure"]==true,"sni":e["sni"],"host":e["host"],"path":e["path"],"protected":e["protected"]==true,"udp_peer":relay::enabled(e),"doh":doh::needed(e),"server":e["server"],"port":e["port"],"listen_port":e["listen_port"].as_u64(),"mbps":e["mbps"],"down_mbps":e["down_mbps"],"monitor":e["monitor"],"check6":e["check6"],"check_udp":e["check_udp"],"aaaa":e["aaaa"],"state":health::state(e,self.reports.get(name)),"ddns":e["ddns"],"resolved":e["resolved"],"network_path":self.recovery.status(n),"access_latency":latency::read(e),"health":self.reports.get(name),"device":format!("sle{n}"),"up":std::path::Path::new(&format!("/sys/class/net/sle{n}")).exists()}));
                }
                let mut q = self
                    .db
                    .prepare("SELECT at,op,subject,success FROM audit ORDER BY id DESC LIMIT 50")?;
                let audit=q.query_map([],|r|Ok(json!({"at":r.get::<_,i64>(0)?,"op":r.get::<_,String>(1)?,"subject":r.get::<_,String>(2)?,"success":r.get::<_,bool>(3)?})))?.collect::<rusqlite::Result<Vec<_>>>()?;
                return Ok(
                    json!({"version":env!("CARGO_PKG_VERSION"),"access":c["access"],"excluded":c["excluded"],"limits":c["limits"],"subscriptions":c["clients"].as_object().into_iter().flatten().map(|(id,g)|(id.clone(),g["subscriptions"].clone())).collect::<serde_json::Map<_,_>>(),"rate":c["rate"],"pairs":c["pairs"],"pair_revision":c["pair_revision"],"operations":incidents::snapshot(),"dns_proxy":split::dns_status(),"instances":display,"first_hop_probes":first_hop::history(),"performance":perf::status(),"protection":c["protection"],"load":fair::status(),"vm_wait":c["vm_wait"],"holds":c["holds"],"bindings":c["bindings"],"exits":out,"audit":audit,"enroll":c["enroll"],"clients":guest::report(),"allowed":c["clients"].as_object().into_iter().flatten().map(|(id,g)|(id.clone(),g["allowed"].clone())).collect::<serde_json::Map<_,_>>() }),
                );
            }
            "release_hold" => {
                guard::release(&mut c, &v)?;
                apply(&c)?;
            }
            "access" => {
                let before=routed::settings(&old["access"]["trusted6"])?;
                let selected=if !v["ids"].is_array() && v["settings"].get("trusted6").is_some(){
                    routed::settings(&v["settings"]["trusted6"])?
                }else{before.clone()};
                let rows=list_for(&selected)?;
                let rows=rows.as_array().unwrap();
                let mut restored=Vec::new();
                if selected!=before{
                    for label in selected.lines().filter(|s|!before.lines().any(|x|x==*s)){
                        ensure!(rows.iter().any(|r|r["candidate6"]==label && (v["settings"]["project"]=="*" || v["settings"]["project"]==r["project"])),"没有匹配的 Incus 上联");
                    }
                    for row in rows{
                        let Some(id)=row["id"].as_str() else{continue};
                        let h=&c["holds"][id];
                        if row["routed6"].is_object() && guard::ready(row) && row["risk"].is_null()
                            && !before.lines().any(|l|row["candidate6"]==l)
                            && !c["bindings"][id].is_object() && h["mode"]=="unbound"
                            && h["reason"]=="Incus 网卡数量异常" && h["locked"]!=true
                            && h["observed"]["name"]==row["name"] && h["observed"]["project"]==row["project"]{
                            restored.push(id.to_string());
                            c["holds"].as_object_mut().unwrap().remove(id);
                            c["excluded"][id]=json!(false);
                            c["roster"][id]=row.clone();
                        }
                    }
                    guard::scan(&mut c,rows);
                }
                let mut report = access::sync(&mut c, rows, Some(&v))?;
                if selected!=before{restored.sort();report["restored6"]=json!(restored);}
                if report["conflicts"] == 0 {
                    ops::validate(&old, &c)?;
                    rules(&c)?;
                }
                if v["preview"] == true {
                    return Ok(report);
                }
                ensure!(
                    v["confirm"] == report && report["conflicts"] == 0,
                    "同步范围已变化或当前出口不在授权内，请重新预览"
                );
                ops::refresh(&mut c);
                ops::validate(&old, &c)?;
                apply(&c)?;
            }
            "enroll" => {
                ensure!(c["access"].is_null(), "请使用同步与授权管理");
                if v["enabled"] == true {
                    let project = field(&v, "project")?;
                    let target = field(&v, "target")?;
                    let allowed = v["allowed"].as_array().context("授权列表")?;
                    ensure!(
                        allowed.contains(&v["target"]) && !target.is_empty(),
                        "请选择默认出口并加入授权列表"
                    );
                    c["enroll"] = json!({"project":project,"target":target,"allowed":allowed});
                    rules(&c)?;
                } else {
                    c["enroll"] = Value::Null;
                }
            }
            "renew_guest" => {
                access::rotate(&mut c, &v)?;
            }
            "clients" => {
                let ids = v["ids"].as_array().context("缺少实例")?;
                ensure!(!ids.is_empty(), "请先选择实例");
                let allowed = v["allowed"].as_array().context("缺少授权范围")?;
                let inventory = list()?;
                for id in ids {
                    let id = id.as_str().context("身份错误")?;
                    ensure!(!c["holds"][id].is_object(), "实例网络隔离中");
                    if !old["bindings"][id].is_object() && !allowed.is_empty() {
                        let row = inventory
                            .as_array()
                            .unwrap()
                            .iter()
                            .find(|r| r["id"] == id)
                            .context("找不到实例")?;
                        ensure!(
                            guard::ready(row) && guard::risk(row, &old["roster"][id]).is_none(),
                            "实例未就绪或网络异常"
                        );
                        let mut new = row.clone();
                        new["target"] = json!("direct");
                        new["native"] = json!(true);
                        new["rules"] = json!([]);
                        c["bindings"][id] = new;
                    }
                    let b = c["bindings"][id].clone();
                    if let Some(b) = c["bindings"].get_mut(id).and_then(Value::as_object_mut) {
                        b.remove("inherit");
                        b.remove("paused");
                    }
                    c["excluded"][id] = json!(allowed.is_empty());
                    if allowed.is_empty() {
                        if let Some(clients) = c["clients"].as_object_mut() {
                            clients.remove(id);
                        }
                        continue;
                    }
                    ensure!(
                        b.is_object() && allowed.contains(&b["target"]) && b["target"] != "block",
                        "先接管实例，且授权范围必须包括当前默认出口"
                    );
                    ensure!(
                        inventory.as_array().unwrap().iter().any(|i| i["id"] == id
                            && i["status"] == "Running"
                            && guard::ready(i)
                            && guard::risk(i, &b).is_none()
                            && i["ip"] == b["ip"]
                            && i["mac"] == b["mac"]
                            && i["name"] == b["name"]),
                        "实例网络已变化，请同步"
                    );
                    guest::address(field(&b, "bridge")?)?;
                    c["clients"][id] = json!({"key":hex::encode(rand::random::<[u8;32]>()),"allowed":allowed,"explicit":allowed,"subscriptions":v["subscriptions"]});
                }
                ops::inherit(&mut c)?;
                if c["bindings"] != old["bindings"] {
                    apply(&c)?
                } else {
                    rules(&c)?;
                }
            }
            "guest" | "batch" => {
                let single = [v.clone()];
                let requests = if op == "batch" {
                    v["requests"].as_array().context("缺少请求")?.as_slice()
                } else {
                    &single
                };
                ensure!(requests.len() <= 160, "请求过多");
                let repeats=requests.iter().all(|r|r["id"].as_str().is_some_and(|id|old["bindings"][id]["target"]==r["target"]));
                let inv = if requests.iter().all(|r| r["target"] == "") {
                    json!([])
                } else if let Some((_,rows))=self.inventory.as_ref().filter(|(when,_)|repeats && when.elapsed()<Duration::from_secs(12)){
                    rows.clone()
                } else {
                    list()?
                };
                let mut tested = std::collections::BTreeMap::new();
                let mut answers = Vec::new();
                for req in requests {
                    let result =
                        self.switch_one(&old, &mut c, req, inv.as_array().unwrap(), &mut tested);
                    if op == "guest" && result.is_err() {
                        return result;
                    }
                    answers.push(result.unwrap_or_else(|e| {
                        let reason = match e.to_string().as_str() {
                            "切换频率超限" => "切换过于频繁，请等待冷却或联系管理员检查配额",
                            "出口名额已满" => "出口已满，请选择其他线路",
                            "出口实际检测未通过" => "实际出网检测失败，保留原出口",
                            "出口暂停分配" | "禁止自选" => "该线路已暂停分配",
                            "实例已变化" => "实例网络发生变化，请联系管理员",
                            "无权操作"|"未授权"|"实例已隔离"=>"当前实例没有该出口权限",
                            "出口不可用"=>"出口不可用，请刷新后选择健康线路",
                            _ => "操作未完成，请刷新列表或联系管理员",
                        };
                        json!({"ok":false,"reason":reason})
                    }));
                }
                if c != old {
                    ops::refresh(&mut c);
                    ops::validate(&old, &c)?;
                    apply(&c)?;
                    if let Err(err) = self
                        .db
                        .execute("UPDATE state SET data=? WHERE id=1", [c.to_string()])
                    {
                        apply(&old)?;
                        return Err(err.into());
                    }
                    guest::refresh_resolvers(&old, &c);
                    guest::sync(&c, false);
                }
                let mut wrote=false;
                for (req, ans) in requests.iter().zip(answers.iter_mut()) {
                    if req["target"] != "" {
                        let id = req["id"].as_str().unwrap_or("");
                        let unchanged=ans["unchanged"]==true;
                        if unchanged {
                            requests::repeat(id,req["target"].as_str().unwrap_or(""));
                        } else if op=="batch" && (ans["ok"]==true || requests::failure(id,ans["reason"].as_str().unwrap_or("请求失败"))) {
                            wrote=true;
                            let _=self.db.execute("INSERT INTO audit(at,op,subject,success) VALUES(unixepoch(),'guest',?,?)",rusqlite::params![id,ans["ok"]==true]);
                            metrics::record(
                                "guest",
                                id,
                                &json!({"ok":ans["ok"],"reason":ans["reason"],"target":if old["clients"][id]["allowed"].as_array().is_some_and(|a|a.contains(&req["target"])){req["target"].clone()}else{Value::Null}}),
                            );
                        }
                        if ans["ok"] == true {
                            *ans = guest::reply(&c, id, &self.reports);
                            if unchanged {ans["unchanged"]=json!(true);}
                        }
                    }
                }
                if wrote {
                    let _ = self.db.execute(
                        "DELETE FROM audit WHERE id <= (SELECT max(id)-1000 FROM audit)",
                        [],
                    );
                }
                return Ok(if op == "batch" {
                    json!({"answers":answers})
                } else {
                    answers.remove(0)
                });
            }
            "dns" | "default" => {
                let ids = v["ids"].as_array().context("缺少实例")?;
                ensure!(!ids.is_empty(), "请选择已接管实例");
                for id in ids {
                    let b = &mut c["bindings"][id.as_str().context("无效身份")?];
                    ensure!(b.is_object(), "请先接管实例");
                    if op == "dns" {
                        if let Some(s) = v["dns"].as_str().filter(|s| !s.is_empty()) {
                            b["dns"] = json!(s)
                        } else {
                            b.as_object_mut().unwrap().remove("dns");
                        }
                    } else {
                        if v["lock"] == true {
                            let key = id.as_str().unwrap();
                            ensure!(
                                b["held"] != true && v["target"] != "block",
                                "无法锁定隔离实例或阻断出口"
                            );
                            ensure!(
                                old["exits"][field(&v, "target")?]["dedicated"] != true,
                                "分流专用出口不可锁定"
                            );
                            b.as_object_mut().unwrap().remove("inherit");
                            b.as_object_mut().unwrap().remove("paused");
                            if let Some(clients) = c["clients"].as_object_mut() {
                                clients.remove(key);
                            }
                            c["excluded"][key] = json!(true);
                        } else if let Some(allowed) =
                            old["clients"][id.as_str().unwrap()]["allowed"].as_array()
                        {
                            ensure!(
                                allowed.contains(&v["target"]) || v["target"] == "block",
                                "请先调整或撤销 out 权限"
                            );
                        }
                        let b = &mut c["bindings"][id.as_str().unwrap()];
                        if b["target"] != v["target"] {
                            ops::admit(&old, field(&v, "target")?)?;
                        }
                        b["target"] = v["target"].clone();
                        for k in ["standby", "home", "backup", "failed_over"] {
                            b.as_object_mut().unwrap().remove(k);
                        }
                        if let Some(s) = v["backup"].as_str().filter(|s| !s.is_empty()) {
                            b["backup"] = json!(s)
                        }
                    }
                }
                ops::refresh(&mut c);
                ops::validate(&old, &c)?;
                apply(&c)?;
            }
            "policy" => {
                let ids = v["ids"].as_array().context("缺少实例")?;
                ensure!(!ids.is_empty(), "请选择实例");
                for id in ids {
                    let key = id.as_str().context("无效实例 ID")?;
                    ensure!(c["bindings"][key].is_object(), "请先接管实例");
                    c["bindings"][key]["rules"] = v["rules"].clone();
                }
                apply(&c)?
            }
            "sync" => {
                self.reconcile()?;
                guest::sync(&self.read()?, true);
                return Ok(json!({"ok":true}));
            }
            "rename" => {
                let new = field(&v, "new_name")?;
                ensure!(v["device"] == format!("sle{}", slot(&old["exits"][name])), "出口已变化，请刷新");
                rename::exit(&mut c, name, new)?;
                // Slot numbers and routes are unchanged. Keep the live DNS plan
                // and its matching slot map together until the next real apply.
                rules(&c)?;
            }
            "create" | "replace" | "trial" => {
                ensure!(
                    exit_name(name),
                    "无效的出口名称"
                );
                if op == "replace" {
                    if failover::member(&old,name){
                        ensure!(v["exit"]["dedicated"]!=true && (v["exit"]["protected"]==true)==(old["exits"][name]["protected"]==true),"请先解除出口级主备再修改线路类别");
                    }
                    ensure!(
                        ops::mode(&old, name) != "maintenance"
                            || old["limits"][name]["to"] == "block"
                            || v["exit"]["protected"].as_bool().unwrap_or(false)
                                == old["exits"][name]["protected"].as_bool().unwrap_or(false),
                        "维护期间不可改变保护类别"
                    );
                    ensure!(
                        !old["limits"]
                            .as_object()
                            .into_iter()
                            .flatten()
                            .any(|(_, l)| l["mode"] == "maintenance" && l["to"] == name),
                        "不能替换正在接替维护的出口"
                    );
                    let previous = exits.get(name).context("要替换的出口不存在")?;

                    remove = Some((slot(previous), field(previous, "kind")?));
                } else {
                    ensure!(op == "trial" || !exits.contains_key(name), "出口名称重复");
                }
                let n = (1..=512)
                    .find(|n| !exits.values().any(|e| slot(e) == *n))
                    .context("出口数量超限")?;
                let mut e = v["exit"].clone();
                ensure!(e.is_object(), "出口参数错误");
                doh::prepare(&mut e, if op == "replace" { exits.get(name) } else { None })?;
                if e["kind"] == "wg" {
                    if let Some(p) = engine::wg_port(&e)? {
                        ensure!(!exits.values().any(|x| x["kind"] == "wg" && x["listen_port"] == p as u64),
                            "WireGuard 本机监听端口已被使用。替换期间新旧出口并存，请选择另一个已获准的端口");
                    }
                }
                e["slot"] = json!(n);
                e.as_object_mut().unwrap().remove("retire_limits");
                e.as_object_mut().unwrap().remove("resolved");
                if e["ddns"] == true {
                    let host = field(&e, "server")?;
                    ensure!(host.parse::<std::net::IpAddr>().is_err(), "DDNS 需要域名");
                    e["resolved"] = match candidate {
                        Some(ip) => json!(ip),
                        None => json!(health::resolve(host, "", e["aaaa"] == true)?),
                    };
                }
                ensure!(
                    e["check6"] != true || engine::supports6(&e),
                    "已要求 IPv6 出网，但新隧道不支持 IPv6。请检查宿主机网卡默认设置或 WireGuard IPv6 地址"
                );
                if op != "trial" {
                    ensure!(!(e["dedicated"] == true && e["admin"] == true), "用途冲突");
                    ensure!(
                        e["dedicated"] != true
                            || !old["bindings"]
                                .as_object()
                                .unwrap()
                                .values()
                                .any(|b| b["target"] == name || b["backup"] == name),
                        "分流专用出口不能作为实例主备，请先迁移"
                    );
                    let mut check = c.clone();
                    check["exits"][name] = e.clone();
                    access::refresh(&mut check)?;
                    for (id, b) in check["bindings"].as_object().unwrap() {
                        ensure!(
                            b["inherit"] != true
                                || !old["clients"][id].is_object()
                                || check["clients"][id].is_object(),
                            "仍有用户选择该出口，请先迁移"
                        );
                    }
                    rules(&check)?;
                    c = check;
                }
                engine::start(n, &e)?;
                if let Some(ip)=candidate.filter(|_| e["ddns"]!=true){
                    let resolved=health::resolve(field(&e,"server")?,"",e["aaaa"]==true);
                    if resolved.as_deref().ok()!=Some(ip) {
                        engine::stop(n,field(&e,"kind")?);
                        bail!("候选域名解析已变化，保留原线路");
                    }
                }
                if op == "trial" {
                    let report = health::suite(n, &e, e["kind"] == "socks5");
                    let diagnosis=health::diagnose(n,&e,&report);
                    engine::stop(n, field(&e, "kind")?);
                    return Ok(json!({"ok":health::passes(&e,&report),"checks":report,"diagnosis":diagnosis}));
                }
                if e["monitor"] == true || e["ddns"] == true || e["check6"] == true || e["check_udp"] == true || op == "replace" {
                    if let Err(reason)=if failover::member(&old,name){failover::verify_target(&old,name,&e)}else{verify_pin(n,&e,&old["limits"][name]["pin"])}{
                        engine::stop(n,field(&e,"kind")?);
                        bail!("候选出口未应用：{reason}")
                    }
                }
                if let Some(bad) = c["bad"].as_object_mut() {
                    bad.remove(name);
                }
                c["exits"][name] = e;
                if op == "replace" {
                    if let Err(err) = apply(&c) {
                        engine::stop(n, field(&c["exits"][name], "kind")?);
                        return Err(err);
                    }
                }
            }
            "delete" => {
                ensure!(!failover::member(&old,name),"请先解除出口级故障转移");
                ensure!(
                    !old["bindings"].as_object().unwrap().values().any(|b| [
                        "target", "backup", "home", "standby"
                    ]
                    .iter()
                    .any(|k| b[*k] == name)),
                    "仍有实例引用，请先迁移默认和备用出口"
                );
                ensure!(
                    ops::mode(&old, name) == "normal"
                        && !old["limits"]
                            .as_object()
                            .into_iter()
                            .flatten()
                            .any(|(_, l)| l["to"] == name),
                    "请先结束维护"
                );
                if let Some(m) = c["limits"].as_object_mut() {
                    m.remove(name);
                }
                let e = exits.get(name).context("未知出口")?;
                c["exits"].as_object_mut().unwrap().remove(name);
                if let Some(m)=c["protection"]["exits"].as_object_mut(){m.remove(name);}
                access::refresh(&mut c)?;
                ops::inherit(&mut c)?;
                rules(&c)?;
                remove = Some((slot(e), field(e, "kind")?));
            }
            "bind" => {
                let rows = list()?;
                let ids = v["ids"].as_array().context("请选择实例")?;
                let target = field(&v, "target")?;
                for id in ids {
                    let key = id.as_str().filter(|s| !s.is_empty()).context("缺少 UUID")?;
                    ensure!(!c["holds"][key].is_object(), "实例网络隔离中");
                    if target == "direct"
                        && v["managed"] != true
                        && v["dual"] != true
                        && v["strict"] != true
                        && !c["clients"][key].is_object()
                        && v["rules"].as_array().is_none_or(Vec::is_empty)
                    {
                        c["excluded"][key] = json!(true);
                        if let Some(clients) = c["clients"].as_object_mut() {
                            clients.remove(key);
                        }
                        c["bindings"].as_object_mut().unwrap().remove(key);
                        continue;
                    }
                    let row = rows
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|r| r["id"] == *id)
                        .context("实例不存在")?;
                    ensure!(
                        guard::ready(row) && guard::risk(row, &old["bindings"][key]).is_none(),
                        "实例未就绪或网络异常"
                    );
                    ensure!(
                        c["exits"][target]["dedicated"] != true,
                        "应用专用出口不可设为默认"
                    );
                    if let Some(allowed) = c["clients"][key]["allowed"].as_array() {
                        ensure!(allowed.contains(&v["target"]), "请先调整或撤销 out 权限");
                    }
                    if old["bindings"][key]["target"] != target {
                        ops::admit(&c, target)?;
                    }
                    let mut b = row.clone();
                    if let Some(dns) = v["dns"].as_str().filter(|s| !s.is_empty()) {
                        b["dns"] = json!(dns);
                    }
                    b["dual"] = json!(v["dual"] == true);
                    b["strict"] = json!(v["strict"] == true);
                    b["native"] = json!(target == "direct" && v["native"] == true);
                    b["target"] = json!(target);
                    if let Some(backup) = v["backup"].as_str().filter(|s| !s.is_empty()) {
                        b["backup"] = json!(backup);
                    }
                    b["rules"] = v["rules"].clone();
                    c["bindings"][key] = b;
                }
                ops::refresh(&mut c);
                ops::validate(&old, &c)?;
                apply(&c)?
            }
            _ => bail!("不支持的操作"),
        }
        if let Err(e) = self
            .db
            .execute("UPDATE state SET data=? WHERE id=1", [c.to_string()])
        {
            if matches!(
                op,
                "failover" | "dns"
                    | "allocate"
                    | "limits"
                    | "default"
                    | "bind"
                    | "policy"
                    | "replace"
                    | "access"
                    | "clients"
                    | "guest"
                    | "govern"
                    | "isolation" | "release_hold"
                    | "reidentify"
            ) {
                apply(&old)?
            }
            if op == "create" || op == "replace" {
                let e = &c["exits"][name];
                engine::stop(slot(e), field(e, "kind")?)
            }
            return Err(e.into());
        }
        if op=="access" {
            self.inventory=None;
            self.display_cache=None;
            if old["holds"]!=c["holds"]{guard::emergency(&c)?;}
        }
        if matches!(op, "isolation" | "release_hold" | "reidentify") {
            guard::emergency(&c)?;
        }
        if op == "rename" {
            let new = field(&v, "new_name")?;
            if let Some(report) = self.reports.remove(name) {
                self.reports.insert(new.into(), report);
            }
            if let Some(retry) = self.retries.remove(name) {
                self.retries.insert(new.into(), retry);
            }
            if let Some(probe) = self.probes.remove(name) {
                self.probes.insert(new.into(), probe);
            }
        }
        if matches!(op, "delete" | "replace") {
            self.retries.remove(name);
            self.probes.remove(name);
            self.reports.remove(name);
        }
        if let Some((n, k)) = remove {
            engine::stop(n, k)
        }
        if matches!(
            op,
            "failover" | "limits"
                | "allocate"
                | "govern"
                | "bind"
                | "dns"
                | "default"
                | "guest"
                | "replace"
                | "isolation" | "release_hold"
                | "access"
        ) {
            guest::refresh_resolvers(&old, &c);
        }
        if matches!(
            op,
            "failover" | "limits"
                | "allocate"
                | "guest"
                | "clients"
                | "renew_guest"
                | "bind"
                | "enroll"
                | "access"
                | "create"
                | "replace"
                | "rename"
                | "delete"
                | "isolation" | "release_hold"
                | "reidentify"
                | "default"
        ) {
            guest::sync(&c, false);
        }
        Ok(json!({"ok":true}))
    }
}
fn check_interval(count: usize) -> Duration {
    Duration::from_millis((15000 / count.max(1) as u64).max(1000))
}
#[test]
fn candidate_retry_is_address_specific() {
    let r = Retry::failed("192.0.2.1".into(), 40,false);
    let fast=Retry::failed("192.0.2.1".into(),40,true);
    assert!(fast.deadline<r.deadline && fast.deadline.saturating_duration_since(std::time::Instant::now())<=Duration::from_secs(30));
    let now = std::time::Instant::now();
    assert!(r.remaining("192.0.2.1", false, now).unwrap().as_secs() <= 120);
    assert!(r.remaining("192.0.2.2", false, now).is_none());
    assert!(r.remaining("192.0.2.1", true, now).is_none());
    assert!(r.remaining("192.0.2.1", false, r.deadline).is_none());
}
#[test]
fn refresh_only_after_consecutive_failures_and_address_change(){
    let mut e=json!({"monitor":true,"slot":1,"server":"lab.invalid","kind":"ss"});
    let mut prev=json!({"slot":1,"bootstrap":"192.0.2.2","checks":{"tcp4":false}});
    let mut now=json!({"slot":1,"diagnosis":{"endpoint":"192.0.2.9"},"checks":{"tcp4":false}});
    assert_eq!(stale_domain(&e,Some(&prev),&now),Some("192.0.2.9"));
    e["ddns"]=json!(true);
    assert!(stale_domain(&e,Some(&prev),&now).is_none());
    e["ddns"]=json!(false);
    now["checks"]["tcp4"]=json!({"ms":4});
    assert!(stale_domain(&e,Some(&prev),&now).is_none());
    now["checks"]["tcp4"]=json!(false);
    prev["checks"]["tcp4"]=json!({"ms":5});
    assert!(stale_domain(&e,Some(&prev),&now).is_none());
    prev["checks"]["tcp4"]=json!(false);
    prev["bootstrap"]=json!("192.0.2.9");
    assert!(stale_domain(&e,Some(&prev),&now).is_none());
    now["diagnosis"]=json!({"stage":"dns"});
    assert!(stale_domain(&e,Some(&prev),&now).is_none());
}
#[test]
fn schedule() {
    assert_eq!(check_interval(0), Duration::from_secs(15));
    assert_eq!(check_interval(1), Duration::from_secs(15));
    assert_eq!(check_interval(5), Duration::from_secs(3));
    assert_eq!(check_interval(512), Duration::from_secs(1));
}
#[test]
fn dns_follows_standby_before_cidr() {
    let mut c = json!({"bindings":{"x":{"mac":"02:00:00:00:00:01","bridge":"br0","ip":"10.0.0.2","target":"a","backup":"b","dns":"1.1.1.1","rules":[{"cidr":"0.0.0.0/0","target":"direct"}]}},"exits":{"a":{"slot":1},"b":{"slot":2}}});
    let a = rules(&c).unwrap();
    assert!(a.contains("th dport 53 meta mark set 12001"));
    assert!(a.contains("dnat ip to 1.1.1.1"));
    assert!(a.find("th dport 53").unwrap() < a.find("ip daddr 0.0.0.0/0").unwrap());
    c["bindings"]["x"]["failed_over"] = json!(true);
    let b = rules(&c).unwrap();
    assert!(b.contains("th dport 53 meta mark set 12002"));
    assert!(b.contains("th dport 53 oifname != \"sle2\" counter drop"));
    c["bindings"]["x"].as_object_mut().unwrap().remove("backup");
    c["bindings"]["x"]["target"] = json!("direct");
    assert!(rules(&c).unwrap().contains("th dport 53 meta mark set 0"));
    for s in ["127.0.0.1", "0.0.0.0", "bad", "ff02::1", "224.0.0.1"] {
        c["bindings"]["x"]["dns"] = json!(s);
        assert!(rules(&c).is_err());
    }
}
#[test]
fn quarantine_bypasses_node_dns_and_app_plans_only_for_verified_ipv4() {
    let mut c=json!({"bindings":{"x":{"mac":"02:00:00:00:00:01","bridge":"br0","ip":"10.0.0.2","target":"test","port":"veth1","held":true,"direct_only":true,"dns":"1.1.1.1","rules":[{"cidr":"8.8.8.8/32","target":"test"}]}},"exits":{"test":{"slot":1}},"govern":{"rules":[{"name":"app","apps":["okx"],"scope":"all","target":"test"}]}});
    assert!(policy::compile(&c).unwrap().0.is_empty());
    let r=rules(&c).unwrap();
    assert!(r.contains("ip saddr 10.0.0.2 meta mark set 0 return"));
    assert!(r.contains("oifname \"sle*\" counter drop"));
    assert!(!r.contains("12001") && !r.contains("8.8.8.8") && !r.contains("1.1.1.1"));
    c["bindings"]["x"]["direct_only"]=json!(false);
    assert!(!rules(&c).unwrap().contains("meta mark set 0"));
}

#[test]
fn test_policy() {
    let mut c = json!({"bindings":{"x":{"mac":"02:00:00:00:00:01","bridge":"br0","ip":"10.0.0.2","target":"test"}},"exits":{}});
    assert!(rules(&c).is_err());
    c["exits"]["test"] = json!({"slot":1});
    let r = rules(&c).unwrap();
    assert!(r.contains("oifname != \"sle1\""));
    assert!(r.contains("ct direction reply return"));
    assert!(!r.contains("flush ruleset"));
    assert!(!r.contains("maxseg"));
    c["exits"]["test"]["kind"] = json!("wg");
    assert!(rules(&c)
        .unwrap()
        .contains("tcp option maxseg size > 1340 counter tcp option maxseg size set 1340"));
    c["bindings"]["x"]["bridge"] = json!("x;drop");
    assert!(rules(&c).is_err())
}

#[test]
fn native_direct_only_until_policy_applies() {
    let mut c = json!({"bindings":{"id":{"mac":"02:00:00:00:00:01","bridge":"br0","ip":"10.0.0.2","target":"direct","native":true}},"exits":{}});
    assert!(!rules(&c).unwrap().contains("ipv6 counter drop"));
    c["govern"] = json!({"rules":[{"name":"ban","apps":["okx"],"scope":"all","target":"block"}]});
    assert!(rules(&c).unwrap().contains("ipv6 counter drop"));
}

// Keep the first running entry, matching the previous linear lookup even
// when Incus reports a transient duplicate during a move.
fn inventory_index(rows:&[Value])->std::collections::HashMap<&str,&Value>{
    let mut index=std::collections::HashMap::with_capacity(rows.len());
    for row in rows {
        if let Some(id)=row["id"].as_str().filter(|s|!s.is_empty()){
            let current=index.entry(id).or_insert(row);
            if current["status"]!="Running" && row["status"]=="Running"{*current=row;}
        }
    }
    index
}
#[test]
fn index_preserves_live_identity(){
    let rows=[json!({"id":"a","status":"Stopped"}),json!({"id":"b","status":"Stopped"}),json!({"id":"a","status":"Running","name":"live"}),json!({"pending":true})];
    let index=inventory_index(&rows);
    assert_eq!(index.len(),2);
    assert_eq!(index["a"]["name"],"live");
    assert_eq!(index["b"]["status"],"Stopped");
}
