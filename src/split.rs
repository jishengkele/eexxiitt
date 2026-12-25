//! Per-instance DNS identity lives independently of CDN IP addresses.
use super::*;
use crate::policy::Plan;
use rusqlite::{params, Connection};
use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, LazyLock, Mutex},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
};
const POOL: &str = "198.18.0.0/16";
const POOL6: &str = "fd72:736c:65ff::/112";
fn alias_ip(a: Ipv4Addr, real: IpAddr) -> IpAddr {
    match real {
        IpAddr::V4(_) => a.into(),
        IpAddr::V6(_) => {
            Ipv6Addr::new(0xfd72, 0x736c, 0x65ff, 0, 0, 0, 0, u32::from(a) as u16).into()
        }
    }
}
const PORT: u16 = 19553;
const MAX: usize = 16384;
#[derive(Clone)]
struct Guest {
    id: String,
    idx: usize,
    dual: bool,
    strict: bool,
    plan: Arc<Plan>,
    default: String,
    dns: Option<Ipv4Addr>,
}
#[derive(Default)]
struct State {
    generation: u64,
    clients: HashMap<(String, IpAddr), Guest>,
    slots: HashMap<String, u64>,
    connect: BTreeSet<u64>,
    plain: BTreeSet<u64>,
    retry_scoped: bool,
    handles: HashMap<String, JoinHandle<()>>,
    db: Option<Connection>,
    hits: HashMap<(String, String), u64>,
    cache: HashMap<(String, String), (std::time::Instant, Vec<u8>)>,
}
static STATE: LazyLock<Mutex<State>> = LazyLock::new(Default::default);
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn slot(map: &HashMap<String, u64>, target: &str) -> Result<u64> {
    if target == "direct" {
        return Ok(0);
    }
    let n=*map.get(target).context("应用出口不存在")?;
    ensure!((1..=512).contains(&n), "落地槽位无效");
    Ok(n)
}
fn verdict(map: &HashMap<String, u64>, target: &str) -> Result<String> {
    if target == "block" {
        return Ok("drop".into());
    }
    Ok(format!("goto app_{}", slot(map, target)?))
}
fn check_pool() -> Result<()> {
    let v6: ipnet::Ipv6Net = POOL6.parse()?;
    let routes: Value = if engine::ipv6_stack() { serde_json::from_str(&run(
        "ip",
        &["-j", "-6", "route", "show", "table", "all"],
        "",
    )?)? } else { json!([]) };
    for row in routes.as_array().unwrap() {
        if let Some(n) = row["dst"].as_str().and_then(|s| {
            s.parse::<ipnet::Ipv6Net>()
                .ok()
                .or_else(|| s.parse::<Ipv6Addr>().ok().map(ipnet::Ipv6Net::from))
        }) {
            ensure!(
                n.prefix_len() == 0 || !(v6.contains(&n.network()) || n.contains(&v6.network())),
                "IPv6 虚拟地址段冲突"
            );
        }
    }
    let raw = run("ip", &["-j", "-4", "route", "show", "table", "all"], "")?;
    let pool: ipnet::Ipv4Net = POOL.parse()?;
    for r in serde_json::from_str::<Vec<Value>>(&raw)? {
        if let Some(d) = r["dst"].as_str().filter(|s| *s != "default") {
            if let Ok(net) = d
                .parse::<ipnet::Ipv4Net>()
                .or_else(|_| d.parse::<Ipv4Addr>().map(ipnet::Ipv4Net::from))
            {
                ensure!(
                    net.prefix_len() == 0
                        || !(pool.contains(&net.network()) || net.contains(&pool.network())),
                    "应用虚拟地址池与 {d} 冲突"
                );
            }
        }
    }
    Ok(())
}
pub fn expired() -> bool {
    let st=STATE.lock().unwrap();
    st.retry_scoped || st.db.as_ref().is_some_and(|db| {
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM leases WHERE expires < ?)",
            [now()],
            |r| r.get::<_, bool>(0),
        )
        .unwrap_or(false)
    })
}
pub fn dns_status() -> Value {
    let st = STATE.lock().unwrap();
    let mut out=json!({});
    for ((_,ip),g) in &st.clients {
        out[&g.id]["target"]=json!(g.default);
        out[&g.id][if ip.is_ipv4() {"v4"}else{"v6"}]=json!(true);
    }
    out
}
pub fn stats() -> Value {
    let st = STATE.lock().unwrap();
    json!(st
        .hits
        .iter()
        .map(|((id, app), n)| json!({"id":id,"app":app,"queries":n}))
        .collect::<Vec<_>>())
}
pub fn apply(c: &Value, mut text: String) -> Result<()> {
    let (plans, _) = policy::compile(c)?;
    let mut layer2 = String::new();
    let mut peers = String::new();
    let mut deny = String::new();
    let mut routed=String::new();
    for (id, b) in c["bindings"].as_object().into_iter().flatten() {
        if b["routed6"].is_object(){
            let r=&b["routed6"];
            let dev=crate::routed::port(r)?;
            let mac=engine::field(r,"mac")?;
            let ip:Ipv6Addr=engine::field(r,"address")?.parse()?;
            let src=format!("iifname \"{dev}\"");
            routed+=&format!("{src} ether saddr != {mac} counter drop\n{src} meta nfproto ipv4 counter drop\n{src} meta l4proto ipv6-icmp icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} return\n{src} ip6 saddr != {ip} counter drop\n");
            if b["held"]==true{
                routed+=&format!("{src} counter drop\n");
            }else if b["target"]!="direct" || b["redirect"].is_string() || plans.contains_key(id) || b["rules"].as_array().is_some_and(|a|!a.is_empty()){
                routed+=&format!("{src} ct direction reply return\n");
                if plans.contains_key(id){
                    routed+=&format!("{src} meta l4proto {{ tcp, udp }} th dport 53 return\n");
                }
                routed+=&format!("{src} counter drop\n");
            }
        }
        if let Some(port) = b["port"].as_str().filter(|p| !p.is_empty()) {
            ensure!(
                port.len() <= 15
                    && port
                        .bytes()
                        .all(|v| v.is_ascii_alphanumeric() || b"_.-".contains(&v)),
                "端口名无效"
            );
            let ip: Ipv4Addr = engine::field(b, "ip")?.parse()?;
            let mac = engine::field(b, "mac")?;
            if b["held"] == true
                || b["native"] != true
                || b["target"] != "direct"
                || plans.contains_key(id)
                || b["dns"].is_string()
                || b["rules"].as_array().is_some_and(|a| !a.is_empty())
            {
                layer2+=&format!("iifname \"{port}\" ether saddr != {mac} counter drop\niifname \"{port}\" ip saddr != {{ 0.0.0.0, {ip} }} counter drop\niifname \"{port}\" arp saddr ip != {{ 0.0.0.0, {ip} }} counter drop\n");
            }
            if b["held"] == true && b["direct_only"] != true {
                let bridge = engine::field(b, "bridge")?;
                deny += &format!("iifname \"{bridge}\" ether saddr {mac} counter drop\n");
            }
        }
    }
    if !routed.is_empty(){
        text+=&format!("table inet shlii_exit {{ chain routed6 {{ type filter hook prerouting priority -148; policy accept;\n{routed} }}\n}}\n");
    }
    if !deny.is_empty() {
        text+=&format!("table inet shlii_exit {{ chain quarantine {{ type filter hook prerouting priority -145; policy accept;\nct direction reply return\nudp sport 68 udp dport 67 return\nudp sport 546 udp dport 547 return\nmeta l4proto ipv6-icmp icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} return\n{deny} }}\n}}\n");
    }
    text = format!("add table bridge shlii_source\ndelete table bridge shlii_source\n{text}");
    let mut st = STATE.lock().unwrap();
    if plans.is_empty() {
        if !layer2.is_empty() {
            text+=&format!("table bridge shlii_source {{ chain ingress {{ type filter hook prerouting priority -301; policy accept;\n{layer2} }}\n}}\n");
        }
        run("nft", &["-f", "-"], &text)?;
    crate::recovery::applied(!layer2.is_empty(),&text);
        for (_, h) in st.handles.drain() {
            h.abort()
        }
        st.generation += 1;
        st.cache.clear();
        st.clients.clear();
        st.db = None;
        return Ok(());
    }
    check_pool()?;
    let mut clients = HashMap::new();
    let mut bridges = HashMap::new();
    let mut bridges6 = HashMap::new();
    let mut slots = HashMap::new();
    let mut decl = String::from(
        "map app_real6 { type ipv6_addr : ipv6_addr; }\nmap app_real { type ipv4_addr : ipv4_addr; }\nchain app_0 { meta mark set 0 accept; }\n",
    );
    let mut classify = String::new();
    let mut protect = String::new();
    let mut alias_nat = String::new();
    let mut dns = String::new();
    let mut input = String::new();
    let mut snat = String::new();
    let mut guards = String::new();
    for (name, e) in c["exits"].as_object().unwrap() {
        let n = e["slot"].as_u64().context("出口槽位")?;
        slots.insert(name.clone(), n);
        let m = engine::mark(n);
        decl += &format!("chain app_{n} {{ meta mark set {m} counter accept; }}\n");
        guards += &format!("meta mark {m} oifname != \"sle{n}\" counter drop\n");
        if e["kind"] == "wg" {
            guards+=&format!("meta mark {m} tcp flags & (syn | rst) == syn tcp option maxseg size > 1340 tcp option maxseg size set 1340\n")
        }
        snat += &format!("oifname \"sle{n}\" meta mark {m} masquerade\n");
    }
    decl += &format!("chain app_guard {{\n{guards}return\n}}\n");
    let mut ordered: Vec<_> = plans.into_iter().collect();
    ordered.sort_by(|a, b| a.0.cmp(&b.0));
    for (idx, (id, plan)) in ordered.into_iter().enumerate() {
        let b = &c["bindings"][&id];
        let bridge = engine::field(b, "bridge")?;
        let ip: Ipv4Addr = engine::field(b, "ip")?.parse()?;
        let src = format!(
            "iifname \"{bridge}\" ether saddr {}",
            engine::field(b, "mac")?
        );
        let base = format!("{src} ip saddr {ip}");
        let dual = b["dual"] == true;
        let strict = b["strict"] == true;
        let mac = engine::field(b, "mac")?;
        if strict || dual {
            let port = engine::field(b, "port")?;
            ensure!(
                port.len() <= 15
                    && port
                        .bytes()
                        .all(|x| x.is_ascii_alphanumeric() || b"_.-".contains(&x)),
                "网卡端口无效"
            );
            layer2+=&format!("iifname \"{port}\" ether saddr != {mac} counter drop\niifname \"{port}\" ip saddr != {{ 0.0.0.0, {ip} }} counter drop\n");
            if strict {
                peers += &format!("iifname \"{port}\" ether type {{ ip, ip6 }} counter drop\n");
                input+=&format!("{src} meta l4proto {{ tcp, udp }} th dport {PORT} ct status dnat return\n{src} ip saddr {ip} tcp dport 18989 return\n{src} udp sport 68 udp dport 67 return\n{src} udp sport 546 udp dport 547 return\n{src} meta l4proto ipv6-icmp icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} return\n{src} counter drop\n");
                layer2 += &format!(
                    "iifname \"{port}\" arp saddr ip != {{ 0.0.0.0, {ip} }} counter drop\n"
                );
            }
        }
        let default = policy::actual(b).to_owned();
        let guest = Guest {
            id: id.clone(),
            idx,
            plan: Arc::new(plan),
            default: default.clone(),
            dual,
            strict,
            dns: b["dns"].as_str().map(str::parse).transpose()?,
        };
        if b["routed6"].is_object(){
            let r=&b["routed6"];
            let dev=crate::routed::port(r)?;
            let ip:Ipv6Addr=engine::field(r,"address")?.parse()?;
            if std::path::Path::new(&format!("/sys/class/net/{dev}")).exists(){
                bridges6.insert(dev.to_owned(),IpAddr::V6("fe80::1".parse()?));
                clients.insert((dev.to_owned(),IpAddr::V6(ip)),guest.clone());
                let ask=format!("iifname \"{dev}\" ip6 saddr {ip} meta l4proto {{ tcp, udp }} th dport 53");
                dns+=&format!("{ask} counter dnat ip6 to [fe80::1]:{PORT}\n");
                protect+=&format!("{ask} counter drop\n");
                input+=&format!("{ask} counter drop\n");
            }
        }
        if !bridges.contains_key(bridge) {
            bridges.insert(bridge.to_owned(), IpAddr::V4(guest::address(bridge)?));
        }
        if strict {
            // Only the local, challenge-authenticated endpoint can be reached without a lease.
            let gateway = bridges[bridge];
            classify += &format!(
                "{base} ip daddr {gateway} tcp dport {} return\n",
                guest::PORT
            );
        }
        decl+=&format!("map apps_{idx} {{ type ipv4_addr : verdict; }}\nmap apps6_{idx} {{ type ipv6_addr : verdict; }}\n");
        // Incus can advertise a local IPv6 resolver even to IPv4-only customers.
        // Proxy DNS on that address without enabling general IPv6 forwarding.
        // A stale conntrack entry or an unregistered source must never reach
        // local dnsmasq. Accepted REDIRECTs have already changed port to PORT.
        input += &format!("{src} meta l4proto {{ tcp, udp }} th dport 53 counter reject with icmpx type port-unreachable\n");
        for v6 in [false, true] {
            let (key, fam, pool, suffix) = if v6 {
                if !dual && !b["ip6"].is_string() {
                    continue;
                }
                let v: Ipv6Addr = engine::field(b, "ip6")?.parse()?;
                if dual {
                    let port = engine::field(b, "port")?;
                    layer2 += &format!(
                        "iifname \"{port}\" ip6 saddr != {{ ::, fe80::/10, {v} }} counter drop\n"
                    );
                }
                if !bridges6.contains_key(bridge) {
                    let data: Value = serde_json::from_str(&run(
                        "ip",
                        &["-j", "-6", "addr", "show", "dev", bridge, "scope", "global"],
                        "",
                    )?)?;
                    if !dual && !data[0]["addr_info"][0]["local"].is_string() {
                        continue;
                    }
                    let a: Ipv6Addr = engine::field(&data[0]["addr_info"][0], "local")?.parse()?;
                    bridges6.insert(bridge.to_owned(), IpAddr::V6(a));
                }
                ensure!(
                    clients
                        .insert((bridge.to_owned(), IpAddr::V6(v)), guest.clone())
                        .is_none(),
                    "IPv6 地址冲突"
                );
                (format!("{src} ip6 saddr {v}"), "ip6", POOL6, "6")
            } else {
                clients.insert((bridge.to_owned(), IpAddr::V4(ip)), guest.clone());
                (base.clone(), "ip", POOL, "")
            };
            let ask = format!("{key} meta l4proto {{ tcp, udp }} th dport 53");
            classify += &format!("{ask} return\n");
            if v6 && !dual {
                dns += &format!("{ask} counter redirect to :{PORT}\n");
                protect += &format!("{ask} counter drop\n");
                if strict {
                    classify+=&format!("{key} udp sport 546 udp dport 547 return\n{key} meta l4proto ipv6-icmp icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} return\n{key} counter drop\n");
                }
                continue;
            }
            if strict {
                classify+=&format!("{key} meta l4proto {{ tcp, udp }} th dport 853 counter drop\n{key} udp dport 443 counter drop\n");
            }
            classify+=&format!("{key} {fam} daddr vmap @apps{suffix}_{idx}\n{key} {fam} daddr {pool} counter drop\n");
            alias_nat += &format!(
                "{key} {fam} daddr {pool} dnat {fam} to {fam} daddr map @app_real{suffix}\n"
            );
            dns += &format!("{ask} counter redirect to :{PORT}\n");
            input+=&format!("{key} meta l4proto {{ tcp, udp }} th dport 53 counter reject with icmpx type port-unreachable\n");
            protect += &format!(
                "{ask} counter drop\n{key} ct original {fam} daddr {pool} goto app_guard\n"
            );
            for (net, target) in &guest.plan.nets {
                if net.contains(':') != v6 || (strict && target != "block") {
                    continue;
                }
                let rule = format!("{key} {fam} daddr {net}");
                classify += &format!("{rule} {}\n", verdict(&slots, target)?);
                protect += &format!("{rule} goto app_guard\n");
            }
            if strict {
                if v6 {
                    classify += &format!("{key} udp sport 546 udp dport 547 return\n");
                } else {
                    classify += &format!("{key} udp sport 68 udp dport 67 return\n");
                }
                if v6 {
                    classify+=&format!("{key} meta l4proto ipv6-icmp icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} return\n");
                }
                classify += &format!("{key} counter drop\n");
                protect += &format!("{key} counter drop\n");
            } else if v6 {
                classify += &format!("{key} {}\n", verdict(&slots, &default)?);
                protect += &format!("{key} goto app_guard\n");
            }
        }
    }
    if !layer2.is_empty() {
        text+=&format!("table bridge shlii_source {{ chain ingress {{ type filter hook prerouting priority -301; policy accept;\n{layer2} }}\nchain peers {{ type filter hook forward priority -301; policy accept;\n{peers} }}\n}}\n");
    }

    let db = Connection::open(format!("{DATA}/leases.db"))?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS leases(alias INTEGER PRIMARY KEY, guest TEXT, domain TEXT, real TEXT, expires INTEGER, UNIQUE(guest,domain,real));")?;
    db.execute("DELETE FROM leases WHERE expires<?", [now()])?;
    let mut elements = String::new();
    let mut accounting = meter::setup();
    let by_id: HashMap<_, _> = clients.values().map(|g| (g.id.as_str(), g)).collect();
    {
        let mut q = db.prepare("SELECT alias,guest,domain,real FROM leases")?;
        let mut rows = q.query([])?;
        while let Some(row) = rows.next()? {
            let alias = Ipv4Addr::from(row.get::<_, u32>(0)?);
            let id: String = row.get(1)?;
            let domain: String = row.get(2)?;
            let real: IpAddr = row.get::<_, String>(3)?.parse()?;
            if let Some(g) = by_id.get(id.as_str()) {
                if let Some((_, app)) = g.plan.lookup(&domain) {
                    accounting += &meter::entry(alias_ip(alias, real), app);
                }
                let action = g.plan.lookup(&domain).map(|v| v.0).unwrap_or("block");
                elements += &element(g.idx, alias, real, &verdict(&slots, action)?);
            }
        }
    }
    text=text.replace("chain classify {",&format!("{decl}chain classify {{"))
 .replacen("ct direction reply return\n",&format!("ct direction reply return\n{classify}"),1)
 .replace("hook forward priority -140; policy accept;\nct direction reply return\n",&format!("hook forward priority -140; policy accept;\nct direction reply return\n{protect}"))
 .replace("hook prerouting priority -101; policy accept;\nct direction reply return\n",&format!("hook prerouting priority -101; policy accept;\nct direction reply return\n{dns}{alias_nat}"))
 .replace("hook input priority -140; policy accept;\nct direction reply return\n",&format!("hook input priority -140; policy accept;\nct direction reply return\n{input}"))
 .replace("hook postrouting priority 98; policy accept;\n",&format!("hook postrouting priority 98; policy accept;\n{snat}"));
    text += &elements;
    let mut retry_scoped=false;
    let mut added = vec![];
    for (br, addr) in bridges.iter().chain(&bridges6) {
        let label = format!("{br}/{addr}");
        if !st.handles.contains_key(&label) {
            match listen(br,*addr){
                Ok(sockets)=>added.push((label,br.clone(),sockets)),
                // A routed veth can exist before its link-local gateway is
                // ready. Keep DNS interception and drops in place, but don't
                // let one restarting guest block unrelated route updates.
                Err(e) if matches!(addr,IpAddr::V6(ip) if ip.is_unicast_link_local())
                    && e.downcast_ref::<std::io::Error>().is_some_and(|io|
                        matches!(io.raw_os_error(),Some(libc::EADDRNOTAVAIL|libc::ENODEV|libc::ENXIO)))=>{
                    clients.retain(|(dev,_),_|dev!=br);
                    retry_scoped=true;
                }
                Err(e)=>return Err(e),
            }
        }
    }
    run("nft", &["-f", "-"], &text)?;
    crate::recovery::applied(!layer2.is_empty(),&text);
    meter::update(&accounting);
    st.handles.retain(|k, h| {
        if bridges
            .iter()
            .chain(&bridges6)
            .any(|(b, a)| format!("{b}/{a}") == *k)
        {
            true
        } else {
            h.abort();
            false
        }
    });
    for (label, br, (tcp, udp)) in added {
        st.handles.insert(label, tokio::spawn(serve(br, tcp, udp)));
    }
    st.retry_scoped=retry_scoped;
    st.clients = clients;
    st.connect = c["exits"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, e)| doh::needed(e))
        .map(|(name, _)| slots[name])
        .collect();
    st.plain = c["exits"].as_object().unwrap().iter()
        .filter(|(_, e)| e["kind"] == "socks5" && !doh::needed(e))
        .map(|(name, _)| slots[name]).collect();
    st.slots = slots;
    st.db = Some(db);
    st.cache.clear();
    st.generation += 1;
    Ok(())
}
fn element(idx: usize, a: Ipv4Addr, real: IpAddr, action: &str) -> String {
    if real.is_ipv6() {
        let v = alias_ip(a, real);
        return format!("add element inet shlii_exit apps6_{idx} {{ {v} : {action} }}\nadd element inet shlii_exit app_real6 {{ {v} : {real} }}\n");
    }
    format!("add element inet shlii_exit apps_{idx} {{ {a} : {action} }}\nadd element inet shlii_exit app_real {{ {a} : {real} }}\n")
}
fn allocate(
    st: &mut State,
    g: &Guest,
    domain: &str,
    target: &str,
    ips: &BTreeSet<IpAddr>,
) -> Result<Vec<IpAddr>> {
    let action = verdict(&st.slots, target)?;
    let db = st.db.as_mut().context("DNS disabled")?;
    let tx = db.transaction()?;
    let mut changes = String::new();
    let mut accounting = String::new();
    let mut out = Vec::new();
    let until = now() + 3720;
    for ip in ips {
        let real = ip.to_string();
        if let Some(a) = tx
            .query_row(
                "SELECT alias FROM leases WHERE guest=? AND domain=? AND real=?",
                params![g.id, domain, real],
                |r| r.get::<_, u32>(0),
            )
            .optional()?
        {
            tx.execute(
                "UPDATE leases SET expires=? WHERE alias=?",
                params![until, a],
            )?;
            out.push(alias_ip(Ipv4Addr::from(a), *ip));
            continue;
        }
        let count = tx.query_row("SELECT count(*) FROM leases", [], |r| r.get::<_, usize>(0))?;
        ensure!(count < MAX, "地址池已满");
        let mut a = 0;
        for _ in 0..64 {
            a = u32::from(Ipv4Addr::new(198, 18, 0, 0)) + 1 + rand::random::<u32>() % 65534;
            if tx.execute(
                "INSERT OR IGNORE INTO leases VALUES (?,?,?,?,?)",
                params![a, g.id, domain, real, until],
            )? == 1
            {
                break;
            }
            a = 0;
        }
        ensure!(a != 0, "地址分配失败");
        let alias = Ipv4Addr::from(a);
        changes += &element(g.idx, alias, *ip, &action);
        if let Some((_, app)) = g.plan.lookup(domain) {
            accounting += &meter::entry(alias_ip(alias, *ip), app);
        }
        out.push(alias_ip(alias, *ip))
    }
    if !changes.is_empty() {
        run("nft", &["-f", "-"], &changes)?;
    }
    tx.commit()?;
    meter::update(&accounting);
    Ok(out)
}
use rusqlite::OptionalExtension;
fn listen(br: &str, addr: IpAddr) -> Result<(TcpListener, Arc<UdpSocket>)> {
    let mut socket=std::net::SocketAddr::new(addr,PORT);
    if let std::net::SocketAddr::V6(v)=&mut socket{
        if v.ip().is_unicast_link_local(){
            let name=std::ffi::CString::new(br)?;
            // SAFETY: name is a live NUL-terminated interface name.
            let idx=unsafe{libc::if_nametoindex(name.as_ptr())};
            if idx==0{return Err(std::io::Error::last_os_error().into());}
            v.set_scope_id(idx);
        }
    }
    let tcp = std::net::TcpListener::bind(socket)?;
    guest::device(&tcp, br)?;
    tcp.set_nonblocking(true)?;
    let udp = std::net::UdpSocket::bind(socket)?;
    guest::device(&udp, br)?;
    udp.set_nonblocking(true)?;
    Ok((
        TcpListener::from_std(tcp)?,
        Arc::new(UdpSocket::from_std(udp)?),
    ))
}
async fn serve(br: String, tcp: TcpListener, udp: Arc<UdpSocket>) {
    let mut buf = [0; 4096];
    let cap = Arc::new(tokio::sync::Semaphore::new(256));
    loop {
        tokio::select! {
        Ok((n,peer))=udp.recv_from(&mut buf)=>{
        let Ok(permit)=cap.clone().try_acquire_owned() else{continue};
        let request=buf[..n].to_vec();let sock=udp.clone();let br=br.clone();
        tokio::spawn(async move{let _p=permit;if let Some(resp)=answer(br,peer,request,false).await{let _=sock.send_to(&resp,peer).await;}});
        }
        Ok((mut s,peer))=tcp.accept()=>{
        let Ok(permit)=cap.clone().try_acquire_owned() else{continue};let br=br.clone();
        tokio::spawn(async move{let _p=permit;let _=tokio::time::timeout(Duration::from_secs(12),async{
        let len=s.read_u16().await? as usize;ensure!(len<=4096,"DNS length");
        let mut request=vec![0;len];s.read_exact(&mut request).await?;
        if let Some(resp)=answer(br,peer,request,true).await{s.write_u16(resp.len() as u16).await?;s.write_all(&resp).await?;}
        Ok::<_,anyhow::Error>(())
        }).await;});
        }
        }
    }
}

fn u16at(buf: &[u8], p: usize) -> Result<u16> {
    Ok(u16::from_be_bytes(
        buf.get(p..p + 2).context("short")?.try_into()?,
    ))
}
fn question(b: &[u8]) -> Result<(String, u16, usize)> {
    ensure!(b.len() >= 17 && u16at(b, 4)? == 1, "question");
    let mut p = 12;
    let mut labels = vec![];
    loop {
        let n = *b.get(p).context("label")? as usize;
        p += 1;
        if n == 0 {
            break;
        }
        ensure!(n <= 63 && p + n <= b.len() && p + n <= 266, "label length");
        let label = std::str::from_utf8(&b[p..p + n])?;
        ensure!(
            label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c)),
            "invalid label"
        );
        labels.push(label.to_ascii_lowercase());
        p += n;
    }
    ensure!(b.len() >= p + 4, "missing type");
    Ok((labels.join("."), u16at(b, p)?, p + 4))
}
fn response(q: &[u8], end: usize, code: u8, ips: &[IpAddr]) -> Vec<u8> {
    let mut b = q[..end].to_vec();
    b[2] = 0x80 | (q[2] & 1);
    b[3] = 0x80 | code;
    b[6..12].fill(0);
    b[7] = ips.len() as u8;
    for ip in ips {
        let (kind, len) = if ip.is_ipv4() { (1, 4) } else { (28, 16) };
        b.extend_from_slice(&[192, 12, 0, kind, 0, 1, 0, 0, 0, 30, 0, len]);
        match ip {
            IpAddr::V4(a) => b.extend(a.octets()),
            IpAddr::V6(a) => b.extend(a.octets()),
        }
    }
    b
}
fn addresses(b: &[u8], mut p: usize) -> Result<BTreeSet<IpAddr>> {
    let mut ips = BTreeSet::new();
    for _ in 0..u16at(b, 6)? {
        loop {
            let len = *b.get(p).context("name")?;
            p += 1;
            if len == 0 {
                break;
            }
            if len & 0xc0 == 0xc0 {
                p += 1;
                break;
            }
            ensure!(len < 64, "bad label");
            p += len as usize;
        }
        let t = u16at(b, p)?;
        let class = u16at(b, p + 2)?;
        let len = u16at(b, p + 8)? as usize;
        p += 10;
        ensure!(p + len <= b.len(), "short RR");
        if t == 1 && class == 1 && len == 4 {
            let ip = Ipv4Addr::new(b[p], b[p + 1], b[p + 2], b[p + 3]);
            ensure!(
                !ip.is_private()
                    && !ip.is_loopback()
                    && !ip.is_multicast()
                    && !ip.is_link_local()
                    && !ip.is_unspecified()
                    && !ip.is_broadcast()
                    && !ip.octets().starts_with(&[198, 18])
                    && !ip.octets().starts_with(&[198, 19]),
                "reserved"
            );
            ips.insert(ip.into());
        } else if t == 28 && class == 1 && len == 16 {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&b[p..p + 16])?);
            ensure!(ip.segments()[0] & 0xe000 == 0x2000, "reserved IPv6");
            ips.insert(ip.into());
        }
        p += len;
    }
    ensure!(ips.len() <= 24, "too many addresses");
    Ok(ips)
}
fn exchange(req: &[u8], ip: Ipv4Addr, n: u64, tcp: bool) -> Result<Vec<u8>> {
    let addr = (ip, 53);
    let t = Some(Duration::from_secs(3));
    if !tcp {
        let s = std::net::UdpSocket::bind("0.0.0.0:0")?;
        if n != 0 {
            guest::device(&s, &format!("sle{n}"))?;
        }
        s.set_read_timeout(t)?;
        s.connect(addr)?;
        s.send(req)?;
        let mut resp = vec![0; 4096];
        let len = s.recv(&mut resp)?;
        resp.truncate(len);
        if len >= 12 && resp[2] & 2 == 0 {
            return Ok(resp);
        }
    }
    let rt = tokio::runtime::Handle::current();
    rt.block_on(async {
        let s = tokio::net::TcpSocket::new_v4()?;
        if n != 0 {
            guest::device(&s, &format!("sle{n}"))?;
        }
        tokio::time::timeout(Duration::from_secs(4), async {
            let mut s = s.connect(addr.into()).await?;
            s.write_u16(req.len() as u16).await?;
            s.write_all(req).await?;
            let mut buf = vec![0; s.read_u16().await? as usize];
            s.read_exact(&mut buf).await?;
            Ok::<_, anyhow::Error>(buf)
        })
        .await?
    })
}
// Slot zero is reserved for explicit direct routing. Never retry on the host.
fn resolve_via(n:u64, encrypted:bool, plain:bool, custom:Option<Ipv4Addr>, q:&[u8], tcp:bool)->Result<Vec<u8>> {
    let ip=custom.unwrap_or(Ipv4Addr::new(1,1,1,1));
    if n==0 { return exchange(q,ip,0,tcp); }
    if encrypted && matches!(ip.octets(),[1,1,1,1]|[8,8,8,8]) {
        return doh::exchange(n,q,custom);
    }
    // A configured resolver is authoritative. Preserve UDP-only private DNS.
    if custom.is_some() && !encrypted && !tcp {
        return exchange(q,ip,n,false).or_else(|_|exchange(q,ip,n,true));
    }
    // TCP works on proxies without UDP. Automatic fallback stays on this slot.
    exchange(q,ip,n,true).or_else(|err|{
        if custom.is_some() {Err(err)}
        else if plain {exchange(q,ip,n,false)}
        else {doh::exchange(n,q,None)}
    })
}

// The resolver's observed address is independent of the HTTPS probe.
// A failed or unsupported CHAOS TXT lookup is never proof of a leak.
fn observed_ip(q:&[u8],b:&[u8])->Result<Ipv4Addr>{
    ensure!(b.len()>q.len() && b[..2]==q[..2] && b[2]&128!=0 && b[3]&15==0 &&
        u16at(b,6)?==1 && question(q)?==question(b)?, "DNS probe");
    let mut pos=q.len();
    if u16at(b,pos)?==0xc00c {pos+=2;} else {
        ensure!(b.get(pos..pos+q.len()-16)==Some(&q[12..q.len()-4]),"DNS owner");
        pos+=q.len()-16;
    }
    ensure!(u16at(b,pos)?==16 && u16at(b,pos+2)?==3,"TXT CH");
    let len=u16at(b,pos+8)? as usize;
    let txt=b.get(pos+10..pos+10+len).context("DNS TXT")?;
    ensure!(len>1 && txt[0] as usize==len-1,"DNS IP");
    Ok(std::str::from_utf8(&txt[1..])?.parse()?)
}
pub fn source_check(n:u64,e:&Value)->Option<Ipv4Addr>{
    if n==0{return None}
    let encrypted=doh::needed(e);
    let plain=e["kind"]=="socks5" && !encrypted;
    let rt=tokio::runtime::Builder::new_current_thread().enable_all().build().ok()?;
        // Drive the I/O reactor while the blocking resolver waits on its handle.
        rt.block_on(async move { tokio::task::spawn_blocking(move || {
        let mut q=b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x06whoami\x0acloudflare\0\0\x10\0\x03".to_vec();
        q[..2].copy_from_slice(&rand::random::<[u8;2]>());
        let b=resolve_via(n,encrypted,plain,None,&q,true).ok()?;
        observed_ip(&q,&b).ok()
    }).await.ok().flatten() })
}
async fn answer(br: String, peer: std::net::SocketAddr, q: Vec<u8>, tcp: bool) -> Option<Vec<u8>> {
    let ip = peer.ip();
    let g = {
        let st = STATE.lock().ok()?;
        let g = st.clients.get(&(br, ip))?.clone();
        (g, st.generation)
    };
    // Bound DNS fan-out across all bridges, not per listener. Keep spare RPC workers.
    static DNS_WORKERS:tokio::sync::Semaphore=tokio::sync::Semaphore::const_new(96);
    let (_, _, end) = question(&q).ok()?;
    let fail = response(&q, end, 2, &[]);
    let Ok(Ok(permit))=tokio::time::timeout(Duration::from_secs(2),DNS_WORKERS.acquire()).await else{return Some(fail)};
    Some(
        tokio::task::spawn_blocking(move || {let _permit=permit;process(g.0, g.1, q, tcp)})
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(fail),
    )
}
fn process(g: Guest, gen: u64, q: Vec<u8>, tcp: bool) -> Result<Vec<u8>> {
    let (domain, t, end) = question(&q)?;
    ensure!(q[2] & 0xf8 == 0, "opcode");
    if g.strict && (u16at(&q, 6)? != 0 || u16at(&q, 8)? != 0) {
        return Ok(response(&q, end, 5, &[]));
    }
    let matched = g.plan.lookup(&domain);
    let target = matched.map_or(g.default.as_str(), |v| v.0);
    if g.default == "block" || target == "block"
        || (g.strict
            && (matched.is_none() || !matches!(t, 1 | 28 | 64 | 65) || u16at(&q, end - 2)? != 1))
    {
        return Ok(response(&q, end, 5, &[]));
    }
    let cachekey = (g.id.clone(), format!("{t}/{domain}"));
    let (n, connect, plain) = {
        let mut st = STATE.lock().unwrap();
        ensure!(st.generation == gen, "policy changed");
        if let Some((_, app)) = matched {
            *st.hits.entry((g.id.clone(), app.into())).or_default() += 1;
            if target == "block" {
                return Ok(response(&q, end, 5, &[]));
            }
            if (t == 28 && !g.dual) || matches!(t, 64 | 65) {
                return Ok(response(&q, end, 0, &[]));
            }
            if matches!(t, 1 | 28) && u16at(&q, end - 2)? == 1 {
                if let Some((until, buf)) = st.cache.get(&cachekey) {
                    if *until > std::time::Instant::now() {
                        let mut resp = buf.clone();
                        resp[..2].copy_from_slice(&q[..2]);
                        resp[12..end].copy_from_slice(&q[12..end]);
                        return Ok(resp);
                    }
                }
            }
        }
        let n = slot(&st.slots, target)?;
        (n, st.connect.contains(&n), st.plain.contains(&n))
    };
    if n != 0 && !g.dual && t == 28 {
        return Ok(response(&q, end, 0, &[]));
    }
    // Strict mode never relays opaque additional records or client EDNS options.
    let mut req = if g.strict {
        let mut v = q[..end].to_vec();
        v[10..12].fill(0);
        v
    } else {
        q.clone()
    };
    req[..2].copy_from_slice(&rand::random::<[u8; 2]>());
    let mut resp = resolve_via(n, connect, plain, g.dns, &req, tcp)?;
    ensure!(
        resp.len() >= 12
            && resp[..2] == req[..2]
            && resp[2] & 128 != 0
            && question(&resp)? == (domain.clone(), t, end),
        "bad DNS reply"
    );
    resp[..2].copy_from_slice(&q[..2]);
    let mut st = STATE.lock().unwrap();
    ensure!(st.generation == gen, "policy changed");
    if matched.is_none() || !matches!(t, 1 | 28) || u16at(&q, end - 2)? != 1 {
        if !tcp && resp.len() > 512 {
            let mut short = response(&q, end, 0, &[]);
            short[2] |= 2;
            return Ok(short);
        }
        return Ok(resp);
    }
    if resp[3] & 15 != 0 {
        return Ok(response(&q, end, resp[3] & 15, &[]));
    }
    let mut ips = addresses(&resp, end)?;
    ips.retain(|ip| ip.is_ipv4() == (t == 1));
    if ips.is_empty() {
        return Ok(response(&q, end, 0, &[]));
    }
    let aliases = allocate(&mut st, &g, &domain, target, &ips)?;
    let result = response(&q, end, 0, &aliases);
    if st.cache.len() >= 4096 {
        st.cache.retain(|_, (t, _)| *t > std::time::Instant::now());
    }
    if st.cache.len() < 4096 {
        st.cache.insert(
            cachekey,
            (
                std::time::Instant::now() + Duration::from_secs(25),
                result.clone(),
            ),
        );
    }
    Ok(result)
}
#[test]
fn resolver_address_requires_valid_txt_answer(){
    let q=b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x06whoami\x0acloudflare\0\0\x10\0\x03";
    let mut b=q.to_vec();
    b[2]=0x81;b[7]=1;
    b.extend_from_slice(b"\xc0\x0c\0\x10\0\x03\0\0\0\0\0\x0a\x09192.0.2.1");
    assert_eq!(observed_ip(q,&b).unwrap().to_string(),"192.0.2.1");
    for i in 0..b.len(){assert!(observed_ip(q,&b[..i]).is_err())}
    b[0]=3;assert!(observed_ip(q,&b).is_err());
}
#[test]
fn diagnostic_finishes_when_interface_is_missing() {
    let (tx,rx)=std::sync::mpsc::channel();
    std::thread::spawn(move || {let _=tx.send(source_check(999999,&json!({"kind":"socks5","doh":false})));});
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(),None);
}
#[test]
fn missing_egress_is_not_direct() {
    let slots=HashMap::from([("broken".to_string(),0)]);
    assert_eq!(slot(&slots,"direct").unwrap(),0);
    for bad in ["broken","deleted","block"] { assert!(slot(&slots,bad).is_err()); }
}

#[test]
fn shared_address() {
    let q=b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x03okx\x03com\x00\x00\x01\x00\x01";
    let (d, _, p) = question(q).unwrap();
    assert_eq!(d, "www.okx.com");
    let ip6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
    let mut query = q.to_vec();
    query[p - 3] = 28;
    assert!(addresses(&response(&query, p, 0, &[ip6]), p)
        .unwrap()
        .contains(&ip6));
    assert!(alias_ip(Ipv4Addr::new(198, 18, 1, 2), ip6).is_ipv6());
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8));
    assert!(addresses(&response(q, p, 0, &[ip]), p)
        .unwrap()
        .contains(&ip));
    for i in 0..q.len() {
        assert!(question(&q[..i]).is_err());
    }
    assert!(addresses(&response(q, p, 0, &[Ipv4Addr::LOCALHOST.into()]), p).is_err());
}
