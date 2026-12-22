//! LXC only. Kernel snapshots are wake-up hints, never authorization evidence.
//! Incus is still authoritative, including for VMs and unavailable procfs.
use crate::{guard, guest, run, DATA};
use anyhow::Result;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
static DIRTY: AtomicBool = AtomicBool::new(false);
static PENDING: LazyLock<Mutex<HashMap<String, Value>>> = LazyLock::new(Default::default);
static TARGETS: LazyLock<Mutex<HashMap<u32, Value>>> = LazyLock::new(Default::default);
use std::{
    collections::HashMap,
    hash::{DefaultHasher, Hasher},
    io::Read,
    sync::{LazyLock, Mutex},
};

// Unbound holds have no route and cannot use the emergency fast path.
// Continue watching them at about 1 Hz. A new binding must immediately
// resume full-rate checks, including when the PID has not changed.
static UNBOUND:LazyLock<Mutex<std::collections::HashSet<String>>>=LazyLock::new(Default::default);
pub fn update_unbound(c:&Value){
    let ids=c["holds"].as_object().into_iter().flatten()
        .filter(|(k,h)|h["mode"]=="unbound" && !c["bindings"][k.as_str()].is_object())
        .map(|(k,_)|k.clone()).collect();
    *UNBOUND.lock().unwrap()=ids;
}
static WATCH: LazyLock<Mutex<HashMap<u32, Option<u64>>>> = LazyLock::new(Default::default);

#[test]
fn proc_identity_is_stable(){
    let pid=std::process::id();
    let first=process_start(pid).unwrap();
    assert_eq!(process_start(pid),Some(first));
    assert!(namespace(pid).is_some());
    assert!(process_start(0).is_none());
}
fn process_start(pid:u32)->Option<u64>{
    std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()
}
pub fn guest_pid(id:&str,b:&Value)->Option<u32>{
    let (pid,start)=TARGETS.lock().ok()?.iter().find_map(|(&pid,t)|{
        (t["id"]==id && t["boot"]==b["boot"] && t["project"]==b["project"] && t["name"]==b["name"]).then_some((pid,t["start"].as_u64()))
    })?;
    (process_start(pid)?==start?).then_some(pid)
}
fn snapshot(pid: u32) -> Option<u64> {
    let mut h = DefaultHasher::new();
    let mut buf = [0u8; 4096];
    let mut found = false;
    for file in ["fib_trie", "if_inet6"] {
        let Ok(f) = std::fs::File::open(format!("/proc/{pid}/net/{file}")) else {
            continue;
        };
        let mut f = f.take(65537);
        loop {
            let n = f.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            h.write(&buf[..n]);
        }
        if f.limit()==0 {return None}
        found = true;
    }
    found.then(|| h.finish())
}

pub fn inventory(rows: &[Value]) {
    let mut watch = WATCH.lock().unwrap();
    let mut next = HashMap::new();
    let mut targets = HashMap::new();
    for row in rows {
        if row["type"] != "container" || row["status"] != "Running" {
            continue;
        }
        if let Some(pid) = row["state"]["pid"]
            .as_u64()
            .and_then(|p| u32::try_from(p).ok())
            .filter(|p| *p > 1)
        {
            let secondary=row["expanded_devices"].as_object().and_then(|devices|
                devices.iter().find_map(|(k,d)|crate::routed::trusted(row,k,d)));
            targets.insert(pid,json!({"start":process_start(pid),"secondary":secondary,"boot":row["last_used_at"],"id":row["config"]["volatile.uuid"],"name":row["name"],"project":row["project"]}));
            next.insert(pid, watch.remove(&pid).unwrap_or_else(|| snapshot(pid)));
        }
    }
    *watch = next;
    *TARGETS.lock().unwrap() = targets;
}

static RETRY: Mutex<Option<std::time::Instant>> = Mutex::new(None);
pub fn retry_lease() {
    RETRY
        .lock()
        .unwrap()
        .get_or_insert_with(std::time::Instant::now);
}
pub fn changed() -> bool {
    let mut next = RETRY.lock().unwrap();
    if next.is_some_and(|t| t.elapsed().as_secs() >= 1) {
        *next = None;
        return true;
    }
    DIRTY.swap(false, Ordering::AcqRel)
}

// The main controller is the sole writer. Keep the early gate until its
// durable hold is committed, even when a full inventory is already in flight.
fn include(c: &mut Value, pending: &HashMap<String, Value>) {
    for (id, h) in pending {
        if c["bindings"][id].is_object() {
            c["bindings"][id]["held"] = json!(true);
            if !c["holds"][id].is_object() {
                c["holds"][id] = h.clone();
            } else if c["bindings"][id]["direct_only"] == true {
                c["bindings"][id]["direct_only"] = json!(false);
                if h["dhcp_review"] == true {
                    continue;
                }
                c["holds"][id]["locked"] = json!(true);
                c["holds"][id]["escalation"] = h["reason"].clone();
            }
        }
    }
}
#[test]
fn pending_hold_survives_stale_inventory_without_creating_a_binding() {
    let mut c = json!({"bindings":{"x":{"target":"a"}},"holds":{}});
    let h = json!({"reason":"extra interface"});
    let pending = HashMap::from([("x".to_owned(), h.clone()), ("gone".to_owned(), h.clone())]);
    include(&mut c, &pending);
    assert_eq!(c["holds"]["x"], h);
    assert_eq!(c["bindings"]["x"]["held"], true);
    assert!(c["bindings"].get("gone").is_none());
    assert!(c["holds"].get("gone").is_none());
}

pub fn protect(c: &Value) -> Result<()> {
    let p = PENDING.lock().unwrap();
    let mut tmp = c.clone();
    include(&mut tmp, &p);
    guard::install_gate(&tmp)
}
pub fn merge(c: &mut Value) {
    include(c, &PENDING.lock().unwrap())
}
pub fn committed(c: &Value) {
    PENDING
        .lock()
        .unwrap()
        .retain(|id, _| !c["holds"][id].is_object() && c["bindings"][id].is_object());
}
fn verify(pid: u32, t: &Value) -> Result<()> {
    let (Some(id), Some(name), Some(project)) =
        (t["id"].as_str(), t["name"].as_str(), t["project"].as_str())
    else {
        return Ok(());
    };
    if !crate::network::valid(name) || !crate::network::valid(project) {
        return Ok(());
    }
    let uri = format!("/1.0/instances/{name}/state?project={project}");
    let state=match crate::perf::get(&uri){
        Ok(v) if v["pid"].is_number() && v["network"].is_object()=>v,
        _=>serde_json::from_str(&run("incus", &["query", &uri], "")?)?,
    };
    if state["pid"] != pid {
        return Ok(());
    }
    let mut pending = PENDING.lock().unwrap();
    if pending.contains_key(id) {
        return Ok(());
    }
    let db = rusqlite::Connection::open_with_flags(
        format!("{DATA}/state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let raw: String = db.query_row("SELECT data FROM state WHERE id=1", [], |r| r.get(0))?;
    let mut c: Value = serde_json::from_str(&raw)?;
    let b = &c["bindings"][id];
    if !b.is_object()
        || (b["held"] == true && b["direct_only"] != true)
        || b["name"] != name
        || b["project"] != project
    {
        return Ok(());
    }
    // Never classify a newly assigned DHCP lease using a stale guest PID.
    if b["held"] == true && c["holds"][id]["boot"] != t["boot"] {
        return Ok(());
    }
    let mut row = json!({"id":id,"name":name,"project":project,"mac":b["mac"],"bridge":b["bridge"],"port":b["port"],"status":"Running"});
    if b["routed6"].is_object(){
        // A restart replaces the host veth. Use the port from the same
        // Incus snapshot as the PID, but only for the same enrolled NIC.
        row["routed6"]=b["routed6"].clone();
        if t["secondary"].is_null() || !crate::routed::live_port(&state["network"],&t["secondary"]){
            // An incomplete lifecycle snapshot cannot establish NIC identity.
            // The caller wakes a full reconcile on every address event.
            return Ok(());
        }
        if crate::routed::same(&b["routed6"],&t["secondary"]){
            row["routed6"]["port"]=t["secondary"]["port"].clone();
        }
    }
    guard::observe(
        &mut row,
        &state["network"],
        &json!({"ipv4.address":b["ip"]}),
    );
    let Some(reason) = row["risk"].as_str() else {
        return Ok(());
    };
    if b["held"] == true && reason.starts_with("额外网卡 ") {
        return Ok(());
    }
    let previous = json!({"ip":b["ip"],"mac":b["mac"],"bridge":b["bridge"],"target":b["target"]});
    pending.insert(
        id.into(),
        json!({"dhcp_review":reason.starts_with("主网卡 IPv4 异常") && row["observed"]==true,"reason":reason,"previous":previous,"observed":row,"at":crate::health::stamp()}),
    );
    include(&mut c, &pending);
    guard::install_gate(&c)?;
    drop(pending);
    DIRTY.store(true, Ordering::Release);
    guest::remove(&row)?;
    Ok(())
}
// One multicast socket per LXC. setns is confined to a disposable thread;
// no controller thread or guest command ever inherits the guest namespace.
struct Listener { ns:u64, fd:std::os::fd::OwnedFd }
fn namespace(pid:u32)->Option<u64>{
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(format!("/proc/{pid}/ns/net")).ok().map(|m|m.ino())
}
fn subscribe(pid:u32,ns:u64)->Option<Listener>{
    use std::os::fd::{AsRawFd,FromRawFd,OwnedFd};
    std::thread::Builder::new().spawn(move||{
        let file=std::fs::File::open(format!("/proc/{pid}/ns/net")).ok()?;
        if namespace(pid)!=Some(ns){return None}
        // SAFETY: file lives across setns; the new socket is owned exactly once.
        unsafe{
            if libc::setns(file.as_raw_fd(),libc::CLONE_NEWNET)!=0{return None}
            let raw=libc::socket(libc::AF_NETLINK,libc::SOCK_RAW|libc::SOCK_NONBLOCK|libc::SOCK_CLOEXEC,libc::NETLINK_ROUTE);
            if raw<0{return None}
            let fd=OwnedFd::from_raw_fd(raw);
            let mut addr:libc::sockaddr_nl=std::mem::zeroed();
            addr.nl_family=libc::AF_NETLINK as _;
            addr.nl_groups=0x10|0x100; // RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR
            if libc::bind(raw,(&addr as *const libc::sockaddr_nl).cast(),std::mem::size_of_val(&addr) as _)!=0{return None}
            Some(Listener{ns,fd})
        }
    }).ok()?.join().ok()?
}
fn drain(l:&Listener)->Option<bool>{
    use std::os::fd::AsRawFd;
    let mut byte=0u8;
    for i in 0..32{
        // Datagram contents cannot authorize a change. Even ENOBUFS triggers revalidation.
        let n=unsafe{libc::recv(l.fd.as_raw_fd(),(&mut byte as *mut u8).cast(),1,libc::MSG_DONTWAIT)};
        if n<0{return (std::io::Error::last_os_error().kind()==std::io::ErrorKind::WouldBlock).then_some(i!=0)}
    }
    Some(true)
}
pub fn start() {
    // A rebuild replaces the host veth before we know the new guest PID.
    // Wake inventory on interface changes; only Incus may confirm identity.
    std::thread::spawn(|| {
        let mut last = Vec::new();
        loop {
            std::thread::sleep(std::time::Duration::from_millis(500));
            if let Ok(dir) = std::fs::read_dir("/sys/class/net") {
                let mut ports = dir.flatten().map(|x| x.file_name()).collect::<Vec<_>>();
                ports.sort();
                if ports != last {
                    last = ports;
                    DIRTY.store(true, Ordering::Release);
                }
            }
        }
    });
    std::thread::spawn(|| {
      let mut slot=0u32;
      let mut listeners=HashMap::<u32,Listener>::new();
      let mut retry=HashMap::<u32,std::time::Instant>::new();
      loop {
        std::thread::sleep(std::time::Duration::from_millis(120));
        slot=slot.wrapping_add(1);
        let mut attach=Vec::new();
        let mut jobs = Vec::new();
        {
            let mut watch = WATCH.lock().unwrap();
            let targets = TARGETS.lock().unwrap();
            let unbound=UNBOUND.lock().unwrap();
            listeners.retain(|pid,_|watch.contains_key(pid));
            retry.retain(|pid,_|watch.contains_key(pid));
            for (&pid, prev) in watch.iter_mut() {
                if pid%8!=slot%8 && !unbound.is_empty() &&
                    targets.get(&pid).and_then(|t|t["id"].as_str()).is_some_and(|id|unbound.contains(id)){
                    continue;
                }
                let periodic=pid%16==slot%16;
                let event=match listeners.get(&pid){
                    Some(l) if !periodic || namespace(pid)==Some(l.ns)=>drain(l),
                    _=>None
                };
                if event==Some(false) && !periodic{continue}
                if event.is_none(){
                    listeners.remove(&pid);
                    if attach.len()<8 && retry.get(&pid).is_none_or(|t|t.elapsed().as_secs()>=30){
                        attach.push(pid);
                    }
                }else if event==Some(true){
                    crate::perf::SIGNALS.fetch_add(1,Ordering::Relaxed);
                }
                let now = snapshot(pid);
                // Router advertisements refresh lifetimes for the whole bridge.
                // Identical address snapshots need no Incus request. Missing
                // procfs data is never accepted as evidence of stability.
                if *prev != now || (event==Some(true) && now.is_none()) {
                    *prev = now;
                    if let Some(t) = targets.get(&pid) {
                        jobs.push((pid, t.clone()));
                    }
                }
            }
        }
        for pid in attach{
            if let Some(l)=namespace(pid).and_then(|ns|subscribe(pid,ns)){
                listeners.insert(pid,l);
                // Cover the gap between taking the initial snapshot and bind.
                let mut watch=WATCH.lock().unwrap();
                if let Some(prev)=watch.get_mut(&pid){
                    let now=snapshot(pid);
                    if *prev!=now{
                        *prev=now;
                        if let Some(t)=TARGETS.lock().unwrap().get(&pid){jobs.push((pid,t.clone()));}
                    }
                }
            }else{retry.insert(pid,std::time::Instant::now());}
        }
        crate::perf::LISTENERS.store(listeners.len() as u64,Ordering::Relaxed);
        if !jobs.is_empty() {
            for (pid, t) in jobs {
                // Exiting namespaces also remove /proc/PID/net. Wake the full
                // inventory below but do not query an already retired process.
                if !std::path::Path::new(&format!("/proc/{pid}/net")).exists() {
                    continue;
                }
                if let Err(e) = verify(pid, &t) {
                    eprintln!("地址快速复核失败 {e}");
                }
            }
            DIRTY.store(true, Ordering::Release);
        }
      }
    });
}
