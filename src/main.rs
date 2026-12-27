use anyhow::{bail, ensure, Result};
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    process::{Command, Stdio},
    time::Duration,
};
mod access;
mod address_watch;
mod diagnostics;
mod latency;
mod first_hop;
mod doh;
mod engine;
mod recovery;
mod guard;
mod failover;
mod fair;
mod guest;
mod health;
mod incidents;
mod meter;
mod metrics;
mod network;
mod ops;
mod panel;
mod perf;
mod policy;
mod relay;
mod requests;
mod routed;
mod rename;
mod split;
mod startup;
const SOCKET: &str = "/run/shlii-exit/control";
const DATA: &str = "/var/lib/shlii-exit";
fn run(bin: &str, args: &[&str], input: &str) -> Result<String> {
    if bin=="incus"{perf::CLI.fetch_add(1,std::sync::atomic::Ordering::Relaxed);}
    let mut c = Command::new("timeout")
        .arg("25")
        .arg(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    c.stdin.take().unwrap().write_all(input.as_bytes())?;
    let r = c.wait_with_output()?;
    if bin=="incus"{perf::record_timeout(&r.status);}
    if !r.status.success() && bin=="ip" {
        // Only log iproute2 operations. Other commands can carry node credentials.
        let detail:String=String::from_utf8_lossy(&r.stderr).chars().filter(|c|!c.is_control()).take(240).collect();
        bail!("ip {} 执行失败 ({}) {}",args.join(" "),r.status,detail);
    }
    ensure!(r.status.success(), "{bin} 执行失败 ({})", r.status);
    Ok(String::from_utf8(r.stdout)?)
}
fn list() -> Result<Value> {
    list_for(&routed::current()?)
}
fn list_for(trust:&str)->Result<Value>{
    for _ in 0..2{
        let rows=perf::inventory()?;
        if let Some(all)=parse_inventory(&rows,trust)?{
            address_watch::inventory(&rows);
            return Ok(all)
        }
        address_watch::retry_lease();
    }
    bail!("Incus 实例身份正在变化，已放弃混合清单")
}
// Incus recursion=2 may pair the deleted guest's config with the network
// state of a same-name replacement. Reject the entire mixed generation.
fn replaced(row:&Value)->bool{
    if row["risk"]!="主网卡 MAC 不符"{return false}
    let (Some(name),Some(project))=(row["name"].as_str(),row["project"].as_str()) else{return false};
    if !network::valid(name)||!network::valid(project){return false}
    perf::get(&format!("/1.0/instances/{name}?project={project}")).is_ok_and(|fresh|
        different_identity(&row["id"],&fresh["config"]["volatile.uuid"]))
}
fn different_identity(old:&Value,new:&Value)->bool{
    new.as_str().is_some_and(|s|!s.is_empty()) && new!=old
}
#[test]
fn mac_mismatch_is_retained_unless_replacement_is_confirmed(){
    let old=json!("old");
    assert!(different_identity(&old,&json!("new")));
    for other in [Value::Null,json!(""),old.clone()]{assert!(!different_identity(&old,&other))}
}
fn parse_inventory(rows:&[Value],trust:&str)->Result<Option<Value>>{
    let mut all = vec![];
    'instance: for i in rows {
        let cfg = &i["config"];
        let id = cfg["volatile.uuid"].as_str().unwrap_or("");
        let mut row = json!({"id":id,"name":i["name"],"project":i["project"],"os":cfg["image.os"],"kind":i["type"],"status":i["status"],"ip":"","mac":"","bridge":""});
        let issues=incidents::issues(&i);
        if !issues.is_empty(){row["issues"]=json!(issues);}
        row["boot"] = i["last_used_at"].clone();
        row["generation"] = json!([cfg["volatile.uuid.generation"],cfg["volatile.base_image"],cfg["volatile.cloud-init.instance-id"]]).to_string().into();
        let Some(devices) = i["expanded_devices"].as_object().filter(|m| !m.is_empty()) else {
            // Incus can briefly return a placeholder while cloning or rebuilding.
            row["pending"] = json!(true);
            row["status"] = json!("Pending");
            all.push(row);
            continue;
        };
        let mut nics: Vec<_> = devices.iter().filter(|(_, d)| d["type"] == "nic").collect();
        if nics.len()==2{
            for idx in 0..2{
                let (key,d)=nics[idx];
                let main=nics[1-idx].1;
                if main["network"].is_null() && main["nictype"]!="bridged"{continue;}
                let label=format!("{} {} {}",i["project"].as_str().unwrap_or(""),key,d["parent"].as_str().unwrap_or(""));
                // Incus may still report Running while removing volatile NIC
                // fields on shutdown. Do not authorize or latch a false hold.
                if trust.lines().any(|l|l==label) && routed::starting(&i,key,d){
                    if i["status"]=="Running"{
                        row["pending"]=json!(true);
                        row["status"]=json!("Pending");
                    }
                    all.push(row);
                    continue 'instance;
                }
                if let Some(r)=routed::trusted(&i,key,d){
                    row["candidate6"]=json!(label);
                    if !trust.lines().any(|l|l==label){continue;}
                    if i["type"]!="virtual-machine" && i["status"]=="Running" && i["state"]["network"].as_object().is_none_or(|n|n.keys().all(|k|k=="lo")){
                        row["pending"]=json!(true);
                        row["status"]=json!("Pending");
                        all.push(row);
                        continue 'instance;
                    }
                    if i["type"]!="virtual-machine" && i["status"]=="Running" && !routed::live_port(&i["state"]["network"],&r)
                        && !std::path::Path::new("/sys/class/net").join(r["port"].as_str().unwrap()).exists(){
                        row["pending"]=json!(true);
                        row["status"]=json!("Pending");
                        all.push(row);
                        continue 'instance;
                    }
                    row["routed6"]=r;
                    nics.remove(idx);break;
                }
            }
        }
        if nics.len() == 1 {
            let (key, d) = nics[0];
            let bridge = d["parent"].as_str().or(d["network"].as_str()).unwrap_or("");
            let mac = d["hwaddr"]
                .as_str()
                .or(cfg[format!("volatile.{key}.hwaddr")].as_str())
                .unwrap_or("")
                .to_lowercase();
            row["static4"]=json!(d["ipv4.address"].as_str().is_some_and(|v|!v.is_empty()));
            let mut ip = d["ipv4.address"].as_str().unwrap_or("").to_owned();
            if ip.is_empty() {
                if let Some(n) = i["state"]["network"].as_object() {
                    for dev in n.values().filter(|dev| dev["hwaddr"] == mac) {
                        if let Some(a) = dev["addresses"].as_array() {
                            for addr in a
                                .iter()
                                .filter(|a| a["family"] == "inet" && a["scope"] == "global")
                            {
                                ip = addr["address"].as_str().unwrap_or("").to_string()
                            }
                        }
                    }
                }
            }
            // During launch Incus may publish eth0 before its volatile MAC.
            // Incomplete inventory may neither enroll nor revoke a guest.
            // During first launch Incus can combine a pre-launch device
            // snapshot (no host port) with the live guest's second NIC.
            let incomplete=i["last_used_at"].as_str().is_some_and(|s|s.starts_with("1970-01-01T00:00:00"))
                || !trust.is_empty() && (d["network"].is_string() || d["nictype"]=="bridged")
                && cfg[format!("volatile.{key}.host_name")].as_str().is_none_or(str::is_empty);
            if (mac.is_empty() || incomplete) && i["status"]=="Running" {
                row["pending"]=json!(true);
                row["status"]=json!("Pending");
                all.push(row);
                continue;
            }
            row["port"] = cfg[format!("volatile.{key}.host_name")].clone();
            if let Some(n) = i["state"]["network"].as_object() {
                for dev in n.values().filter(|dev| dev["hwaddr"] == mac) {
                    if let Some(a) = dev["addresses"].as_array() {
                        if let Some(addr) = a
                            .iter()
                            .find(|a| a["family"] == "inet6" && a["scope"] == "global")
                        {
                            row["ip6"] = addr["address"].clone();
                        }
                    }
                }
            }
            row["ip"] = json!(ip);
            row["mac"] = json!(mac);
            row["bridge"] = json!(bridge);
            guard::observe(&mut row, &i["state"]["network"], d);
        }
        if nics.len() != 1 {
            row["risk"] = json!("Incus 网卡数量异常");
        }
        if replaced(&row){return Ok(None)}
        all.push(row)
    }
    Ok(Some(Value::Array(all)))
}
use anyhow::Context;
fn rpc(v: &Value) -> Result<Value> {
    let mut s = UnixStream::connect(SOCKET)?;
    s.set_read_timeout(Some(Duration::from_secs(90)))?;
    writeln!(s, "{v}")?;
    let mut response = String::new();
    BufReader::new(s).read_line(&mut response)?;
    Ok(serde_json::from_str(&response)?)
}
fn serve() -> Result<()> {
    perf::init();
    let mut manager = network::Manager::open()?;
    fair::start();
    if fs::symlink_metadata(SOCKET).is_ok() {
        fs::remove_file(SOCKET)?;
    }
    let l = UnixListener::bind(SOCKET)?;
    fs::set_permissions(SOCKET, std::os::unix::fs::PermissionsExt::from_mode(0o660))?;
    let mut probe = std::time::Instant::now() + Duration::from_secs(15);
    let mut last = std::time::Instant::now();
    incidents::start();
    address_watch::start();
    recovery::listen();
    loop {
        use std::os::fd::AsRawFd;
        let mut poll = libc::pollfd {
            fd: l.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // Poll a single borrowed listener. No descriptor ownership is transferred.
        let wait = probe
            .saturating_duration_since(std::time::Instant::now())
            .min(Duration::from_millis(100))
            .as_millis()
            .max(1);
        let ready = unsafe { libc::poll(&mut poll, 1, wait as i32) };
        let changed = last.elapsed() >= Duration::from_millis(250) && address_watch::changed();
        // Keep the trailing event even if another reconciliation is in flight.
        let lifecycle=last.elapsed()>=Duration::from_secs(1) && guest::changed();
        if changed || lifecycle || last.elapsed() >= manager.interval() {
            if let Err(e) = manager.reconcile() {
                eprintln!("同步异常 {e}")
            }
            last = std::time::Instant::now()
        }
        if std::time::Instant::now() >= probe {
            let delay = manager.next_check().unwrap_or_else(|err| {
                eprintln!("轮询异常 {err}");
                Duration::from_secs(15)
            });
            probe = std::time::Instant::now() + delay;
        }
        manager.check_routes();
        if ready <= 0 {
            continue;
        }
        let stream = l.accept().map(|(s, _)| s);
        let Ok(mut s) = stream else { continue };
        let res = (|| -> Result<Value> {
            s.set_read_timeout(Some(Duration::from_secs(4)))?;
            let mut line = String::new();
            BufReader::new(&s).take(262144).read_line(&mut line)?;
            let v: Value = serde_json::from_str(&line)?;
            manager.dispatch(v)
        })()
        .unwrap_or_else(|e| json!({"error":e.to_string()}));
        let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
        let _ = writeln!(s, "{res}");
    }
}
fn daemon() -> Result<()> {
    // Leave headroom above the DNS budget for guest operations and the control socket.
    tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(128)
        .thread_keep_alive(Duration::from_secs(4)).build()?
        .block_on(async {tokio::task::spawn_blocking(serve).await?})
}
fn main() -> Result<()> {
    let a: Vec<_> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("boot-guard") => guard::boot(),
        Some("daemon") => daemon(),
        Some("panel") => panel::start(&a[2..]),
        Some("inventory") => {
            println!("{}", list()?);
            Ok(())
        }
        Some("rpc") => {
            let v: Value = serde_json::from_reader(std::io::stdin())?;
            let x = rpc(&v)?;
            println!("{x}");
            ensure!(x["error"].is_null(), "操作失败");
            Ok(())
        }
        Some("check") => network::check(),
        _ => bail!("请使用 shlii 管理命令"),
    }
}
