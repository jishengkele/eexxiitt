use super::*;
use ring::hmac;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    os::fd::AsRawFd,
    sync::{LazyLock, Mutex},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};
pub const PORT: u16 = 18989;
type Listeners = HashMap<String, JoinHandle<()>>;
static SERVICES: LazyLock<Mutex<Listeners>> = LazyLock::new(Default::default);
static INSTALL: LazyLock<Mutex<HashMap<String, String>>> = LazyLock::new(Default::default);
static IDENTITIES: LazyLock<Mutex<HashMap<(String, String), (String, String)>>> =
    LazyLock::new(Default::default);
pub fn address(bridge: &str) -> Result<Ipv4Addr> {
    ensure!(
        !bridge.is_empty()
            && bridge.len() <= 15
            && bridge
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)),
        "网桥无效"
    );
    let info: Value = serde_json::from_str(&run(
        "ip",
        &["-j", "-4", "addr", "show", "dev", bridge],
        "",
    )?)?;
    let a: Ipv4Addr = field_ip(&info).with_context(||format!("网桥 {bridge} 尚无 IPv4 网关"))?;
    ensure!(a.is_private(), "管理端仅支持私网网桥");
    Ok(a)
}
fn field_ip(info: &Value) -> Result<Ipv4Addr> {
    Ok(engine::field(&info[0]["addr_info"][0], "local")?.parse()?)
}
pub fn device(s: &impl AsRawFd, bridge: &str) -> Result<()> {
    let name = std::ffi::CString::new(bridge)?;
    // NUL-terminated interface name remains alive for the setsockopt call.
    let rc = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            name.as_bytes_with_nul().len() as _,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
type Request = (Value, std::sync::mpsc::Sender<Value>);
static REQUESTS: LazyLock<std::sync::mpsc::SyncSender<Request>> = LazyLock::new(|| {
    let (tx, rx) = std::sync::mpsc::sync_channel::<Request>(160);
    std::thread::spawn(move || {
        while let Ok(first) = rx.recv() {
            let mut batch = vec![first];
            std::thread::sleep(Duration::from_millis(120));
            batch.extend(rx.try_iter().take(159));
            let requests = batch.iter().map(|r| &r.0).collect::<Vec<_>>();
            let res = rpc(&json!({"op":"batch","requests":requests})).unwrap_or_default();
            for (i, (_, reply)) in batch.into_iter().enumerate() {
                let _ = reply.send(res["answers"][i].clone());
            }
        }
    });
    tx
});
fn queue(v: Value) -> Result<Value> {
    if v["target"] == "" {
        return rpc(&v);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    REQUESTS
        .try_send((v, tx))
        .map_err(|_| anyhow::anyhow!("请求排队已满"))?;
    Ok(rx.recv_timeout(Duration::from_secs(30))?)
}
async fn talk(
    mut stream: tokio::net::TcpStream,
    id: String,
    key: String,
    ip: String,
) -> Result<()> {
    let nonce = rand::random::<[u8; 32]>();
    stream.write_all(&nonce).await?;
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(3),tokio::io::BufReader::new((&mut stream).take(512))
        .read_line(&mut line)).await??;
    let (mac, msg) = line.trim_end().split_once(' ').context("认证失败")?;
    let tag = hex::decode(mac)?;
    let auth = hmac::Key::new(hmac::HMAC_SHA256, &hex::decode(&key)?);
    ensure!(
        hmac::verify(&auth, &[&nonce[..], msg.as_bytes()].concat(), &tag).is_ok(),
        "认证失败"
    );
    let (who, target): (String, String) = serde_json::from_str(msg)?;
    ensure!(who == id, "身份不符");
    let test = target
        .strip_prefix("!test:")
        .or_else(|| target.strip_prefix("!last:"));
    let v = json!({"op":"guest","key":key,"id":id,"ip":ip,"target":if test.is_some(){""}else{&target},"test":test,"last":target.starts_with("!last:")});
    let mut r = if !requests::admit(&id,&v) {
        json!({"ok":false,"reason":"请求过于频繁，请等 10 秒再试"})
    }else{
        tokio::task::spawn_blocking(move || queue(v)).await?.unwrap_or_else(|_|json!({"ok":false,"reason":"控制器繁忙，请稍后刷新确认"}))
    };
    if r["ok"] != true && !r["reason"].is_string() {
        r = json!({"ok":false})
    }
    let body = r.to_string();
    let signed = hmac::sign(&auth, &[&tag[..], body.as_bytes()].concat());
    stream
        .write_all(format!("{} {body}\n", hex::encode(signed.as_ref())).as_bytes())
        .await?;
    Ok(())
}
fn serve(bridge: &str, addr: Ipv4Addr) -> Result<JoinHandle<()>> {
    let sock = std::net::TcpListener::bind((addr, PORT))?;
    device(&sock, bridge)?;
    sock.set_nonblocking(true)?;
    let l = TcpListener::from_std(sock)?;
    let name = bridge.to_owned();
    Ok(tokio::spawn(async move {
        let mut clients=std::collections::HashMap::<String,std::sync::Weak<tokio::sync::Semaphore>>::new();
        let capacity = std::sync::Arc::new(tokio::sync::Semaphore::new(160));
        loop {
            let Ok((s, peer)) = l.accept().await else {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            };
            let ip = peer.ip().to_string();
            let Some((id, key)) = IDENTITIES
                .lock()
                .unwrap()
                .get(&(name.clone(), ip.clone()))
                .cloned()
            else {
                continue;
            };
            clients.retain(|_,v|v.strong_count()>0);
            let slots=clients.get(&id).and_then(|w|w.upgrade()).unwrap_or_else(||{
                let s=std::sync::Arc::new(tokio::sync::Semaphore::new(16));
                clients.insert(id.clone(),std::sync::Arc::downgrade(&s));
                s
            });
            let Ok(client)=slots.try_acquire_owned() else{continue};
            let Ok(permit) = capacity.clone().try_acquire_owned() else {
                continue;
            };
            tokio::spawn(async move {
                let _permit = (permit,client);
                let _ = tokio::time::timeout(Duration::from_secs(32), talk(s, id, key, ip)).await;
            });
        }
    }))
}
fn guest_timeout(limit: &str) -> Command {
    // incus exec can forward SIGTERM to the guest and keep waiting on its agent.
    let mut cmd = Command::new("timeout");
    cmd.args(["-k", "2", limit]);
    cmd
}

#[cfg(target_os = "linux")]
#[test]
fn guest_timeout_bounds_unresponsive_client() {
    let start = std::time::Instant::now();
    let status = guest_timeout("0.2")
        .args(["sh", "-c", "trap '' TERM; exec sleep 10"])
        .status()
        .unwrap();
    assert!(!status.success());
    assert!(start.elapsed() < Duration::from_secs(8));
}

fn inside(b: &Value, script: &str, stdin: &[u8]) -> Result<String> {
    let _slot=Permit::get();
    perf::EXEC.fetch_add(1,Ordering::Relaxed);
    perf::CLI.fetch_add(1,Ordering::Relaxed);
    let mut p = guest_timeout("12")
        .arg("incus")
        .args([
            "exec",
            engine::field(b, "name")?,
            "--project",
            engine::field(b, "project")?,
            "--",
            "sh",
            "-c",
            script,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let written = p.stdin.take().unwrap().write_all(stdin);
    let out = p.wait_with_output()?;
    perf::record_timeout(&out.status);
    ensure!(
        out.status.success() && written.is_ok(),
        "实例 Agent 不可用或存在同名文件"
    );
    Ok(String::from_utf8(out.stdout)?)
}
// Keep a single immutable copy per file identity. Detect in-place updates and atomic swaps.
fn package()->Result<(std::sync::Arc<Vec<u8>>,String)>{
    use std::os::unix::fs::MetadataExt;
    type Package=(std::sync::Arc<Vec<u8>>,String);
    static BIN:Mutex<Option<([u64;5],Package)>>=Mutex::new(None);
    let path=std::env::var("SHLII_OUT_BIN").unwrap_or_else(|_|"/usr/local/lib/shlii-exit/out".into());
    let mut cache=BIN.lock().unwrap();
    let mut file=fs::File::open(path).context("缺少 out 安装包")?;
    let meta=file.metadata()?;
    let identity=[meta.dev(),meta.ino(),meta.len(),meta.ctime() as u64,meta.ctime_nsec() as u64];
    if let Some((_,data))=cache.as_ref().filter(|(key,_)|*key==identity){return Ok(data.clone())}
    let mut bin=Vec::new();
    file.read_to_end(&mut bin)?;
    let hash=hex::encode(Sha256::digest(&bin));
    let data=(std::sync::Arc::new(bin),hash);
    *cache=Some((identity,data.clone()));
    Ok(data)
}
#[cfg(test)]
#[test]
fn local_check_cannot_certify_an_unknown_pid(){
    assert_eq!(local_match("missing",&json!({}),"",""),None);
}
// Fast path only confirms existing files. Never write via a tenant's mount namespace.
fn local_match(id:&str,b:&Value,hash:&str,digest:&str)->Option<bool>{
    let pid=crate::address_watch::guest_pid(id,b)?;
    let root=std::fs::File::open(format!("/proc/{pid}/root")).ok()?;
    let verify=|path:&std::ffi::CStr,expected:&str,executable:bool|->Option<bool>{
        use std::os::{fd::{AsRawFd,FromRawFd},unix::fs::PermissionsExt};
        use std::io::Read;
        // RESOLVE_BENEATH | NO_SYMLINKS | NO_XDEV. O_PATH first to reject
        // devices/FIFOs without invoking a driver; reopen only the pinned inode.
        let how=[(libc::O_PATH|libc::O_CLOEXEC) as u64,0,0x0d];
        let fd=unsafe{libc::syscall(libc::SYS_openat2,root.as_raw_fd(),path.as_ptr(),how.as_ptr(),std::mem::size_of_val(&how))};
        if fd<0{return None}
        let pin=unsafe{std::fs::File::from_raw_fd(fd as i32)};
        let meta=pin.metadata().ok()?;
        let limit=if executable{8*1024*1024}else{4096};
        if !meta.is_file() || meta.len()>limit || (executable && meta.permissions().mode()&0o111==0){return None}
        let mut file=std::fs::File::open(format!("/proc/self/fd/{fd}")).ok()?.take(limit+1);
        let mut hasher=Sha256::new();
        if std::io::copy(&mut file,&mut hasher).ok()?!=meta.len(){return None}
        Some(hex::encode(hasher.finalize())==expected)
    };
    Some(verify(c"etc/shlii-out.key",digest,false)? && verify(c"usr/local/bin/out",hash,true)?
        && crate::address_watch::guest_pid(id,b)==Some(pid))
}
fn install(id: &str, b: &Value, key: &str, addr: Ipv4Addr) -> Result<()> {
    let (bin,hash)=package()?;
    let mut conf=if key.is_empty(){
        json!({"id":id,"readonly":true,"current":b["target"].as_str().unwrap_or("direct"),"disabled":b["disabled"],"owner":"shlii-exit","sha256":hash})
    }else{json!({"id":id,"secret":key,"endpoint":format!("{addr}:{PORT}"),"owner":"shlii-exit","sha256":hash})}.to_string();
    let digest = hex::encode(Sha256::digest(conf.as_bytes()));
    if local_match(id,b,&hash,&digest)==Some(true){
        perf::LOCAL.fetch_add(1,Ordering::Relaxed);
        return Ok(())
    }
    let status = inside(
        b,
        &r#"set -e
test "$(uname -m)" = x86_64
p=/usr/local/bin/out
k=/etc/shlii-out.key
test ! -L "$p"
test ! -L "$k"
if [ -e "$k" ];then grep -q '"owner":"shlii-exit"' "$k" || exit 1;else echo MISSING;fi
if [ -e "$p" ];then
 if [ ! -e "$k" ];then
    test "$(sha256sum "$p"|cut -d' ' -f1)" = "APP_SHA"
    exit 0
 fi
 old=$(sed -n 's/.*"sha256":"\([a-f0-9]*\)".*/\1/p' "$k")
 actual=$(sha256sum "$p"|cut -d' ' -f1)
 test "$actual" = "$old"
 test -x "$p" && sha256sum "$k"|cut -d' ' -f1
fi
exit 0"#
            .replace("APP_SHA", &hash),
        b"",
    )?;
    if status.trim() == digest {
        return Ok(());
    }
    // Incus can preserve both UUID and IP on rebuild. Never reinstall a
    // previous tenant's secret into a new root filesystem.
    if !key.is_empty() && status.trim() == "MISSING" {
        let next = hex::encode(rand::random::<[u8; 32]>());
        let result = rpc(
            &json!({"op":"renew_guest","id":id,"key":key,"next":next,"ip":b["ip"],"mac":b["mac"]}),
        )?;
        ensure!(result["ok"] == true, "实例授权已变化，等待复查");
        let mut settings: Value = serde_json::from_str(&conf)?;
        settings["secret"] = json!(next);
        conf = settings.to_string();
    }
    let script = format!(
        r#"set -eu
umask 077
mkdir -p /usr/local/bin
k=$(mktemp /etc/shlii-out.XXXXXX)
p=$(mktemp /usr/local/bin/.out.XXXXXX)
trap 'rm -f "$p" "$k"' EXIT
dd bs=1 count={} of="$k" 2>/dev/null
cat > "$p"
echo "{}  $p"|sha256sum -c - >/dev/null
chmod 755 "$p"
mv -f "$k" /etc/shlii-out.key
mv -f "$p" /usr/local/bin/out"#,
        conf.len(),
        hash
    );
    inside(b, &script, &[conf.as_bytes(), bin.as_slice()].concat())?;
    Ok(())
}
pub fn remove(b: &Value) -> Result<()> {
    let hash=package().map(|(_,h)|h).unwrap_or_default();
    inside(
        b,
        &r#"set -e
k=/etc/shlii-out.key
p=/usr/local/bin/out
test ! -L "$k" && test ! -L "$p" || exit 1
if [ -f "$k" ] && grep -q '"owner":"shlii-exit"' "$k";then
 h=$(sed -n 's/.*"sha256":"\([a-f0-9]*\)".*/\1/p' "$k")
 if [ -f "$p" ] && [ "$(sha256sum "$p"|cut -d' ' -f1)" = "$h" ];then rm -f "$p";elif [ -e "$p" ];then rm -f "$k";exit 1;fi
 rm -f "$k"
elif [ ! -e "$k" ] && [ -f "$p" ] && [ -n "APP_SHA" ] && [ "$(sha256sum "$p"|cut -d' ' -f1)" = "APP_SHA" ];then
 rm -f "$p"
fi
test ! -e "$p" && test ! -e "$k""#.replace("APP_SHA",&hash),
        b"",
    )?;
    Ok(())
}
pub fn report() -> Value {
    json!(*INSTALL.lock().unwrap())
}
// Keep preinstallation separate from route ownership and switching rights.
// One queue for the entire daemon. A revision prevents a stale completion
// from certifying a replacement instance or a changed credential.
use std::time::Instant;
use std::sync::Condvar;
use std::sync::atomic::{AtomicBool,Ordering};
#[derive(Clone)]
struct Check {
    job: Value,
    revision: u64,
    due: Instant,
    urgent: bool,
    first: bool,
    deferred: bool,
}
#[derive(Default)]
struct Queue {
    items: HashMap<String,Check>,
    busy: HashSet<String>,
    serial:u64,
}
static QUEUE:LazyLock<Mutex<Queue>>=LazyLock::new(Default::default);
static WAKE:Condvar=Condvar::new();
static CHANGE:AtomicBool=AtomicBool::new(false);
static MONITOR:AtomicBool=AtomicBool::new(false);
pub fn changed()->bool{CHANGE.swap(false,Ordering::AcqRel)}
pub fn monitored()->bool{MONITOR.load(Ordering::Acquire)}
pub fn queue_stats()->(usize,usize){
    let q=QUEUE.lock().unwrap();
    let now=Instant::now();
    (q.items.iter().filter(|(k,v)|v.due<=now && !q.busy.contains(*k)).count(),q.busy.len())
}
fn spread(id:&str)->Duration{
    let hash=Sha256::digest(id.as_bytes());
    Duration::from_millis(1000+u16::from_be_bytes([hash[0],hash[1]]) as u64*119000/65536)
}
impl Queue{
 fn update(&mut self,wanted:HashMap<String,Value>,force:bool){
    let mut report=INSTALL.lock().unwrap();
    self.items.retain(|k,_|wanted.contains_key(k));
    report.retain(|k,_|wanted.contains_key(k));
    for (id,job) in wanted {
        if !force && self.items.get(&id).is_some_and(|v|v.job==job){continue;}
        self.serial+=1;
        report.insert(id.clone(),if job["held"]==true{"正在移除"}else{"安装中"}.into());
        self.items.insert(id,Check{job,revision:self.serial,due:Instant::now(),urgent:true,first:true,deferred:false});
    }
 }
 fn take(&mut self,now:Instant,high:bool)->Option<(String,Check)>{
    let busy=&self.busy;
    let mut best=None;
    for (id,c) in &mut self.items{
        if busy.contains(id)||now<c.due{continue;}
        if high && !c.urgent && !c.deferred {
            c.deferred=true;
            c.due=now+Duration::from_secs(30);
            perf::DEFER.fetch_add(1,Ordering::Relaxed);
            continue;
        }
        let rank=(!c.urgent,c.job["held"]!=true,c.due,id);
        if best.is_none_or(|b|rank<b){best=Some(rank);}
    }
    let id=best?.3.clone();
    self.busy.insert(id.clone());
    Some((id.clone(),self.items[&id].clone()))
 }
 fn finish(&mut self,id:&str,revision:u64,result:Result<&str>){
    self.busy.remove(id);
    let Some(c)=self.items.get_mut(id).filter(|c|c.revision==revision) else{return};
    let ok=result.is_ok();
    // Once removal is verified, the guest has no usable credentials.
    // Lifecycle changes still enqueue an immediate check, as do failures.
    let delay=if !ok{Duration::from_secs(10)}
        else if c.job["held"]==true{Duration::from_secs(480)+spread(id)}
        else if c.first{spread(id)}else{Duration::from_secs(120)};
    c.due=Instant::now()+delay;
    c.first=!ok;
    c.urgent=!ok;
    c.deferred=false;
    INSTALL.lock().unwrap().insert(id.to_owned(),result.map(String::from).unwrap_or_else(|e|e.to_string()));
 }
}
fn worker(){
 loop{
    let (id,c)={
        let mut q=QUEUE.lock().unwrap();
        loop{
            if let Some(task)=q.take(Instant::now(),perf::pressure()){break task;}
            q=WAKE.wait_timeout(q,Duration::from_secs(1)).unwrap().0;
        }
    };
    let job=&c.job;
    let result=if job["held"]==true{
        remove(job).map(|_|"已移除")
    }else{
        let secret=job["secret"].as_str().unwrap_or("");
        let addr=job["addr"].as_str().and_then(|s|s.parse().ok()).unwrap_or(Ipv4Addr::UNSPECIFIED);
        install(&id,job,secret,addr).map(|_|if secret.is_empty(){"只读"}else{"已安装"})
    };
    QUEUE.lock().unwrap().finish(&id,c.revision,result);
 }
}
// Share the three exec slots with DNS cache flushes as well.
static ACTIVE:Mutex<usize>=Mutex::new(0);
static FREE:Condvar=Condvar::new();
struct Permit;
impl Permit{
 fn get()->Self{
    let mut n=FREE.wait_while(ACTIVE.lock().unwrap(),|n|*n>=3).unwrap();
    *n+=1;Self
 }
}
impl Drop for Permit{
 fn drop(&mut self){*ACTIVE.lock().unwrap()-=1;FREE.notify_one();}
}
pub fn sync(c: &Value, force: bool) {
    crate::address_watch::update_unbound(c);
    watch(true);
    let mut ids = HashMap::new();
    let mut svc = SERVICES.lock().unwrap();
    let mut live = HashSet::new();
    let mut bridges = HashMap::new();
    let mut wanted = HashMap::new();
    for (id, row) in c["roster"].as_object().into_iter().flatten() {
        let b = &c["bindings"][id];
        let held = c["holds"][id].is_object();
        let mut job = row.clone();
        job["held"] = json!(held);
        job["target"] = if b["redirect"].is_string() {
            json!("维护中")
        } else if b["failed_over"] == true {
            json!("备用线路")
        } else {
            b["target"].clone()
        };
        job["disabled"] = c["excluded"][id].clone();
        if let Some(key) = c["clients"][id]["key"].as_str().filter(|_| !held) {
            let Some(br) = b["bridge"].as_str() else {
                continue;
            };
            let Some(addr) = *bridges.entry(br).or_insert_with(|| address(br).ok()) else {
                continue;
            };
            let name = format!("{br}/{addr}");
            if !svc.contains_key(&name) {
                match serve(br, addr) {
                    Ok(h) => {
                        svc.insert(name.clone(), h);
                    }
                    Err(_) => {
                        INSTALL
                            .lock()
                            .unwrap()
                            .insert(id.clone(), "服务端口不可用".into());
                        continue;
                    }
                }
            }
            live.insert(name);
            ids.insert(
                (br.to_owned(), row["ip"].as_str().unwrap_or("").to_owned()),
                (id.clone(), key.to_owned()),
            );
            // Interactive clients get their current target over RPC; their file
            // does not change when the user selects a different exit.
            job.as_object_mut().unwrap().remove("target");
            job["secret"] = json!(key);
            job["addr"] = json!(addr);
        }
        wanted.insert(id.clone(), job);
    }
    *IDENTITIES.lock().unwrap() = ids;
    svc.retain(|n, h| {
        if live.contains(n) {
            true
        } else {
            h.abort();
            false
        }
    });
    drop(svc);
    QUEUE.lock().unwrap().update(wanted,force);
    static START:std::sync::Once=std::sync::Once::new();
    START.call_once(||{for _ in 0..3{std::thread::spawn(worker);}});
    WAKE.notify_all();
}
pub fn reply(c: &Value, id: &str, reports: &std::collections::BTreeMap<String, Value>) -> Value {
    let b = &c["bindings"][id];
    let items: Vec<_> = c["clients"][id]["allowed"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|n|!failover::hidden(c,n.as_str().unwrap_or("")))
        .map(|name| {
            let k = name.as_str().unwrap_or("");
            let state = if k == "direct" {
                "直连"
            } else {
                let dst=failover::active(c,k);
                if dst=="block" {"故障"}else{health::state(&c["exits"][dst],reports.get(dst))}
            };
            let l=&c["limits"][k];
 let state=if ops::mode(c,k)!="normal"{"维护中"}else if l["manual"]==false{"暂停自选"}else if b["target"]!=k&&!ops::room(c,k,false){"已满"}else{state};
 let access = latency::read(&c["exits"][failover::active(c,k)]);
 json!({"name":name,"tcp_only":matches!(c["exits"][k]["kind"].as_str(),Some("http"|"https")),"ms":access["ms"],"access_ms":access["ms"],"access_method":access["method"],"pool":l["pool"],"state":state,"up":!matches!(state,"故障"|"已满"|"维护中"|"暂停自选")})
        })
        .collect();
    let active = failover::effective(c,b);
    let visible = items.iter().any(|r| r["name"] == active);
    json!({"ok":true,"selected":b["target"],"current":if !visible&&b["redirect"].is_string(){"维护中"}else if !visible && b["failed_over"]==true{"备用线路"}else if failover::hidden(c,active){"备用线路"}else{active},"failover":active!="block" && active!=b["target"] && !b["redirect"].is_string(),"items":items})
}

// Event stream only requests reconciliation. All identities and privileges come
// from the fresh Incus inventory and the admin-selected UUIDs.
static WATCH: LazyLock<Mutex<Option<std::process::Child>>> = LazyLock::new(Default::default);
fn watch(enabled: bool) {
    let mut guard = WATCH.lock().unwrap();
    if let Some(c) = guard.as_mut() {
        if enabled && matches!(c.try_wait(), Ok(None)) {
            return;
        }
        let _ = c.kill();
        let _ = c.wait();
        *guard = None;
    }
    if !enabled {
        return;
    }
    perf::CLI.fetch_add(1,Ordering::Relaxed);
    let Ok(mut c) = Command::new("incus")
        .args([
            "monitor",
            "--type=lifecycle",
            "--all-projects",
            "--format=json",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    let input = c.stdout.take().unwrap();
    *guard = Some(c);
    std::thread::spawn(move || {
        MONITOR.store(true,Ordering::Release);
        for line in BufReader::new(input)
            .lines()
            .map_while(std::result::Result::ok)
        {
            if ![
                "instance-created",
                "instance-started",
                "instance-stopped",
                "instance-restarted",
                "instance-deleted",
                "instance-renamed",
                "instance-restored",
                "instance-rebuilt",
                "instance-updated",
            ]
            .iter()
            .any(|s| line.contains(s))
            {
                continue;
            }
            perf::EVENTS.fetch_add(1,Ordering::Relaxed);
            CHANGE.store(true,Ordering::Release);
        }
        MONITOR.store(false,Ordering::Release);
        CHANGE.store(true,Ordering::Release);
    });
}

static PENDING: LazyLock<Mutex<HashMap<String, Value>>> = LazyLock::new(Default::default);
static REFRESHING: Mutex<bool> = Mutex::new(false);

// Coalesce changes, keep slow or unavailable guest agents off the control path.
pub fn refresh_resolvers(old: &Value, new: &Value) {
    if old["govern"]["rules"].as_array().is_none_or(Vec::is_empty)
        && new["govern"]["rules"].as_array().is_none_or(Vec::is_empty)
    {
        return;
    }
    let (Ok((before, _)), Ok((after, _))) = (policy::compile(old), policy::compile(new)) else {
        return;
    };
    let mut active = REFRESHING.lock().unwrap();
    let mut pending = PENDING.lock().unwrap();
    for id in before.keys().chain(after.keys()) {
        let b = &new["bindings"][id];
        if b.is_object()
            && (old["bindings"][id] != *b
                || old["govern"] != new["govern"]
                || old["catalog"] != new["catalog"]
                || old["exits"] != new["exits"])
        {
            pending.insert(id.clone(), b.clone());
        }
    }
    if *active || pending.is_empty() {
        return;
    }
    *active = true;
    tokio::task::spawn_blocking(|| loop {
        let batch = {
            let mut active = REFRESHING.lock().unwrap();
            let mut pending = PENDING.lock().unwrap();
            if pending.is_empty() {
                *active = false;
                return;
            }
            std::mem::take(&mut *pending)
        };
        let Ok(rows) = list() else { continue };
        let jobs: Vec<_> = batch
            .iter()
            .filter(|(id, b)| {
                rows.as_array().unwrap().iter().any(|r| {
                    r["id"] == id.as_str()
                        && r["project"] == b["project"]
                        && r["name"] == b["name"]
                        && r["status"] == "Running"
                })
            })
            .collect();
        for chunk in jobs.chunks(1) {
            std::thread::scope(|scope| {
                for (_, b) in chunk {
                    scope.spawn(move || {
                        let _ = inside(b, "if command -v resolvectl >/dev/null; then resolvectl flush-caches; fi; if command -v nscd >/dev/null; then nscd -i hosts; fi", b"");
                    });
                }
            });
        }
    });
}

#[cfg(test)]
mod scheduling {
 use super::*;
 fn job(held:bool,urgent:bool)->Check{
    Check{job:json!({"held":held}),revision:1,due:Instant::now(),first:true,urgent,deferred:false}
 }
 #[test]fn repair_preempts_routine_and_same_id_cannot_overlap(){
    let mut q=Queue::default();
    q.items.insert("routine".into(),job(false,false));
    q.items.insert("install".into(),job(false,true));
    q.items.insert("hold".into(),job(true,true));
    let now=Instant::now();
    assert_eq!(q.take(now,true).unwrap().0,"hold");
    assert_eq!(q.take(now,true).unwrap().0,"install");
    assert!(q.take(now,true).is_none());
    assert_eq!(q.take(now+Duration::from_secs(31),true).unwrap().0,"routine");
 }
 #[test]fn stale_completion_cannot_mark_rebuilt_guest_checked(){
    let mut q=Queue::default();
    let mut c=job(false,true);c.revision=2;
    q.items.insert("new".into(),c);
    q.finish("new",1,Ok("已安装"));
    assert!(q.items["new"].urgent);
    assert!(q.take(Instant::now(),false).is_some());
 }
 #[test]fn unchanged_fleet_keeps_deadlines_and_only_rebuild_is_due(){
    let mut q=Queue::default();
    let mut fleet:HashMap<String,Value>=(0..102).map(|i|(format!("q{i}"),json!({"generation":1}))).collect();
    q.update(fleet.clone(),false);
    let now=Instant::now();
    for (id,task) in &mut q.items{task.urgent=false;task.due=now+spread(id);}
    q.update(fleet.clone(),false);
    assert_eq!(q.serial,102);
    assert!(q.take(now,false).is_none());
    fleet.get_mut("q37").unwrap()["generation"]=json!(2);
    q.update(fleet,false);
    assert_eq!(q.serial,103);
    assert_eq!(q.take(Instant::now(),true).unwrap().0,"q37");
 }
 #[test]fn stable_spread_fills_the_window(){
    let slots:HashSet<_>=(0..102).map(|i|spread(&i.to_string()).as_secs()).collect();
    assert!(slots.len()>45 && slots.iter().all(|s|*s>0 && *s<=120));
 }
}
