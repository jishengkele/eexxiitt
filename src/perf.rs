//! Local Incus reads only. Never reuse inventory for an authorization decision.
use super::*;

use std::sync::{Mutex,atomic::{AtomicU64,Ordering::Relaxed}};
use std::time::Instant;
pub static API:AtomicU64=AtomicU64::new(0);
pub static CLI:AtomicU64=AtomicU64::new(0);
pub static FALLBACK:AtomicU64=AtomicU64::new(0);
pub static CACHE:AtomicU64=AtomicU64::new(0);
pub static TIMEOUT:AtomicU64=AtomicU64::new(0);
pub static EVENTS:AtomicU64=AtomicU64::new(0);
pub static DEFER:AtomicU64=AtomicU64::new(0);
pub static RUNS:AtomicU64=AtomicU64::new(0);
pub static LAST:AtomicU64=AtomicU64::new(0);
pub static PEAK:AtomicU64=AtomicU64::new(0);
pub static FAIL:AtomicU64=AtomicU64::new(0);

static CLIENT:std::sync::OnceLock<reqwest::blocking::Client>=std::sync::OnceLock::new();
fn connect(socket:&std::path::Path)->Result<reqwest::blocking::Client>{
 Ok(reqwest::blocking::Client::builder().unix_socket(socket.to_path_buf()).no_proxy()
 .redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(12))
 .build()?)
}
fn client()->Result<&'static reqwest::blocking::Client>{
 if let Some(c)=CLIENT.get(){return Ok(c);}

 let socket=["/var/lib/incus/unix.socket","/var/snap/incus/common/incus/unix.socket"]
 .into_iter().find(|s|std::path::Path::new(s).exists()).context("Incus socket 未就绪")?;
 let _=CLIENT.set(connect(std::path::Path::new(socket))?);
 Ok(CLIENT.get().unwrap())
}
fn decode(body:&[u8])->Result<Value>{
 let mut v:Value=serde_json::from_slice(body)?;
 ensure!(v["type"]=="sync" && v["status_code"]==200 && !v["metadata"].is_null(),"Incus 返回异常");
 Ok(v["metadata"].take())
}
pub fn get(path:&str)->Result<Value>{
 request(client()?,path)
}
fn request(client:&reqwest::blocking::Client,path:&str)->Result<Value>{
 API.fetch_add(1,Relaxed);
 let mut req=client.get(format!("http://localhost{path}"));
 if path.starts_with("/1.0/instances?"){req=req.timeout(Duration::from_secs(8));}
 let r=req.send().and_then(|r|r.error_for_status()).and_then(|r|r.bytes()).map_err(|e|{
 if e.is_timeout(){TIMEOUT.fetch_add(1,Relaxed);} e
 })?;
 decode(&r)
}
fn rows(v:Value)->Result<Vec<Value>>{
 let rows:Vec<Value>=serde_json::from_value(v)?;
 // Incus emits a named Error placeholder during rebuilds. list_for marks
 // these Pending so no authorization or inventory pruning relies on them.
 ensure!(rows.iter().all(|r|{
    let pending=r["status"]=="Error" && r["config"].is_null() && r["expanded_devices"].is_null() && r["state"].is_null();
    r["name"].as_str().is_some_and(|n|!n.is_empty()) &&
    r["project"].as_str().is_some_and(|p|!p.is_empty()) &&
    (pending || (r["config"].is_object() && (r["status"]!="Running" || r["state"].is_object())))
 }),"Incus 列表缺少状态");
 Ok(rows)
}
pub fn inventory()->Result<Vec<Value>>{
 // Avoid paying the full API timeout on every user action during an outage.
 // Always fetch fresh data, including while waiting to retry the socket.
 static RETRY:Mutex<Option<Instant>>=Mutex::new(None);
 static ERRORS:AtomicU64=AtomicU64::new(0);
 let try_api=RETRY.lock().unwrap().is_none_or(|t|Instant::now()>=t);
 if try_api{
    match get("/1.0/instances?recursion=2&all-projects=true").and_then(rows){
        Ok(r)=>{ERRORS.store(0,Relaxed);*RETRY.lock().unwrap()=None;return Ok(r)}
        Err(_)=>*RETRY.lock().unwrap()=Some(Instant::now()+Duration::from_secs(15<<ERRORS.fetch_add(1,Relaxed).min(4))),
    }
 }
 FALLBACK.fetch_add(1,Relaxed);
 // A rebuild can return a placeholder even from the CLI. Retry once
 // with a new snapshot, never infer deletion from an incomplete row.
 let read=||->Result<Value>{Ok(serde_json::from_str(&run("incus",&["list","--format=json","--all-projects"],"")?)?)};
 let first=read()?;
 match rows(first){
    Ok(r)=>Ok(r),
    Err(_)=>{
        std::thread::sleep(Duration::from_millis(350));
        rows(read()?)
    }
 }
}
pub fn pressure()->bool{
 let cores=std::thread::available_parallelism().map_or(1,|n|n.get());
 fs::read_to_string("/proc/loadavg").ok().and_then(|s|s.split_whitespace().next()?.parse::<f64>().ok()).is_some_and(|v|v>cores as f64*1.25)
}
fn cpu()->f64{
 static PREV:Mutex<Option<(Instant,f64,f64)>>=Mutex::new(None);
 let mut p=PREV.lock().unwrap();
 let now=Instant::now();
 let mut total=0.;
 for who in [libc::RUSAGE_SELF,libc::RUSAGE_CHILDREN]{
 // SAFETY: getrusage initializes a valid, writable rusage on success.
 let mut r:libc::rusage=unsafe{std::mem::zeroed()};
 if unsafe{libc::getrusage(who,&mut r)}==0{
 for t in [r.ru_utime,r.ru_stime]{total+=t.tv_sec as f64+t.tv_usec as f64/1e6;}
 }
 }
 let value=if let Some((at,old,prev))=*p{
 let dt=now.duration_since(at).as_secs_f64();
 if dt<1.{return prev;}
 ((total-old)*1000./dt).round()/10.
 }else{0.};
 *p=Some((now,total,value));value
}
pub fn record_timeout(status:&std::process::ExitStatus){
 use std::os::unix::process::ExitStatusExt;
 if matches!(status.code(),Some(124|137))||status.signal()==Some(libc::SIGKILL){TIMEOUT.fetch_add(1,Relaxed);}
}
pub static TOTAL_MS:AtomicU64=AtomicU64::new(0);
pub static LOCAL:AtomicU64=AtomicU64::new(0);
pub static SIGNALS:AtomicU64=AtomicU64::new(0);
pub static EXEC:AtomicU64=AtomicU64::new(0);
pub static LISTENERS:AtomicU64=AtomicU64::new(0);
pub static PROBES:AtomicU64=AtomicU64::new(0);

#[derive(Default,Clone)]
struct Sample{cpu:u64,bytes:[u64;2],packets:u64,drops:u64}
pub fn resources()->Value{
    use std::collections::BTreeMap;
    type Samples=BTreeMap<String,Sample>;
    static LAST_SAMPLE:Mutex<Option<(Instant,Samples,Value)>>=Mutex::new(None);
    let mut lock=LAST_SAMPLE.lock().unwrap();
    let now=Instant::now();
    if let Some((t,_,v))=&*lock{if t.elapsed()<Duration::from_secs(1){return v.clone()}}
    let root=std::path::Path::new("/sys/fs/cgroup/system.slice");
    let mut paths=vec![root.join("shlii-exit.service")];
    if let Ok(dir)=root.join(r"system-shlii\x2dproxy.slice").read_dir(){
        paths.extend(dir.flatten().filter(|p|p.file_name().to_string_lossy().starts_with("shlii-proxy@")).map(|p|p.path()));
    }
    let mut snapshot=Samples::new();
    let mut mem=0u64;
    for p in paths{
        let Ok(stat)=fs::read_to_string(p.join("cpu.stat")) else{continue};
        let usage=stat.lines().find_map(|l|l.strip_prefix("usage_usec ")?.parse::<u64>().ok()).unwrap_or_default();
        mem+=fs::read_to_string(p.join("memory.current")).ok().and_then(|s|s.trim().parse::<u64>().ok()).unwrap_or_default();
        snapshot.insert(p.file_name().unwrap().to_string_lossy().into_owned(),Sample{cpu:usage,..Sample::default()});
    }
    let proxies=snapshot.keys().filter(|n|n.starts_with("shlii-proxy@")).count();
    let ok=snapshot.contains_key("shlii-exit.service");
    for line in fs::read_to_string("/proc/net/dev").unwrap_or_default().lines(){
        let Some((name,data))=line.trim().split_once(':') else{continue};
        if !name.strip_prefix("sle").is_some_and(|n|n.parse::<u64>().is_ok()){continue}
        let v:Vec<u64>=data.split_whitespace().filter_map(|x|x.parse().ok()).collect();
        if v.len()>=12{snapshot.insert(name.into(),Sample{bytes:[v[0],v[8]],packets:v[1]+v[9],drops:v[3]+v[11],cpu:0});}
    }
    let mut result=json!({"memory":mem/1048576,"proxies":proxies,"cores":std::thread::available_parallelism().map_or(1,|n|n.get()),"available":ok});
    if let Some((t,prev,_))=&*lock{
        let dt=now.duration_since(*t).as_secs_f64();
        let mut sums=[0u64;6];
        for (name,b) in &snapshot{
            let Some(a)=prev.get(name) else{continue};
            sums[usize::from(name.starts_with("shlii-proxy@"))]+=b.cpu.saturating_sub(a.cpu);
            for i in 0..2{sums[2+i]+=b.bytes[i].saturating_sub(a.bytes[i])}
            sums[4]+=b.drops.saturating_sub(a.drops);
            sums[5]+=b.packets.saturating_sub(a.packets);
        }
        let [ctrl,proxy,rx,tx,drops,packets]=sums;
        let percent=|c:u64|(c as f64/dt/1000.).round()/10.;
        let mbps=|c:u64|(c as f64*8./dt/10000.).round()/100.;
        result["window"]=json!({"seconds":dt.round(),"controller":percent(ctrl),"proxy":percent(proxy),"total":percent(ctrl+proxy),"rx":mbps(rx),"tx":mbps(tx),"drops":drops,"loss":(drops as f64*100000./(drops+packets).max(1) as f64).round()/1000.});
    }
    *lock=Some((now,snapshot,result.clone()));result
}
pub fn init(){let _=cpu();let _=resources();let _=rates();}
fn counters()->[u64;4]{[API.load(Relaxed),CLI.load(Relaxed),LOCAL.load(Relaxed),EXEC.load(Relaxed)]}
fn rates()->Value{
    static WINDOW:Mutex<Option<(Instant,[u64;4],Value)>>=Mutex::new(None);
    let mut data=WINDOW.lock().unwrap();
    let now=Instant::now();
    let next=counters();
    let mut result=Value::Null;
    if let Some((t,prev,last))=&*data{
        let dt=now.duration_since(*t).as_secs_f64();
        if dt<5.{return last.clone()}
        let rate=|i:usize|(next[i].saturating_sub(prev[i]) as f64*600./dt).round()/10.;
        result=json!({"seconds":dt.round(),"api":rate(0),"cli":rate(1),"local":rate(2),"exec":rate(3)});
    }
    *data=Some((now,next,result.clone()));
    result
}
pub fn status()->Value{
 let (queued,active)=guest::queue_stats();
 json!({"resources":resources(),"rates":rates(),"avg_ms":TOTAL_MS.load(Relaxed)/RUNS.load(Relaxed).max(1),"local":LOCAL.load(Relaxed),"exec":EXEC.load(Relaxed),"signals":SIGNALS.load(Relaxed),"listeners":LISTENERS.load(Relaxed),"probes":PROBES.load(Relaxed),"cpu":cpu(),"queued":queued,"active":active,"high":pressure(),"deferred":DEFER.load(Relaxed),
 "api":API.load(Relaxed),"cli":CLI.load(Relaxed),"fallback":FALLBACK.load(Relaxed),"cached":CACHE.load(Relaxed),
 "timeouts":TIMEOUT.load(Relaxed),"events":EVENTS.load(Relaxed),"runs":RUNS.load(Relaxed),
 "last_ms":LAST.load(Relaxed),"peak_ms":PEAK.load(Relaxed),"failures":FAIL.load(Relaxed)})
}
#[cfg(test)]
mod tests{
 use super::*;

 #[test]fn unix_inventory_roundtrip(){
  let path=std::env::temp_dir().join(format!("sle-{}-{}.sock",std::process::id(),rand::random::<u64>()));
  assert!(!path.exists());
  let listener=UnixListener::bind(&path).unwrap();
  let server=std::thread::spawn(move||{
    let(mut stream,_)=listener.accept().unwrap();
    let mut line=String::new();
    let mut reader=BufReader::new(&stream);
    reader.read_line(&mut line).unwrap();
    assert!(line.starts_with("GET /1.0/instances?recursion=2&all-projects=true "));
    for l in reader.lines(){if l.unwrap().is_empty(){break;}}
    let body=json!({"type":"sync","status_code":200,"metadata":[{"name":"test","project":"non-default","status":"Running","state":{"pid":123},"config":{"volatile.uuid":"a"}}]}).to_string();
    write!(stream,"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap();
  });
  let result=request(&connect(&path).unwrap(),"/1.0/instances?recursion=2&all-projects=true").and_then(rows);
  fs::remove_file(&path).unwrap();
  server.join().unwrap();
  assert_eq!(result.unwrap()[0]["state"]["pid"],123);
 }
 #[test]fn named_rebuild_placeholder_is_retained(){
    let v=json!([{"name":"a","project":"default","status":"Error","config":null,"state":null,"expanded_devices":null}]);
    assert_eq!(rows(v).unwrap().len(),1);
    assert!(rows(json!([{"status":"Error"}])).is_err());
    assert!(rows(json!([{"name":"a","project":"default","status":"Running","config":null}])).is_err());
 }
 #[test]fn invalid_inventory_never_becomes_empty(){
 assert!(decode(br#"{"type":"error","metadata":[],"status_code":200}"#).is_err());
 assert!(rows(json!([{"name":"a","project":"default","config":{},"status":"Running"}])).is_err());
 assert!(rows(decode(br#"{"type":"sync","status_code":200,"metadata":[]}"#).unwrap()).unwrap().is_empty());
 }
}
