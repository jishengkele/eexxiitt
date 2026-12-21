//! Local Incus reads only. Never reuse inventory for an authorization decision.
use super::*;
use anyhow::Context as _;
use std::sync::{LazyLock,Mutex,atomic::{AtomicU64,Ordering::Relaxed}};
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

static CLIENT:LazyLock<Option<reqwest::blocking::Client>>=LazyLock::new(||{
 let socket=["/var/lib/incus/unix.socket","/var/snap/incus/common/incus/unix.socket"]
 .into_iter().find(|s|std::path::Path::new(s).exists())?;
 reqwest::blocking::Client::builder().unix_socket(socket).no_proxy()
 .redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(12))
 .build().ok()
});
fn decode(body:&[u8])->Result<Value>{
 let mut v:Value=serde_json::from_slice(body)?;
 ensure!(v["type"]=="sync" && v["status_code"]==200 && !v["metadata"].is_null(),"Incus 返回异常");
 Ok(v["metadata"].take())
}
pub fn get(path:&str)->Result<Value>{
 let client=CLIENT.as_ref().context("本地 Incus socket 不可用")?;
 API.fetch_add(1,Relaxed);
 let r=client.get(format!("http://localhost{path}")).send().and_then(|r|r.error_for_status()).and_then(|r|r.bytes()).map_err(|e|{
 if e.is_timeout(){TIMEOUT.fetch_add(1,Relaxed);} e
 })?;
 decode(&r)
}
fn rows(v:Value)->Result<Vec<Value>>{
 let rows:Vec<Value>=serde_json::from_value(v)?;
 ensure!(rows.iter().all(|r|r["name"].is_string() && r["project"].is_string() && r["config"].is_object() && (r["status"]!="Running" || r["state"].is_object())),"Incus 列表缺少状态");
 Ok(rows)
}
pub fn inventory()->Result<Vec<Value>>{
 match get("/1.0/instances?recursion=2&all-projects=true").and_then(rows){
 Ok(r)=>Ok(r),
 Err(_)=>{
 FALLBACK.fetch_add(1,Relaxed);
 Ok(serde_json::from_str(&run("incus",&["list","--format=json","--all-projects"],"")?)?)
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
pub fn init(){let _=cpu();}
pub fn status()->Value{
 let (queued,active)=guest::queue_stats();
 json!({"cpu":cpu(),"queued":queued,"active":active,"high":pressure(),"deferred":DEFER.load(Relaxed),
 "api":API.load(Relaxed),"cli":CLI.load(Relaxed),"fallback":FALLBACK.load(Relaxed),"cached":CACHE.load(Relaxed),
 "timeouts":TIMEOUT.load(Relaxed),"events":EVENTS.load(Relaxed),"runs":RUNS.load(Relaxed),
 "last_ms":LAST.load(Relaxed),"peak_ms":PEAK.load(Relaxed),"failures":FAIL.load(Relaxed)})
}
#[cfg(test)]
mod tests{
 use super::*;
use anyhow::Context as _;
 #[test]fn invalid_inventory_never_becomes_empty(){
 assert!(decode(br#"{"type":"error","metadata":[],"status_code":200}"#).is_err());
 assert!(rows(json!([{"name":"a","project":"default","config":{},"status":"Running"}])).is_err());
 assert!(rows(decode(br#"{"type":"sync","status_code":200,"metadata":[]}"#).unwrap()).unwrap().is_empty());
 }
}
