//! Limits apply after authentication and before joining the shared queue.
//! The existing switch quota still applies to actual route changes.
use super::*;
use std::{collections::{HashMap,VecDeque},sync::{LazyLock,Mutex},time::Instant};

#[derive(Default)]
struct Window(VecDeque<Instant>);
impl Window {
    fn admit(&mut self, now:Instant, limit:usize)->bool {
        while self.0.front().is_some_and(|t| now.duration_since(*t)>=Duration::from_secs(10)) { self.0.pop_front(); }
        if self.0.len()>=limit {return false}
        self.0.push_back(now);true
    }
}
#[derive(Default)]
struct Client {
    windows:[Window;3],
    last:u64,
    repeats:u64,
    throttled:u64,
    failed:u64,
    target:String,
    reason:String,
}
#[derive(Default)]
struct Tracking {
    clients:HashMap<String,Client>,
    last_flush:u64,
}
static TRACK:LazyLock<Mutex<Tracking>>=LazyLock::new(Default::default);
pub fn admit(id:&str, req:&Value)->bool{
    let (lane,limit)=if req["test"].is_string(){(2,32)} else if req["target"]==""{(1,40)}else{(0,6)};
    let mut state=TRACK.lock().unwrap();
    let client=state.clients.entry(id.into()).or_default();
    client.last=health::stamp();
    if client.windows[lane].admit(Instant::now(),limit){return true}
    client.throttled+=1;
    false
}
pub fn repeat(id:&str,target:&str){
    let mut state=TRACK.lock().unwrap();
    let c=state.clients.entry(id.into()).or_default();
    c.last=health::stamp(); c.repeats+=1;c.target=target.into();
}
// Retain the first occurrence and changes of reason, coalescing identical failures.
pub fn failure(id:&str,reason:&str)->bool{
    let mut state=TRACK.lock().unwrap();
    let c=state.clients.entry(id.into()).or_default();
    let first=c.reason!=reason;
    c.last=health::stamp(); c.failed+=1;c.reason=reason.into();first
}
fn summary(id:&str,c:&Client)->Value{
    json!({"id":id,"at":c.last,"duplicates":c.repeats,"limited":c.throttled,"failed":c.failed,"target":c.target,"reason":c.reason})
}
fn active(c:&Client)->bool{c.repeats+c.throttled+c.failed>0}
pub fn pending()->Vec<Value>{
    TRACK.lock().unwrap().clients.iter().filter(|(_,c)|active(c)).map(|(id,c)|summary(id,c)).collect()
}
pub fn flush(){
    let now=health::stamp();
    let mut state=TRACK.lock().unwrap();
    if state.last_flush==0 {state.last_flush=now;return}
    if now.saturating_sub(state.last_flush)<60{return}
    state.last_flush=now;
    state.clients.retain(|id,c|{
        if active(c) {
            metrics::record("请求汇总",id,&summary(id,c));
            c.repeats=0;c.failed=0;c.throttled=0;c.reason.clear();c.target.clear();
        }
        now.saturating_sub(c.last)<60
    });
}
#[test]
fn independent_windows_and_expiry(){
 let mut a=Window::default();let mut b=Window::default();let t=Instant::now();
 for _ in 0..6{assert!(a.admit(t,6));}
 assert!(!a.admit(t+Duration::from_secs(9),6));assert!(b.admit(t,6));
 assert!(a.admit(t+Duration::from_secs(10),6));
}
