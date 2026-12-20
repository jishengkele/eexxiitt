//! Read-only Incus observations. Never infer an authorization or isolation change here.
use super::*;
use std::sync::Mutex;
static STOPS:Mutex<Option<(u64,Vec<Value>)>>=Mutex::new(None);

fn stops(ops:&[Value])->Vec<Value>{
    let mut out=vec![];
    for op in ops {
        if op["status"]!="Running" || op["description"]!="Stopping instance"{continue}
        for uri in op["resources"]["instances"].as_array().into_iter().flatten().filter_map(Value::as_str){
            let (path,query)=uri.split_once('?').unwrap_or((uri,""));
            let Some(name)=path.strip_prefix("/1.0/instances/") else{continue};
            let project=query.split('&').find_map(|q|q.strip_prefix("project=")).or(op["project"].as_str()).unwrap_or("default");
            out.push(json!({"name":name,"project":project,"since":op["created_at"]}));
        }
    }
    out
}
pub fn start(){
    std::thread::spawn(||loop{
        if let Ok(raw)=run("incus",&["operation","list","--all-projects","-f","json"],""){
            if let Ok(ops)=serde_json::from_str::<Vec<Value>>(&raw){
                *STOPS.lock().unwrap()=Some((health::stamp(),stops(&ops)));
            }
        }
        std::thread::sleep(Duration::from_secs(30));
    });
}
pub fn snapshot()->Value{
    let s=STOPS.lock().unwrap();
    match s.as_ref(){
        Some((at,rows)) if health::stamp().saturating_sub(*at)<75=>json!({"checked":at,"stops":rows}),
        _=>json!({"unavailable":true,"stops":[]})
    }
}
pub fn issues(i:&Value)->Vec<&'static str>{
    let mut flags=vec![];
    if i["status"]!="Running"{return flags}
    if i["type"]=="container" {
        match i["state"]["pid"].as_u64().filter(|p|*p>1) {
            None=>flags.push("缺少容器 PID"),
            Some(pid)=>{
                if fs::read_link(format!("/proc/{pid}/root")).is_err(){flags.push("根目录不可读")}
                if fs::read_link(format!("/proc/{pid}/ns/net")).is_err(){flags.push("网络命名空间不可读")}
            }
        }
    }
    if i["state"]["network"].as_object().is_none_or(|n|n.is_empty()){
        flags.push("网络状态不可读，请检查实例或 Agent")
    }
    flags
}
#[test]
fn stopped_or_vm_never_needs_lxc_pid(){
 assert!(issues(&json!({"status":"Stopped","type":"container"})).is_empty());
 assert!(issues(&json!({"status":"Running","type":"virtual-machine","state":{"network":{"eth0":{}}}})).is_empty());
 assert_eq!(issues(&json!({"status":"Running","type":"container"})).len(),2);
 let v=json!({"status":"Running","description":"Stopping instance","resources":{"instances":["/1.0/instances/one?project=x"]}});
 assert_eq!(stops(&[v])[0]["project"],"x");
}
