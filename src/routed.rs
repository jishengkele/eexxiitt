//! Trust is explicit and local to the host. An address in the guest is never proof.
use super::*;
use std::net::Ipv6Addr;
pub fn current()->Result<String>{
    let path=format!("{DATA}/state.db");
    if !std::path::Path::new(&path).exists(){return Ok(String::new())}
    let saved=rusqlite::Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .and_then(|db|db.query_row("SELECT json_extract(data,'$.access.trusted6') FROM state WHERE id=1",[],|r|r.get::<_,Option<String>>(0)));
    // A transient read failure must not revoke trust for every instance.
    match saved?{
        Some(v)=>settings(&serde_json::from_str(&v)?),
        None=>Ok(String::new()),
    }
}
pub fn settings(v:&Value)->Result<String>{
    if v.is_null(){return Ok(String::new())}
    let entries=v.as_array().context("请选择 Incus 网络")?;
    ensure!(entries.len()<=64,"信任范围过多");
    let mut lines=Vec::new();
    for item in entries{
        let s=item.as_str().context("网卡选项无效")?;
        ensure!(s.split(' ').count()==3 && s.split(' ').all(network::valid),"上联配置无效");
        lines.push(s);
    }
    Ok(lines.join("\n"))
}
pub fn configured(i:&Value,key:&str,d:&Value)->Option<Ipv6Addr>{
 let project=i["project"].as_str()?;
 let parent=d["parent"].as_str()?;
 if d["nictype"]!="routed" || d["ipv4.address"].as_str().is_some_and(|a|!a.is_empty())
    || ![project,key,parent].iter().all(|s|network::valid(s))
    {return None}
 let ip=d["ipv6.address"].as_str()?.parse::<Ipv6Addr>().ok()?;
 if ip.segments()[0]>>13!=1{return None}
 Some(ip)
}
pub fn starting(i:&Value,key:&str,d:&Value)->bool{
 let cfg=&i["config"];
 configured(i,key,d).is_some() &&
 (cfg[format!("volatile.{key}.host_name")].as_str().is_none_or(str::is_empty)
 || d["hwaddr"].as_str().or_else(||cfg[format!("volatile.{key}.hwaddr")].as_str()).is_none_or(str::is_empty))
}
pub fn trusted(i:&Value,key:&str,d:&Value)->Option<Value>{
 let ip=configured(i,key,d)?;
 let parent=d["parent"].as_str()?;
 let cfg=&i["config"];
 let port=cfg[format!("volatile.{key}.host_name")].as_str()?;
 let mac=d["hwaddr"].as_str().or_else(||cfg[format!("volatile.{key}.hwaddr")].as_str())?.to_lowercase();
 if !network::valid(port)||port.len()>15||!valid_mac(&mac){return None}
 Some(json!({"address":ip.to_string(),"port":port,"mac":mac,"parent":parent,"key":key}))
}
fn valid_mac(s:&str)->bool{
 s.split(':').count()==6 && s.split(':').all(|x|x.len()==2 && x.bytes().all(|c|c.is_ascii_hexdigit()))
}
pub fn same(a:&Value,b:&Value)->bool{
    ["key","address","mac","parent"].iter().all(|k|a[*k].is_string() && a[*k]==b[*k])
}
pub fn live_port(net:&Value,r:&Value)->bool{
    r["port"].is_string() && net.as_object().is_some_and(|n|n.values().any(|d|d["host_name"]==r["port"]))
}
pub fn filter(row:&mut Value,net:&Value)->Value{
 let mut rest=net.clone();
 let r=row["routed6"].clone();
 if !r.is_object(){return rest}
 let mut matched=None;
 for (name,d) in net.as_object().into_iter().flatten(){
    if d["host_name"]!=r["port"]{continue;}
    let mut global=d["addresses"].as_array().into_iter().flatten().filter(|a|a["scope"]=="global"||a["scope"]=="");
    if row["kind"]=="virtual-machine" && matched.is_none()
        && d["hwaddr"]==r["mac"] && global.clone().next().is_none(){
        row["waiting6"]=json!(true);
        row["risk"]=json!("受信 IPv6 网卡未核验");
        matched=Some(name);
        continue;
    }
    if matched.is_some() || d["hwaddr"].as_str().is_none_or(|m|Some(m.to_lowercase())!=r["mac"].as_str().map(String::from))
       || global.next().is_none_or(|a|a["family"]!="inet6" || a["address"]!=r["address"]) || global.next().is_some(){
        row["risk"]=json!("受信 IPv6 网卡地址或 MAC 不符");return rest;
    }
    matched=Some(name);
 }
 if let Some(n)=matched{rest.as_object_mut().unwrap().remove(n);}
 else{row["risk"]=json!("受信 IPv6 网卡未核验");row["waiting6"]=json!(true);}
 rest
}
pub fn port(r:&Value)->Result<&str>{
 let p=engine::field(r,"port")?;
 ensure!(network::valid(p)&&p.len()<=15 && valid_mac(engine::field(r,"mac")?),"受信 IPv6 端口异常");
 Ok(p)
}
#[test]
fn trust_requires_exact_host_and_guest_identity(){
 let i=json!({"project":"default","config":{"volatile.eth1.host_name":"veth1","volatile.eth1.hwaddr":"02:00:00:00:00:01"}});
 let d=json!({"parent":"he-ipv6","nictype":"routed","ipv6.address":"2001:db8::1"});
 let mut launching=i.clone();
 launching["config"]["volatile.eth1.host_name"]=Value::Null;
 assert!(starting(&launching,"eth1",&d));
 assert!(!starting(&i,"eth1",&d));
 assert!(trusted(&launching,"eth1",&d).is_none());
 assert!(!starting(&launching,"eth1",&json!({"nictype":"bridged"})));
 assert!(settings(&json!(["* eth1 he-ipv6"])).is_err());
 assert!(settings(&Value::Null).unwrap().is_empty());
 assert!(trusted(&i,"eth1",&json!({"nictype":"bridged"})).is_none());
 let mut row=json!({"routed6":trusted(&i,"eth1",&d).unwrap()});
 let mut renewed=row["routed6"].clone();
 renewed["port"]=json!("veth2");
 assert!(same(&row["routed6"],&renewed));
 renewed["mac"]=json!("02:00:00:00:00:02");
 assert!(!same(&row["routed6"],&renewed));
 let mut net=json!({"eth1":{"host_name":"veth1","hwaddr":"02:00:00:00:00:01","addresses":[{"scope":"global","family":"inet6","address":"2001:db8::1"}]},"wg0":{}});
 assert!(live_port(&net,&row["routed6"]));
 assert!(!live_port(&net,&renewed));
 let rest=filter(&mut row,&net);
 assert!(rest["wg0"].is_object()&&rest["eth1"].is_null()&&row["risk"].is_null());
 net["eth1"]["addresses"][0]["address"]=json!("2001:db8::2");
 filter(&mut row,&net);
 assert!(row["risk"].is_string());
}
