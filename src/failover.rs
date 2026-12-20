//! Exit-level failover is a routing overlay. Never rewrite the customer's
//! selected exit, credentials, or the per-instance plan saved before adoption.
use super::*;
use engine::field;

pub fn owner<'a>(c:&'a Value,n:&str)->Option<&'a str>{
    c["pairs"].as_object()?.iter().find(|(_,p)|p["backup"]==n).map(|(a,_)|a.as_str())
}
pub fn member(c:&Value,n:&str)->bool{ c["pairs"][n].is_object() || owner(c,n).is_some() }
pub fn hidden(c:&Value,n:&str)->bool{
    owner(c,n).is_some_and(|a|c["pairs"][a]["hide"]!=false)
}
pub fn active<'a>(c:&'a Value,n:&'a str)->&'a str{
    let p=&c["pairs"][n];
    if !p.is_object(){return n}
    match p["state"].as_str(){
        Some("primary")=>n,
        Some("backup")=>p["backup"].as_str().unwrap_or("block"),
        _=>"block"
    }
}
pub fn effective<'a>(c:&'a Value,b:&'a Value)->&'a str{
    let primary=b["target"].as_str().unwrap_or("block");
    if b["held"]==true || b["redirect"].is_string() || !c["pairs"][primary].is_object(){
        policy::actual(b)
    }else{active(c,primary)}
}
pub fn project(c:&Value)->Result<Value>{
    let mut view=c.clone();
    for b in view["bindings"].as_object_mut().context("实例表缺失")?.values_mut(){
        let n=field(b,"target")?.to_string();
        if b["held"]==true{continue}
        ensure!(!hidden(c,&n),"隐藏的备用线路不能作为独立默认出口");
        let p=&c["pairs"][&n];
        if !p.is_object() || b["redirect"].is_string(){continue}
        let secondary=field(p,"backup")?;
        ensure!(c["exits"][secondary].is_object() && c["exits"][secondary]["dedicated"]!=true,"备用线路已失效");
        ensure!(b["dual"]!=true || engine::supports6(&c["exits"][secondary]),"备用线路缺少 IPv6 能力");
        ensure!(!b["backup"].is_string() || b["backup"]==p["backup"],"已有不同的实例备用线路，请先解除冲突");
        let dst=active(c,&n);
        if dst=="block" || (dst==secondary && ops::mode(c,dst)!="normal") {
            b["target"]=json!("block");
            b["rules"]=json!([]);
            b["backup"]=Value::Null;
            b["failed_over"]=json!(false);
        }else{
            b["backup"]=p["backup"].clone();
            b["failed_over"]=json!(dst!=n);
        }
    }
    Ok(view)
}
pub fn evidence(e:&Value,checks:&Value,expect:Option<&str>)->bool{
    health::passes(e,checks) && expect.is_none_or(|ip|
        checks["tcp4"]["ip"]==ip && checks["dns_source"]["ip"]==ip)
}
pub fn expected<'a>(c:&'a Value,n:&str)->Option<&'a str>{
    c["pairs"][owner(c,n).unwrap_or(n)]["ip"].as_str()
}
fn verify(e:&Value,expected:Option<&str>)->Result<String>{
    let n=e["slot"].as_u64().context("出口不存在")?;
    let checks=health::sample(n,e,false,true);
    let ip=field(&checks["tcp4"],"ip").context("HTTPS 出网未通过")?;
    ensure!(evidence(e,&checks,expected),"公网 IPv4 或 DNS 来源不一致，或必选探测未通过");
    Ok(ip.into())
}
pub fn verify_target(c:&Value,n:&str,e:&Value)->Result<()>{
    let ip=verify(e,expected(c,n))?;
    ensure!(c["limits"][n]["pin"].as_str().is_none_or(|p|p==ip),"出口地址不符合锁定值");
    Ok(())
}
pub fn configure(c:&mut Value,v:&Value)->Result<()>{
    let a=field(v,"name")?;
    ensure!(c["exits"][a].is_object(),"主出口已不存在");
    let old=c["pairs"][a].clone();
    ensure!(v["revision"].as_u64().unwrap_or(0)==c["pair_revision"].as_u64().unwrap_or(0),"配置已变更，请刷新");
    match v["action"].as_str().unwrap_or("save"){
        "disable"=>{
            ensure!(old.is_object(),"未启用全局主备");
            c["pairs"].as_object_mut().unwrap().remove(a);
        }
        "restore"=>{
            ensure!(old.is_object() && ops::mode(c,a)=="normal","主线路尚不可用");
            verify_target(c,a,&c["exits"][a])?;
            c["pairs"][a]["state"]=json!("primary");
        }
        "save"=>{
            let b=field(v,"backup")?;
            ensure!(a!=b && (!member(c,b) || old["backup"]==b),"备用线路已被占用或形成循环");
            ensure!(owner(c,a).is_none(),"备用线路不能再配置主备");
            let main=&c["exits"][a];let alt=&c["exits"][b];
            ensure!(main["dedicated"]!=true && alt.is_object() && alt["dedicated"]!=true &&
                (main["protected"]==true)==(alt["protected"]==true),"请选择保护类别一致的非分流专用线路");
            ensure!(!engine::supports6(main)||engine::supports6(alt),"备用线路缺少双栈能力");
            ensure!(ops::mode(c,a)=="normal" && ops::mode(c,b)=="normal","请先解除维护或地址锁定");
            let hide=v["hide"]!=false;
            if hide{
                ensure!(c["access"]["target"]!=b && c["enroll"]["target"]!=b &&
                    !c["bindings"].as_object().into_iter().flatten().any(|(_,x)|x["target"]==b),
                    "备用仍是默认出口，请先迁移这些实例");
            }
            let fail=v["fail"].as_u64().unwrap_or(2);
            let recover=v["recover"].as_u64().unwrap_or(2);
            ensure!((1..=20).contains(&fail)&&(1..=20).contains(&recover),"连续次数应为 1–20");
            let strict=v["same_ip"]!=false;
            let ip=verify(main,None)?;
            for n in [a,b] {
                if let Some(pin)=c["limits"][n]["pin"].as_str(){ verify(&c["exits"][n],Some(pin))?; }
            }
            let cap=c["limits"][b]["max"].as_u64().unwrap_or(0);
            let needed=c["bindings"].as_object().into_iter().flatten().filter(|(_,x)|x["target"]==a || x["target"]==b || policy::actual(x)==b).count() as u64;
            ensure!(cap==0 || needed<=cap,"备用线路不足以接替当前实例，请调整容量");
            if strict{
                ensure!(old["ip"].as_str().is_none_or(|x|x==ip),"主出口公网地址已变化，请先复核");
                verify(main,Some(&ip)).context("主出口 DNS 来源校验失败")?;
            }
            verify(alt,strict.then_some(ip.as_str())).context("备用线路公网 IP、DNS 或出网能力校验失败")?;
            c["pairs"][a]=json!({"backup":b,"hide":hide,"fail":fail,"recover":recover,
                "auto":v["auto"]!=false,"ip":strict.then_some(ip),"state":"primary"});
        }
        _=>bail!("不支持的主备操作")
    }
    c["pair_revision"]=json!(c["pair_revision"].as_u64().unwrap_or(0)+1);
    Ok(())
}
fn decide(p:&Value,primary:bool,good:bool,hits:u64,unsafe_ip:bool)->Option<&'static str>{
    let state=p["state"].as_str()?;
    let role=if primary{"primary"}else{"backup"};
    if good{
        if hits<p["recover"].as_u64().unwrap_or(2){return None}
        if primary && state!="primary" && p["auto"]!=false{return Some("primary")}
        if !primary && state=="block"{return Some("backup")}
    }else if state==role && (unsafe_ip || hits>=p["fail"].as_u64().unwrap_or(2)){
        return Some(if primary{"backup"}else{"block"})
    }
    None
}
pub fn advance(c:&mut Value,n:&str,ok:bool,hits:u64,mismatch:bool)->Option<Value>{
    let a=owner(c,n).unwrap_or(n).to_string();
    let p=&c["pairs"][&a];
    let mut next=decide(p,n==a,ok,hits,mismatch)?;
    let b=p["backup"].as_str()?;
    let old=p["state"].clone();
    if next!="block"{
        let target=if next=="backup"{b}else{&a};
        let max=c["limits"][target]["max"].as_u64().unwrap_or(0);
        let count=c["bindings"].as_object()?.values().filter(|x|x["target"]==a||x["target"]==target||policy::actual(x)==target).count() as u64;
        if ops::mode(c,target)!="normal" || max>0 && count>max ||
            verify_target(c,target,&c["exits"][target]).is_err(){
            if ok{return None}
            next="block";
        }
    }
    c["pairs"][&a]["state"]=json!(next);
    c["pairs"][&a]["changed"]=json!(health::stamp());
    Some(json!({"primary":a,"from":old,"to":next}))
}

#[test]
fn hidden_backup_cannot_be_chosen_or_exposed(){
 let c=json!({"pairs":{"a":{"backup":"secret","state":"backup"}},"exits":{"a":{"slot":1},"secret":{"slot":2}},
 "bindings":{"x":{"target":"a"}},"clients":{"x":{"allowed":["a","secret","direct"]}}});
 let r=guest::reply(&c,"x",&Default::default());
 assert_eq!(r["items"].as_array().unwrap().len(),2);
 assert_eq!(r["selected"],"a");
 assert!(r["failover"]==true && !r.to_string().contains("secret"));
 let mut bad=c.clone();bad["bindings"]["x"]["target"]=json!("secret");
 assert!(project(&bad).is_err());
}
#[test]
fn recovery_and_block(){
    let mut p=json!({"state":"primary","fail":3,"recover":2});
    assert_eq!(decide(&p,true,false,2,false),None);
    assert_eq!(decide(&p,true,false,3,false),Some("backup"));
    assert_eq!(decide(&p,true,false,1,true),Some("backup"));
    p["state"]=json!("backup");
    assert_eq!(decide(&p,true,true,1,false),None);
    assert_eq!(decide(&p,true,true,2,false),Some("primary"));
    p["auto"]=json!(false);
    assert_eq!(decide(&p,true,true,9,false),None);
    assert_eq!(decide(&p,false,false,3,false),Some("block"));
}
#[test]
fn projection_keeps_choices(){
    let mut c=json!({"exits":{"a":{},"b":{}},"pairs":{"a":{"backup":"b","state":"backup"}},"bindings":{"i":{"target":"a"},"d":{"target":"direct"},"h":{"target":"a","held":true}}});
    let v=project(&c).unwrap();
    assert_eq!(policy::actual(&v["bindings"]["i"]),"b");
    assert_eq!(policy::actual(&v["bindings"]["h"]),"a");
    assert_eq!(policy::actual(&v["bindings"]["d"]),"direct");
    assert!(hidden(&c,"b"));
    assert!(c["bindings"]["i"]["backup"].is_null());
    c["pairs"]["a"]["state"]=json!("block");
    assert_eq!(project(&c).unwrap()["bindings"]["i"]["target"],"block");
    c["bindings"]["i"]["backup"]=json!("other");
    assert!(project(&c).is_err());
}
#[test]
fn both_addresses_required(){
    let mut checks=json!({"tcp4":{"ip":"192.0.2.1"},"dns_source":{"ip":"192.0.2.2"}});
    let e=json!({"kind":"ss"});
    assert!(!evidence(&e,&checks,Some("192.0.2.1")));
    checks["dns_source"]["ip"]=json!("192.0.2.1");
    assert!(evidence(&e,&checks,Some("192.0.2.1")));
}
