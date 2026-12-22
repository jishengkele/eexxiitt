//! Self-service is opt-in. Existing manual grants, revoked clients and quarantines
//! must survive inventory scans and changes to the catalogue.
use super::*;
use anyhow::Context;
use sha2::{Digest, Sha256};
pub fn rotate(c: &mut Value, v: &Value) -> Result<()> {
    let id = engine::field(v, "id")?;
    let key = engine::field(v, "key")?;
    let next = engine::field(v, "next")?;
    ensure!(
        next.len() == 64 && next.bytes().all(|b| b.is_ascii_hexdigit()) && key != next,
        "凭据格式错误"
    );
    let b = &c["bindings"][id];
    ensure!(
        c["clients"][id]["key"] == key
            && !c["holds"][id].is_object()
            && b["held"] != true
            && b["ip"] == v["ip"]
            && b["mac"] == v["mac"]
            && b["ip"].is_string()
            && b["mac"].is_string(),
        "身份或授权已变化"
    );
    c["clients"][id]["key"] = json!(next);
    Ok(())
}
#[test]
fn renewal_is_conditional() {
    let mut c = json!({"clients":{"id":{"key":"old","allowed":["direct"]}},"bindings":{"id":{"ip":"10.0.0.1","mac":"a"}}});
    let req = json!({"id":"id","key":"old","next":"1".repeat(64),"ip":"10.0.0.1","mac":"a"});
    c["holds"] = json!({"id":{}});
    assert!(rotate(&mut c, &req).is_err());
    c["holds"] = Value::Null;
    rotate(&mut c, &req).unwrap();
    assert!(rotate(&mut c, &req).is_err());
    assert_eq!(c["clients"]["id"]["allowed"], json!(["direct"]));
}
pub fn public(e: &Value) -> bool {
    e.is_object() && e["admin"] != true && e["dedicated"] != true
}
fn names(c: &Value, p: &Value) -> Result<Vec<Value>> {
    let mut a = Vec::new();
    match p["mode"].as_str() {
        Some("off" | "split") => return Ok(a),
        Some("all") => {
            if p["direct"] != false {
                a.push(json!("direct"));
            }
            for (n, e) in c["exits"].as_object().into_iter().flatten() {
                if public(e) {
                    a.push(json!(n))
                }
            }
        }
        Some("selected") => {
            for n in p["allowed"].as_array().context("请选择可用出口")? {
                let k = n.as_str().context("出口格式错误")?;
                ensure!(
                    k == "direct" || public(&c["exits"][k]),
                    "出口不存在或不允许自选"
                );
                if !a.contains(n) {
                    a.push(n.clone());
                }
            }
        }
        _ => bail!("请选择同步方式"),
    }
    ensure!(a.contains(&p["target"]), "默认出口必须包含在用户可选列表中");
    Ok(a)
}
fn refresh_one(c: &mut Value, id: &str, a: &[Value]) {
    let target = &c["bindings"][id]["target"];
    if a.is_empty()
        || !a.contains(target)
        || c["excluded"][id] == true
        || c["holds"][id].is_object()
    {
        if let Some(m) = c["clients"].as_object_mut() {
            m.remove(id);
        }
        return;
    }
    let key = c["clients"][id]["key"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| hex::encode(rand::random::<[u8; 32]>()));
    c["clients"][id] = json!({"key":key,"allowed":a});
}
pub fn refresh(c: &mut Value) -> Result<()> {
    if !c["access"].is_object() {
        return Ok(());
    }
    let a = names(c, &c["access"])?;
    let ids: Vec<_> = c["bindings"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, b)| b["inherit"] == true)
        .map(|(id, _)| id.clone())
        .collect();
    for id in ids {
        refresh_one(c, &id, &a);
    }
    Ok(())
}
pub fn sync(c: &mut Value, rows: &[Value], request: Option<&Value>) -> Result<Value> {
    let explicit = request.is_some();
    let v = request.cloned().unwrap_or(Value::Null);
    let individual = v["ids"].is_array();
    if explicit && !individual {
        let p = &v["settings"];
        if matches!(p["mode"].as_str(), Some("all" | "selected")) {
            ensure!(
                p["target"] == "direct",
                "新实例默认入口机直连，指定落地请在实例管理中切换"
            );
        }
        let trusted=p.get("trusted6").unwrap_or(&c["access"]["trusted6"]).clone();
        c["access"] = json!({"trusted6":trusted,"mode":p["mode"],"target":p["target"],"project":p["project"].as_str().unwrap_or("default"),"direct":p["direct"]!=false,"allowed":p["allowed"],"auto":p["auto"]==true});
        c["enroll"] = Value::Null;
    }
    let p = c["access"].clone();
    if !explicit && (!p.is_object() || p["auto"] != true || p["mode"] == "off") {
        return Ok(Value::Null);
    }
    let a = names(c, &p)?;
    let project = p["project"].as_str().unwrap_or("default");
    ensure!(
        project == "*" || rows.iter().any(|r| r["project"] == project) || !explicit,
        "请选择已有项目"
    );
    let mut changed = 0;
    let mut ready = 0;
    let mut except = 0;
    let mut waiting = 0;
    let mut blocked = 0;
    let mut conflicts = 0;
    let mut assigned = 0;
    let mut adopted = 0;
    let mut changes = vec![];
    for r in rows {
        let Some(id) = r["id"].as_str().filter(|s| !s.is_empty()) else {
            waiting += 1;
            continue;
        };
        if individual && !v["ids"].as_array().unwrap().contains(&r["id"]) {
            continue;
        }
        let prev = c["bindings"][id].clone();
        if project != "*" && r["project"] != project {
            if individual {
                bail!("所选实例不在同步项目中")
            }
            if explicit && prev["inherit"] == true {
                bail!("请先在原范围选择暂不开放，再更换项目")
            }
            continue;
        }
        if c["vm_wait"][id].is_object() || c["holds"][id].is_object() || prev["held"] == true || prev["target"] == "block" {
            blocked += 1;
            continue;
        }
        // Never replace an existing grant or a deliberate denial during normal publication.
        let include_readonly = explicit
            && v["include_readonly"] == true
            && !a.is_empty()
            && !c["clients"][id].is_object()
            && a.contains(&prev["target"]);
        if !individual
            && (c["excluded"][id] == true
                || (prev.is_object()
                    && prev["inherit"] != true
                    && prev["paused"] != true
                    && !include_readonly
                    && !(explicit && v["adopt"] == true)))
        {
            except += 1;
            continue;
        }
        if !explicit && prev.is_object() {
            continue;
        }
        if prev.is_object() && guard::risk(r, &prev).is_some() {
            blocked += 1;
            continue;
        }
        if p["mode"] == "off" && prev["inherit"] != true {
            continue;
        }
        let old = c["clients"][id]["allowed"].clone();
        if !prev.is_object() {
            if r["status"] != "Running"
                || !guard::ready(r)
                || guard::risk(r, &c["roster"][id]).is_some()
                || r["ip"]
                    .as_str()
                    .and_then(|x| x.parse::<std::net::Ipv4Addr>().ok())
                    .is_none()
                || r["mac"].as_str().is_none_or(str::is_empty)
            {
                waiting += 1;
                continue;
            }
            let t = if a.is_empty() {
                "direct"
            } else {
                p["target"].as_str().unwrap()
            };
            if ops::admit(c, t).is_err() {
                waiting += 1;
                continue;
            }
            let mut b = r.clone();
            b["target"] = json!(t);
            b["native"] = json!(true);
            b["rules"] = json!([]);
            c["bindings"][id] = b;
            c["verified_boot"][id] = guard::incarnation(r);
            assigned += 1;
        } else if !a.is_empty() && !a.contains(&prev["target"]) {
            conflicts += 1;
            continue;
        } else if prev["inherit"] != true
            && (!guard::ready(r) || guard::risk(r, &prev).is_some() || r["status"] != "Running")
        {
            waiting += 1;
            continue;
        }
        if individual {
            c["excluded"][id] = json!(false);
        }
        if prev.is_object() && old.is_null() && !a.is_empty() {
            adopted += 1;
        }
        c["bindings"][id]["inherit"] = json!(true);
        refresh_one(c, id, &a);
        if p["mode"] == "off" {
            let b = &mut c["bindings"][id];
            b.as_object_mut().unwrap().remove("inherit");
            // Keep routing and policy bindings. Never drop an existing restriction.
            b["paused"] = json!(true);
        } else {
            c["bindings"][id].as_object_mut().unwrap().remove("paused");
        }
        if old != c["clients"][id]["allowed"] || prev != c["bindings"][id] {
            changed += 1
        }
        ready += 1;
        changes.push(json!([id, r["ip"], r["mac"], r["routed6"], prev["target"], old]));
    }
    if !explicit {
        return Ok(Value::Null);
    }
    if individual {
        ensure!(ready > 0 || conflicts > 0, "实例未就绪、未开放或正在隔离");
    }
    ensure!(!rows.is_empty(), "暂无实例，请稍后重试");
    if conflicts == 0 && !individual {
        refresh(c)?;
    }
    changes.sort_by_cached_key(Value::to_string);
    let hash = hex::encode(Sha256::digest(
        json!([p, a, changes]).to_string().as_bytes(),
    ));
    Ok(
        json!({"adopted":adopted,"ready":ready,"changed":changed,"waiting":waiting,"blocked":blocked,"except":except,"conflicts":conflicts,"assigned":assigned,"allowed":a,"hash":hash}),
    )
}

#[test]
fn modes_are_explicit() {
    let r = json!({"id":"u","ip":"10.0.0.2","project":"p","observed":true,"mac":"01","bridge":"br0","status":"Running"});
    let rows = [r];
    let mut c = json!({"bindings":{},"exits":{"x":{},"private":{"admin":true}}});
    let request = |mode: &str| json!({"settings":{"mode":mode,"project":"p","auto":true,"target":"direct","allowed":["direct"]}});
    sync(&mut c, &rows, None).unwrap();
    assert!(c["bindings"]["u"].is_null());
    sync(&mut c, &rows, Some(&request("selected"))).unwrap();
    assert_eq!(c["clients"]["u"]["allowed"], json!(["direct"]));
    sync(&mut c, &rows, Some(&request("split"))).unwrap();
    assert!(c["clients"]["u"].is_null());
    assert_eq!(c["bindings"]["u"]["target"], "direct");
    sync(&mut c, &rows, Some(&request("off"))).unwrap();
    sync(&mut c, &rows, None).unwrap();
    assert!(c["clients"]["u"].is_null());
    sync(&mut c, &rows, Some(&request("all"))).unwrap();
    assert_eq!(c["clients"]["u"]["allowed"], json!(["direct", "x"]));
    c["bindings"]["u"]["target"] = json!("x");
    assert_eq!(
        sync(&mut c, &rows, Some(&request("selected"))).unwrap()["conflicts"],
        1
    );
    assert_eq!(c["bindings"]["u"]["target"], "x");
}
#[test]
fn grants_and_exceptions() {
    let row = json!({"id":"a","ip":"10.0.0.2","project":"default","observed":true,"mac":"01","bridge":"br0","status":"Running"});
    let mut c =
        json!({"bindings":{},"exits":{"x":{},"admin":{"admin":true},"app":{"dedicated":true}}});
    let v = json!({"settings":{"mode":"all","auto":true,"target":"direct"}});
    sync(&mut c, &[row.clone()], Some(&v)).unwrap();
    assert_eq!(c["clients"]["a"]["allowed"], json!(["direct", "x"]));
    let old = c["clients"]["a"]["key"].clone();
    c["bindings"]["a"]["target"] = json!("x");
    c["exits"]["y"] = json!({});
    refresh(&mut c).unwrap();
    assert_eq!(c["clients"]["a"]["key"], old);
    assert_eq!(c["bindings"]["a"]["target"], "x");
    let mut next = row.clone();
    next["id"] = json!("b");
    sync(&mut c, &[next], None).unwrap();
    assert_eq!(c["clients"]["b"]["allowed"], json!(["direct", "x", "y"]));
    c["excluded"]["a"] = json!(true);
    refresh(&mut c).unwrap();
    assert!(c["clients"]["a"].is_null());
    c["holds"]["b"] = json!({});
    refresh(&mut c).unwrap();
    assert!(c["clients"]["b"].is_null());
}

#[test]
fn publish_preserves_routes_and_exceptions() {
    let rows = ["new", "bound", "manual", "denied", "held", "private"].map(|id|
        json!({"id":id,"ip":"10.0.0.2","project":"default","observed":true,"mac":"01","bridge":"br0","status":"Running"}));
    let mut c = json!({"bindings":{},"exits":{"x":{},"special":{"admin":true}},
        "clients":{"manual":{"key":"old","allowed":["direct"]}},
        "excluded":{"denied":true},"holds":{"held":{}}});
    for r in &rows[1..] {
        let id = r["id"].as_str().unwrap();
        c["bindings"][id] = r.clone();
        c["bindings"][id]["target"] = json!(match id {
            "manual" => "direct",
            "private" => "special",
            _ => "x",
        });
    }
    let mut v = json!({"settings":{"mode":"all","auto":true,"target":"x"},"include_readonly":true});
    assert!(sync(&mut c, &rows, Some(&v)).is_err());
    v["settings"]["target"] = json!("direct");
    let preview = sync(&mut c.clone(), &rows, Some(&v)).unwrap();
    assert_eq!(preview["adopted"], 1);
    assert_eq!(preview, sync(&mut c, &rows, Some(&v)).unwrap());
    assert_eq!(c["bindings"]["new"]["target"], "direct");
    assert_eq!(c["bindings"]["bound"]["target"], "x");
    assert_eq!(c["clients"]["bound"]["allowed"], json!(["direct", "x"]));
    assert_eq!(c["clients"]["manual"]["allowed"], json!(["direct"]));
    for id in ["denied", "held", "private"] {
        assert!(c["clients"][id].is_null());
    }
    assert_eq!(sync(&mut c, &rows, Some(&v)).unwrap()["changed"], 0);
}
