use super::*;
use engine::field;
pub fn used(c: &Value, n: &str) -> u64 {
    c["bindings"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, b)| b["target"] == n || failover::effective(c,b) == n)
        .count() as u64
}
pub fn mode<'a>(c: &'a Value, n: &str) -> &'a str {
    if c["limits"][n]["locked"] == true {
        "locked"
    } else {
        c["limits"][n]["mode"].as_str().unwrap_or("normal")
    }
}
pub fn room(c: &Value, n: &str, emergency: bool) -> bool {
    let l = &c["limits"][n];
    let max = l["max"].as_u64().unwrap_or(0);
    max == 0
        || used(c, n)
            < max.saturating_sub(if emergency {
                0
            } else {
                l["reserve"].as_u64().unwrap_or(0)
            })
}
pub fn admit(c: &Value, n: &str) -> Result<()> {
    if matches!(n, "direct" | "block") {
        return Ok(());
    }
    ensure!(mode(c, n) == "normal", "出口暂停分配");
    ensure!(room(c, n, false), "出口名额已满");
    Ok(())
}
pub fn validate(old: &Value, c: &Value) -> Result<()> {
    for (n, l) in c["limits"].as_object().into_iter().flatten() {
        let count = used(c, n);
        let max = l["max"].as_u64().unwrap_or(0);
        ensure!(max == 0 || count <= max, "{n} 容量不足");
        if count > used(old, n) {
            ensure!(mode(c, n) == "normal", "{n} 暂停新增");
            ensure!(
                max == 0 || count <= max - l["reserve"].as_u64().unwrap_or(0),
                "{n} 名额不足"
            );
        }
    }
    Ok(())
}
pub fn route<'a>(c: &'a Value, n: &'a str) -> &'a str {
    if mode(c, n) == "locked" {
        return "block";
    }
    if mode(c, n) == "maintenance" {
        let dst = c["limits"][n]["to"].as_str().unwrap_or("block");
        if mode(c, dst) == "locked" {
            "block"
        } else {
            dst
        }
    } else {
        n
    }
}
pub fn refresh(c: &mut Value) {
    let limits = c["limits"].clone();
    for (id, b) in c["bindings"].as_object_mut().unwrap() {
        b.as_object_mut().unwrap().remove("redirect");
        let n = policy::actual(b);
        if limits[n]["locked"] == true {
            b["redirect"] = json!("block");
        } else if limits[n]["mode"] == "maintenance"
            && !limits[n]["waiting"]
                .as_array()
                .is_some_and(|a| a.iter().any(|s| s == id.as_str()))
        {
            let mut dst = limits[n]["to"].clone();
            if limits[dst.as_str().unwrap_or("")]["locked"] == true {
                dst = json!("block");
            }
            b["redirect"] = dst;
        }
    }
}
pub fn configure(c: &mut Value, v: &Value) -> Result<()> {
    let n = field(v, "name")?;
    let e = &c["exits"][n];
    ensure!(e.is_object(), "未知出口");
    let max = v["max"].as_u64().context("容量错误")?;
    let reserve = v["reserve"].as_u64().context("预留错误")?;
    let weight = v["weight"].as_u64().context("权重错误")?;
    let pool = v["pool"].as_str().unwrap_or("").trim();
    ensure!(
        pool.len() <= 64
            && !pool.chars().any(char::is_control)
            && max <= 100000
            && reserve <= max
            && (1..=1000).contains(&weight),
        "容量、预留、权重或池名称无效"
    );
    let m = field(v, "mode")?;
    ensure!(m=="normal" || !failover::member(c,n),"请先解除出口级主备再暂停或维护");
    ensure!(
        c["limits"][n]["locked"] != true || v["unlock"] == true,
        "出口已锁定"
    );
    ensure!(matches!(m, "normal" | "pause" | "maintenance"), "状态错误");
    let mut dst = if m == "maintenance" {
        field(v, "to")?
    } else {
        "block"
    };
    if dst == "@pool" {
        ensure!(!pool.is_empty(), "请指定资源池");
        dst = c["limits"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(k, l)| {
                let a = &c["exits"][*k];
                let cap = l["max"].as_u64().unwrap_or(0);
                k.as_str() != n
                    && l["pool"] == pool
                    && l["auto"] != false
                    && mode(c, k) == "normal"
                    && (a["protected"] == true) == (e["protected"] == true)
                    && (a["dedicated"] == true) == (e["dedicated"] == true)
                    && (!engine::supports6(e) || engine::supports6(a))
                    && (cap == 0
                        || cap.saturating_sub(l["reserve"].as_u64().unwrap_or(0))
                            >= used(c, k) + used(c, n))
            })
            .min_by_key(|(k, _)| used(c, k))
            .map(|(k, _)| k.as_str())
            .context("同池无满足整批容量及能力要求的接替出口")?;
    }
    if m != "normal" {
        ensure!(
            !c["limits"]
                .as_object()
                .into_iter()
                .flatten()
                .any(|(_, l)| l["mode"] == "maintenance" && l["to"] == n),
            "出口正在接替其他维护线路"
        )
    }
    if dst != "block" {
        let alt = &c["exits"][dst];
        ensure!(
            dst != n
                && alt.is_object()
                && mode(c, dst) == "normal"
                && (e["dedicated"] == true) == (alt["dedicated"] == true)
                && (e["protected"] == true) == (alt["protected"] == true)
                && (!engine::supports6(e) || engine::supports6(alt)),
            "替代出口类别、双栈能力或状态不匹配"
        );
    }
    let fail = v["fail"].as_u64().unwrap_or(2);
    let recover = v["recover"].as_u64().unwrap_or(2);
    ensure!(
        (1..=20).contains(&fail) && (1..=20).contains(&recover),
        "连续检测次数超出范围"
    );
    c["limits"][n] = json!({"fail":fail,"recover":recover,"mode":m,"pool":pool,"max":max,"reserve":reserve,"weight":weight,"to":dst,"manual":v["manual"]!=false,"auto":v["auto"]!=false});
    let batch = v["batch"].as_u64().unwrap_or(0).min(500);
    c["limits"][n]["batch"] = json!(batch);
    if m == "maintenance" && batch > 0 {
        let waiting = c["bindings"]
            .as_object()
            .unwrap()
            .iter()
            .filter(|(_, b)| policy::actual(b) == n)
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        c["limits"][n]["waiting"] = json!(waiting);
    }
    refresh(c);
    inherit(c)?;
    Ok(())
}
pub fn inherit(c: &mut Value) -> Result<()> {
    let limits = c["limits"].clone();
    let exits = c["exits"].clone();
    let bindings = c["bindings"].clone();
    for (id, g) in c["clients"].as_object_mut().into_iter().flatten() {
        let Some(pools) = g["subscriptions"].as_array() else {
            continue;
        };
        let mut allowed = g["explicit"].as_array().cloned().unwrap_or_default();
        for (n, l) in limits.as_object().into_iter().flatten() {
            if exits[n].is_object()
                && exits[n]["dedicated"] != true
                && exits[n]["admin"] != true
                && l["pool"] != ""
                && pools.contains(&l["pool"])
                && !allowed.contains(&json!(n))
            {
                allowed.push(json!(n))
            }
        }
        ensure!(
            allowed.contains(&bindings[id]["target"]) || bindings[id]["target"] == "block",
            "池变更会取消当前出口资格，请先迁移"
        );
        g["allowed"] = json!(allowed);
    }
    Ok(())
}
pub fn allocate(
    c: &mut Value,
    v: &Value,
    reports: &std::collections::BTreeMap<String, Value>,
) -> Result<Value> {
    let pool = field(v, "pool")?;
    let mut changes = json!({});
    let strategy = v["strategy"].as_str().unwrap_or("load");
    for id in v["ids"].as_array().context("请选择实例")? {
        let id = id.as_str().context("UUID")?;
        let b = &c["bindings"][id];
        ensure!(
            b.is_object()
                && b["held"] != true
                && b["target"] != "block"
                && !b["backup"].is_string()
                && !b["redirect"].is_string(),
            "仅支持未隔离、无主备、非维护的受管实例"
        );
        let mut candidates = vec![];
        for (n, l) in c["limits"].as_object().into_iter().flatten() {
            let e = &c["exits"][n];
            if l["pool"] != pool || failover::hidden(c,n)
                || l["auto"] == false
                || e["dedicated"] == true
                || e["admin"] == true
                || mode(c, n) != "normal"
                || b["dual"] == true && !engine::supports6(e)
                || !room(c, n, false) && b["target"] != *n
                || c["clients"][id]["allowed"]
                    .as_array()
                    .is_some_and(|a| !a.contains(&json!(n)))
                || health::state(e, reports.get(n)) == "故障"
            {
                continue;
            }
            let cap = l["max"]
                .as_u64()
                .unwrap_or(0)
                .saturating_sub(l["reserve"].as_u64().unwrap_or(0))
                .max(1);
            let weight = if v["weighted"] == true {
                l["weight"].as_u64().unwrap_or(1)
            } else {
                1
            };
            let score = match strategy {
                "least" => used(c, n),
                "sticky" if b["target"] == *n => 0,
                "fixed" if v["fixed"] != *n => continue,
                _ => 1 + used(c, n) * 100000000 / (cap * weight),
            };
            candidates.push((score, n.clone()));
        }
        let (_, n) = candidates
            .into_iter()
            .min()
            .context("无合规可用名额，整批取消")?;
        changes[id] = json!(n);
        c["bindings"][id]["target"] = json!(n);
    }
    ensure!(!changes.as_object().unwrap().is_empty(), "请选择实例");
    Ok(changes)
}
pub fn throttle(c: &mut Value, id: &str) -> Result<()> {
    let now = health::stamp();
    let mut log = c["switches"][id].as_array().cloned().unwrap_or_default();
    log.retain(|t| now.saturating_sub(t.as_u64().unwrap_or(0)) < 86400);
    let count = |secs| {
        log.iter()
            .filter(|t| now.saturating_sub(t.as_u64().unwrap_or(0)) < secs)
            .count() as u64
    };
    let r = &c["rate"];
    let hour = r["hour"].as_u64().unwrap_or(10);
    let day = r["day"].as_u64().unwrap_or(0);
    ensure!(
        count(r["seconds"].as_u64().unwrap_or(60)) == 0
            && (hour == 0 || count(3600) < hour)
            && (day == 0 || count(86400) < day),
        "切换频率超限"
    );
    log.push(json!(now));
    c["switches"][id] = json!(log);
    Ok(())
}
#[test]
fn maintenance_does_not_restore_a_changed_selection() {
    let mut c = json!({"bindings":{"u":{"target":"a"},"v":{"target":"a"}},"exits":{"a":{},"b":{},"private":{"dedicated":true}}});
    let mut v =
        json!({"name":"a","mode":"maintenance","to":"private","weight":1,"max":3,"reserve":1});
    assert!(configure(&mut c, &v).is_err());
    v["to"] = json!("b");
    configure(&mut c, &v).unwrap();
    assert_eq!(used(&c, "b"), 2);
    c["bindings"]["u"]["target"] = json!("direct");
    v["mode"] = json!("normal");
    configure(&mut c, &v).unwrap();
    assert_eq!(policy::actual(&c["bindings"]["u"]), "direct");
    assert_eq!(policy::actual(&c["bindings"]["v"]), "a");
}
#[test]
fn last_slot_is_reserved_once() {
    let mut c = json!({"bindings":{},"limits":{"a":{"max":2,"reserve":1,"mode":"normal"}}});
    for n in 0..102 {
        if admit(&c, "a").is_ok() {
            c["bindings"][n.to_string()] = json!({"target":"a"});
        }
    }
    assert_eq!(used(&c, "a"), 1);
    assert!(room(&c, "a", true));
}
#[test]
fn subscriptions_and_drain() {
    let mut c = json!({"bindings":{"u":{"target":"a"}},"clients":{"u":{"explicit":["a"],"subscriptions":["P"]}},"exits":{"a":{},"b":{},"x":{"dedicated":true}},"limits":{"b":{"pool":"P"},"x":{"pool":"P"}}});
    let v = json!({"name":"a","max":3,"reserve":0,"weight":1,"mode":"maintenance","to":"@pool","pool":"P","batch":1});
    configure(&mut c, &v).unwrap();
    assert_eq!(c["clients"]["u"]["allowed"], json!(["a", "b"]));
    assert_eq!(c["limits"]["a"]["to"], "b");
    assert_eq!(policy::actual(&c["bindings"]["u"]), "a");
    c["limits"]["a"]["waiting"] = json!([]);
    refresh(&mut c);
    assert_eq!(policy::actual(&c["bindings"]["u"]), "b");
    c["limits"]["b"]["locked"] = json!(true);
    refresh(&mut c);
    assert_eq!(policy::actual(&c["bindings"]["u"]), "block");
}
#[test]
fn slots() {
    let mut c = json!({"bindings":{"u":{"target":"a"}},"exits":{"a":{},"b":{}}});
    configure(
        &mut c,
        &json!({"name":"a","max":2,"reserve":1,"weight":1,"mode":"maintenance","to":"b"}),
    )
    .unwrap();
    assert!(!room(&c, "a", false) && room(&c, "a", true));
    assert_eq!(used(&c, "b"), 1);
    assert!(admit(&c, "a").is_err());
    throttle(&mut c, "u").unwrap();
    assert!(throttle(&mut c, "u").is_err());
}
