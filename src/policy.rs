use super::*;
use crate::engine::field;
use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
};
pub static BUILTIN: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("../catalog.json")).unwrap());
pub fn catalog(c: &Value) -> &Value {
    if c["catalog"].is_object() {
        &c["catalog"]
    } else {
        &BUILTIN
    }
}
fn app<'a>(c: &'a Value, k: &str) -> &'a Value {
    let row = &c["govern"]["custom"][k];
    if row.is_object() {
        row
    } else {
        &catalog(c)["apps"][k]
    }
}
pub fn pending() -> Result<Value> {
    let raw = fs::read(format!("{DATA}/pending.json"))?;
    ensure!(raw.len() < 1048576, "规则包过大");
    let v: Value = serde_json::from_slice(&raw)?;
    use sha2::{Digest, Sha256};
    ensure!(
        v["digest"] == hex::encode(Sha256::digest(v["apps"].to_string().as_bytes())),
        "规则包摘要不一致"
    );
    ensure!(
        v["apps"].as_object().context("应用格式无效")?.len() >= 97,
        "规则包不完整"
    );
    Ok(v)
}
pub fn library(c: &Value) -> Value {
    let next = pending().ok();
    json!({"catalog":catalog(c),"pending":next,"govern":c["govern"],"undo":c["undo"].is_object(),"version":version(c)})
}
pub fn version(c: &Value) -> u64 {
    c["version"].as_u64().unwrap_or(0)
}
pub fn configure(c: &mut Value, v: &Value) -> Result<()> {
    ensure!(
        v["version"].as_u64() == Some(version(c)),
        "配置已变更，请刷新"
    );
    let undo = json!({"govern":c["govern"],"catalog":c["catalog"]});
    match v["mode"].as_str().unwrap_or("edit") {
        "rollback" => {
            ensure!(c["undo"].is_object(), "没有可回退版本");
            c["govern"] = c["undo"]["govern"].clone();
            c["catalog"] = c["undo"]["catalog"].clone();
        }
        "update" => {
            let next = pending()?;
            ensure!(v["digest"] == next["digest"], "更新内容已变更，请重新预览");
            c["catalog"] = next;
        }
        "edit" => {
            let g = &v["govern"];
            ensure!(
                g["rules"].is_array() && g["custom"].is_object(),
                "缺少规则或应用"
            );
            let mut next = g.clone();
            for r in next["rules"].as_array_mut().unwrap() {
                if let Some(name) = r["pool"].as_str().filter(|n| !n.is_empty()) {
                    let pool = &g["pools"][name];
                    ensure!(pool.is_object(), "引用的出口组不存在");
                    r["target"] = pool["target"].clone();
                    r["backup"] = pool["backup"].clone();
                }
            }
            c["govern"] = next;
        }
        _ => bail!("未知操作"),
    }
    c["undo"] = undo;
    c["version"] = json!(version(c) + 1);
    Ok(())
}
pub fn valid_domain(s: &str) -> bool {
    let d = s.strip_prefix('=').unwrap_or(s);
    d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
}
pub fn uses(c: &Value, name: &str) -> bool {
    c["govern"]["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|r| {
            r["enabled"] != false
                && (r["target"] == name || r["backup"] == name)
                && r["backup"].as_str().is_some_and(|s| !s.is_empty())
        })
}
pub fn actual<'a>(b: &'a Value) -> &'a str {
    if let Some(dst) = b["redirect"].as_str() {
        return dst;
    }
    if b["failed_over"] == true {
        b["backup"].as_str().unwrap_or("block")
    } else {
        b["target"].as_str().unwrap_or("block")
    }
}
fn scope(c: &Value, id: &str, b: &Value, r: &Value) -> bool {
    let has = |k: &str| {
        r["members"]
            .as_array()
            .is_some_and(|a| a.iter().any(|n| n == k))
    };
    let g = &c["govern"]["groups"];
    match r["scope"].as_str() {
        Some("all") => true,
        Some("ids") => has(id),
        Some("project") => has(b["project"].as_str().unwrap_or("")),
        Some("exits") => has(b["target"].as_str().unwrap_or("")) || has(actual(b)),
        Some("protected") => [actual(b), b["target"].as_str().unwrap_or("")]
            .iter()
            .any(|n| c["exits"][*n]["protected"] == true),
        Some("group") => g.as_object().into_iter().flatten().any(|(name, ids)| {
            has(name) && ids.as_array().is_some_and(|a| a.iter().any(|n| n == id))
        }),
        _ => false,
    }
}
#[derive(Clone, Default)]
pub struct Plan {
    pub domains: HashMap<String, (usize, String, String)>,
    pub nets: Vec<(String, String)>,
    pub rules: Vec<String>,
}
impl Plan {
    pub fn lookup(&self, domain: &str) -> Option<(&str, &str)> {
        let mut best = self.domains.get(&format!("={domain}"));
        let mut d = domain;
        loop {
            if let Some(row) = self.domains.get(d) {
                if best.is_none_or(|b| row.0 < b.0) {
                    best = Some(row)
                }
            }
            if let Some((_, s)) = d.split_once('.') {
                d = s;
            } else {
                break;
            }
        }
        best.map(|(_, t, a)| (t.as_str(), a.as_str()))
    }
}
fn entries(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}
pub fn compile(c: &Value) -> Result<(HashMap<String, Plan>, Value)> {
    let g = &c["govern"];
    let mut plans = HashMap::new();
    let mut warnings = Vec::new();
    let mut names = HashSet::new();
    let mut counts = serde_json::Map::new();
    for (id, b) in c["bindings"].as_object().into_iter().flatten() {
        for k in ["target", "backup", "standby"] {
            if let Some(n) = b[k].as_str() {
                ensure!(
                    c["exits"][n]["dedicated"] != true
                        && (matches!(n, "direct" | "block") || c["exits"][n].is_object()),
                    "已有实例引用专用或不存在的出口"
                )
            }
        }
        ensure!(!id.is_empty(), "实例标识为空");
    }
    for (k, row) in g["custom"].as_object().into_iter().flatten() {
        ensure!(
            k.starts_with("user_") && k.len() <= 64 && !catalog(c)["apps"][k].is_object(),
            "自定义应用 ID 冲突"
        );
        field(row, "name")?;
        ensure!(
            entries(&row["domains"]).count() + entries(&row["networks"]).count() > 0,
            "自定义应用不能为空"
        );
        for d in entries(&row["domains"]) {
            let d = d.as_str().context("域名格式")?;
            ensure!(
                valid_domain(d)
                    && !matches!(
                        d,
                        "cloudflare.net"
                            | "cloudflare.com"
                            | "amazonaws.com"
                            | "cloudfront.net"
                            | "com.cn"
                            | "co.uk"
                    ),
                "域名无效或范围过大：{d}"
            )
        }
        for net in entries(&row["networks"]) {
            let n: ipnet::IpNet = net.as_str().context("网段格式")?.parse()?;
            ensure!(n.prefix_len() > 0, "不允许默认路由作为应用规则")
        }
    }
    for (name, pool) in g["pools"].as_object().into_iter().flatten() {
        let target = field(pool, "target")?;
        let backup = pool["backup"].as_str().unwrap_or("");
        ensure!(
            !name.trim().is_empty()
                && name.len() <= 96
                && c["exits"][target].is_object()
                && target != backup
                && (backup.is_empty() || c["exits"][backup].is_object()),
            "出口组 {name} 主备无效"
        );
    }
    ensure!(entries(&g["rules"]).count() <= 128, "策略上限 128 条");
    for (id, b) in c["bindings"].as_object().into_iter().flatten() {
        if b["held"] != true
            && (b["strict"] == true || b["dual"] == true || actual(b) != "direct")
        {
            plans.insert(id.clone(), Plan::default());
        }
    }
    let mut order: Vec<_> = entries(&g["rules"]).collect();
    order.sort_by_key(|r| r["target"] != "block");
    for (rank, r) in order.iter().enumerate() {
        let name = field(r, "name")?;
        ensure!(names.insert(name), "策略名称重复");
        let target = field(r, "target")?;
        ensure!(
            matches!(target, "block" | "direct") || c["exits"][target].is_object(),
            "策略 {name} 引用不存在的出口"
        );
        let backup = r["backup"].as_str().unwrap_or("");
        if !backup.is_empty() {
            ensure!(
                backup != target
                    && c["exits"][target].is_object()
                    && c["exits"][backup].is_object(),
                "专用主备无效"
            )
        }
        ensure!(
            matches!(
                r["scope"].as_str(),
                Some("all" | "ids" | "project" | "exits" | "group" | "protected")
            ),
            "未知策略范围"
        );
        if !matches!(r["scope"].as_str(), Some("all" | "protected")) {
            ensure!(entries(&r["members"]).count() > 0, "未选择范围")
        }
        if r["scope"] == "exits" {
            for n in entries(&r["members"]) {
                let n = n.as_str().context("出口范围")?;
                ensure!(
                    n == "direct" || c["exits"][n].is_object(),
                    "范围引用了已删除出口"
                )
            }
        }
        if r["scope"] == "group" {
            for n in entries(&r["members"]) {
                ensure!(
                    g["groups"][n.as_str().unwrap_or("")].is_array(),
                    "找不到实例组"
                )
            }
        }
        let mut apps: Vec<&str> = entries(&r["apps"]).filter_map(Value::as_str).collect();
        for (k, a) in catalog(c)["apps"].as_object().unwrap() {
            if entries(&r["categories"]).any(|cat| cat == &a["category"]) {
                apps.push(k)
            }
        }
        apps.sort_unstable();
        apps.dedup();
        ensure!(!apps.is_empty(), "策略未选择应用");
        for k in &apps {
            ensure!(app(c, k).is_object(), "应用已不存在：{k}")
        }
        if r["enabled"] == false {
            continue;
        }
        let dest = if !backup.is_empty() && c["bad"][target] == true {
            if c["bad"][backup] == false {
                backup
            } else {
                "block"
            }
        } else {
            target
        };
        let dest = ops::route(c, dest);
        let mut affected = 0;
        for (id, b) in c["bindings"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(id, b)| scope(c, id, b, r))
        {
            if b["held"] == true || b["target"] == "block" {
                continue;
            }
            affected += 1;
            let p = plans.entry(id.clone()).or_insert_with(Plan::default);
            p.rules.push(name.to_owned());
            for k in &apps {
                let a = app(c, k);
                for d in entries(&a["domains"]) {
                    let d = d.as_str().context("无效域名")?;
                    ensure!(valid_domain(d), "域名无效：{d}");
                    if let Some((_, prev, _)) = p.domains.get(d) {
                        if prev != dest && warnings.len() < 20 {
                            warnings.push(format!("{name} 的 {d} 被更高优先级覆盖"))
                        }
                    } else {
                        p.domains
                            .insert(d.into(), (rank, dest.into(), k.to_string()));
                    }
                }
                for net in entries(&a["networks"]) {
                    let n: ipnet::IpNet = net.as_str().context("网段格式")?.parse()?;
                    if n.prefix_len() > 0 {
                        p.nets.push((n.to_string(), dest.into()));
                    }
                }
            }
        }
        counts.insert(name.into(), json!(affected));
    }
    warnings.sort();
    warnings.dedup();
    let report = json!({"counts":counts,"instances":plans.len(),"warnings":warnings});
    Ok((plans, report))
}
pub fn explain(c: &Value, v: &Value) -> Result<Value> {
    let id = field(v, "id")?;
    let b = &c["bindings"][id];
    ensure!(b.is_object(), "尚未接管");
    let d = field(v, "domain")?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    ensure!(valid_domain(&d), "域名格式");
    let (plans, _) = compile(c)?;
    let hit = plans.get(id).and_then(|p| p.lookup(&d));
    let target = hit.map_or(
        if b["held"] == true && b["direct_only"] == true { "direct" } else if b["held"] == true || b["strict"] == true {
            "block"
        } else {
            actual(b)
        },
        |h| h.0,
    );
    Ok(
        json!({"target":target,"app":hit.map(|h|h.1),"default":actual(b),"rules":plans.get(id).map(|p|&p.rules),"domain":d}),
    )
}
#[test]
fn dns_follows_effective_binding_without_editing_grants() {
    for kind in ["ss", "socks5", "vless", "vless-ws", "http", "https", "wg"] {
        let c=json!({"exits":{"a":{"kind":kind,"doh":false},"b":{}},
            "bindings":{"native":{"target":"direct"},"x":{"target":"a"},
            "y":{"target":"a","failed_over":true,"backup":"b"},
            "z":{"target":"a","redirect":"block"},"held":{"target":"a","held":true},
            "blocked":{"target":"block"}}});
        let (plans,_)=compile(&c).unwrap();
        assert_eq!(plans.len(),4);
        for id in ["x","y","z","blocked"] {assert!(plans.contains_key(id));}
        assert_eq!(actual(&c["bindings"]["y"]),"b");
        assert_eq!(actual(&c["bindings"]["z"]),"block");
    }
}
#[test]
fn ordering() {
    let c = json!({"exits":{"a":{},"b":{}},"bindings":{"id":{"target":"a"}},"govern":{"rules":[{"name":"first","scope":"all","apps":["okx"],"target":"b"},{"name":"ban","scope":"all","apps":["okx"],"target":"block"}]}});
    let (p, _) = compile(&c).unwrap();
    assert_eq!(p["id"].lookup("www.okx.com").unwrap().0, "block");
    assert!(p["id"].lookup("notokx.com").is_none());
}

#[test]
fn reusable_exit_pair_tracks_health_and_rejects_stale_edits() {
    let mut c = json!({"exits":{"a":{},"b":{}},"bindings":{"id":{"target":"direct"}}});
    let v = json!({"version":0,"govern":{"custom":{},"pools":{"p":{"target":"a","backup":"b"}},"rules":[{"pool":"p","scope":"all","name":"markets","apps":["okx"]}]}});
    configure(&mut c, &v).unwrap();
    assert!(configure(&mut c, &v).is_err());
    assert!(uses(&c, "b"));
    for (bad, expected) in [
        (json!({}), "a"),
        (json!({"a":true}), "block"),
        (json!({"a":true,"b":false}), "b"),
    ] {
        c["bad"] = bad;
        let (plans, _) = compile(&c).unwrap();
        assert_eq!(plans["id"].lookup("okx.com").unwrap().0, expected);
    }
}
