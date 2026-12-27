//! Change only exit references. Names of groups, users, pools and credentials
//! may be identical to an exit name and must not be rewritten.
use anyhow::{ensure, Result};
use serde_json::{json, Value};

fn replace(v: &mut Value, old: &str, new: &str) {
    if v.as_str() == Some(old) {
        *v = json!(new);
    }
}

fn refs(v: &mut Value, old: &str, new: &str) {
    for key in ["target", "backup", "standby", "home", "redirect", "to"] {
        if let Some(field) = v.get_mut(key) {
            replace(field, old, new);
        }
    }
    for key in ["allowed", "explicit", "members"] {
        if key == "members" && v["scope"] != "exits" {
            continue;
        }
        if let Some(items) = v.get_mut(key).and_then(Value::as_array_mut) {
            for item in items {
                replace(item, old, new);
            }
        }
    }
    if let Some(rules) = v.get_mut("rules").and_then(Value::as_array_mut) {
        for rule in rules {
            refs(rule, old, new);
        }
    }
}

pub fn exit(c: &mut Value, old: &str, new: &str) -> Result<()> {
    ensure!(crate::network::exit_name(new), "出口名称无效或为保留名称");
    ensure!(c["exits"][old].is_object(), "原出口不存在，请刷新");
    ensure!(old != new && c["exits"].get(new).is_none(), "名称未改变或已被使用");
    if let Some(overrides)=c["protection"]["exits"].as_object_mut(){
        if let Some(item)=overrides.remove(old){overrides.insert(new.into(),item);}
    }
    for key in ["exits", "limits", "bad", "pairs"] {
        if let Some(map) = c.get_mut(key).and_then(Value::as_object_mut) {
            ensure!(!map.contains_key(new), "目标名称仍有配置，请换一个名称");
            if let Some(item) = map.remove(old) {
                map.insert(new.to_owned(), item);
            }
        }
    }
    for key in ["bindings", "clients", "limits", "pairs"] {
        if let Some(map) = c.get_mut(key).and_then(Value::as_object_mut) {
            for item in map.values_mut() {
                refs(item, old, new);
            }
        }
    }
    for key in ["access", "enroll"] {
        if let Some(item) = c.get_mut(key) {
            refs(item, old, new);
        }
    }
    for path in ["/govern", "/undo/govern"] {
        if let Some(g) = c.pointer_mut(path) {
            refs(g, old, new);
            if let Some(pools) = g.get_mut("pools").and_then(Value::as_object_mut) {
                for pool in pools.values_mut() {
                    refs(pool, old, new);
                }
            }
        }
    }
    c["version"] = json!(crate::policy::version(c) + 1);
    Ok(())
}

#[test]
fn preserves_slot_and_unrelated_strings() {
    let mut c = json!({
        "exits":{"a":{"slot":2,"password":"a"},"b":{"slot":1}},
        "bindings":{"i":{"target":"a","name":"a","rules":[{"target":"a"}]}},
        "clients":{"i":{"allowed":["direct","a"],"explicit":["a"],"key":"a"}},
        "limits":{"a":{"pool":"a"},"b":{"to":"a"}},
        "access":{"allowed":["a"]},
        "govern":{"rules":[{"scope":"exits","members":["a"]},{"scope":"ids","members":["a"]}]},
        "undo":{"govern":{"pools":{"a":{"backup":"a"}}}}
    });
    for bad in ["", "direct", "block", "a", "b", "x/y"] {
        assert!(exit(&mut c,"a",bad).is_err());
    }
    exit(&mut c,"a","renamed").unwrap();
    assert_eq!(c["exits"]["renamed"],json!({"slot":2,"password":"a"}));
    assert_eq!(c["bindings"]["i"],json!({"target":"renamed","name":"a","rules":[{"target":"renamed"}]}));
    assert_eq!(c["clients"]["i"],json!({"allowed":["direct","renamed"],"explicit":["renamed"],"key":"a"}));
    assert_eq!(c["limits"]["b"]["to"],"renamed");
    assert_eq!(c["limits"]["renamed"]["pool"],"a");
    assert_eq!(c["access"]["allowed"][0],"renamed");
    assert_eq!(c["govern"]["rules"][0]["members"][0],"renamed");
    assert_eq!(c["govern"]["rules"][1]["members"][0],"a");
    assert_eq!(c["undo"]["govern"]["pools"]["a"]["backup"],"renamed");
    exit(&mut c,"renamed","🇯🇵 日本家宽").unwrap();
    assert_eq!(c["clients"]["i"]["allowed"][1],"🇯🇵 日本家宽");
}
