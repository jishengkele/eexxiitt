//! Compare observed network state to Incus configuration and the last approved identity.
use super::*;
use std::net::IpAddr;

fn docker(name: &str, dev: &Value, ip: IpAddr) -> bool {
    let bridge = name == "docker0"
        || name
            .strip_prefix("br-")
            .is_some_and(|s| s.len() == 12 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    bridge
        && dev["host_name"].as_str().unwrap_or("").is_empty()
        && match ip {
            IpAddr::V4(v) => v.is_private(),
            IpAddr::V6(v) => v.is_unique_local(),
        }
}
pub fn observe(row: &mut Value, network: &Value, nic: &Value) {
    let Some(n) = network.as_object().filter(|n| !n.is_empty()) else {
        return;
    };
    let mut four = vec![];
    let mut six = vec![];
    let mut extra = vec![];
    let mut main = false;
    let mut mismatch = false;
    for (iface, d) in n {
        if iface == "lo" {
            continue;
        }
        let matches = d["hwaddr"].as_str().is_some_and(|m| {
            !m.is_empty() && m.eq_ignore_ascii_case(row["mac"].as_str().unwrap_or(""))
        });
        main |= matches;
        if !matches
            && (nic["name"] == *iface || (row["port"].is_string() && row["port"] == d["host_name"]))
        {
            mismatch = true;
        }
        for addr in d["addresses"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| a["scope"] == "global" || a["scope"] == "")
        {
            let Some(ip) = addr["address"]
                .as_str()
                .and_then(|s| s.parse::<IpAddr>().ok())
            else {
                continue;
            };
            if matches {
                if ip.is_ipv4() {
                    four.push(ip.to_string())
                } else {
                    six.push(ip.to_string())
                }
            } else if !docker(iface, d, ip) {
                extra.push(format!("{iface}={ip}"));
            }
        }
    }
    let expected = nic["ipv4.address"]
        .as_str()
        .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok());
    let v6 = nic["ipv6.address"]
        .as_str()
        .and_then(|s| s.parse::<std::net::Ipv6Addr>().ok());
    if let Some(a) = expected {
        row["ip"] = json!(a)
    } else if four.len() == 1 {
        row["ip"] = json!(four[0])
    }
    if let Some(a) = v6 {
        row["ip6"] = json!(a)
    }
    let reason = if mismatch {
        Some("主网卡 MAC 不符".to_string())
    } else if !main {
        None
    } else if four.len() > 1
        || expected.is_some_and(|a| !four.is_empty() && !four.contains(&a.to_string()))
    {
        Some(format!("主网卡 IPv4 异常，实际 {}", four.join(", ")))
    } else if v6.is_some_and(|a| !six.is_empty() && six.iter().any(|s| s != &a.to_string())) {
        Some(format!("主网卡 IPv6 不符，实际 {}", six.join(", ")))
    } else if !extra.is_empty() {
        Some(format!("额外网卡 {}", extra.join(", ")))
    } else {
        None
    };
    row["observed"] = json!(main && four.len() == 1);
    row["actual4"] = json!(four);
    row["actual6"] = json!(six);
    if let Some(r) = reason {
        row["risk"] = json!(r)
    }
}
pub fn risk(row: &Value, b: &Value) -> Option<String> {
    if let Some(r) = row["risk"].as_str() {
        return Some(r.to_owned());
    }
    if b.is_object() {
        for k in ["mac", "bridge", "ip"] {
            if row[k].as_str().is_some_and(|s| !s.is_empty()) && b[k] != row[k] {
                return Some(format!("已登记的 {k} 发生变化"));
            }
        }
        if b["dual"] == true
            && row["actual6"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v != &b["ip6"]))
        {
            return Some("双栈主地址发生变化".into());
        }
    }
    None
}
pub fn ready(row: &Value) -> bool {
    row["status"] == "Running"
        && row["observed"] == true
        && row["bridge"].as_str().is_some_and(|s| !s.is_empty())
}
pub fn scan(c: &mut Value, rows: &[Value]) {
    let mut roster = serde_json::Map::new();
    for row in rows.iter().filter(|r| r["status"] == "Running") {
        let Some(id) = row["id"].as_str().filter(|s| !s.is_empty()) else {
            continue;
        };
        let b = &c["bindings"][id];
        let baseline = if b.is_object() { b } else { &c["roster"][id] };
        let mut reason = risk(row, baseline);
        if b.is_object()
            && row["actual4"].as_array().is_some_and(Vec::is_empty)
            && row["mac"] == b["mac"]
        {
            let misses = (c["misses"][id].as_u64().unwrap_or(0) + 1).min(2);
            c["misses"][id] = json!(misses);
            if misses >= 2 && reason.is_none() {
                reason = Some("连续两次未观察到主 IPv4".into());
            }
        } else if let Some(m) = c["misses"].as_object_mut() {
            m.remove(id);
        }
        if let Some(reason) = reason {
            if !c["holds"][id].is_object() {
                c["holds"][id] = json!({"reason":reason,"at":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()});
            }
        }
        if c["holds"][id].is_object() {
            if let Some(auth) = c["clients"].as_object_mut() {
                auth.remove(id);
            }
            c["excluded"][id] = json!(true);
            if c["bindings"][id].is_object() {
                c["bindings"][id]["held"] = json!(true);
            }
        }
        if ready(row) || c["holds"][id].is_object() {
            roster.insert(id.into(),json!({"name":row["name"],"project":row["project"],"ip":row["ip"],"mac":row["mac"],"bridge":row["bridge"]}));
        }
    }
    c["roster"] = Value::Object(roster);
}
pub fn release(c: &mut Value, v: &Value) -> Result<()> {
    let inv = list()?;
    let ids = v["ids"].as_array().context("请选择实例")?;
    ensure!(!ids.is_empty(), "请选择实例");
    for id in ids {
        let id = id.as_str().context("UUID 无效")?;
        ensure!(c["holds"][id].is_object(), "实例未隔离");
        let row = inv
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .context("实例不存在")?;
        ensure!(
            ready(row) && risk(row, &c["bindings"][id]).is_none(),
            "主网卡或额外地址仍异常，请先修复网络"
        );
        c["holds"].as_object_mut().unwrap().remove(id);
        if let Some(b) = c["bindings"][id].as_object_mut() {
            b.remove("held");
        }
        c["roster"][id] = row.clone();
    }
    Ok(())
}
#[test]
fn static_and_extra_networks() {
    let nic = json!({"name":"eth0","ipv4.address":"10.0.0.1"});
    let mut n = json!({"eth0":{"hwaddr":"a","addresses":[{"scope":"global","address":"10.0.0.1"}]},"docker0":{"addresses":[{"scope":"global","address":"172.17.0.1"}]}});
    let check = |net: &Value| {
        let mut row = json!({"mac":"a"});
        observe(&mut row, net, &nic);
        row
    };
    assert!(check(&n)["risk"].is_null());
    n["wg0"] = n["docker0"].clone();
    assert!(check(&n)["risk"].is_string());
    n.as_object_mut().unwrap().remove("wg0");
    n["eth0"]["addresses"][0]["address"] = json!("10.0.0.2");
    assert!(check(&n)["risk"].is_string());
}

#[test]
fn hold_revokes_and_stays_after_address_is_restored() {
    let mut c=json!({"bindings":{"u":{"ip":"10.0.0.2","mac":"a","bridge":"br0"}},"clients":{"u":{"allowed":["direct"]}}});
    let mut row=json!({"id":"u","name":"vm","project":"default","status":"Running","observed":true,"mac":"a","bridge":"br0","ip":"10.0.0.3"});
    scan(&mut c, &[row.clone()]);
    assert_eq!(c["bindings"]["u"]["ip"], "10.0.0.2");
    assert!(c["clients"]["u"].is_null());
    assert_eq!(c["bindings"]["u"]["held"], true);
    row["ip"]=json!("10.0.0.2");
    scan(&mut c,&[row]);
    assert!(c["holds"]["u"].is_object());
    assert_eq!(c["excluded"]["u"],true);
}
