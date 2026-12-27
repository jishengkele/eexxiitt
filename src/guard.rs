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
    let filtered;
    let network=if row["routed6"].is_object(){
        filtered=routed::filter(row,network);
        &filtered
    }else{network};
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
        if row["risk"]!="受信 IPv6 网卡地址或 MAC 不符" {row["risk"] = json!(r)}
    }
}
pub fn risk(row: &Value, b: &Value) -> Option<String> {
    if let Some(r) = row["risk"].as_str() {
        return Some(r.to_owned());
    }
    if b.is_object() {
        if b["routed6"].is_object() && !routed::same(&row["routed6"],&b["routed6"]){
            return Some("受信 IPv6 网卡身份变化".into());
        }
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
// A hold always revokes the client. Direct IPv4 is a separate, narrowly
// scoped exception, recomputed from Incus inventory, never from a guest file.
pub(crate) fn eligible(row: &Value, b: &Value, rows: &[Value]) -> bool {
    ready(row)
        && b.is_object()
        && b["target"] != "block"
        && row["port"].as_str().is_some_and(|p| !p.is_empty())
        && ["ip", "mac", "bridge"]
            .iter()
            .all(|k| row[*k] == b[*k] && row[*k].as_str().is_some_and(|s| !s.is_empty()))
        && row["actual4"] == json!([b["ip"]])
        && (b["dual"] != true
            || row["actual6"]
                .as_array()
                .is_some_and(|a| a.iter().all(|v| v == &b["ip6"])))
        && rows.iter().all(|r| {
            r["id"] == row["id"]
                || r["bridge"] != row["bridge"]
                || (r["mac"] != row["mac"]
                    && r["ip"] != row["ip"]
                    && !r["actual4"]
                        .as_array()
                        .is_some_and(|a| a.contains(&row["ip"])))
        })
}

fn leased(row: &Value) -> bool {
    let Some(br) = row["bridge"]
        .as_str()
        .filter(|b| crate::network::valid(b) && !b.starts_with('-'))
    else {
        return false;
    };
    let Ok(raw) = run("incus", &["network", "list-leases", br, "-f", "json"], "") else {
        return false;
    };
    let Ok(leases) = serde_json::from_str::<Vec<Value>>(&raw) else {
        return false;
    };
    leases
        .iter()
        .any(|l| l["type"] == "dynamic" && l["hwaddr"] == row["mac"] && l["address"] == row["ip"])
}

// A changed address can precede the new boot time and host veth in Incus.
// Keep the last approved identity separate from the live forwarding port.
pub(crate) fn incarnation(row: &Value) -> Value {
    json!({"boot":row["boot"],"port":row["port"],"generation":row["generation"]})
}

// Return true only while the independent emergency drop must stay installed.
fn awaiting_lease(
    c: &mut Value,
    row: &Value,
    rows: &[Value],
    id: &str,
    now: u64,
    lease: impl FnOnce(&Value) -> bool,
) -> bool {
    let b = &c["bindings"][id];
    let h = &c["holds"][id];
    if !b.is_object() || h["locked"] == true || b["target"] == "block" {
        return false;
    }
    let previous = &c["verified_boot"][id];
    let old_boot = if previous["boot"].is_string() {
        &previous["boot"]
    } else {
        &h["boot"]
    };
    let old_port = if previous["port"].is_string() {
        &previous["port"]
    } else {
        &h["observed"]["port"]
    };
    let changed = row["ip"] != b["ip"] && ready(row);
    let provisional = h["lease_pending"].as_u64();
    if !changed && provisional.is_none() {
        return false;
    }
    let collision = rows.iter().any(|v| {
        v["id"] != id
            && v["bridge"] == row["bridge"]
            && (v["mac"] == row["mac"]
                || v["ip"] == row["ip"]
                || v["actual4"]
                    .as_array()
                    .is_some_and(|a| a.contains(&row["ip"])))
    }) || c["bindings"]
        .as_object()
        .into_iter()
        .flatten()
        .any(|(j, v)| {
            j != id
                && v["bridge"] == row["bridge"]
                && (v["mac"] == row["mac"] || v["ip"] == row["ip"])
        });
    let expired = provisional.is_some_and(|t| now < t || now - t >= 45);
    let valid = row["risk"].is_null()
        && row["static4"] != true
        && row["mac"] == b["mac"]
        && row["bridge"] == b["bridge"]
        && row["actual4"] == json!([row["ip"]])
        && row["ip"]
            .as_str()
            .is_some_and(|v| v.parse::<std::net::Ipv4Addr>().is_ok())
        && (b["dual"] != true
            || row["actual6"]
                .as_array()
                .is_some_and(|a| a.iter().all(|v| v == &b["ip6"])));
    let may_review = h["reason"]
        .as_str()
        .is_some_and(|v| v.starts_with("额外网卡 "))
        || h["manual_direct"] == true
        || h["dhcp_review"] == true
        || h["lease_verified_at"].is_number();
    let different_candidate = h["candidate_ip"].is_string() && h["candidate_ip"] != row["ip"];
    if !changed || !valid || !may_review || collision || expired || different_candidate {
        if provisional.is_some() {
            if !ready(row)
                && !expired
                && row["risk"].is_null()
                && row["mac"] == b["mac"]
                && row["bridge"] == b["bridge"]
            {
                return true;
            }
            let h = &mut c["holds"][id];
            h["locked"] = json!(true);
            h["escalation"] = json!("新地址未通过启动及租约核验");
        }
        return false;
    }
    let newer = old_boot
        .as_str()
        .zip(row["boot"].as_str())
        .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && a != b);
    let port_changed = old_port
        .as_str()
        .zip(row["port"].as_str())
        .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && a != b);
    let sample = incarnation(row);
    let stable =
        h["candidate_boot"] == sample && provisional.is_some() && h["candidate_ip"] == row["ip"];
    if !newer || !port_changed || !stable || !lease(row) {
        let h = &mut c["holds"][id];
        h["candidate_ip"] = row["ip"].clone();
        h["candidate_boot"] = sample;
        return true;
    }
    for key in ["ip", "actual4", "port"] {
        c["bindings"][id][key] = row[key].clone();
    }
    c["holds"][id]["lease_verified_at"] = json!(now);
    false
}

fn update_hold(c: &mut Value, row: &Value, rows: &[Value], id: &str) {
    let extra = |v: &Value| v.as_str().is_some_and(|s| s.starts_with("额外网卡 "));
    let waiting = awaiting_lease(c, row, rows, id, health::stamp(), leased);
    let h = &c["holds"][id];
    let restarted = row["boot"].is_string() && h["boot"].is_string() && row["boot"] != h["boot"];
    let b = &c["bindings"][id];
    let safe = eligible(row, b, rows);
    let clear = row["risk"].is_null();
    let changed = ["ip", "mac", "bridge"]
        .iter()
        .any(|k| row[*k].as_str().is_some_and(|s| !s.is_empty()) && row[*k] != b[*k]);
    let severe = b.is_object()
        && ((changed && ready(row)) || (!clear && !extra(&row["risk"])) || (ready(row) && !safe));
    let direct = !waiting
        && !severe
        && safe
        && (clear || extra(&row["risk"]))
        && h["locked"] != true
        && (extra(&h["reason"])
            || h["manual_direct"] == true
            || h["lease_verified_at"].is_number());
    let mode = if !b.is_object() {
        "unbound"
    } else if direct {
        "direct"
    } else {
        "full"
    };
    let phase = if !b.is_object() { "未接管 · 禁止落地" } else if waiting {
        "等待启动与 DHCP 核验"
    } else if !ready(row) && !severe {
        "启动 / 重装初始化"
    } else if direct && clear {
        "待管理员复核"
    } else if direct {
        "落地隔离"
    } else {
        "完全隔离"
    };
    let h = &mut c["holds"][id];
    if waiting {
        if !h["lease_pending"].is_number() {
            h["lease_pending"] = json!(health::stamp());
        }
    } else {
        for k in ["lease_pending", "candidate_ip", "candidate_boot"] {
            h.as_object_mut().unwrap().remove(k);
        }
    }
    if severe && !waiting && h["locked"] != true {
        h["locked"] = json!(true);
        h["escalation"] = row["risk"]
            .as_str()
            .map_or(json!("身份变化或地址冲突"), |s| json!(s));
    }
    if !waiting && !severe && ready(row) && row["boot"].is_string() {
        if restarted {
            h["rechecked_at"] = json!(health::stamp());
        }
        h["boot"] = row["boot"].clone();
    }
    if row["generation"].is_string() {
        if h["generation"].is_string() && h["generation"] != row["generation"] {
            h["rebuilt_at"] = json!(health::stamp());
        }
        h["generation"] = row["generation"].clone();
    }
    h["mode"] = json!(mode);
    h["phase"] = json!(phase);
    if direct {
        c["verified_boot"][id] = incarnation(row);
    }
    if c["bindings"][id].is_object() {
        c["bindings"][id]["held"] = json!(true);
        c["bindings"][id]["direct_only"] = json!(direct);
    }
}

pub fn set_mode(c: &mut Value, v: &Value) -> Result<()> {
    let inv = list()?;
    let rows = inv.as_array().context("实例清单不可用")?;
    let ids = v["ids"].as_array().context("请选择实例")?;
    ensure!(ids.len() == 1, "请逐台复核");
    let id = ids[0].as_str().context("UUID 无效")?;
    let r = rows.iter().find(|r| r["id"] == id).context("实例不存在")?;
    let b = &c["bindings"][id];
    ensure!(
        b.is_object() && v["confirm"] == key(r),
        "身份已变化或未接管，请刷新"
    );
    ensure!(r["status"] == "Running", "请先启动实例再调整隔离级别");
    let full = v["mode"] == "full";
    ensure!(
        full || (v["mode"] == "direct"
            && c["holds"][id].is_object()
            && eligible(r, b, rows)
            && r["risk"]
                .as_str()
                .is_none_or(|x| x.starts_with("额外网卡 "))),
        "主网卡异常或地址冲突"
    );
    if !c["holds"][id].is_object() {
        c["holds"][id] = json!({"at":health::stamp(),"reason":"管理员完全隔离","previous":{"mac":b["mac"],"ip":b["ip"],"bridge":b["bridge"],"target":b["target"]},"observed":r});
    }
    c["holds"][id]["locked"] = json!(full);
    c["holds"][id]["manual_direct"] = json!(!full);
    c["holds"][id]["reviewed"] = json!(health::stamp());
    let mut observed = c.clone();
    // Administrative action is scoped to this UUID. A complete inventory is
    // still required for uniqueness checks.
    observed["excluded"][id] = json!(true);
    if let Some(clients) = observed["clients"].as_object_mut() {
        clients.remove(id);
    }
    update_hold(&mut observed, r, rows, id);
    for field in [
        "bindings",
        "clients",
        "holds",
        "excluded",
        "roster",
        "verified_boot",
    ] {
        if let Some(value) = observed[field].get(id) {
            c[field][id] = value.clone();
        } else if let Some(map) = c[field].as_object_mut() {
            map.remove(id);
        }
    }
    ensure!(
        full || c["bindings"][id]["direct_only"] == true,
        "主网卡尚未通过核验"
    );
    Ok(())
}
// Only a missing observation is eligible for startup grace. Persist the
// deadline and approved route separately so a daemon restart cannot reset it.
fn check_vm(c:&mut Value,row:&Value,rows:&[Value],id:&str,now:u64,reason:&mut Option<String>)->bool {
    let b=&c["bindings"][id];
    let prior=&c["vm_wait"][id];
    if row["kind"]!="virtual-machine" || c["holds"][id].is_object() ||
        (!row["routed6"].is_object() && !b["routed6"].is_object()) {return false}
    let active=row["status"]=="Running" || row["pending"]==true;
    let missing=row["waiting6"]==true || !ready(row);
    let verified=&c["verified_boot"][id];
    let new_boot=!verified.is_object() || verified["boot"]!=row["boot"] ||
        verified["generation"]!=row["generation"];
    let mut wait;
    // Incus can drop volatile port names before publishing Stopped.
    // Keep the gate and original deadline until the next complete snapshot.
    let pending_port=row["pending"]==true && row["status"]=="Pending" && row["risk"].is_null();
    let soft=pending_port || reason.is_none() || (row["waiting6"]==true && reason.as_deref()==Some("受信 IPv6 网卡未核验")
        && (!b.is_object() || (routed::same(&row["routed6"],&b["routed6"]) &&
            ["mac","bridge","ip"].iter().all(|k|row[*k]==b[*k] || row[*k]==""))));
    if !active {
        wait=json!({"stopped":true});
    } else if !soft {
        wait=Value::Null;
    // A clean shutdown can remove the routed address before Incus changes
    // Running to Stopped. Gate immediately, without revoking a verified grant.
    } else if !prior.is_object() && !new_boot && row["waiting6"]!=true {
        return false;
    } else {
        let start=prior["since"].as_u64().unwrap_or(now);
        let same_boot=prior["boot"]==row["boot"];
        let complete=!pending_port && !missing && (!b.is_object() || eligible(row,b,rows));
        let draining=!new_boot && (prior["draining"]==true || !prior.is_object());
        if now.saturating_sub(start)>=if draining {15}else{120} || now<start {
            *reason=Some("KVM 启动网络核验超时".to_string());
            wait=Value::Null;
        } else if complete && same_boot && prior["sample"].as_u64().is_some_and(|s|now>s)
            && prior["identity"]==vm_identity(row) {
            wait=Value::Null;
        } else {
            wait=json!({"since":start,"boot":row["boot"]});
            if draining { wait["draining"]=json!(true); }
            if complete {
                wait["sample"]=json!(now);
                wait["identity"]=vm_identity(row);
            }
            address_watch::retry_lease();
        }
    }
    if wait.is_object(){
        c["vm_wait"][id]=wait;
        if c["bindings"][id].is_object(){c["bindings"][id]["held"]=json!(true);}
        return true
    }
    if let Some(m)=c["vm_wait"].as_object_mut(){
        if m.remove(id).is_some(){
            if let Some(binding)=c["bindings"].get_mut(id).and_then(Value::as_object_mut){binding.remove("held");}
        }
    }
    false
}
fn vm_identity(r:&Value)->Value{
    json!([r["ip"],r["bridge"],r["port"],r["mac"],r["routed6"],r["generation"]])
}
pub fn scan(c: &mut Value, rows: &[Value]) {
    let mut roster = serde_json::Map::new();
    // Keep verified_boot until the binding is removed from a complete inventory.
    if let Some(m) = c["misses"].as_object_mut() {
        m.retain(|id, _| {
            rows.iter()
                .any(|r| r["id"] == *id && r["status"] == "Running")
        });
    }
    for row in rows.iter().filter(|r| r["status"] == "Running" || r["kind"]=="virtual-machine") {
        let Some(id) = row["id"].as_str().filter(|s| !s.is_empty()) else {
            continue;
        };
        let b = &c["bindings"][id];
        let baseline = if b.is_object() { b } else { &c["roster"][id] };
        let mut reason = risk(row, baseline);
        if check_vm(c,row,rows,id,health::stamp(),&mut reason){continue;}
        if row["status"]!="Running" && reason.as_deref()!=Some("KVM 启动网络核验超时"){continue;}
        let b=&c["bindings"][id];
        let baseline=if b.is_object(){b}else{&c["roster"][id]};
        let previous = json!({"ip":baseline["ip"],"mac":baseline["mac"],"bridge":baseline["bridge"],"target":baseline["target"]});
        if b.is_object()
            && row["actual4"].as_array().is_some_and(Vec::is_empty)
            && row["mac"] == b["mac"]
        {
            let now = health::stamp();
            let since = c["misses"][id]["since"]
                .as_u64()
                .filter(|t| *t <= now)
                .unwrap_or(now);
            c["misses"][id] = json!({"since":since});
            if now.saturating_sub(since) >= 45 && reason.is_none() {
                reason = Some("持续 45 秒未观察到主 IPv4".into());
            }
        } else if let Some(m) = c["misses"].as_object_mut() {
            m.remove(id);
        }
        if reason.is_none()
            && c["bindings"][id].is_object()
            && eligible(row, &c["bindings"][id], rows)
            && !c["holds"][id].is_object()
        {
            c["verified_boot"][id] = incarnation(row);
        }
        if let Some(reason) = reason {
            if !c["holds"][id].is_object() {
                c["holds"][id] = json!({"dhcp_review":reason=="已登记的 ip 发生变化","reason":reason,"observed":row,"previous":previous,"at":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()});
            }
        }
        if c["holds"][id].is_object() {
            if let Some(auth) = c["clients"].as_object_mut() {
                auth.remove(id);
            }
            c["excluded"][id] = json!(true);
            update_hold(c, row, rows, id);
        }
        if ready(row) || c["holds"][id].is_object() {
            roster.insert(id.into(),json!({"name":row["name"],"project":row["project"],"ip":row["ip"],"mac":row["mac"],"bridge":row["bridge"],"boot":row["boot"],"generation":row["generation"],"port":row["port"]}));
        }
    }
    c["roster"] = Value::Object(roster);
}
fn reset_route(c: &mut Value, id: &str) {
    if let Some(b) = c["bindings"].get_mut(id).and_then(Value::as_object_mut) {
        for key in ["held", "direct_only", "redirect", "backup", "failed_over"] {
            b.remove(key);
        }
        b.insert("target".into(), json!("direct"));
        b.insert("native".into(), json!(true));
    }
    c["excluded"][id] = json!(true);
    if let Some(clients) = c["clients"].as_object_mut() {
        clients.remove(id);
    }
}

#[test]
fn release_never_resumes_previous_exit() {
    let mut c = json!({"bindings":{"x":{"held":true,"target":"a","backup":"b","redirect":"c","failed_over":true,"ip":"10.0.0.2"}},"clients":{"x":{"allowed":["a"]}}});
    reset_route(&mut c, "x");
    assert_eq!(
        c["bindings"]["x"],
        json!({"target":"direct","native":true,"ip":"10.0.0.2"})
    );
    assert_eq!(c["excluded"]["x"], true);
    assert!(c["clients"]["x"].is_null());
    reset_route(&mut c, "unbound");
    assert!(c["bindings"].get("unbound").is_none());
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
            ready(row)
                && risk(row, &c["bindings"][id]).is_none()
                && (!c["bindings"][id].is_object()
                    || eligible(row, &c["bindings"][id], inv.as_array().unwrap())),
            "主网卡或额外地址仍异常，请先修复网络"
        );
        c["holds"].as_object_mut().unwrap().remove(id);
        reset_route(c, id);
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
    let mut c = json!({"bindings":{"u":{"ip":"10.0.0.2","mac":"a","bridge":"br0"}},"clients":{"u":{"allowed":["direct"]}}});
    let mut row = json!({"id":"u","name":"vm","project":"default","status":"Running","observed":true,"mac":"a","bridge":"br0","ip":"10.0.0.3"});
    scan(&mut c, &[row.clone()]);
    assert_eq!(c["bindings"]["u"]["ip"], "10.0.0.2");
    assert!(c["clients"]["u"].is_null());
    assert_eq!(c["bindings"]["u"]["held"], true);
    row["ip"] = json!("10.0.0.2");
    scan(&mut c, &[row]);
    assert!(c["holds"]["u"].is_object());
    assert_eq!(c["excluded"]["u"], true);
}

fn key(row: &Value) -> Value {
    json!({"ip":row["ip"],"mac":row["mac"],"bridge":row["bridge"],"ip6":row["ip6"]})
}
pub fn intervene(c: &mut Value, v: &Value) -> Result<()> {
    let rows = list()?;
    let rows = rows.as_array().unwrap();
    let ids = v["ids"].as_array().context("请选择实例")?;
    ensure!(!ids.is_empty(), "请选择实例");
    for id in ids {
        let id = id.as_str().context("UUID 无效")?;
        let row = rows.iter().find(|r| r["id"] == id).context("实例不存在")?;
        {
            ensure!(
                c["holds"][id].is_object() && c["bindings"][id].is_object(),
                "仅支持已隔离的受管实例"
            );
            ensure!(
                ready(row) && row["risk"].is_null() && v["confirm"][id] == key(row),
                "身份已变化或仍存在异常，请刷新并重新核对"
            );
            ensure!(
                rows.iter()
                    .filter(|r| r["bridge"] == row["bridge"]
                        && (r["ip"] == row["ip"] || r["mac"] == row["mac"]))
                    .count()
                    == 1,
                "地址或 MAC 冲突"
            );
            if c["bindings"][id]["dual"] == true {
                ensure!(
                    row["actual6"]
                        .as_array()
                        .is_some_and(|a| a.len() == 1 && a[0] == row["ip6"]),
                    "需要唯一的 IPv6 地址"
                );
            }
            for k in [
                "ip", "ip6", "actual4", "actual6", "mac", "bridge", "port", "project", "name",
            ] {
                c["bindings"][id][k] = row[k].clone();
            }
            for k in ["lease_pending", "candidate_ip", "candidate_boot"] {
                c["holds"][id].as_object_mut().unwrap().remove(k);
            }
            c["holds"][id]["reviewed"] = json!(health::stamp());
        }
    }
    scan(c, rows);
    Ok(())
}

// Independent of app maps, DNS state, and the target exit being operational.
pub fn emergency(c: &Value) -> Result<()> {
    address_watch::protect(c)
}
pub fn install_gate(c: &Value) -> Result<()> {
    let mut entries = std::collections::BTreeSet::new();
    let mut replies = String::new();
    for (id, b) in c["bindings"].as_object().into_iter().flatten() {
        if b["held"] != true {
            continue;
        }
        // At forward, reverse NAT has restored the guest address. Stop in-flight
        // replies from the egress TUN too, without blocking incoming SSH.
        if let (Some(bridge), Some(ip)) = (
            b["bridge"].as_str(),
            b["ip"]
                .as_str()
                .and_then(|v| v.parse::<std::net::Ipv4Addr>().ok()),
        ) {
            if crate::network::valid(bridge) {
                replies +=
                    &format!("iifname \"sle*\" oifname \"{bridge}\" ip daddr {ip} counter drop\n");
            }
        }
        if b["routed6"].is_object(){
            if c["vm_wait"][id].is_object(){
                entries.insert(engine::field(&b["routed6"],"mac")?.to_owned());
            }
            let dev=routed::port(&b["routed6"])?;
            replies+=&format!("iifname \"{dev}\" ct direction original counter drop\n");
        }
        if b["direct_only"] == true {
            continue;
        }
        for row in [b, &c["roster"][id]] {
            let Some(mac) = row["mac"].as_str() else {
                continue;
            };
            if mac.len() == 17
                && mac.split(':').count() == 6
                && mac
                    .split(':')
                    .all(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                entries.insert(mac.to_lowercase());
            }
        }
    }
    gate("shlii_emergency", entries, &replies)
}
fn gate(table: &str, macs: std::collections::BTreeSet<String>, replies: &str) -> Result<()> {
    let mut text = format!("add table inet {table}\ndelete table inet {table}\n");
    if macs.is_empty() && !replies.is_empty() {
        text += &format!("add table inet {table}\n");
    }
    if !macs.is_empty() {
        let keys = macs.into_iter().collect::<Vec<_>>().join(", ");
        text+=&format!("table inet {table} {{\nchain stop {{ type filter hook prerouting priority -149; policy accept;\nct direction reply return\nudp sport 68 udp dport 67 return\nudp sport 546 udp dport 547 return\nmeta l4proto ipv6-icmp icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} return\nether saddr {{ {keys} }} counter drop\n}}\n}}\n");
    }
    if !replies.is_empty() {
        text+=&format!("add chain inet {table} returning {{ type filter hook forward priority -149; policy accept; }}\ntable inet {table} {{ chain returning {{\n{replies}}}\n}}\n");
    }
    run("nft", &["-f", "-"], &text)?;
    Ok(())
}
pub fn boot() -> Result<()> {
    let f = format!("{DATA}/state.db");
    if !std::path::Path::new(&f).exists() {
        return Ok(());
    }
    let db = rusqlite::Connection::open_with_flags(f, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let raw: String = db.query_row("SELECT data FROM state WHERE id=1", [], |r| r.get(0))?;
    let c: Value = serde_json::from_str(&raw)?;
    boot_gate(&c,&std::collections::BTreeSet::new())
}
// Rebuild the original MAC gate atomically. Only remove verified instances
// after their source guards, DNS plan and routing rules have been committed.
pub fn boot_gate(c:&Value, released:&std::collections::BTreeSet<String>)->Result<()>{
    let mut macs = std::collections::BTreeSet::new();
    for (id, b) in c["bindings"].as_object().into_iter().flatten() {
        if released.contains(id){continue}
        let mac = engine::field(b, "mac")?;
        ensure!(
            mac.len() == 17
                && mac.split(':').count() == 6
                && mac
                    .split(':')
                    .all(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit())),
            "MAC 格式错误"
        );
        if let Some(secondary)=b["routed6"]["mac"].as_str(){
            routed::port(&b["routed6"])?;
            macs.insert(secondary.to_owned());
        }
        macs.insert(mac.to_owned());
    }
    gate("shlii_boot", macs, "")
}
pub fn boot_done() -> Result<()> {
    gate("shlii_boot", Default::default(), "")
}

#[test]
fn extra_interface_allows_only_verified_direct_after_rebuild() {
    let mut c = json!({"bindings":{"a":{"target":"proxy","mac":"a","ip":"10.0.0.1","bridge":"br0"}},"clients":{"a":{"key":"test"}}});
    let mut row = json!({"id":"a","status":"Running","observed":true,"risk":"额外网卡 mmwx-link-8=198.19.0.8","mac":"a","ip":"10.0.0.1","actual4":["10.0.0.1"],"bridge":"br0","port":"veth0","generation":"old"});
    scan(&mut c, &[row.clone()]);
    assert_eq!(c["bindings"]["a"]["direct_only"], true);
    assert!(c["clients"]["a"].is_null());
    row["generation"] = json!("new");
    row["risk"] = Value::Null;
    scan(&mut c, &[row.clone()]);
    assert!(c["holds"]["a"]["rebuilt_at"].is_number());
    assert_eq!(c["holds"]["a"]["phase"], "待管理员复核");
    assert_eq!(c["excluded"]["a"], true);
    let mut other = row.clone();
    other["id"] = json!("b");
    assert!(!eligible(&row, &c["bindings"]["a"], &[row.clone(), other]));
    row["mac"] = json!("changed");
    row["risk"] = json!("额外网卡 wg0=10.1.1.1");
    scan(&mut c, &[row.clone()]);
    assert_eq!(c["holds"]["a"]["mode"], "full");
    row["mac"] = json!("a");
    scan(&mut c, &[row]);
    assert_eq!(c["bindings"]["a"]["direct_only"], false);
}
#[test]
fn dhcp_grace_is_elapsed_time_not_poll_count() {
    let mut c = json!({"bindings":{"x":{"mac":"a","ip":"10.0.0.2"}}});
    let r = json!({"id":"x","status":"Running","mac":"a","actual4":[]});
    for _ in 0..10 {
        scan(&mut c, std::slice::from_ref(&r));
    }
    assert!(c["holds"]["x"].is_null());
    c["misses"]["x"]["since"] = json!(health::stamp() - 46);
    scan(&mut c, &[r]);
    assert_eq!(c["bindings"]["x"]["held"], true);
}

#[cfg(test)]
mod rebuild_tests {
    use super::*;

    fn fixture() -> (Value, Value) {
        let row = json!({"status":"Running","observed":true,"id":"a","ip":"10.0.0.2","actual4":["10.0.0.2"],"bridge":"br0","mac":"mac","boot":"old","port":"veth1"});
        let mut c =
            json!({"bindings":{"a":row},"holds":{"a":{"reason":"额外网卡 wg0","boot":"old"}}});
        c["verified_boot"]["a"] = incarnation(&row);
        let mut next = row.clone();
        next["ip"] = json!("10.0.0.3");
        next["actual4"] = json!(["10.0.0.3"]);
        (c, next)
    }
    #[test]
    fn rebuild_placeholder_and_empty_nic_keep_last_verified_boot() {
        let (mut c, mut r) = fixture();
        c["holds"] = json!({});
        let trusted = c["verified_boot"]["a"].clone();
        scan(&mut c, &[json!({"pending":true,"id":"","status":"Pending"})]);
        r["boot"] = json!("new");
        r["port"] = json!("veth2");
        r["ip"] = json!("");
        r["actual4"] = json!([]);
        scan(&mut c, std::slice::from_ref(&r));
        assert_eq!(c["verified_boot"]["a"], trusted);
        r["ip"] = json!("10.0.0.3");
        r["actual4"] = json!(["10.0.0.3"]);
        scan(&mut c, std::slice::from_ref(&r));
        assert!(c["holds"]["a"]["lease_pending"].is_number());
        assert!(!awaiting_lease(&mut c, &r, &[], "a", health::stamp(), |_| true));
        assert_eq!(c["bindings"]["a"]["ip"], r["ip"]);
    }

    #[test]
    fn stale_boot_then_delayed_lease_then_restart() {
        let (mut c, mut r) = fixture();
        scan(&mut c, &[r.clone()]);
        assert_eq!(c["holds"]["a"]["mode"], "full");
        assert_ne!(c["holds"]["a"]["locked"], true);
        let t = c["holds"]["a"]["lease_pending"].as_u64().unwrap();
        r["boot"] = json!("new");
        assert!(awaiting_lease(&mut c, &r, &[], "a", t + 1, |_| panic!(
            "old veth"
        )));
        r["port"] = json!("veth2");
        assert!(awaiting_lease(&mut c, &r, &[], "a", t + 2, |_| panic!(
            "first sample"
        )));
        assert!(awaiting_lease(&mut c, &r, &[], "a", t + 3, |_| false));
        let mut saved: Value = serde_json::from_str(&c.to_string()).unwrap();
        assert!(!awaiting_lease(&mut saved, &r, &[], "a", t + 4, |_| true));
        assert_eq!(saved["bindings"]["a"]["ip"], r["ip"]);
        assert_eq!(saved["bindings"]["a"]["held"], true);
        assert_eq!(saved["excluded"]["a"], true);
    }
    #[test]
    fn same_boot_cannot_reuse_lease_or_reset_deadline() {
        let (mut c, r) = fixture();
        scan(&mut c, &[r.clone()]);
        let t = c["holds"]["a"]["lease_pending"].as_u64().unwrap();
        assert!(awaiting_lease(&mut c, &r, &[], "a", t + 44, |_| panic!(
            "not restarted"
        )));
        assert!(!awaiting_lease(&mut c, &r, &[], "a", t + 45, |_| true));
        assert_eq!(c["holds"]["a"]["locked"], true);
        assert_ne!(c["bindings"]["a"]["ip"], r["ip"]);
    }
    #[test]
    fn conflicting_or_static_identity_cannot_auto_renew() {
        for key in ["static4", "mac", "bridge", "collision", "locked", "block"] {
            let (mut c, mut r) = fixture();
            r["boot"] = json!("new");
            r["port"] = json!("veth2");
            let mut others = vec![];
            match key {
                "static4" => r[key] = json!(true),
                "collision" => others.push(json!({"id":"other","ip":r["ip"],"bridge":"br0"})),
                "locked" => c["holds"]["a"]["locked"] = json!(true),
                "block" => c["bindings"]["a"]["target"] = json!("block"),
                _ => r[key] = json!("other"),
            }
            assert!(!awaiting_lease(&mut c, &r, &others, "a", 100, |_| true));
            assert_ne!(c["bindings"]["a"]["ip"], r["ip"]);
        }
    }
}
#[cfg(test)]
mod vm_tests{
 use super::*;
 fn setup()->(Value,Value){
    let r=json!({"id":"a","kind":"virtual-machine","status":"Running","boot":"new","port":"tap1","bridge":"br0","mac":"m","ip":"10.0.0.1","observed":true,"actual4":["10.0.0.1"],"routed6":{"mac":"m6","port":"tap2","address":"2001:db8::2","parent":"he","key":"eth1"}});
    let mut c=json!({"bindings":{"a":r},"clients":{"a":{"allowed":["direct","jp"]}},"verified_boot":{"a":{"boot":"old"}}});
    c["bindings"]["a"]["target"]=json!("jp");
    (c,r)
 }
 #[test]fn waiting_unmanaged_vm_never_creates_a_null_binding(){
    let (mut c,mut r)=setup();
    c["bindings"]=json!({});
    c["clients"]=json!({});
    c["verified_boot"]=json!({});
    r["waiting6"]=json!(true);r["risk"]=json!("受信 IPv6 网卡未核验");
    scan(&mut c,&[r.clone()]);
    r["waiting6"]=json!(false);r["risk"]=Value::Null;
    scan(&mut c,&[r.clone()]);
    assert!(c["vm_wait"]["a"].is_object());
    c["vm_wait"]["a"]["sample"]=json!(health::stamp()-1);
    scan(&mut c,&[r]);
    assert!(c["vm_wait"]["a"].is_null());
    assert_eq!(c["bindings"],json!({}));
 }
 #[test]fn vm_wait_keeps_authorization_and_requires_matching_samples(){
    let (mut c,mut r)=setup();
    let original=c.clone();
    r["waiting6"]=json!(true); r["risk"]=json!("受信 IPv6 网卡未核验");
    scan(&mut c,&[r.clone()]);
    assert_eq!(c["bindings"]["a"]["held"],true);
    assert_eq!(c["clients"],original["clients"]);
    assert!(c["holds"]["a"].is_null());
    r["waiting6"]=json!(false);r["risk"]=Value::Null;
    scan(&mut c,&[r.clone()]);
    assert_eq!(c["bindings"]["a"]["held"],true);
    c["vm_wait"]["a"]["sample"]=json!(health::stamp()-1);
    scan(&mut c,&[r]);
    assert!(c["bindings"]["a"]["held"].is_null());
    assert_eq!(c["bindings"]["a"]["target"],"jp");
    assert_eq!(c["clients"],original["clients"]);
 }
 #[test]fn shutdown_gates_immediately_without_revoking_a_verified_grant(){
    let (mut c,mut r)=setup();
    c["verified_boot"]["a"]=incarnation(&r);
    r["waiting6"]=json!(true);r["risk"]=json!("受信 IPv6 网卡未核验");
    scan(&mut c,&[r.clone()]);
    assert_eq!(c["bindings"]["a"]["held"],true);
    assert_eq!(c["vm_wait"]["a"]["draining"],true);
    let mut expired=c.clone();
    expired["vm_wait"]["a"]["since"]=json!(health::stamp()-15);
    scan(&mut expired,&[r.clone()]);
    assert!(expired["holds"]["a"].is_object());
    assert!(expired["clients"]["a"].is_null());
    let mut malicious=c.clone();
    let mut bad=r.clone();bad["risk"]=json!("额外网卡 wg0=172.16.0.2");
    scan(&mut malicious,&[bad]);
    assert!(malicious["holds"]["a"].is_object());
    r["status"]=json!("Stopped");
    scan(&mut c,&[r]);
    assert!(c["holds"]["a"].is_null());
    assert!(c["clients"]["a"].is_object());
    assert_eq!(c["bindings"]["a"]["target"],"jp");
 }
 #[test]fn partial_port_snapshot_preserves_deadline(){
    let (mut c,mut r)=setup();
    r["pending"]=json!(true);
    r["status"]=json!("Pending");
    r["routed6"]=Value::Null;
    let since=health::stamp()-10;
    c["vm_wait"]["a"]=json!({"since":since});
    scan(&mut c,&[r]);
    assert_eq!(c["vm_wait"]["a"]["since"],since);
    assert_eq!(c["bindings"]["a"]["held"],true);
    assert!(c["holds"]["a"].is_null());
 }
 #[test]fn timeout_and_real_faults_stay_locked(){
    for reason in ["受信 IPv6 网卡未核验","额外网卡 wg0=172.16.0.2","主网卡 IPv4 异常","受信 IPv6 网卡地址或 MAC 不符"]{
        let (mut c,mut r)=setup();
        r["risk"]=json!(reason);r["waiting6"]=json!(true);
        if reason=="受信 IPv6 网卡未核验" {c["vm_wait"]["a"]=json!({"since":health::stamp()-120});}
        scan(&mut c,&[r.clone()]);
        assert!(c["holds"]["a"].is_object());
        assert!(c["clients"]["a"].is_null());
        r["risk"]=Value::Null;r["waiting6"]=json!(false);r["boot"]=json!("again");
        scan(&mut c,&[r]);
        assert!(c["holds"]["a"].is_object());
    }
 }
}
