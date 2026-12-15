use super::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};
static NAMES: LazyLock<Mutex<BTreeMap<String, String>>> = LazyLock::new(Default::default);
pub fn setup() -> String {
    let mut s=String::from("add table inet shlii_meter\nadd chain inet shlii_meter account { type filter hook forward priority 90; policy accept; }\nflush chain inet shlii_meter account\n");
    for (fam, ty) in [("ip", "ipv4_addr"), ("ip6", "ipv6_addr")] {
        for (dir, prefix) in [("original", "up"), ("reply", "down")] {
            s+=&format!("add map inet shlii_meter {prefix}_{fam} {{ type {ty} : counter; }}\nflush map inet shlii_meter {prefix}_{fam}\nadd rule inet shlii_meter account ct direction {dir} counter name ct original {fam} daddr map @{prefix}_{fam}\n");
        }
    }
    s
}
pub fn entry(alias: std::net::IpAddr, app: &str) -> String {
    let key = hex::encode(&Sha256::digest(app.as_bytes())[..12]);
    NAMES.lock().unwrap().insert(key.clone(), app.into());
    let fam = if alias.is_ipv4() { "ip" } else { "ip6" };
    let mut text = String::new();
    for dir in ["up", "down"] {
        text+=&format!("add counter inet shlii_meter {dir}_{key}\nadd element inet shlii_meter {dir}_{fam} {{ {alias} : \"{dir}_{key}\" }}\n");
    }
    text
}
pub fn update(text: &str) {
    if !text.is_empty() && run("nft", &["-f", "-"], text).is_err() {
        eprintln!("应用计数映射更新失败");
        metrics::record("计量缺口", "应用", &json!({"reason":"规则更新失败"}));
    }
}
pub fn read() -> Result<BTreeMap<String, [u64; 2]>> {
    let names = NAMES.lock().unwrap().clone();
    let mut totals = BTreeMap::new();
    if names.is_empty() {
        return Ok(totals);
    }
    let v: Value = serde_json::from_str(&run(
        "nft",
        &["-j", "list", "counters", "table", "inet", "shlii_meter"],
        "",
    )?)?;
    for r in v["nftables"].as_array().context("缺少计数")? {
        let x = &r["counter"];
        if let Some((d, k)) = x["name"].as_str().and_then(|s| s.split_once('_')) {
            if let Some(app) = names.get(k) {
                totals.entry(app.clone()).or_insert([0; 2])[usize::from(d == "down")] =
                    x["bytes"].as_u64().unwrap_or(0);
            }
        }
    }
    Ok(totals)
}
