//! Cold-start progress is transient. Never persist boot gates as user holds.
use super::*;
use std::{collections::BTreeSet, time::Instant};
const STATE: &str = "/run/shlii-exit/startup";
fn note(message: &str) {
    eprintln!("启动恢复 · {message}");
    let tmp = format!("{STATE}.new");
    if fs::write(&tmp, message).is_ok() {
        let _ = fs::rename(tmp, STATE);
    }
}

fn backoff(attempt: u32) -> Duration {
    Duration::from_secs((1u64 << attempt.min(4)).min(10))
}

pub fn prepare(c: &Value, mut apply: impl FnMut() -> Result<()>) -> Result<()> {
    let start = Instant::now();
    let bridges: BTreeSet<_> = c["bindings"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(_, b)| b["bridge"].as_str())
        .collect();
    let mut attempt = 0;
    loop {
        // A stale or native-only binding must not block unrelated bridges.
        // apply() decides which private gateways are required by the DNS plan.
        let missing: Vec<_> = bridges
            .iter()
            .filter_map(|n| guest::address(n).err().map(|e| format!("{n}: {e}")))
            .collect();
        if !missing.is_empty() {
            note(&format!(
                "网桥核验 · {} · 已等待 {} 秒",
                missing.join(", "),
                start.elapsed().as_secs()
            ));
        }
        match apply() {
            Ok(()) => break,
            Err(err) if !missing.is_empty() && start.elapsed() < Duration::from_secs(90) => {
                let delay = backoff(attempt);
                note(&format!(
                    "网络策略等待网桥 · {err} · {} 秒后重试",
                    delay.as_secs()
                ));
                std::thread::sleep(delay);
                attempt += 1;
            }
            Err(err) => {
                note(&format!("网络策略未就绪 · {err} · 等待服务重试"));
                return Err(err);
            }
        }
    }
    note(&format!(
        "基础规则已加载 · 开始恢复 {} 个出口 · 耗时 {} 毫秒",
        c["exits"].as_object().map_or(0, |e| e.len()),
        start.elapsed().as_millis()
    ));
    Ok(())
}

pub struct Progress {
    started: Instant,
    active: bool,
    gated: bool,
    last: Option<usize>,
}
impl Progress {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            active: true,
            gated: run("nft", &["list", "table", "inet", "shlii_boot"], "")
                .is_ok_and(|s| s.contains("table inet shlii_boot")),
            last: None,
        }
    }
    pub fn active(&self) -> bool {
        self.active
    }
    pub fn loading(&self) -> Result<bool> {
        if !self.active {
            return Ok(false);
        }
        match run(
            "systemctl",
            &["show", "incus.service", "-p", "ActiveState", "--value"],
            "",
        ) {
            Ok(status) => {
                Ok(status.trim() == "activating" || (self.gated && status.trim() != "active"))
            }
            Err(e) if self.gated => Err(e),
            Err(_) => Ok(false),
        }
    }
    pub fn commit(&mut self, c: &Value, rows: &[Value], loading: bool) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        let elapsed = self.started.elapsed().as_secs();
        if loading {
            let released = verified(c, rows);
            if self.gated {
                guard::boot_gate(c, &released)?;
            }
            if self.last != Some(released.len()) {
                let phase = if self.gated {
                    "其余保持开机保护"
                } else {
                    "等待完整清单"
                };
                note(&format!(
                    "Incus 正在启动 · 已核验 {} 台 · {phase} · 已等待 {elapsed} 秒",
                    released.len()
                ));
                self.last = Some(released.len());
            }
        } else {
            if self.gated {
                guard::boot_done()?;
            }
            self.active = false;
            eprintln!("启动恢复 · 实例策略同步完成 · 耗时 {elapsed} 秒");
            let _ = fs::remove_file(STATE);
        }
        Ok(())
    }
    pub fn error(&mut self, e: &anyhow::Error) {
        if self.active {
            self.last = None;
            note(&format!(
                "等待实例清单或策略同步 · {e} · 已等待 {} 秒",
                self.started.elapsed().as_secs()
            ));
        }
    }
}

fn verified(c: &Value, rows: &[Value]) -> BTreeSet<String> {
    rows.iter()
        .filter_map(|r| {
            let id = r["id"].as_str()?;
            let b = &c["bindings"][id];
            if !guard::eligible(r, b, rows)
                || c["vm_wait"][id].is_object()
                || r["pending"] == true
                || r["port"] != b["port"]
            {
                return None;
            }
            let direct =
                b["held"] == true && b["direct_only"] == true && c["holds"][id]["mode"] == "direct";
            if !direct
                && (b["held"] == true || c["holds"][id].is_object() || guard::risk(r, b).is_some())
            {
                return None;
            }
            if b["routed6"].is_object()
                && (!routed::same(&r["routed6"], &b["routed6"]) || r["waiting6"] == true)
            {
                return None;
            }
            Some(id.to_string())
        })
        .collect()
}

#[test]
fn only_matching_ready_instances_leave_boot_gate() {
    let mut c = json!({"bindings":{"a":{"bridge":"br0","ip":"10.0.0.2","mac":"aa","port":"veth0","target":"jp"}},"clients":{"a":{"allowed":["jp"]}}});
    let row = json!({"id":"a","status":"Running","observed":true,"actual4":["10.0.0.2"],"bridge":"br0","ip":"10.0.0.2","mac":"aa","port":"veth0"});
    let original = c.clone();
    assert!(verified(&c, &[]).is_empty());
    assert!(verified(&c, std::slice::from_ref(&row)).contains("a"));
    for (k, v) in [
        ("status", json!("Stopped")),
        ("observed", json!(false)),
        ("actual4", json!([])),
        ("pending", json!(true)),
        ("risk", json!("wg0")),
        ("ip", json!("10.0.0.3")),
        ("mac", json!("ab")),
        ("port", json!("veth1")),
        ("bridge", json!("br1")),
    ] {
        let mut r = row.clone();
        r[k] = v;
        assert!(verified(&c, &[r]).is_empty(), "{k}");
    }
    assert_eq!(original, c);
    for k in ["vm_wait", "holds"] {
        c[k] = json!({"a":{}});
        assert!(verified(&c, std::slice::from_ref(&row)).is_empty());
        c[k] = Value::Null;
    }
    c["bindings"]["a"]["held"] = json!(true);
    assert!(verified(&c, &[row]).is_empty());
}
#[test]
fn retry_delay_is_capped() {
    assert_eq!(
        (0..7).map(|i| backoff(i).as_secs()).collect::<Vec<_>>(),
        [1, 2, 4, 8, 10, 10, 10]
    );
}
