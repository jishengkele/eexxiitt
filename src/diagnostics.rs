//! Guest tests can only select an existing grant. The server chooses destinations.
//! Coalesce by device and configuration, outside the controller transaction.
use super::*;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
    time::Instant,
};
struct Job {
    at: Instant,
    result: Option<Value>,
}
static JOBS: LazyLock<Mutex<HashMap<String, Job>>> = LazyLock::new(Default::default);
pub fn request(c: &Value, id: &str, n: &str, last: bool) -> Result<Value> {
    ensure!(
        !failover::hidden(c,n) && !c["holds"][id].is_object()
            && c["bindings"][id]["target"] != "block"
            && c["clients"][id]["allowed"]
                .as_array()
                .is_some_and(|a| a.contains(&json!(n))),
        "未开放"
    );
    let n=failover::active(c,n);
    let e = c["exits"][n].clone();
    ensure!(
        n == "direct" || ((access::public(&e)||failover::owner(c,n).is_some()) && ops::mode(c, n) == "normal"),
        "不可测试"
    );
    let key = hex::encode(Sha256::digest(json!([n, e]).to_string().as_bytes()));
    let mut jobs = JOBS.lock().unwrap();
    jobs.retain(|_, j| j.at.elapsed().as_secs() < 300);
    if let Some(j) = jobs.get(&key) {
        if last || j.result.is_none() || j.at.elapsed().as_secs() < 30 {
            return Ok(json!({"ok":true,"test":j.result,"pending":j.result.is_none()}));
        }
    }
    if last {
        return Ok(json!({"ok":true}));
    }
    if jobs.values().filter(|j| j.result.is_none()).count() >= 4 {
        return Ok(json!({"ok":true,"busy":true}));
    }
    jobs.insert(
        key.clone(),
        Job {
            at: Instant::now(),
            result: None,
        },
    );
    let slot = e["slot"].as_u64().unwrap_or_default();
    let direct = n == "direct";
    std::thread::spawn(move || {
        let result = std::thread::scope(|scope| {
            let latency = scope.spawn(|| latency::manual(&e));
            let checks = if direct {
                json!({"tcp4":health::probe(0).unwrap_or(json!(false))})
            } else {
                health::suite(slot, &e, true)
            };
            json!({"at":health::stamp(),"checks":checks,"latency":latency.join().unwrap_or_default()})
        });
        if let Some(j) = JOBS.lock().unwrap().get_mut(&key) {
            j.result = Some(result);
            j.at = Instant::now();
        }
    });
    Ok(json!({"ok":true,"pending":true}))
}
