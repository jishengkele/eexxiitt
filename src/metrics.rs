use super::*;
use rusqlite::{params, Connection};
use std::sync::{mpsc, OnceLock};
static QUEUE: OnceLock<mpsc::SyncSender<(String, String, Value)>> = OnceLock::new();
fn db() -> Result<Connection> {
    let db = Connection::open(format!("{DATA}/metrics.db"))?;
    db.busy_timeout(Duration::from_millis(250))?;
    Ok(db)
}
pub fn start() {
    let (tx, rx) = mpsc::sync_channel::<(String, String, Value)>(1024);
    if QUEUE.set(tx).is_err() {
        return;
    }
    std::thread::spawn(move || {
        let mut prev = std::collections::HashMap::new();
        let mut last = 0;
        let mut tick = 0u64;
        for (kind, id, v) in rx {
            let res = (|| -> Result<()> {
                let mut d = db()?;
                d.execute_batch("PRAGMA journal_mode=WAL;CREATE TABLE IF NOT EXISTS events(at INTEGER,kind TEXT,subject TEXT,data TEXT);CREATE INDEX IF NOT EXISTS bytime ON events(at);CREATE INDEX IF NOT EXISTS bykindtime ON events(kind,at);CREATE TABLE IF NOT EXISTS bytes(at INTEGER,kind TEXT,subject TEXT,pool TEXT,up INTEGER,down INTEGER,PRIMARY KEY(at,kind,subject,pool));")?;
                let now = health::stamp();
                let counters = if kind == "sample" {
                    meter::read().unwrap_or_else(|_| {
                        eprintln!("读取应用计数失败");
                        Default::default()
                    })
                } else {
                    Default::default()
                };
                let t = d.transaction()?;
                t.execute_batch("CREATE TABLE IF NOT EXISTS hourly(at INTEGER,kind TEXT,subject TEXT,pool TEXT,up INTEGER,down INTEGER,PRIMARY KEY(at,kind,subject,pool));CREATE TABLE IF NOT EXISTS cursor_app(app TEXT PRIMARY KEY,boot TEXT,up INTEGER,down INTEGER);CREATE TABLE IF NOT EXISTS daily(at INTEGER,kind TEXT,subject TEXT,pool TEXT,up INTEGER,down INTEGER,PRIMARY KEY(at,kind,subject,pool));")?;
                if kind == "sample" {
                    t.execute_batch("CREATE TABLE IF NOT EXISTS live(kind TEXT,subject TEXT,up REAL,down REAL,at INTEGER,PRIMARY KEY(kind,subject));DELETE FROM live;")?;
                    let elapsed = now.saturating_sub(tick).max(1) as f64;
                    if elapsed < 2.0 && !prev.is_empty() {
                        return Ok(());
                    }
                    tick = now;
                    let dev = fs::read_to_string("/proc/net/dev")?;
                    let mut seen = std::collections::HashSet::new();
                    for line in dev.lines().skip(2) {
                        let Some((port, raw)) = line.split_once(':') else {
                            continue;
                        };
                        let port = port.trim();
                        let Some(row) = v.get(port) else { continue };
                        let a: Vec<_> = raw.split_whitespace().collect();
                        if a.len() < 16 {
                            continue;
                        }
                        let (mut up, mut down) = (a[0].parse::<u64>()?, a[8].parse::<u64>()?);
                        if row[0] == "出口" {
                            std::mem::swap(&mut up, &mut down)
                        }
                        let Ok(index) =
                            fs::read_to_string(format!("/sys/class/net/{port}/ifindex"))
                        else {
                            continue;
                        };
                        let key = (port.to_string(), row[1].to_string(), index);
                        seen.insert(key.clone());
                        if let Some((x, y)) = prev.insert(key, (up, down)) {
                            if up < x || down < y {
                                continue;
                            }
                            t.execute(
                                "INSERT OR REPLACE INTO live VALUES(?,?,?,?,?)",
                                params![
                                    row[0].as_str(),
                                    row[1].as_str(),
                                    (up - x) as f64 * 8. / elapsed / 1e6,
                                    (down - y) as f64 * 8. / elapsed / 1e6,
                                    now
                                ],
                            )?;
                            t.execute("INSERT INTO bytes VALUES(?,?,?,?,?,?) ON CONFLICT DO UPDATE SET up=up+excluded.up,down=down+excluded.down",params![now/300*300,row[0].as_str(),row[1].as_str(),row[2].as_str().unwrap_or(""),up-x,down-y])?;
                        }
                    }
                    prev.retain(|k, _| seen.contains(k));
                    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
                    for (app, [up, down]) in counters {
                        use rusqlite::OptionalExtension;
                        let (x, y) = t
                            .query_row(
                                "SELECT up,down FROM cursor_app WHERE app=? AND boot=?",
                                params![app, boot],
                                |r| Ok((r.get::<_, u64>(0)?, r.get::<_, u64>(1)?)),
                            )
                            .optional()?
                            .unwrap_or_default();
                        let delta = |a: u64, b: u64| a.checked_sub(b).unwrap_or(a);
                        t.execute("INSERT INTO bytes VALUES(?,'应用',?,'',?,?) ON CONFLICT DO UPDATE SET up=up+excluded.up,down=down+excluded.down",params![now/300*300,app,delta(up,x),delta(down,y)])?;
                        t.execute(
                            "INSERT OR REPLACE INTO cursor_app VALUES(?,?,?,?)",
                            params![app, boot, up, down],
                        )?;
                    }
                } else if kind=="verified_route" {
                    t.execute_batch("CREATE TABLE IF NOT EXISTS trusted_route(subject TEXT PRIMARY KEY,revision TEXT,at INTEGER,evidence TEXT);DELETE FROM trusted_route WHERE at<unixepoch()-604800;")?;
                    t.execute("INSERT OR REPLACE INTO trusted_route VALUES(?,?,?,?)",params![id,v["revision"].as_str(),now,v.to_string()])?;
                } else {
                    t.execute(
                        "INSERT INTO events VALUES(?,?,?,?)",
                        params![now, kind, id, v.to_string()],
                    )?;
                }
                if now / 3600 > last / 3600 {
                    t.execute_batch("INSERT OR REPLACE INTO hourly SELECT at/3600*3600,kind,subject,pool,sum(up),sum(down) FROM bytes WHERE at >= (unixepoch()/3600-696)*3600 AND at<unixepoch()/3600*3600 GROUP BY 1,2,3,4; DELETE FROM hourly WHERE at<unixepoch()-7776000;")?;
                    t.execute_batch("INSERT OR REPLACE INTO daily SELECT at/86400*86400,kind,subject,pool,sum(up),sum(down) FROM bytes WHERE at >= (unixepoch()/86400-29)*86400 AND at<unixepoch()/86400*86400 GROUP BY 1,2,3,4; DELETE FROM daily WHERE at<unixepoch()-31622400;")?;
                    t.execute_batch("DELETE FROM events WHERE at<unixepoch()-7776000 OR (kind='探测' AND at<unixepoch()-2592000) OR (kind='出口负载' AND at<unixepoch()-604800);DELETE FROM bytes WHERE at<unixepoch()-2592000;")?;
                    last = now;
                }
                t.commit()?;
                Ok(())
            })();
            if let Err(e) = res {
                eprintln!("统计写入异常 {e}")
            }
        }
    });
}
pub fn record(kind: &str, id: &str, v: &Value) {
    if let Some(q) = QUEUE.get() {
        if q.try_send((kind.into(), id.into(), v.clone())).is_err() {
            eprintln!("指标队列已满")
        }
    }
}
pub fn sample(c: &Value, rows: &[Value]) {
    let mut v = json!({});
    for i in rows {
        if let Some(p) = i["port"].as_str() {
            v[p] = json!(["实例", i["id"], ""]);
        }
    }
    for (n, e) in c["exits"].as_object().into_iter().flatten() {
        v[format!("sle{}", e["slot"])] = json!(["出口", n, c["limits"][n]["pool"]]);
    }
    record("sample", "", &v)
}
pub fn note(id: &str, text: &str) -> Result<()> {
    let d = db()?;
    ensure!(
        d.query_row(
            "SELECT EXISTS(SELECT 1 FROM events WHERE subject=? AND kind='隔离')",
            [id],
            |r| r.get::<_, bool>(0)
        )?,
        "未找到异常档案"
    );
    d.execute(
        "INSERT INTO events VALUES(unixepoch(),'处置',?,?)",
        params![id, json!({"note":text}).to_string()],
    )?;
    Ok(())
}
pub fn query(v: &Value) -> Result<Value> {
    let d = db()?;
    let since =
        health::stamp().saturating_sub(v["hours"].as_u64().unwrap_or(24).clamp(1, 8760) * 3600);
    let name = v["name"].as_str().unwrap_or("");
    let mut q=d.prepare("SELECT at,kind,subject,data FROM events WHERE at>=? AND (?='' OR subject=?) AND (?='' OR kind=?) ORDER BY at DESC,rowid DESC LIMIT 500")?;
    let kind = v["kind"].as_str().unwrap_or("");
    let events=q.query_map(params![since,name,name,kind,kind],|r|Ok(json!({"at":r.get::<_,u64>(0)?,"kind":r.get::<_,String>(1)?,"id":r.get::<_,String>(2)?,"data":serde_json::from_str::<Value>(&r.get::<_,String>(3)?).unwrap_or_default()})))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let archive = v["hours"].as_u64().unwrap_or(24) > 720;
    let source = if archive && v["hours"].as_u64().unwrap_or(24) <= 2160 {
        "(SELECT * FROM hourly WHERE at<unixepoch()/3600*3600 UNION ALL SELECT * FROM bytes WHERE at>=unixepoch()/3600*3600)"
    } else if archive {
        "(SELECT * FROM daily WHERE at<unixepoch()/86400*86400 UNION ALL SELECT * FROM bytes WHERE at>=unixepoch()/86400*86400)"
    } else {
        "bytes"
    };
    let mut q=d.prepare(&format!("SELECT kind,subject,pool,sum(up),sum(down) FROM {source} WHERE at>=? GROUP BY kind,subject,pool ORDER BY sum(up+down) DESC LIMIT 2000"))?;
    let bytes=q.query_map([since],|r|Ok(json!({"kind":r.get::<_,String>(0)?,"id":r.get::<_,String>(1)?,"pool":r.get::<_,String>(2)?,"up":r.get::<_,u64>(3)?,"down":r.get::<_,u64>(4)?})))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let live =
        if let Ok(mut q) = d.prepare("SELECT subject,up,down FROM live WHERE at>unixepoch()-60") {
            q.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    json!([r.get::<_, f64>(1)?, r.get::<_, f64>(2)?]),
                ))
            })?
            .collect::<rusqlite::Result<serde_json::Map<String, Value>>>()?
        } else {
            Default::default()
        };
    let step = 300.max((health::stamp().saturating_sub(since) / 120).div_ceil(300) * 300);
    let mut q=d.prepare(&format!("SELECT (at/?1)*?1,sum(up),sum(down) FROM {source} WHERE at>=?2 AND ((?3='' AND kind='出口') OR subject=?3) GROUP BY 1 ORDER BY 1"))?;
    let trend = q
        .query_map(params![step, since, name], |r| {
            Ok(json!([
                r.get::<_, u64>(0)?,
                r.get::<_, u64>(1)?,
                r.get::<_, u64>(2)?
            ]))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let diff:i64=d.query_row("SELECT count(*) FROM (SELECT at/86400*86400 AS day,kind,subject,pool,sum(up),sum(down) FROM bytes WHERE at>=(unixepoch()/86400-29)*86400 AND at<unixepoch()/86400*86400 GROUP BY 1,2,3,4 EXCEPT SELECT * FROM daily)",[],|r|r.get(0))?;
    let mut q=d.prepare("SELECT subject,count(*),sum(json_extract(data,'$.error') IS NULL),max(at) FROM events WHERE at>=? AND kind='探测' GROUP BY subject")?;
    let availability=q.query_map([since],|r|Ok((r.get::<_,String>(0)?,json!({"total":r.get::<_,u64>(1)?,"ok":r.get::<_,u64>(2)?,"last":r.get::<_,u64>(3)?}))))?.collect::<rusqlite::Result<serde_json::Map<_,_>>>()?;
    let mut q=d.prepare("SELECT subject,count(*),sum(at>=unixepoch()-604800),max(at) FROM events WHERE kind='隔离' GROUP BY subject")?;
    let risk=q.query_map([],|r|Ok((r.get::<_,String>(0)?,json!({"total":r.get::<_,u64>(1)?,"week":r.get::<_,u64>(2)?,"last":r.get::<_,u64>(3)?}))))?.collect::<rusqlite::Result<serde_json::Map<_,_>>>()?;
    Ok(
        json!({"discrepancies":diff,"availability":availability,"risk":risk,"events":events,"bytes":bytes,"hits":split::stats(),"live":live,"trend":trend}),
    )
}

pub fn activity()->Result<Value>{
    let d=db()?;
    let mut q=d.prepare("SELECT at,kind,subject,data FROM events WHERE kind IN ('guest','请求汇总') AND at>=unixepoch()-86400 ORDER BY at DESC,rowid DESC LIMIT 500")?;
    let rows=q.query_map([],|r|Ok(json!({"at":r.get::<_,u64>(0)?,"kind":r.get::<_,String>(1)?,"id":r.get::<_,String>(2)?,"data":serde_json::from_str::<Value>(&r.get::<_,String>(3)?).unwrap_or_default()})))?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(json!({"recent":rows,"pending":requests::pending()}))
}

// Only read when configuring a pair. A missing or stale observation grants no trust.
pub fn trusted(name:&str,revision:&str)->Option<String>{
    let raw:String=db().ok()?.query_row("SELECT evidence FROM trusted_route WHERE subject=? AND revision=? AND at BETWEEN unixepoch()-604800 AND unixepoch()",params![name,revision],|r|r.get(0)).ok()?;
    let proof:Value=serde_json::from_str(&raw).ok()?;
    let ip=proof["ip"].as_str()?;
    (proof["dns"]==ip).then(||ip.to_owned())
}
