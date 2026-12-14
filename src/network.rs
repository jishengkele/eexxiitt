use super::*;
use rusqlite::Connection;
use std::collections::BTreeMap;
type Map = BTreeMap<String, Value>;
pub struct Manager {
    db: Connection,
}
pub fn check() -> Result<()> {
    println!("Incus: {}", list()?.as_array().unwrap().len());
    println!("{}", run("nft", &["list", "tables"], "")?);
    Ok(())
}
impl Manager {
    pub fn open() -> Result<Self> {
        let db = Connection::open(format!("{DATA}/state.db"))?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS state(id INTEGER PRIMARY KEY, data TEXT NOT NULL);INSERT OR IGNORE INTO state VALUES(1,'{\"exits\":{},\"bindings\":{}}');")?;
        Ok(Self { db })
    }
    pub fn dispatch(&mut self, v: Value) -> Result<Value> {
        let raw: String = self
            .db
            .query_row("SELECT data FROM state WHERE id=1", [], |r| r.get(0))?;
        let cfg: Value = serde_json::from_str(&raw)?;
        let exits: Map = serde_json::from_value(cfg["exits"].clone())?;
        match v["op"].as_str().unwrap_or("") {
            "status" => Ok(
                json!({"instances":list()?,"bindings":cfg["bindings"],"exits":exits.keys().collect::<Vec<_>>()}),
            ),
            _ => bail!("不支持的操作"),
        }
    }
}
