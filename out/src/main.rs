mod ui;
use anyhow::{ensure, Context, Result};
use ring::hmac;
use serde_json::{json, Value};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};
fn query(target: &str) -> Result<Value> {
    let cfg: Value = serde_json::from_slice(
        &std::fs::read("/etc/shlii-out.key").context("请使用 root，或联系管理员安装 out")?,
    )?;
    if cfg["readonly"] == true {
        ensure!(target.is_empty(), "管理员未开放出口切换");
        return Ok(json!({"readonly":true,"current":cfg["current"],"items":[]}));
    }
    let addr: SocketAddr = cfg["endpoint"].as_str().context("未配置")?.parse()?;
    let key = hmac::Key::new(
        hmac::HMAC_SHA256,
        &hex::decode(cfg["secret"].as_str().context("缺少凭据")?)?,
    );
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(4))?;
    s.set_read_timeout(Some(Duration::from_secs(35)))?;
    s.set_write_timeout(Some(Duration::from_secs(4)))?;
    let mut nonce = [0; 32];
    s.read_exact(&mut nonce)?;
    let msg = json!([cfg["id"], target]).to_string();
    let tag = hmac::sign(&key, &[&nonce[..], msg.as_bytes()].concat());
    writeln!(s, "{} {}", hex::encode(tag.as_ref()), msg)?;
    let mut resp = String::new();
    BufReader::new(s).take(524288).read_line(&mut resp)?;
    let (mac, body) = resp
        .trim_end()
        .split_once(' ')
        .context("凭据已撤销或服务不可用")?;
    ensure!(
        hmac::verify(
            &key,
            &[tag.as_ref(), body.as_bytes()].concat(),
            &hex::decode(mac)?
        )
        .is_ok(),
        "响应验证失败"
    );
    let v: Value = serde_json::from_str(body)?;
    ensure!(
        v["ok"] == true,
        "{}",
        v["reason"]
            .as_str()
            .unwrap_or("请求未获准，请检查权限或刷新状态")
    );
    Ok(v)
}
fn label(s: &str) -> &str {
    match s {
        "direct" => "入口机直连",
        "block" => "禁止出网",
        _ => s,
    }
}
fn input(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    if io::stdin().read_line(&mut line)? == 0 {
        return Ok("0".into());
    }
    Ok(line.trim().to_owned())
}
fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--version"] {
        println!("Shlii out {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let op = args.first().map(String::as_str).unwrap_or("");
    ensure!(
        matches!(op, "" | "list" | "current" | "use" | "test")
            && args.len()
                == if op == "use" {
                    2
                } else if op == "test" && args.len() == 2 {
                    2
                } else if op.is_empty() {
                    0
                } else {
                    1
                },
        "用法：out | out list | out current | out use 编号或名称 | out test [编号、名称或 --all]"
    );
    if op.is_empty() {
        return ui::menu();
    }
    let v = query("")?;
    let now = v["current"].as_str().unwrap_or("-");
    println!("\nShlii Exit  ·  当前出口：{}", label(now));
    if v["readonly"] == true {
        ensure!(op != "use", "管理员未开放出口切换");
        println!("管理员暂未开放自助切换。");
        return Ok(());
    }
    if v["failover"] == true {
        println!(
            "主线路：{}（使用备用）",
            label(v["selected"].as_str().unwrap_or("-"))
        );
    }
    if op == "test" {
        return ui::test(&v, args.get(1).map(String::as_str).unwrap_or(""), false);
    }
    if op == "current" {
        return Ok(());
    }
    let rows = v["items"].as_array().context("列表不可用")?;
    if op == "list" {
        for (i, r) in rows.iter().enumerate() {
            let name = r["name"].as_str().unwrap_or("");
            println!(
                " {:>3}   {}{} {}",
                i + 1,
                label(name),
                " ".repeat(24usize.saturating_sub(ui::cells(label(name)))),
                if r["up"] != true {
                    "不可用"
                } else if r["tcp_only"] == true {
                    if name == now {
                        "当前使用 · 仅 TCP"
                    } else {
                        "可选 · 仅 TCP"
                    }
                } else if name == now {
                    "当前使用"
                } else {
                    "可选"
                }
            );
        }
        return Ok(());
    }
    let raw = &args[1];
    if raw.is_empty() || raw == "0" {
        return Ok(());
    }
    let row = match raw.parse::<usize>() {
        Ok(i) => rows.get(i.wrapping_sub(1)),
        Err(_) => rows.iter().find(|r| r["name"] == raw.as_str()),
    }
    .context("出口不在授权列表")?;
    ensure!(row["up"] == true, "出口不可用");
    let name = row["name"].as_str().context("无效出口")?;
    if query(name)?["unchanged"] == true {
        println!("已选择该出口，未重复切换：{}", label(name));
    } else {
        println!("出口切换成功：{}", label(name));
    }
    Ok(())
}
