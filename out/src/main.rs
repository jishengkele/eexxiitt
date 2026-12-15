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
    BufReader::new(s).take(131072).read_line(&mut resp)?;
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
    ensure!(v["ok"] == true, "切换被拒绝，请检查权限或联系管理员");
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
    io::stdin().read_line(&mut line)?;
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
        matches!(op, "" | "list" | "current" | "use")
            && args.len()
                == if op == "use" {
                    2
                } else if op.is_empty() {
                    0
                } else {
                    1
                },
        "用法：out | out list | out current | out use 编号或名称"
    );
    loop {
        let v = query("")?;
        let now = v["current"].as_str().unwrap_or("-");
        println!("\nShlii Exit  ·  当前出口：{}", label(now));
        if v["readonly"] == true {
            ensure!(op != "use", "管理员未开放出口切换");
            println!("管理员暂未开放自助切换。");
            if op.is_empty() {
                let _ = input("   0   退出\n按回车退出：")?;
            }
            break;
        }
        if op == "current" {
            break;
        }
        let rows = v["items"].as_array().context("列表不可用")?;
        if op != "use" {
            for (i, r) in rows.iter().enumerate() {
                let n = r["name"].as_str().unwrap_or("");
                println!(
                    " {:>3}   {:<24} {}",
                    i + 1,
                    label(n),
                    if r["up"] != true {
                        "不可用"
                    } else if n == now {
                        "当前使用"
                    } else {
                        "可选"
                    }
                )
            }
        }
        if op == "list" {
            break;
        }
        let raw = if op == "use" {
            args[1].clone()
        } else {
            input("   0   退出\n请选择出口：")?
        };
        if raw.is_empty() || raw == "0" {
            break;
        }
        let chosen = if let Ok(i) = raw.parse::<usize>() {
            rows.get(i.wrapping_sub(1))
        } else {
            rows.iter().find(|r| r["name"] == raw)
        };
        let Some(row) = chosen else {
            if op == "use" {
                anyhow::bail!("出口不在授权列表")
            }
            println!("无效选项");
            continue;
        };
        ensure!(row["up"] == true, "出口不可用");
        let name = row["name"].as_str().context("无效出口")?;
        if op.is_empty()
            && input(&format!("切换到 {}？[Y/n] ", label(name)))?
                .to_lowercase()
                .starts_with('n')
        {
            continue;
        }
        query(name)?;
        println!("出口切换成功：{}", label(name));
        if op == "use" {
            break;
        }
    }
    Ok(())
}
