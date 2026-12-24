//! Interactive terminal view. The scripted subcommands keep their plain text output.
use super::*;
use std::{env, fmt::Write as _, io::IsTerminal};

struct Screen {
    width: usize,
    height: usize,
    color: bool,
    host: String,
}

fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control() && !matches!(*c, '\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
        })
        .collect()
}
// A flag is a pair of regional indicators occupying two terminal cells.
fn units(s: &str) -> impl Iterator<Item = (&str, usize)> {
    let mut it = s.char_indices().peekable();
    std::iter::from_fn(move || {
        let (start, c) = it.next()?;
        if matches!(c, '🇦'..='🇿') && matches!(it.peek(), Some((_, '🇦'..='🇿'))) {
            it.next();
        }
        let end = it.peek().map_or(s.len(), |(i,_)| *i);
        Some((&s[start..end], if c.is_ascii() || c == '·' {1} else {2}))
    })
}
pub(super) fn cells(s: &str) -> usize {
    units(s).map(|(_,w)| w).sum()
}
fn fit(s: &str, width: usize) -> String {
    let s = clean(s);
    if cells(&s) <= width {
        return s;
    }
    let mut used = 0;
    let mut out = String::new();
    for (part, w) in units(&s) {
        used += w;
        if used >= width {
            break;
        }
        out.push_str(part);
    }
    out.push('~');
    out
}
impl Screen {
    fn detect() -> Self {
        // TIOCGWINSZ writes a winsize structure into a valid local buffer.
        let mut sz = libc::winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        unsafe {
            libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut sz);
        }
        let term = env::var("TERM").unwrap_or_default();
        let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
            .unwrap_or_else(|_| "localhost".into());
        let cols = if sz.ws_col == 0 {
            60
        } else {
            sz.ws_col as usize
        };
        Self {
            width: cols.saturating_sub(2).clamp(22, 64),
            height: if sz.ws_row == 0 {
                24
            } else {
                sz.ws_row as usize
            },
            color: io::stdout().is_terminal()
                && term != "dumb"
                && env::var_os("NO_COLOR").is_none(),
            host: clean(host.trim()),
        }
    }
    fn ink(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_owned()
        }
    }
    fn key(&self, k: &str) -> String {
        self.ink("1;92", &format!("[{k}]"))
    }
    fn divider(&self) -> String {
        self.ink("90", &if self.color { "─" } else { "-" }.repeat(self.width))
    }
    fn size(&self) -> usize {
        self.height.saturating_sub(17).clamp(3, 10)
    }
    fn render(
        &self,
        now: &str,
        rows: &[Value],
        readonly: bool,
        page: usize,
        notice: &str,
    ) -> String {
        let mut out = String::new();
        let line = self.divider();
        let title = self.ink("1;96", "CloudShlii");
        let version = self.ink("90", concat!("out  v", env!("CARGO_PKG_VERSION")));
        if self.width >= 40 && self.height >= 17 && self.color {
            let _ = writeln!(
                out,
                "\n  {}    {title}",
                self.ink("1;96", "█▀▀▀█  █   █  ▀▀█▀▀")
            );
            let _ = writeln!(
                out,
                "  {}    {}",
                self.ink("1;36", "█   █  █   █    █  "),
                self.ink("1", "落地出口切换")
            );
            let _ = writeln!(
                out,
                "  {}    {version}\n",
                self.ink("1;34", "▀▀▀▀▀  ▀▀▀▀▀    ▀  ")
            );
        } else {
            let _ = writeln!(out, "\n {title}  {}", self.ink("1", "OUT"));
        }
        let _ = writeln!(out, " {line}");
        let _ = writeln!(
            out,
            "  {}      {}",
            self.ink("90", "实例"),
            fit(&self.host, self.width - 11)
        );
        let current = rows.iter().find(|r| r["name"] == now);
        let bad = now == "block" || current.is_some_and(|r| r["up"] != true);
        let _ = writeln!(
            out,
            "  {}  {}",
            self.ink("90", "当前出口"),
            self.ink(
                if bad { "1;91" } else { "1;92" },
                &fit(label(now), self.width - 11)
            )
        );
        if let Some(r)=current.filter(|_|now!="direct") {
            let value=r["access_ms"].as_u64().map(|ms|format!("{ms} ms {}",r["access_method"].as_str().unwrap_or(""))).unwrap_or_else(||"--".into());
            let _=writeln!(out,"  {}  {}",self.ink("90","接入延迟"),fit(&value,self.width-12));
        }
        if readonly {
            let _ = writeln!(
                out,
                "  {}  {}",
                self.ink("90", "切换权限"),
                self.ink("1;93", "只读")
            );
            let _ = writeln!(
                out,
                " {line}\n  {}",
                if self.width >= 26 {
                    "管理员暂未开放自助切换。"
                } else {
                    "暂未开放自助切换。"
                }
            );
        } else {
            let n = self.size();
            let pages = rows.len().div_ceil(n);
            let total = if pages > 1 {
                format!("{}/{} 页", page + 1, pages)
            } else {
                format!("共 {} 项", rows.len())
            };
            let _ = writeln!(
                out,
                " {line}\n  {}{:gap$}{}",
                self.ink("1;96", if self.width>=36 {"出口列表 · 接入延迟"} else {"出口列表"}),
                "",
                self.ink("90", &total),
                gap = self.width.saturating_sub(cells(&total) + if self.width>=36 {21} else {10})
            );
            for (idx, r) in rows.iter().enumerate().skip(page * n).take(n) {
                let name = r["name"].as_str().unwrap_or("-");
                let (tag, tone) = if r["up"] != true {
                    (r["state"].as_str().unwrap_or("不可用"), "91")
                } else if name == now {
                    ("使用中", "1;92")
                } else {
                    match r["state"].as_str() {
                        Some("未检测" | "已过期") => ("未检测", "93"),
                        Some("不稳定" | "部分异常") => ("需注意", "93"),
                        Some("TCP 可用") => ("TCP 可用", "96"),
                        _ => ("可切换", "96"),
                    }
                };
                let id = format!("[{}]", idx + 1);
                let slot = rows.len().to_string().len() + 2;
                let room = self.width.saturating_sub(slot + 11).max(1);
                let display = if let Some(pool) = r["pool"].as_str().filter(|s| !s.is_empty()) {
                    format!("{pool} · {}", label(name))
                } else {
                    label(name).to_string()
                };
                let display = if r["tcp_only"] == true {
                    format!("仅 TCP · {display}")
                } else {
                    display
                };
                let ms = r["access_ms"].as_u64();
                let suffix = match (name, ms) {
                    ("direct",_) => String::new(),
                    (_,Some(v)) => format!(" {v}ms"),
                    _ => " --".to_string(),
                };
                let suffix = if cells(&suffix)+3 <= room {suffix} else {String::new()};
                let text = fit(&display, room - cells(&suffix));
                let color = match ms {
                    Some(0..=50) => "92", Some(51..=100) => "32",
                    Some(101..=200) => "93", Some(201..=300) => "33",
                    Some(_) => "91", None => "90",
                };
                let _ = writeln!(
                    out,
                    "  {}{}  {}{}  {}",
                    self.ink(if r["up"] == true { "1;92" } else { "90" }, &id),
                    " ".repeat(slot - id.len()),
                    self.ink(if name == now { "1" } else { "0" }, &text),
                    format!("{}{}", " ".repeat(room.saturating_sub(cells(&text)+cells(&suffix))), self.ink(color,&suffix)),
                    self.ink(tone, tag)
                );
            }
            if pages > 1 {
                let _ = writeln!(out, "\n  {} 上一页 {} 下一页", self.key("P"), self.key("N"));
            }
        }
        let _ = writeln!(
            out,
            " {line}\n  {} 刷新    {} 退出",
            self.key("R"),
            self.key("0")
        );
        if !notice.is_empty() {
            let _ = writeln!(out, "  {}", self.ink("1;93", notice));
        }
        out
    }
}

fn instance_path() {
    println!("  当前实例实测 · 仅反映此测试域名的策略");
    let dns = std::net::ToSocketAddrs::to_socket_addrs(&("api.ipify.org", 443)).is_ok();
    println!("  实例 DNS  {}", if dns { "正常" } else { "未能解析" });
    for (family, url) in [
        ("-4", "https://api.ipify.org"),
        ("-6", "https://api6.ipify.org"),
    ] {
        let r = std::process::Command::new("curl")
            .args([
                "-q",
                family,
                "-fsS",
                "--noproxy",
                "*",
                "--max-time",
                "5",
                "--max-filesize",
                "128",
                url,
            ])
            .output();
        let Ok(r) = r else {
            println!("  实例未安装 curl，跳过实例 HTTPS 检查");
            break;
        };
        let ip = String::from_utf8_lossy(&r.stdout)
            .trim()
            .parse::<std::net::IpAddr>()
            .ok()
            .filter(|_| r.status.success());
        println!(
            "  IPv{} HTTPS  {}",
            &family[1..],
            ip.map(|x| x.to_string()).unwrap_or("未启用或不可达".into())
        );
    }
}
fn test_one(name: &str, last: bool) -> Result<()> {
    let start = std::time::Instant::now();
    let op = if last { "!last:" } else { "!test:" };
    let r = loop {
        let v = query(&format!("{op}{name}"))?;
        if last || (v["pending"] != true && v["busy"] != true) {
            break v;
        }
        ensure!(start.elapsed().as_secs() < 25, "探测排队或超时，请稍后重试");
        std::thread::sleep(Duration::from_millis(900));
    };
    let t = &r["test"];
    let c = &t["checks"];
    if !t.is_object() {
        println!("  {}  暂无近期结果", label(name));
        return Ok(());
    }
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        .saturating_sub(t["at"].as_u64().unwrap_or_default());
    println!(
        "\n  {}  ·  宿主机线路探测  ·  {} 秒前",
        label(name),
        elapsed
    );
    for (k, title) in [
        ("tcp4", "IPv4 HTTPS 出网耗时"),
        ("doh", "加密 DNS（DoH）"),
        ("tcp6", "IPv6 HTTPS 出网耗时"),
        ("udp4", "IPv4 UDP DNS"),
        ("udp6", "IPv6 UDP DNS"),
    ] {
        if c[k].is_object() {
            println!(
                "  {title}  {}  {} ms",
                c[k]["ip"].as_str().unwrap_or("正常"),
                c[k]["ms"]
            )
        } else if c[k] == false {
            println!("  {title}  不通或未启用")
        }
    }
    let l = &t["latency"];
    if let Some(times) = l["ms"].as_array() {
        let ms: Vec<_> = times.iter().filter_map(Value::as_f64).collect();
        if ms.is_empty() {
            println!("  接入延迟 --（暂无有效样本），请参考 HTTPS 出网结果")
        } else {
            println!(
                "  接入延迟 {}  最近 {} 个有效样本，中位数 {:.1} ms",
                l["method"].as_str().unwrap_or("-"),
                ms.len(),
                l["median"].as_f64().unwrap_or_else(|| {let mut a=ms.clone();a.sort_by(f64::total_cmp);(a[a.len()/2]+a[(a.len()-1)/2])/2.})
            );
            for v in ms {
                print!("  {v:.1} ms")
            }
            println!();
        }
    }
    Ok(())
}
pub fn test(v: &Value, raw: &str, last: bool) -> Result<()> {
    let rows = v["items"].as_array().context("未授权")?;
    if raw == "--all" {
        for row in rows {
            if let Some(n) = row["name"].as_str() {
                if let Err(e) = test_one(n, last) {
                    println!("  {} · {}", label(n), e)
                }
            }
        }
        return Ok(());
    }
    let now = v["current"].as_str().unwrap_or("");
    let n = if raw.is_empty() {
        now
    } else if let Ok(i) = raw.parse::<usize>() {
        rows.get(i.wrapping_sub(1))
            .and_then(|r| r["name"].as_str())
            .context("编号无效")?
    } else {
        raw
    };
    if n == now && !last {
        instance_path()
    }
    if rows.iter().any(|r| r["name"] == n) {
        test_one(n, last)
    } else {
        println!("  当前线路不开放独立探测");
        Ok(())
    }
}
pub fn menu() -> Result<()> {
    let mut notice = String::new();
    loop {
        let v = query("")?;
        let screen = Screen::detect();
        let now = v["current"].as_str().unwrap_or("-");
        let rows = v["items"].as_array().context("列表不可用")?;
        let readonly = v["readonly"] == true || rows.is_empty();
        if readonly {
            return listing(false);
        }
        let header = screen.render(now, rows, false, 0, "");
        print!(
            "{}",
            header
                .split("出口列表")
                .next()
                .unwrap_or("")
                .trim_end_matches(' ')
        );
        println!(
            "{}可选线路  {} 项\n {}",
            screen.ink("0", ""),
            rows.iter().filter(|x| x["up"] == true).count(),
            screen.divider()
        );
        println!(
            "  {} 当前出口      {} 可用出口\n  {} 切换出口      {} 出口测试",
            screen.key("1"),
            screen.key("2"),
            screen.key("3"),
            screen.key("4")
        );
        let direct = rows
            .iter()
            .any(|r| r["name"] == "direct" && r["up"] == true);
        if direct {
            println!("  {} 恢复入口机直连", screen.key("5"))
        }
        println!(
            "  {} 刷新          {} 退出\n {}",
            screen.key("R"),
            screen.key("0"),
            screen.divider()
        );
        if !notice.is_empty() {
            println!("  {}", screen.ink("1;93", &notice));
            notice.clear()
        }
        let cmd = input("  请选择操作 › ")?;
        match cmd.as_str() {
            "" | "0" | "q" | "Q" => return Ok(()),
            "r" | "R" => continue,
            "1" => {
                println!("  当前出口  {}", label(now));
                if v["failover"] == true {
                    println!("  主线路故障，正在使用备用出口")
                }
                input("  回车返回 ")?;
            }
            "2" | "3" => {
                if let Err(e) = listing(cmd == "3") {
                    notice = e.to_string()
                }
            }
            "4" => loop {
                let choice=input("\n  [1] 当前出口    [2] 指定出口\n  [3] 全部出口    [4] 最近结果    [0] 返回\n  请选择 › ")?;
                let raw = match choice.as_str() {
                    "0" | "" => break,
                    "1" => String::new(),
                    "2" => {
                        for (i, r) in rows.iter().enumerate() {
                            println!("  [{}] {}", i + 1, label(r["name"].as_str().unwrap_or("")))
                        }
                        let s = input("  选择编号或名称（0 返回） › ")?;
                        if s == "0" || s.is_empty() {
                            continue;
                        }
                        s
                    }
                    "3" | "4" => "--all".into(),
                    _ => continue,
                };
                println!("  测试不切换当前出口。相同线路 30 秒内复用结果。");
                if let Err(e) = test(&v, &raw, choice == "4") {
                    println!("  {e}")
                }
                input("  回车返回 ")?;
            },
            "5" if direct => {
                if input("  确认恢复入口机直连？已有连接可能中断 [y/N] ")?.eq_ignore_ascii_case("y")
                {
                    notice = query("direct")
                        .map(|_| "已恢复入口机直连".into())
                        .unwrap_or_else(|e| e.to_string());
                }
            }
            _ => notice = "无效选项".into(),
        }
    }
}
fn listing(switch: bool) -> Result<()> {
    let mut term = String::new();
    let mut page = 0usize;
    let mut notice = String::new();
    loop {
        let v = query("")?;
        let now = v["current"].as_str().unwrap_or("-");
        let list = v["items"].as_array().context("列表不可用")?;
        let filtered: Vec<_> = list
            .iter()
            .filter(|i| {
                i["name"]
                    .as_str()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(&term)
            })
            .cloned()
            .collect();
        let rows = &filtered;
        let readonly = v["readonly"] == true || rows.is_empty();
        let screen = Screen::detect();
        let pages = rows.len().div_ceil(screen.size()).max(1);
        page = page.min(pages - 1);
        let prompt = if readonly {
            "选项（回车退出）"
        } else {
            "编号切换 · S 搜索 · 0 返回"
        };
        if v["failover"] == true {
            println!(
                "  主线路 {} 暂时使用备用出口",
                clean(label(v["selected"].as_str().unwrap_or("-")))
            );
        }
        let view = screen.render(now, rows, v["readonly"] == true, page, &notice);
        print!(
            "{}",
            if v["readonly"] == true {
                view
            } else {
                view.replace("退出", "返回")
            }
        );
        if rows.is_empty() && !term.is_empty() {
            println!("  未找到。输入 S 重新搜索。")
        }
        if !readonly { println!("  接入延迟仅测入口到首个接入点，-- 表示暂无数据。"); }
        if !switch && !readonly {
            println!("  输入编号也可切换，或按 T 测试本页指定线路")
        }
        notice.clear();
        let s = input(&screen.ink("1;96", &format!("\n  > {prompt}  ")))?;
        match s.as_str() {
            "" | "0" => return Ok(()),
            "R" | "r" => continue,
            "S" | "s" if v["readonly"] != true => {
                term = input("  关键词（留空清除） › ")?.to_lowercase();
                page = 0;
                continue;
            }
            "T" | "t" if !readonly => {
                let n = input("  原列表中的线路名称 › ")?;
                test(&v, &n, false)?;
                input("  回车返回 ")?;
                continue;
            }
            "P" | "p" if pages > 1 => {
                page = page.saturating_sub(1);
                continue;
            }
            "N" | "n" if pages > 1 => {
                page = (page + 1).min(pages - 1);
                continue;
            }
            _ => {}
        }
        if readonly {
            notice = "只读模式，请输入 R 或 0。".into();
            continue;
        }
        let selected = match s.parse::<usize>() {
            Ok(i) => rows.get(i.wrapping_sub(1)),
            Err(_) => rows.iter().find(|r| r["name"] == s),
        };
        let Some(row) = selected else {
            notice = "编号无效，请重新选择。".into();
            continue;
        };
        let target = row["name"].as_str().context("无效出口")?;
        if row["up"] != true {
            notice = "该出口暂不可用，请选择其他出口。".into();
            continue;
        }
        if target == v["selected"].as_str().unwrap_or(now) {
            notice = "正在使用该出口。".into();
            continue;
        }
        println!(
            "\n  {}  ->  {}",
            clean(label(now)),
            screen.ink("1;92", &clean(label(target)))
        );
        let confirm = input("  已有连接可能中断，确认切换？[Y/n] ")?;
        if !matches!(confirm.to_ascii_lowercase().as_str(), "" | "y" | "yes") {
            notice = "已取消切换。".into();
            continue;
        }
        match query(target) {
            Ok(reply) => {
                let message = if reply["unchanged"] == true { "已选择该出口，未重复切换" } else { "切换成功" };
                println!("  ✓ {message}  {}", clean(label(target)));
                match input("  [1] 测试当前出口  [2] 继续切换  [0] 返回 › ")?.as_str()
                {
                    "1" => {
                        test(&query("")?, "", false)?;
                        input("  回车返回 ")?;
                    }
                    "2" => continue,
                    _ => return Ok(()),
                }
            }
            Err(e) => notice = e.to_string(),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn widths_and_controls() {
        assert_eq!(cells("🇭🇰 香港A"), 8);
        assert_eq!(fit("🇭🇰香港",3),"🇭🇰~");
        assert_eq!(fit("🇭🇰香港",2),"~");
        for cols in [22, 30, 38, 40, 48, 62, 64] {
            let s = Screen {
                width: cols,
                height: 24,
                color: false,
                host: "node-name".repeat(9),
            };
            let rows = vec![json!({"name":"long_name".repeat(7),"up":true}); 12];
            for view in [
                s.render("direct", &[], true, 0, ""),
                s.render("direct", &rows, false, 1, ""),
            ] {
                assert!(!view.contains('\x1b'));
                for line in view.lines() {
                    assert!(cells(line) <= cols + 1, "{cols}: {line}")
                }
            }
        }
        assert_eq!(clean("a\x1b\nb"), "ab");
    }
    #[test]
    fn status_and_brand() {
        let s = Screen {
            width: 60,
            height: 24,
            color: true,
            host: "guest".into(),
        };
        let v = s.render(
            "direct",
            &[
                json!({"name":"direct","up":true}),
                json!({"name":"offline","up":false}),
                json!({"name":"sample","up":true,"access_ms":21,"ms":928}),
            ],
            false,
            0,
            "",
        );
        assert!(!v.contains("928"));
        for text in ["21ms", "接入延迟", "CloudShlii", "使用中", "不可用", "可切换", "刷新", "退出"] {
            assert!(v.contains(text))
        }
    }
}
