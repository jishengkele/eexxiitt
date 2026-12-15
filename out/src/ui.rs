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
fn cells(s: &str) -> usize {
    s.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum()
}
fn fit(s: &str, width: usize) -> String {
    let s = clean(s);
    if cells(&s) <= width {
        return s;
    }
    let mut used = 0;
    let mut out = String::new();
    for c in s.chars() {
        used += if c.is_ascii() { 1 } else { 2 };
        if used >= width {
            break;
        }
        out.push(c);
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
        if readonly || rows.is_empty() {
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
                self.ink("1;96", "出口列表"),
                "",
                self.ink("90", &total),
                gap = self.width.saturating_sub(cells(&total) + 10)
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
                let text = fit(&display, room);
                let _ = writeln!(
                    out,
                    "  {}{}  {}{}  {}",
                    self.ink(if r["up"] == true { "1;92" } else { "90" }, &id),
                    " ".repeat(slot - id.len()),
                    self.ink(if name == now { "1" } else { "0" }, &text),
                    " ".repeat(room.saturating_sub(cells(&text))),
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

pub fn menu() -> Result<()> {
    let mut page = 0usize;
    let mut notice = String::new();
    loop {
        let v = query("")?;
        let now = v["current"].as_str().unwrap_or("-");
        let rows = v["items"].as_array().context("列表不可用")?;
        let readonly = v["readonly"] == true || rows.is_empty();
        let screen = Screen::detect();
        let pages = rows.len().div_ceil(screen.size()).max(1);
        page = page.min(pages - 1);
        let prompt = if readonly {
            "选项（回车退出）"
        } else {
            "输入出口编号"
        };
        if v["failover"] == true {
            println!(
                "  主线路 {} 暂时使用备用出口",
                clean(label(v["selected"].as_str().unwrap_or("-")))
            );
        }
        print!("{}", screen.render(now, rows, readonly, page, &notice));
        notice.clear();
        let s = input(&screen.ink("1;96", &format!("\n  > {prompt}  ")))?;
        match s.as_str() {
            "" | "0" => return Ok(()),
            "R" | "r" => continue,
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
        let confirm = input("  确认切换？[Y/n] ")?;
        if !matches!(confirm.to_ascii_lowercase().as_str(), "" | "y" | "yes") {
            notice = "已取消切换。".into();
            continue;
        }
        match query(target) {
            Ok(_) => notice = format!("切换成功  {}", clean(label(target))),
            Err(_) => notice = "切换失败，请刷新后重试。".into(),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn widths_and_controls() {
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
                json!({"name":"sample","up":true}),
            ],
            false,
            0,
            "",
        );
        for text in ["CloudShlii", "使用中", "不可用", "可切换", "刷新", "退出"] {
            assert!(v.contains(text))
        }
    }
}
