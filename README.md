# Shlii Exit

为单台 Incus 宿主机上的 LXC 和 KVM 实例管理出口。管理员通过临时 HTTPS 面板设置可用线路、分流策略、主备和容量。客户在实例中输入 `out`，只能切换已授权的默认出口。

[下载正式版](https://github.com/jishengkele/eexxiitt/releases/latest) · [部署与维护](docs/operations.md) · [应用分流与客户端](docs/application-routing.md) · [回归记录](docs/public-checks.md)

## 安装前

- 在 **Linux amd64 宿主机**上以 root 执行，已测试 Ubuntu 24.04。需要可用的 Incus、systemd、Bash、iproute2、nftables、curl、tar、Python 3、sha256sum、flock。使用 WireGuard 时另装 wireguard-tools。KVM 内需可用的 Incus Agent。
- 安装会启动常驻控制器、开机保护和每日规则检查。控制器会向各项目符合条件的在线 Linux amd64 实例预装只读 `out`，也会巡检新实例。默认不分配落地，不会自动接管所有实例的流量。
- 首次灰度建议选择低负载宿主机，保留带外控制台和快照。先确认旧版已卸载，并核对已有 `shlii`、`shliiexit` 命令、`sle1` 至 `sle512` 接口、路由优先级 12001–12512、198.18.0.0/16 与 198.19.0.0/16 是否冲突。旧版配置不自动迁移。
- 需要从 GitHub Releases 下载软件包及独立的 sing-box。安装器核对版本和 SHA-256 清单，sing-box 使用固定版本与摘要。

## 一键安装

安装 GitHub 最新正式版。以下命令也可用于刷新已有安装。

```bash
curl -fsSL --retry 3 https://github.com/jishengkele/eexxiitt/releases/latest/download/install.sh -o /root/shliiexit-install.sh && bash /root/shliiexit-install.sh
```

本次灰度如需固定到 v0.6.2，使用以下命令。

```bash
curl -fsSL --retry 3 https://github.com/jishengkele/eexxiitt/releases/download/v0.6.2/install.sh -o /root/shliiexit-install.sh && bash /root/shliiexit-install.sh v0.6.2
```

## 管理与检查

```bash
shliiexit version
shliiexit doctor
shliiexit
```

### 宿主机交互菜单 · v0.6.2

通过 SSH 输入 `shliiexit` 或 `shlii`。首页显示版本、主机架构、服务状态、实例与出口统计。选择 `2` 查看面板状态，按回车即可返回继续操作。带参数的命令仍执行一次后退出。

| 选项 | 功能 |
| --- | --- |
| 1–4 | 开启临时面板、查看状态、关闭、解除 IP 封禁 |
| 5–6 | 查看实例与落地出口，使用 P / N 翻页、S 搜索、C 清除搜索 |
| 7–8 | 同步实例与路由、检查并修复 out。后者也会同步路由，后台复查客户端，按 R 查看最新回报 |
| 9–10 | 环境诊断、服务管理。可查看控制器状态、重启控制器、查看日志、检查规则库并暂存候选规则供审核 |
| 11–12 | 配置备份、控制器日志。可看最近 50 或 100 条，用 Ctrl+C 结束实时跟踪 |
| 13 | 从 GitHub 检查最新正式版，确认后更新。首页仅显示本次会话已查到的版本 |
| 14 | 预览卸载影响，确认继续后仍需输入 `UNINSTALL` 才会执行 |

- 在浏览页按回车或 `0` 返回，`M` 回主菜单，`Q` 退出，主菜单按 `0` 也可退出。带默认值的输入框按回车采用默认值。确认框默认取消。可用 `NO_COLOR=1 shliiexit` 关闭配色。
- 面板开启时显示管理地址、剩余时间和预计关闭时间。关闭后不再显示上次的地址。重新开启会注销原会话，状态页不会重显令牌。

运行 `shliiexit web` 交互开启临时面板。默认有效 30 分钟，可选 10–60 分钟。核对 SSH 终端显示的证书指纹后使用一次性令牌。面板关闭不影响后台服务。请勿公开令牌或完整状态输出。

如需只通过 SSH 隧道管理，先在宿主机运行：

```bash
SHLII_IP=127.0.0.1 shliiexit web 36589 --minutes 30
```

再在本地电脑运行 `ssh -N -L 36589:127.0.0.1:36589 root@宿主机地址`，浏览器访问 `https://127.0.0.1:36589`。

| 命令 | 用途 |
| --- | --- |
| `shliiexit web status` | 查看临时面板状态 |
| `shliiexit web stop` | 关闭面板 |
| `shliiexit sync` | 立即检查实例、客户端及路由 |
| `shliiexit backup` | 备份核心配置到 `/var/lib/shlii-exit/backups/`，含凭据，需妥善保管 |
| `out` / `out list` / `out current` | 在实例内打开菜单、查看线路或当前出口 |
| `out use 2` | 在已授权实例中选择列表第 2 项 |

建议先用一台测试实例核对直连、指定出口、DNS、SSH 映射和重启恢复，再逐步增加实例。新建实例需要等待网络和 Agent 就绪。客户端缺失后自动复查约需两分钟，文件冲突、实例离线和隔离可能阻止安装。

## 一键更新

```bash
shliiexit update
```

更新到指定版本可执行 `shliiexit update v0.6.2`。老版本安装器如不支持新版文件清单，请直接重新运行上方固定版本安装命令。部署会自动备份已有核心数据库并重启控制器，建议在维护窗口操作。跨版本回退需要匹配的程序和数据库备份，请勿直接降级。

## 一键卸载

仅预览影响，不更改服务和实例：

```bash
shliiexit uninstall --dry-run
```

确认卸载：

```bash
shliiexit uninstall
```

在交互终端输入 `UNINSTALL` 后执行，其他输入取消。使用本次正式版之前的构建若没有此命令，先按上方固定版本命令刷新安装。

**卸载会取消出口、分流和隔离限制，实例可能恢复宿主机直连。** 请先妥善处理受限实例和对固定出口有要求的客户。

- 自动备份配置，停止服务并清理项目专用隧道、路由规则及 nftables 表。不会删除 Incus 实例、NAT 映射或系统其他 sing-box 服务。
- 尝试移除在线实例内有本项目归属标记且摘要匹配的 `out`。已停机、Agent 不可用及文件不匹配的实例会列出，需另行复查。
- 保留 `/var/lib/shlii-exit/` 中的配置、凭据、统计和备份，以及 `shlii-panel` 系统账户。重装后会重新读取原配置。卸载不等同于清空数据。

## v0.6.1 启动与并发验证范围

测试机已完成 100 台 LXC 和 2 台 KVM 的无人值守启动、客户端检查、并发切换与回切。并发测试使用隔离代理和回显服务。真实运营商线路容量、多日持续负载和生产灰度仍待验证。统计用于运营分析，应用字节仅覆盖可归属的受控 DNS 路径。
