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

本次灰度如需固定到 v0.7.0，使用以下命令。

```bash
curl -fsSL --retry 3 https://github.com/jishengkele/eexxiitt/releases/download/v0.7.0/install.sh -o /root/shliiexit-install.sh && bash /root/shliiexit-install.sh v0.7.0
```

## 三步开放用户自助出口

在宿主机执行 `shliiexit` 选择 1，用 SSH 终端提供的一次性令牌登录临时 HTTPS 面板。

1. **落地出口**　粘贴节点链接并解析，核对名称、用途、服务器及端口。也可以手动填写。先点「测试连接」，再保存。测试会临时创建线路并检查实际出网。
2. **同步与授权**　选择 Incus 项目或全部项目。普通出租场景可选「开放全部普通出口」，保留入口机直连，勾选新实例自动继承。默认使用入口直连。点击「预览影响」核对数量，再「保存并立即同步」。
3. **实例管理**　刷新查看安装结果。客户在实例内输入 `out` 选择 3 切换、4 测试。应用分流始终由管理员设置。

首次安装只预装只读客户端。**升级不会自动扩大现有授权**。原先的按项目自动接管继续有效，直到保存新策略。需要把原有手动配置纳入继承时，勾选「将原有手动授权和已管理实例改为继承」并核对预览。手动禁用和隔离优先，已禁用实例需显式恢复继承。若当前出口不在新列表内，先补选或迁移。单独授权会覆盖继承。

| 开放方式 | 保存后的行为 |
| --- | --- |
| 全部普通出口 | 已继承实例可选现有及以后新增的普通出口。新增线路不会强制用户切换 |
| 仅开放指定出口 | 只开放勾选列表，新线路需要另行勾选 |
| 仅应用分流 | 继承实例无自助权限，保留现有路由，新实例默认直连 |
| 暂不开放 | 撤回继承的切换权限，停用新增自动接管，保留现有绑定与分流。需要停用落地时请另行迁移 |

新接管实例纯直连且未配置 DNS 和分流时保留原生双栈。普通落地可能限制主动 IPv6。需要双栈、主备、严格访问控制或 CIDR 时点击 **展开高级管理**。请先在单台验证，严格白名单可能阻断未匹配流量。切换默认出口不会绕过应用分流。

## 链接导入及测试

每行一条，最多 50 条。单条回填可编辑表单，批量逐条保存，成功项保留、失败项单独显示。解析由浏览器本地完成。名称从 `#` 后提取并规整为英文、数字、点、下划线或短横线，保存前可改名。下列仅为格式示例，不含可用凭据。

```text
ss://BASE64_METHOD_AND_PASSWORD@node.example:8388#ss-01
socks5://user:password@node.example:1080#socks-01
vless://00112233-4455-6677-8899-aabbccddeeff@node.example:443?type=ws&security=tls&sni=node.example&host=node.example&path=%2Fws#ws-01
wg://PRIVATE_KEY@node.example:51820?publickey=PUBLIC_KEY&address=10.0.0.2%2F32#wg-01
http://user:password@node.example:8080#http-01
https://node.example:443#https-01
https://192.0.2.1:443?insecure=1#lab-only
```

- SS 支持常用 SIP002、旧式整体 Base64 和 SS2022 多段密钥。手动填写从下拉框选择算法。SOCKS5 兼容 `socks://`、`sk5://` 以及 Base64 用户名密码。VLESS 支持无 TLS 的 TCP 和 WS + TLS。WireGuard 支持上述字段及手动填写，链接中的特殊字符请用百分号编码。
- HTTP、HTTPS 使用 CONNECT，仅支持 TCP，不适合作为依赖 UDP 的出口。HTTP 到代理的凭据不受 TLS 保护。HTTPS 默认验证服务器证书，支持 `sni`。显式指定 `insecure=1` 会跳过证书身份校验，仍使用 TLS，存在代理冒充和凭据泄露风险。
- 普通出口可对用户开放。分流专用用于应用策略。管理员专用不出现在客户选择列表。替换时重新提供凭据，新线路会先验证再接替原配置。
- 选择 **分流管理**，选常用模板、范围、应用和去向，加入草稿后预览并保存。共享 CDN 地址优先用域名规则。私有 DNS、缓存和长连接可能影响实际匹配。
- `out test` 额外检查当前实例的 DNS 与 HTTPS，实例内缺少 curl 时跳过本机 HTTPS。指定出口用宿主机独立隧道，测试不会切换用户默认出口。节点延迟优先采样 ICMP，TCP 节点无响应时尝试连接配置端口。节点延迟、HTTPS 请求耗时、UDP DNS 是不同指标。相同线路 30 秒内共享结果，最多同时探测 4 条，最近结果保留约 5 分钟。

## 管理与检查

```bash
shliiexit version
shliiexit doctor
shliiexit
```

### 宿主机交互菜单 · v0.7.0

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
| `out test` / `out test 2` / `out test --all` | 测试当前、指定或全部开放线路 |
| `out use 2` | 在已授权实例中选择列表第 2 项 |

建议先用一台测试实例核对直连、指定出口、DNS、SSH 映射和重启恢复，再逐步增加实例。新建实例需要等待网络和 Agent 就绪。客户端缺失后自动复查约需两分钟，文件冲突、实例离线和隔离可能阻止安装。

## 一键更新

```bash
shliiexit update
```

更新到指定版本可执行 `shliiexit update v0.7.0`。老版本安装器如不支持新版文件清单，请直接重新运行上方固定版本安装命令。部署会自动备份已有核心数据库并重启控制器，建议在维护窗口操作。跨版本回退需要匹配的程序和数据库备份，请勿直接降级。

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
