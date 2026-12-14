# Shlii Exit

Incus LXC / VM 单宿主机出口管理实验版。尚未完成生产验收。安装只启动控制服务，不自动绑定实例。

## 测试环境安装

在 GitHub Actions 的 Linux 成功运行页面下载 shlii-linux-amd64，核对 GitHub 提供的归档摘要后解压。目标环境为 Ubuntu 24.04 amd64，需 root、systemd、Incus、iproute2、nftables、curl、tar、python3、flock，使用 WireGuard 时另需 wireguard-tools。运行前保留带外控制台和宿主机快照。只在专用测试机使用。

```bash
sha256sum -c SHA256SUMS
bash deploy.sh
shliiexit doctor
shliiexit web
```

程序安装在 /usr/local/bin，状态保存在 /var/lib/shlii-exit，代理使用独立的 sing-box 1.14.9。GitHub Actions 负责 npm ci、前端构建、Rust 测试、Linux release 编译、Chromium 验证和打包。运行时无需 Node、Rust 或单独的数据库进程。Python 仅用于本地维护命令和测试。

## 管理入口

- `shliiexit web 36589 --minutes 30` 会针对主 IPv4 启动临时 HTTPS，端口和分钟数可省略。默认 30 分钟，允许 10 到 60 分钟。指定其他本机地址可用 `SHLII_IP=127.0.0.1 shliiexit web`。不会自动打开云防火墙。
- 每次启动重新自签。通过可信 SSH 核对浏览器证书 SHA-256 指纹后再输入一次性 Token。认证失败按 TCP 来源 IP 封禁 600 秒。成功后会话绑定 IP，不信任转发头。切换网络后应重新开启。
- `shliiexit web status` 查看状态，`shliiexit web unban IP` 或 `shliiexit web unban all` 解除限制，`shliiexit web stop` 关闭。重新启动面板会撤销之前的授权。
- `shliiexit status` 输出实例、出口元数据及绑定。不要公开分享实际输出。`shliiexit sync` 核对地址和隧道路由。`shliiexit backup` 创建包含完整凭据的本地数据库副本，必须限制访问。
- 先添加出口，再按 UUID 选择实例。名称使用字母、数字、点、下划线和连字符。选中“宿主机直连”且不填分流规则可解除接管。删除出口前先解除所有引用。
- 当前每出口独立接口 sle1 至 sle512，对应路由表、标记和优先级 12001 至 12512。仅使用专属 inet shlii_exit 表。部署前核对 198.19.0.0/16 及上述资源无冲突。
- 当前只接管单网卡 IPv4。按顺序匹配 IPv4 CIDR 后执行默认策略。受管实例的主动 IPv6 转发被限制。设备已创建不代表实际互联网可用。发送限速使用独立设备的 tc，不覆盖实例网卡限速。

## 验证边界

`python3 tests/panel.py --wait` 在本机回环地址开启临时面板，实际等待最短时长。运行前确认无管理员会话。
`python3 tests/lab.py LXC1 LXC2 VM1 VM2` 要求无出口、无绑定的专用测试宿主机和四个已有实例。测试会临时改变其联网状态，使用 192.0.2.0/30、10.234.12.0/24、单独网络命名空间与测试对端。可设置 LAB_NAT_HOST 和 LAB_NAT_PORTS（逗号分隔的已有 SSH 映射）验证回程。完成后检查出口、绑定和临时命名空间清理情况。

暂未覆盖真实外部落地、双栈转发、完整域名应用分流、旧 out 客户端、进程分组、主动探测与 DDNS 故障转移、跨版本恢复、自动卸载和长时间压力测试。不可将当前实现作为不可信租户的隔离边界。
