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
- 当前只接管单网卡 IPv4。按顺序匹配 IPv4 CIDR 后执行默认策略。受管实例的主动 IPv6 转发被限制。设备已创建不代表实际互联网可用。出口发送侧使用 TBF，接收侧使用 ingress police，超过接收上限会丢包。两者按出口共享，不覆盖实例网卡限速。

## 健康检测与主备

出网检测通过 curl 绑定指定隧道接口，默认访问 https://1.1.1.1/cdn-cgi/trace ，显示返回的 IPv4 和请求总耗时。探测失败也可能是该目标单独不可用。定期检测、DDNS 或选定备用出口均会启用探测，默认关闭。控制器串行轮询，完成一次后等待约 15 秒除以受监测出口数，最短等待 1 秒。完整一轮还包括各次探测、域名解析及同步耗时。手动检测也会计入连续结果。

## 公网落地注意事项

- 双栈宿主机可以把代理服务器或 WireGuard 对端填为 IPv6 字面地址。代理连接 IPv6 字面地址时由内核选择路由，适合 IPv4 和 IPv6 使用不同网卡的主机。实例出网策略仍限 IPv4。
- WireGuard 接口 MTU 为 1380，受管实例发往该接口的 IPv4 TCP SYN 中超过 1340 的 MSS 会调低到 1340。对端链路 MTU 更低时仍需独立测试。
- VLESS WS + TLS 可在添加或替换时填写一张核对过的自签公共证书或 CA 证书，仅用于该出口。不要粘贴私钥。TLS 域名必须匹配证书，替换时需重新填写证书。留空使用系统信任库。
- SOCKS5 的 TCP 成功不代表 UDP 可用。落地在 NAT 后时，若 UDP ASSOCIATE 返回入口不可达的私网中继地址，请检查落地端的地址发布和 UDP 可达性。可单独验证具有公网 IPv6 的落地。

DDNS 仅跟踪 A 记录。多记录时若旧 IP 仍在集合中则沿用。代理节点先启新设备，检测成功后才提交替换。WG 切换对端后原位探测，失败时恢复旧地址，期间可能短暂中断。连续两次失败且备用出口通过检测后切换默认出口，主出口连续两次恢复后回切。单独指定的 CIDR 规则不参与主备切换。操作记录保留最近 1000 条，面板显示最新 50 条。

专用空闲测试机可使用 tests/health-lab.sh 替代 tests/lab.py 入口，临时覆盖控制器的测试解析与探测目标，测试前后重启控制器。设置 `LAB_PERIODIC=1` 后，主备测试只读取状态，等待后台探测触发切换和回切，每次最多等待 70 秒。`LAB_RATE=1` 增加 4 MiB 双向传输上限检查，`LAB_UDP=1` 增加 UDP 出口验证。

## 验证边界

`python3 tests/panel.py --wait` 在本机回环地址开启临时面板，实际等待最短时长。运行前确认无管理员会话。
`python3 tests/lab.py LXC1 LXC2 VM1 VM2` 要求无出口、无绑定的专用测试宿主机和四个已有实例。测试会临时改变其联网状态，使用 192.0.2.0/28、10.234.12.0/24、单独网络命名空间与测试对端。可设置 LAB_NAT_HOST 和 LAB_NAT_PORTS（逗号分隔的已有 SSH 映射）验证回程。完成后检查出口、绑定和临时命名空间清理情况。

公网样本验收与 CI 分开记录，见 [公网回归记录](public-checks.md)。暂未覆盖完整双栈转发、完整域名应用分流、旧 out 客户端、进程分组、多地区独立容灾、跨版本恢复、自动卸载和长时间压力测试。不可将当前实现作为不可信租户的隔离边界。
