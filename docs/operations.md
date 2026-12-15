# Shlii Exit

Incus LXC / VM 单宿主机出口管理实验版。尚未完成生产验收。新安装启动控制服务和每日规则检查，自动给符合条件的各项目实例预装只读 out，默认不绑定出口。应用策略和自助客户端详见 [应用分流和实例 out](application-routing.md)。

## 测试环境安装

在 GitHub Actions 的 Linux 成功运行页面下载 shlii-linux-amd64，核对 GitHub 提供的归档摘要后解压。目标环境为 Ubuntu 24.04 amd64，需 root、systemd、Incus、iproute2、nftables、curl、tar、python3、flock，使用 WireGuard 时另需 wireguard-tools。运行前保留带外控制台和宿主机快照。只在专用测试机使用。

```bash
sha256sum -c SHA256SUMS
bash deploy.sh
shliiexit doctor
shliiexit web
```

程序安装在 /usr/local/bin，状态保存在 /var/lib/shlii-exit，代理使用独立的 sing-box 1.14.9。GitHub Actions 负责 npm ci、前端构建、Rust 测试、Linux release 编译、Chromium 验证和打包。运行时无需 Node、Rust 或单独的数据库进程。Python 用于本地维护、规则库拉取和测试。

## 管理入口

- `shliiexit web 36589 --minutes 30` 会针对主 IPv4 启动临时 HTTPS，端口和分钟数可省略。默认 30 分钟，允许 10 到 60 分钟。指定其他本机地址可用 `SHLII_IP=127.0.0.1 shliiexit web`。不会自动打开云防火墙。
- 每次启动重新自签。通过可信 SSH 核对浏览器证书 SHA-256 指纹后再输入一次性 Token。认证失败按 TCP 来源 IP 封禁 600 秒。成功后会话绑定 IP，不信任转发头。切换网络后应重新开启。
- `shliiexit web status` 查看状态，`shliiexit web unban IP` 或 `shliiexit web unban all` 解除限制，`shliiexit web stop` 关闭。重新启动面板会撤销之前的授权。
- `shliiexit status` 输出实例、出口元数据及绑定。不要公开分享实际输出。`shliiexit sync` 核对地址和隧道路由。`shliiexit backup` 创建包含完整凭据的本地数据库副本，必须限制访问。
- 先添加出口，再按 UUID 选择实例。名称使用字母、数字、点、下划线和连字符。先撤销 out，再选中“宿主机直连”、取消仍受管且不填分流规则可解除接管。删除出口前先解除所有引用。
- 当前每出口独立接口 sle1 至 sle512，对应路由表、标记和优先级 12001 至 12512。使用专属 inet shlii_exit 和 bridge shlii_source 表。部署前核对 198.18.0.0/16、198.19.0.0/16 及上述资源无冲突。
- 接管单网卡 IPv4，可显式开启双栈分流。按顺序匹配 IPv4 CIDR 后执行默认策略。未开启双栈时默认限制主动 IPv6 转发。设备已创建不代表实际互联网可用。出口发送侧使用 TBF，接收侧使用 ingress police，超过接收上限会丢包。两者按出口共享，不覆盖实例网卡限速。

## 健康检测与主备

出网检测通过 curl 绑定指定隧道接口，默认访问 https://1.1.1.1/cdn-cgi/trace ，显示返回的 IPv4 和请求总耗时。探测失败也可能是该目标单独不可用。定期检测、DDNS 或选定备用出口均会启用探测，默认关闭。控制器串行轮询，完成一次后等待约 15 秒除以受监测出口数，最短等待 1 秒。完整一轮还包括各次探测、域名解析及同步耗时。手动检测也会计入连续结果。

手动检测并行检查 IPv4 HTTPS、UDP DNS 以及隧道支持的 IPv6 对应项目。IPv4 HTTPS 是基础条件。开启 IPv6 必检后还要求 IPv6 HTTPS 成功。开启 UDP 必检后要求 IPv4 DNS 成功，两项都开时还要求 IPv6 DNS 成功。非必选项失败仍会显示。超过 300 秒的结果标记为过期。探测只能证明到检测目标的连通性。

## 启动保护与恢复核对

`shlii-boot.service` 在正常开机顺序下先读取已绑定实例的 MAC，建立 `inet shlii_boot` 临时限制，保留响应方向及必要的地址获取和邻居发现流量。控制器同步成功后撤下。该服务使用 systemd 启动排序，单元失败不会自动阻止 Incus 启动。异常时应同时核对单元执行结果和实际规则。不要把整个宿主机的防火墙清空。

```bash
systemctl status shlii-boot incus shlii-exit
journalctl -b -u shlii-boot -u incus -u shlii-exit
systemctl show incus -p TimeoutStartUSec -p ExecStartPost -p NRestarts
incus list -c ns4
nft list tables
```

大批实例开机前核对每台的 `boot.autostart.delay`、Incus 的 `waitready` 参数和 systemd 启动超时。串行启动 102 台、每台等待 15 秒时，仅延时就约 25 分钟。控制器排在 Incus 之后，期间已绑定实例可能持续受启动保护限制。安装脚本不修改 Incus 的超时和实例参数。

## 公网落地注意事项

- 双栈宿主机可以把代理服务器或 WireGuard 对端填为 IPv6 字面地址。代理连接 IPv6 字面地址时由内核选择路由，适合 IPv4 和 IPv6 使用不同网卡的主机。实例侧需在绑定时另行启用双栈，详见应用分流说明。
- WireGuard 接口 MTU 为 1380，受管实例发往该接口的 IPv4 TCP SYN 中超过 1340 的 MSS 会调低到 1340。对端链路 MTU 更低时仍需独立测试。
- VLESS WS + TLS 可在添加或替换时填写一张核对过的自签公共证书或 CA 证书，仅用于该出口。不要粘贴私钥。TLS 域名必须匹配证书，替换时需重新填写证书。留空使用系统信任库。
- SOCKS5 的 TCP 成功不代表 UDP 可用。落地在 NAT 后时，若 UDP ASSOCIATE 返回入口不可达的私网中继地址，请检查落地端的地址发布和 UDP 可达性。可单独验证具有公网 IPv6 的落地。

DDNS 默认跟踪 A 记录，可改为跟踪 AAAA 记录。这个选项决定连接落地服务器使用的地址族。实例侧是否允许双栈、出口是否必须具备 IPv6 能力需分别设置。多记录时若旧 IP 仍在集合中则沿用。代理节点先启新设备，检测成功后才提交替换。WG 切换对端后原位探测，失败时恢复旧地址，期间可能短暂中断。连续两次失败且备用出口通过检测后切换默认出口，主出口连续两次恢复后回切。单独指定的 CIDR 规则不参与主备切换。操作记录保留最近 1000 条，面板显示最新 50 条。

同一候选地址连续失败后，后台分别至少等待 15、30、60、120 秒再重试，之后间隔上限保持 120 秒，实际执行仍需等待轮询。期间继续解析域名并检测原出口。地址变化或手动点“检测”会跳过等待。等待信息仅保存在内存中。原地址已经失效时，保留配置不能维持连接，需另配备用出口。

## 实例的出口 DNS

选择代理或 WireGuard 出口时，可填写一个通过该出口可访问的 IPv4 DNS 地址。应用出口会覆盖所选实例原来的 DNS 和分流设置。仅更新分流规则不会改变 DNS。留空沿用原本的解析路径。

启用后，该实例的 IPv4 TCP/UDP 53 查询优先于 CIDR 规则，统一发往所填解析器，跟随当前主备出口。未启用双栈时拒绝发往宿主机的 IPv6 53 查询。启用双栈后，IPv6 解析请求也会进入受控解析器。此设置可能影响 Incus 内网名称解析，启用前先在单台实例上检查。普通模式不拦截加密解析。严格模式拒绝未许可的原始目的地址、TCP/UDP 853 和 UDP 443，但不能识别所有 HTTPS 内的加密内容。已有缓存和连接跟踪可能影响切换后短时间内的结果。

## SOCKS5 同址 UDP

只有确认 UDP 中继与 SOCKS5 服务器共用一个 IP 时，才勾选“UDP 使用 SOCKS5 服务器地址”。适用于协商地址为 0.0.0.0 等不可用地址、但同一服务器的协商端口可达的情况。该模式使用实际 TCP 对端地址和协商端口，不适合独立中继地址。不能使只支持 TCP 的节点获得 UDP 能力。

控制器为每个启用此项的出口开设一个带随机凭据的回环控制端口，仅接受 UDP ASSOCIATE。TCP 业务仍交给 sing-box，UDP 增加一次本机转发。单个出口最多同时处理 512 个控制会话，每个活跃 UDP 会话占用一个 64 KiB 收发缓冲区。收到把客户端自身地址和端口写作来源的 IPv4 回包时，仅在本关联的目标唯一时还原来源，存在歧义时丢弃。控制器重启会断开存量关联，恢复后需要重建连接。

专用空闲测试机可使用 tests/health-lab.sh 替代 tests/lab.py 入口，临时覆盖控制器的测试解析与探测目标，测试前后重启控制器。设置 `LAB_PERIODIC=1` 后，验证 DDNS 重试间隔，并在独立主备测试中只读取状态，等待后台探测触发切换和回切，每次最多等待 70 秒。DDNS 与备用联动用例会主动触发检测。`LAB_RATE=1` 增加 4 MiB 双向传输上限检查，`LAB_UDP=1` 增加 UDP 出口验证，可配合 `LAB_UDP_PEER=1` 检查 SOCKS5 同址模式。

## 验证边界

`python3 tests/panel.py --wait` 在本机回环地址开启临时面板，实际等待最短时长。运行前确认无管理员会话。
`python3 tests/lab.py LXC1 LXC2 VM1 VM2` 要求无出口、无绑定的专用测试宿主机和四个已有实例。测试会临时改变其联网状态，使用 192.0.2.0/28、10.234.12.0/24、单独网络命名空间与测试对端。可设置 LAB_NAT_HOST 和 LAB_NAT_PORTS（逗号分隔的已有 SSH 映射）验证回程。完成后检查出口、绑定和临时命名空间清理情况。

公网样本验收与 CI 分开记录，见 [公网回归记录](public-checks.md)。暂未覆盖所有协议和线路的 IPv6 能力、许可站点内加密隧道的识别、旧 out 客户端迁移、进程分组、多地区独立容灾、跨版本恢复、自动卸载和多日持续负载。不可将当前实现作为不可信租户的隔离边界。
