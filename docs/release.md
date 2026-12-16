Shlii Exit v0.7.3 · Linux amd64 · out v0.4.1

- HTTP 和 HTTPS 落地默认通过自身隧道使用加密 DNS。普通 UDP 流量仍不支持。SOCKS5 可手动开启加密 DNS。
- 健康中心分别显示 IPv4、IPv6、UDP DNS 和加密 DNS。可选能力失败会单独显示提示，IPv4 TCP 仍可使用，只有必选项参与故障切换。
- 控制器和 out 均采用静态 musl 构建，消除宿主机 glibc 版本依赖。宿主机仍需 Incus、systemd、nftables 等运行环境。
- 已安装的宿主机可用 `shliiexit update` 更新，更新会重启控制器并保留配置。

[安装命令](https://github.com/jishengkele/eexxiitt/blob/v0.7.3/README.md) · [管理说明](https://github.com/jishengkele/eexxiitt/blob/v0.7.3/docs/operations.md)
