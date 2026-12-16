Shlii Exit v0.7.5 · Linux amd64 · out v0.4.1

- 已接管的 LXC 实例新增异常地址时，控制器通过宿主机网络状态变化触发单实例复核。确认异常后提前下发隔离规则并清理 out，保留周期性全量巡检。虚拟机继续使用全量巡检。
- 隔离时同时丢弃落地隧道返回该实例的 IPv4 流量。已有连接可能显示超时或断开，客户端收到错误的时间取决于应用。
- 管理员复核解除后，默认出口改回入口机直连，清除旧的主备和维护重定向选择，只读 out 需重新授权才能切换。管理员配置的分流策略仍适用。
- 修复无出口绑定的隔离实例解除时可能出现的 IP 字段错误。

已有版本执行 `shliiexit update`。升级成功会清理旧版纯时间戳及升级临时备份，请提前将需要保留的历史备份移出程序数据目录。

[安装命令](https://github.com/jishengkele/eexxiitt/blob/v0.7.5/README.md) · [管理说明](https://github.com/jishengkele/eexxiitt/blob/v0.7.5/docs/operations.md)
