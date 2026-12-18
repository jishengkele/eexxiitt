Shlii Exit v0.7.8 · Linux amd64 · out v0.4.2

- 手动新建、单条及批量导入 SOCKS5 默认开启加密 DNS（DoH），可逐条关闭。
- 升级保留已有节点的 DNS 设置。编辑已有 SOCKS5 时，解析替换链接也会保留原选择。
- 测试连接分别显示 TCP、UDP DNS 和加密 DNS 的结果。TCP 可用但 UDP DNS 失败时，可尝试开启加密 DNS。此设置不提供其他 UDP 转发能力。

执行 `shliiexit update` 更新。升级成功后清理旧版纯时间戳及升级临时备份，重要历史备份请提前移出程序数据目录。

[安装命令](https://github.com/jishengkele/eexxiitt/blob/v0.7.8/README.md) · [管理说明](https://github.com/jishengkele/eexxiitt/blob/v0.7.8/docs/operations.md)
