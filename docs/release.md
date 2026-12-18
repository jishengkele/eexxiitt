Shlii Exit v0.7.6 · Linux amd64 · out v0.4.1

- 在「落地出口 → 编辑 / 替换」中修改名称，点击「仅保存名称」。无需重填凭据，其他尚未保存的线路参数不会一起提交。
- 改名保留原设备、代理进程和用户出口选择，同步更新自助授权、主备、维护、IPv4 分流和应用策略引用。纯改名不重新加载防火墙规则，不清空运行中的 DNS 缓存。
- 拒绝重名、保留名和设备不匹配的请求。操作记录保留新旧名称，过去的记录仍使用原名。已打开的 out 菜单请刷新。
- 名称限 1–48 个英文字母、数字、点、下划线或短横线，不能使用 direct 或 block。

执行 `shliiexit update` 更新。升级成功会清理旧版纯时间戳及升级临时备份，请提前将需要保留的历史备份移出程序数据目录。

[安装命令](https://github.com/jishengkele/eexxiitt/blob/v0.7.6/README.md) · [管理说明](https://github.com/jishengkele/eexxiitt/blob/v0.7.6/docs/operations.md)
