Shlii Exit v0.7.4 · Linux amd64 · out v0.4.1

**升级或卸载前，请先把需要长期保留的备份复制到 /var/lib/shlii-exit 目录之外。**

- 执行 `shliiexit update` 会保留当前配置。升级验证通过后，自动清理升级备份和旧版纯时间戳备份，包含旧版手动创建的同名格式备份。升级失败时保留已生成的恢复副本。
- 新版手动备份带有 `manual-` 前缀，升级时保留。
- 确认执行 `shliiexit uninstall` 将永久删除程序数据、配置、统计和目录内全部备份，并清理可确认归属的专用面板账号。重新安装将从空配置开始。
- 卸载保留 Incus 实例和端口映射。离线、不可访问或文件不匹配的实例可能残留 out，请查看卸载提示。

[安装命令](https://github.com/jishengkele/eexxiitt/blob/v0.7.4/README.md) · [管理说明](https://github.com/jishengkele/eexxiitt/blob/v0.7.4/docs/operations.md)
