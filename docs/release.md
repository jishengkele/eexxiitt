Shlii Exit v0.7.10 · Linux amd64 · out v0.4.2

- 修复 Incus 动态 DHCP 重装时，新 IP 先于启动信息出现导致的误锁。新增「等待启动与 DHCP 核验」状态，核验期间仍阻断主动出网。
- 核对启动时间、宿主侧网卡、连续观测、动态租约及地址唯一性。通过后仅恢复入口 IPv4 直连，不恢复落地、应用分流或用户授权。
- 核验窗口为 45 秒，控制器重启不重置。未通过时保持阻断。已完全隔离的实例仍需人工复核。

执行 `shliiexit update` 更新。升级前请核对隔离名单，入口直连会使用宿主机公网 IP。重要旧版纯时间戳备份请提前移出程序目录，升级成功后会清理旧版和临时升级备份。

[安装命令](https://github.com/jishengkele/eexxiitt/blob/v0.7.10/README.md) · [核验与处置](https://github.com/jishengkele/eexxiitt/blob/v0.7.10/docs/operations.md)
