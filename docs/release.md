适用于 Linux amd64 的正式发布包，包含 Shlii Exit v0.6.2、静态 out v0.3.0、应用目录及管理脚本。

- 宿主机输入 `shliiexit` 或 `shlii` 打开常驻交互菜单。浏览时按回车或 0 返回，M 回主菜单，Q 退出。保留已有命令行用法。
- 面板状态显示剩余有效时间，已停止时隐藏旧地址。支持分页搜索实例与出口、检查 out、服务管理、日志跟踪和版本检查。
- 更新前确认，卸载前预览并二次确认。升级会重启控制器，请在维护窗口操作。

### 固定版本安装

```bash
curl -fsSL --retry 3 https://github.com/jishengkele/eexxiitt/releases/download/v0.6.2/install.sh -o /root/shliiexit-install.sh && bash /root/shliiexit-install.sh v0.6.2
```

管理用 `shliiexit`，更新用 `shliiexit update`。先执行 `shliiexit uninstall --dry-run` 预览，确认后执行 `shliiexit uninstall`。卸载会解除网络限制并保留配置，实例可能恢复直连。

[安装要求、灰度检查及卸载说明](https://github.com/jishengkele/eexxiitt/blob/v0.6.2/README.md)
