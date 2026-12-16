适用于 Linux amd64 的正式发布包，包含 Shlii Exit v0.7.2、静态 out v0.4.0、应用目录及管理脚本。

- 在宿主机菜单或 `shliiexit web` 的端口提示处直接回车，面板会在 9000–9999 中随机选择可用端口。
- 自动选择会跳过已占用和检测到 NAT 冲突的端口。范围内无端口可用时会提示手动指定，仍支持自定义 1024–65535。
- 本次更新保留出口与实例授权配置，客户端 out 版本不变。安装更新会重启控制器，临时面板需重新开启。

### 固定版本安装

```bash
curl -fsSL --retry 3 https://github.com/jishengkele/eexxiitt/releases/download/v0.7.2/install.sh -o /root/shliiexit-install.sh && bash /root/shliiexit-install.sh v0.7.2
```

管理用 `shliiexit`，更新用 `shliiexit update`。先执行 `shliiexit uninstall --dry-run` 预览，确认后执行 `shliiexit uninstall`。卸载会解除网络限制并保留配置，实例可能恢复直连。

[安装要求、灰度检查及卸载说明](https://github.com/jishengkele/eexxiitt/blob/v0.7.2/README.md)
