适用于 Linux amd64 的正式发布包，包含 Shlii Exit v0.6.1、静态 out v0.3.0、应用目录及管理脚本。

- 支持 LXC / KVM 实例自动巡检、只读预装与授权切换。
- 提供应用分流、网络异常隔离、出口健康、资源池、维护及流量统计。
- 已完成 102 台实例的无人值守启动与隔离环境并发切换。多日负载与生产灰度仍待验证。

### 固定版本安装

```bash
curl -fsSL --retry 3 https://github.com/jishengkele/eexxiitt/releases/download/v0.6.1/install.sh -o /root/shliiexit-install.sh && bash /root/shliiexit-install.sh v0.6.1
```

管理用 `shliiexit`，更新用 `shliiexit update`。先执行 `shliiexit uninstall --dry-run` 预览，确认后执行 `shliiexit uninstall`。卸载会解除网络限制并保留配置，实例可能恢复直连。

[安装要求、灰度检查及卸载说明](https://github.com/jishengkele/eexxiitt/blob/v0.6.1/README.md)
