适用于 Linux amd64 的正式发布包，包含 Shlii Exit v0.7.1、静态 out v0.4.0、应用目录及管理脚本。

- 修复代理与控制器一起停止后重启时，双栈阻断路由导致已登记线路无法恢复的问题。遇到不匹配的规则仍拒绝接管。
- 修复 Web 面板预览后无法保存自助授权和恢复全局继承的问题。
- 保存开放策略后，新接管实例从入口机直连开始。下发可选线路保留已有出口，默认纳入当前出口在列表内的只读实例，跳过明确禁用及隔离实例。
- 实例管理支持立即切换或切换并锁定。锁定会撤销单独授权和资源池订阅，恢复自选时请重新授权。
- 升级保留配置并重启控制器。请重新开启临时面板，检查同步预览，确认范围后再保存。

### 固定版本安装

```bash
curl -fsSL --retry 3 https://github.com/jishengkele/eexxiitt/releases/download/v0.7.1/install.sh -o /root/shliiexit-install.sh && bash /root/shliiexit-install.sh v0.7.1
```

管理用 `shliiexit`，更新用 `shliiexit update`。先执行 `shliiexit uninstall --dry-run` 预览，确认后执行 `shliiexit uninstall`。卸载会解除网络限制并保留配置，实例可能恢复直连。

[安装要求、灰度检查及卸载说明](https://github.com/jishengkele/eexxiitt/blob/v0.7.1/README.md)
