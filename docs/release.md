适用于 Linux amd64 的正式发布包，包含 Shlii Exit v0.7.0、静态 out v0.4.0、应用目录及管理脚本。

- Web 面板增加首次配置向导、日常与高级模式、同步范围预览、实例权限来源及应用分流模板。
- 支持节点链接解析和批量导入、SS 算法下拉选择、新增 HTTP / HTTPS CONNECT。HTTPS 默认校验证书，跳过校验有代理冒充风险。
- 用户输入 `out` 可查看、切换和测试线路。线路测试不改变当前绑定。新增普通出口可由已继承的实例自动获得。
- 升级保留当前配置。请在「同步与授权」预览后启用新策略，已手动禁用和隔离的实例不会自动放开。更新会重启控制器，请安排维护窗口。

### 固定版本安装

```bash
curl -fsSL --retry 3 https://github.com/jishengkele/eexxiitt/releases/download/v0.7.0/install.sh -o /root/shliiexit-install.sh && bash /root/shliiexit-install.sh v0.7.0
```

管理用 `shliiexit`，更新用 `shliiexit update`。先执行 `shliiexit uninstall --dry-run` 预览，确认后执行 `shliiexit uninstall`。卸载会解除网络限制并保留配置，实例可能恢复直连。

[安装要求、灰度检查及卸载说明](https://github.com/jishengkele/eexxiitt/blob/v0.7.0/README.md)
