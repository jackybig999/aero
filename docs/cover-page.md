# 换掉内置伪装页

**能挡住什么**：只消除“页面一模一样”这一个特征。带着乱写的 Bearer token 探测，节点仍回 401（客户端靠它换 token），所以换了页面不等于防住了主动探测。页面随每个探测请求发出，建议控制在几十 KB 以内。

内置伪装页随源码公开，各节点一模一样，主动探测者比对一次就能认出。建议换成自己的页面。

1. 准备一个**自包含**的 HTML 文件（样式写在页面里，不引用 `/assets/`），不超过 1 MiB。不要出现产品名、协议名或“节点”“代理”等字样，也不要和别人的节点用同一份模板。
2. 放到节点上，例如 `/etc/aero/cover.html`。
3. 执行：

```bash
aero-edge config set cover_file /etc/aero/cover.html
aero-edge check            # cover_file 一行应为 OK
systemctl restart aero-edge
```

恢复内置页面：`aero-edge config set cover_file ""` 后重启。页面内容改动也要重启才生效。文件读不出来时节点照常启动、使用内置页面，日志与 `aero-edge check` 给出 WARN。

注意：`aero update` 退回到没有 `cover_file` 的旧版本时，该项被忽略，页面回到内置版本。
