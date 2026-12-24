## AERO 3.1.0

- **一行安装**：节点和中台由程序自己安装、升级、卸载，发布页不再有安装脚本。
- **iPhone / Mac 免装 App**：订阅链接加 `.mobileconfig` 即可安装系统中继描述文件（iOS 17、macOS 14 起）。这项功能尚未在真机验证。
- 去掉交互菜单、一键装卸 WARP、`aero mid install`。开关 WARP 仍用 `aero warp on|off`。
- 不再提供 Android、iOS、Linux 的裸程序。

**从 3.0.0 及更早版本升级**：旧的 `aero update`、`aero-midctl update` 找不到安装脚本，会报错退出（服务不受影响）。
改用 README 里的一行安装命令执行一次，配置和数据保留（中台升级时去掉末尾的 `--domain` 与 `--email`）。
- 从 3.0.0：先升级中台，再在管理页“一键逐台升级节点”。
- 从 2.x：客户端 → 节点 → 中台。中台升级前不要点“安装/升级”，旧中台会把节点装回旧版。
从 2.x 升级中台时账号与订单不迁移，升级后用 `aero-mid admin-password` 查看管理员密码并重新执行 `aero-mid keys`。
