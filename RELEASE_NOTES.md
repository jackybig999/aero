## AERO 4.0.0

- 升级到 quic-go 0.67（带少量补丁），拥塞控制固定为 BBR。`aero cc`、`congestion_control` 配置和 `AERO_CONGESTION_CONTROL` 环境变量已删除，旧配置里的字段忽略。
- 节点菜单删掉原 12 号“拥塞控制”，原 13~18 号各前移一位（“升级服务端”现在是 16，17 是“卸载”）。
- 不再支持 1.5.5 及更早的客户端。节点配置项 `connect_ip_r_sessions` 随之删除。

升级节点执行 `aero update`，中台执行 `aero-mid update`，客户端下载新版。节点和客户端要一起升、一起退。
