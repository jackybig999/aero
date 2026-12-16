# ADR-0030 采用 CONNECT-TCP（draft-ietf-httpbis-connect-tcp）：标准的 TCP 代理方式，支持抢先发送

- 状态：accepted（2026-12-16 用户裁决：“系统就是要跟紧技术标准”）
- 日期：2026-12-16
- 关联：ADR-0028、ADR-0029、RFC 9114 §4.4、RFC 9297（Capsule Protocol）、RFC 9298、draft-ietf-httpbis-connect-tcp（IESG 2026-10-30 批准为 Proposed Standard；本实现对照的是 -18）

## 背景
- 现在 TCP 走 RFC 9114 §4.4 的普通 CONNECT（流里是原始字节）。HTTP 工作组为 TCP 标准化了 CONNECT-TCP：用扩展 CONNECT（`:protocol = connect-tcp`）和 URI 模板，数据放在 Capsule 里，并允许客户端**不等响应就抢先发送数据**。
- ADR-0029 之后，TUN 里每个 TCP 连接在本机由内核接受时，应用的首个请求就已经在内核缓冲里；抢先发送能让它在远端 TCP 连接建立之前就随请求发出，**每个新连接省一个往返（约 190ms）**。

## 标准要点（逐条对照原文）
- 请求：`:method = CONNECT`，`:protocol = connect-tcp`，`:scheme`/`:authority`/`:path` 来自 URI 模板；默认模板 `/.well-known/masque/tcp/{target_host}/{target_port}/`；IPv6 的冒号编码为 `%3A`；客户端 SHOULD 发 `Capsule-Protocol: ?1`。
- 数据：放在 **DATA（0x08）** 与 **FINAL_DATA（0x09）** Capsule 里（RFC 9297 的 TLV：类型、长度均为变长整数）；收到 TCP FIN 就发 FINAL_DATA，收到 FINAL_DATA 就关闭 TCP 写端；异常关闭用 `H3_CONNECT_ERROR` 重置流；不允许 trailers。
- 响应：代理先尝试 TCP 连接再给终局响应；2xx 成功；403 目的被禁；5xx（502/504）连接失败；429/503 临时失败可带 Retry-After；应带 Proxy-Status。
- 抢先发送：仅 HTTP/2 与 HTTP/3；受流控限制；代理缓冲直到 TCP 可写，连接失败则丢弃。
- 代理必须通告 `SETTINGS_ENABLE_CONNECT_PROTOCOL`（已有，CONNECT-UDP/IP 同用）。
- 发现（§5.2）：标准允许客户端配置模板，或在代理回 501 时回退。**本系统不探测**：节点在订阅里声明 `tcp_proxy` 含 `connect-tcp` 才使用，避免把“目标非法的 400”与“节点不认识的 400”混淆。节点回滚到不支持的旧版后，订阅刷新（每次连接前都会刷新）即恢复。
- 注意：§8.1.1 说互操作测试要用 `connect-tcp-12` 令牌，该节发布前会删除；本实现用正式令牌 `connect-tcp`，Capsule 类型号以 -18 为准，RFC 发布后若变化需同步（两端都是自家实现，不会互相不通）。

## 决定
1. **服务端**：识别 `:protocol = connect-tcp`（或路径前缀 `/.well-known/masque/tcp/`），与标准 CONNECT 走同一套鉴权、目的地策略、端口策略、限速、计量、拨号保护，只是流上的数据换成 Capsule。标准 CONNECT 保持不变（兼容旧客户端）。
2. **客户端**：节点在订阅（C5 `tcp_proxy`）里声明支持 `connect-tcp` 才用 CONNECT-TCP，否则一律用标准 CONNECT，不探测、不降级到别的传输。
3. **抢先发送**：只用于 TUN 内终结的连接（内核已接受，失败时对应用的表现与现在一样是连接结束）；SOCKS/HTTP 本地代理仍等响应后再告诉应用成功（应用需要真实的连接结果）。首次（还不知道节点是否支持）不抢先，避免在旧节点上丢数据。
4. 不降级：CONNECT-TCP 与普通 CONNECT 都是 HTTP/3 请求流；不涉及 TCP/h2 承载。

## 实施
| # | 内容 | 状态 |
|---|---|---|
| 1 | 契约（api/dataplane.md §3、§3.1；api/subscription `tcp_proxy`）与本 ADR | 已完成 |
| 2 | 服务端：入口、Capsule 编解码、与标准 CONNECT 共用转发（relayTCP） | 已完成 |
| 3 | 客户端：Capsule 连接、按订阅声明启用、抢先发送接入 TUN 终结 | 已完成 |
| 4 | e2e：CONNECT-TCP 实际被使用（edge 日志断言）；netem 对比 | 已完成 |
