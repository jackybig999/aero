# 协议标准对照（2026-12-16 核对）

数据面外层**只有 HTTP/3（QUIC，ALPN `h3`）**，不降级（PROJECT_RULES.md:74；`tools/check-no-downgrade.sh` 自动检查）。

| 标准 | 状态（以 IETF 页面为准） | 我们的用法 |
|---|---|---|
| RFC 9000 / 9001 / 9002 QUIC | 已发布 | quic-go v0.63.0（fork，见 third_party/quic-go/FORK.md）；TLS 最低 1.3；丢包检测与 pacing 按 RFC 9002 |
| RFC 9369 QUIC v2 | 已发布 | quic-go 默认版本集合包含 v1 与 v2 |
| RFC 9114 HTTP/3 | 已发布 | 全部请求流；§4.4 CONNECT 是标准 TCP 代理方式（保留，兼容旧节点） |
| RFC 9220 Extended CONNECT over HTTP/3 | 已发布 | 服务端通告 `SETTINGS_ENABLE_CONNECT_PROTOCOL` |
| RFC 9297 HTTP Datagrams 与 Capsule Protocol | 已发布 | QUIC DATAGRAM；CONNECT-TCP 的 DATA/FINAL_DATA Capsule |
| RFC 9298 CONNECT-UDP | 已发布 | UDP 代理 |
| RFC 9484 CONNECT-IP | 已发布 | TUN 里的 UDP/ICMP 等（D 会话，QUIC 数据报） |
| draft-ietf-httpbis-connect-tcp（CONNECT-TCP） | IESG 于 2026-10-30 批准为 Proposed Standard；本实现对照 -18；Capsule 类型号（DATA 0x08、FINAL_DATA 0x09）待 IANA 登记，RFC 发布后核对 | ADR-0030：节点在订阅声明 `tcp_proxy` 含 `connect-tcp` 才用，TUN 内终结的连接抢先发送 |
| RFC 9849 TLS Encrypted Client Hello | 已发布（2026-03，Proposed Standard） | 客户端与节点的 ECH（缺省关闭，ADR/docs/ech-rollout） |
| RFC 9218 HTTP 优先级 | 已发布 | 暂未使用（对 CONNECT 隧道流的适用性未核实） |
| RFC 10069 Multipath QUIC | 已发布（仅一个来源，未在 rfc-editor.org 核对编号） | **未实现**；quic-go v0.63.0 不含，列为后续候选（WiFi 与蜂窝同时用） |
| draft-ietf-masque-quic-proxy | 工作组末轮征求意见，尚未成为 RFC | 未实现，不影响当前功能 |

不属于数据面的 h2 / http/1.1 用法（订阅与直连名单下载、节点伪装站与控制台）在 `tools/check-no-downgrade.sh` 白名单里逐项写明理由。
