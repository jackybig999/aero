# C1 数据面与 C2 DoH（edge ↔ client）

状态：draft（2026-11-17，按当前实现成文）。验证：`tests/e2e`（真实 cmd/edge + cmd/client，CI 必跑）。

## 1. 传输
- 只用 HTTP/3（QUIC，ALPN `h3`，启用 HTTP Datagrams 与扩展 CONNECT）。**不降级到 TCP**：edge 的 TCP 端口只提供伪装站与控制台，对 CONNECT 返回 405。
- 节点地址与端口来自订阅（C5 §3）：先连主端口，失败时按 `alt_ports` 依次尝试；证书按 `sni` 严格校验（系统根证书，可选 `pin_spki`）。
- 一条 QUIC 连接上的各请求共用同一个 token（C3）。CONNECT-IP 每个类别最多一条会话、每条连接最多两条（§4.1）；其余请求类型不受此限。

## 2. 认证（所有请求）
- `Authorization: Bearer <token>`（C3：`aero1.` 签名 token，或过渡期的不透明 token）。
- 同一 QUIC 连接上出现不同的 token：401（`details="token differs from the one bound to this connection"`）。
- 过渡期（至 2026-12-10）客户端仍在连接的第一个请求上发送 `Aero-Timestamp`、`Aero-Nonce`；edge 忽略它们。

## 3. 请求
| 用途 | 方法与路径 | 说明 |
|---|---|---|
| TCP | 标准 `CONNECT host:port`（无 `:protocol`） | RFC 9114 §4.4；半关闭：客户端关闭写端后 edge 只关闭目标写端，继续回传 |
| TCP（CONNECT-TCP） | 扩展 CONNECT，`:protocol = connect-tcp`，`/.well-known/masque/tcp/{target_host}/{target_port}/` | draft-ietf-httpbis-connect-tcp（ADR-0030，draft）；见 §3.1。节点不支持时客户端回退到上一行 |
| UDP | 扩展 CONNECT `connect-udp`，`/.well-known/masque/udp/{target_host}/{target_port}/` | RFC 9298；单个超过数据报上限的报文丢弃，会话继续 |
| 全局隧道 | 扩展 CONNECT `connect-ip`，`/.well-known/masque/ip/*/*/` | RFC 9484，见 §4 |
| DNS | `POST /dns-query`，`Content-Type: application/dns-message` | C2，见 §6 |

### 3.1 CONNECT-TCP（ADR-0030）
- 请求：`:method = CONNECT`、`:protocol = connect-tcp`；路径为 `/.well-known/masque/tcp/{target_host}/{target_port}/`，IPv6 地址的冒号写成 `%3A`；头 `Capsule-Protocol: ?1`；认证、目的地与端口策略、限速、计量与标准 CONNECT 完全相同（§2、§5、§7）。
- 响应：2xx 表示 TCP 连接已建立（带 `Capsule-Protocol: ?1`）；403 目的被禁；502/504 连接失败；429/503 临时失败；均带 `Proxy-Status`（§7）。**是否使用由订阅决定**（C5 `tcp_proxy` 含 `connect-tcp`）：节点未声明时客户端一律用标准 CONNECT，不探测；旧节点收到 connect-tcp 请求会回 400。
- 数据：流上只有 Capsule（RFC 9297）：`DATA`（类型 0x08）载荷即 TCP 字节，`FINAL_DATA`（类型 0x09）表示对端 TCP FIN，其后该方向不得再有数据；其他类型的 Capsule 静默忽略；单个 Capsule 载荷不超过 64 KiB（超过按错误处理，用 `H3_CONNECT_ERROR` 重置流）。
- 关闭：收到 FINAL_DATA 就关闭目标 TCP 写端；目标 TCP 读到 EOF 就发 FINAL_DATA 并关闭流的发送方向；异常（超时、写失败、Capsule 错误）用 `H3_CONNECT_ERROR` **重置**流，此时**不再发送** FINAL_DATA（写失败时流上可能只写出半个 Capsule，再接 FINAL_DATA 会让对端把它的头当成载荷）。
- 抢先发送：客户端可在发出请求头后不等响应就发送 Capsule（受流控限制）；节点缓冲到 TCP 可写，连接失败则丢弃，并按上面的状态码回应。

## 4. CONNECT-IP（全局隧道）
- 地址分配：IPv4 `/32`，取自 `10.88.0.0/16`（`10.88.0.1` 为 edge 网关），按类别取自子网（§4.1）；签名 token 按 uid 与类别保持同一地址（token 轮换后隧道地址不变，C3）。
  节点有公网 IPv6 前缀时，`default` 会话另分配 IPv6；否则只有 IPv4。`ai` 会话只分配 IPv4。
- 路由通告：`0.0.0.0/0` 与 `::/0`。
- MTU：edge TUN 1360；客户端 TUN 1280（IPv6 最小值），IPv4 路由 MTU 1224。超过 1360 的内层 IPv6 报文由 edge 回 ICMPv6 Packet Too Big。
- 源地址校验：客户端只能以分配给自己的地址发包，伪造源地址的报文丢弃。
- 节点配置 `connect_ip=false` 时返回 503 `connect_ip_disabled`（该节点只提供 TCP/UDP 与 DoH）。

### 4.1 场景会话（class）与传输方式（ADR-0017）

> **兼容说明（ADR-0028，2026-12-16）**：2.0.0 起客户端只建立 `default` 会话（QUIC DATAGRAM），不再请求 `ai` 类别与 `Aero-Class-Index`。下面关于 `ai` 会话的规则**仅为兼容 ≤1.5.5 的旧客户端**由服务端继续接受（契约兼容性门禁不允许破坏性删除），标记 deprecated，不再扩展。客户端必须仍核对 `Aero-Transport`：出现且不是 `datagram` 一律失败（不降级）。
同一条 QUIC 连接上可以有两条 CONNECT-IP 会话，各有自己的地址与传输方式：

| `Aero-Class` | 传输方式（`Aero-Transport`） | IPv4 子网 | 说明 |
|---|---|---|---|
| `default`（缺省） | `datagram`：每个 IP 包放进一个 QUIC DATAGRAM（RFC 9484 §6） | `10.88.0.0/17` | 可能丢包、乱序；低延迟 |
| `ai` | `capsule`：每个 IP 包放进一个 DATAGRAM capsule（RFC 9297 §3.5），在请求流上收发 | `10.88.128.0/17` | 流可靠有序；同会话内队头阻塞 |

- 请求头 `Aero-Class: default|ai`。缺省等于 `default`，旧客户端不发该头，行为不变。值区分大小写；出现多个值、空值、其他取值一律 400。`browser`、`game` 为保留值，v1 同样返回 400（`unsupported_class`）。
- 响应头 `Aero-Transport: datagram|capsule`，表示本会话的传输方式。客户端必须核对与预期一致，不一致即失败，不得按其他方式使用（客户端错误码 `CLIENT_TRANSPORT_MISMATCH`）。两端必须使用同一方式，方式不在线上协商。
- 两种方式都要求 QUIC DATAGRAM 已协商。`capsule` 不是没有数据报时的降级路径：未协商 QUIC DATAGRAM 时两种会话都失败。
- 授权：签名 token 的 `classes` 必须包含该类别，否则 403 `EDGE_CLASS_NOT_ALLOWED`。不透明 token（过渡期，C3 §8）视为授权全部已实现类别。
- 请求头 `Aero-Class-Index: k`（ADR-0023）：十进制，不带前导零与符号，0 ≤ k < 节点的 `r_sessions`（订阅 C5，节点配置 `connect_ip_r_sessions`，1..16，缺省 1）。缺省等于 0，旧客户端不发该头，行为不变。只对 `ai` 类有效：`default` 类带该头、出现多个值、取值非法或越界一律 400（`unsupported_class_index`）。同一条连接上 `ai` 类可以开 `r_sessions` 条 capsule 会话，每条是独立的 QUIC 请求流，丢包只拖住落在同一条会话上的连接；每条会话各占一个地址。
- 同一条 QUIC 连接上，同一类别、同一序号的第二条 CONNECT-IP 请求被拒绝（503 `connection_limit_exceeded`）。`maxDevices` 按不同 QUIC 连接数计，一个设备开两条会话仍算一台；全局会话上限按会话数计。
- 同一 uid（或不透明 token）重连时，服务端尽量归还该类别（`ai` 类按序号）的原地址；两个类别的地址互不相同（分属各自子网）。服务端沿用按会话的源地址校验。
- 带宽与流量计量对同一 token 的两条会话合计。
- 客户端复用层把 `ai` 会话的包源地址改写为该会话地址，下行改回 TUN 地址（客户端内部实现，不属于线上契约）。

## 5. 目的地址策略（TCP、UDP、CONNECT-IP 三条路径相同）
拒绝（TCP/UDP 返回 403 `destination_ip_prohibited`，CONNECT-IP 静默丢包）：
- IPv4：`0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.0.0.0/24`、`192.0.2.0/24`、
  `192.88.99.0/24`、`192.168.0.0/16`、`198.18.0.0/15`、`198.51.100.0/24`、`203.0.113.0/24`、`224.0.0.0/4`、`240.0.0.0/4`；
- IPv6：`::/128`、`::1/128`、`64:ff9b:1::/48`、`100::/64`、`2001:db8::/32`、`fc00::/7`、`fe80::/10`、`fec0::/10`、`ff00::/8`；
  NAT64（`64:ff9b::/96`）与 6to4（`2002::/16`）按内嵌 IPv4 判定；
- edge 本机的任何地址；
- 出站 TCP 25（SMTP）。

## 6. DoH（C2）
- 只接受 `POST /dns-query`，`Content-Type: application/dns-message`，请求体为单问题 DNS 报文（RFC 8484），上限 4096 字节；
  响应 `application/dns-message`。不记录查询内容。
- edge 把报文**原样**转发给宿主 `/etc/resolv.conf` 的上游（没有时用 1.1.1.1、8.8.8.8），先 UDP，应答截断时改 TCP；
  只接受 ID 与问题段一致的应答，并原样返回。因此所有记录类型与应答码（NOERROR、NXDOMAIN…）保持不变。
- 所有上游失败：SERVFAIL（rcode 2），不伪造“无记录”。
- 节点没有公网 IPv6 出口时，AAAA 返回空的 NOERROR 应答（不查上游），应用直接用 IPv4。
- 限流：每个 token 每秒 50 次，超出返回 HTTP 429。

## 7. 拒绝与客户端处理
edge 以 HTTP 状态 + `Proxy-Status`（未鉴权的 401 除外，见下表；RFC 9209，`aero; error=<token>; details="<文本>"`）说明拒绝原因；`details` 只含固定文本或 `EDGE_*` 错误码，不含内部地址：

| 状态 | `error` | 含义 | 客户端处理 |
|---|---|---|---|
| 405 | 无 | 请求没带 Bearer token（没有 `Authorization`、用了别的认证方案或 token 为空；2026-12-22 起，此前是 401）：按普通网站回应，带 `Allow: GET, HEAD` 与伪装页正文，不带任何认证或产品头，不计失败封禁。出口角色不适用（仍 401）。客户端的数据面请求都带 token，不会遇到 | 视为请求失败；不换 token |
| 401 | `proxy_authorization_required` | token 被吊销或过期（`details="EDGE_AUTH_TOKEN_EXPIRED"` 等，仅限本中台/本节点签发的已知 token）。**token 无效（验签失败、未知 kid 等）也返回 401，但只带 `WWW-Authenticate: Bearer`，不带 `Proxy-Status`、不含任何产品标识**（任何人都能发这类请求，避免被主动探测批量识别）；客户端只凭 401 状态码判断 | 重新拉取订阅换 token；同一会话不再向 edge 发请求；两次尝试至少间隔 15 秒 |
| 429 | —（带 `Retry-After`） | 来源 IP 因认证失败过多被暂时封禁（5 次/分钟 → 15 分钟）；IPv6 按 /64 计（同一 /64 内换地址不能绕过），IPv4 按单个地址 | 至少等待 `Retry-After` |
| 503 | `connect_ip_disabled`、`address_pool_exhausted`、`connection_limit_exceeded`、`udp_slot_limit_exceeded` | 本节点暂不能提供该服务 | 该节点记入 10 分钟冷却名单，换到其他可达节点并立即重连；没有可换节点时至少 60 秒后重试 |
| 403 | `destination_ip_prohibited` | 目的地址被 §5 拒绝 | 只影响该次请求，不影响会话 |
| 502 | `connection_refused`、`destination_ip_unroutable` | 目标不可达 | 只影响该次请求 |
| 400 | `http_request_error`（`details="EDGE_BAD_REQUEST"`） | 请求格式错误：缺少目标、端口不是 1-65535 的数字、URI 无法解析 | 只影响该次请求；属于客户端缺陷，不重试 |
| 400 | `unsupported_class`（`details="EDGE_UNSUPPORTED_CLASS"`） | `Aero-Class` 取值无效或为保留值（`browser`、`game`） | 属于客户端缺陷，不重试；该类别的流量 fail-closed（ADR-0017） |
| 400 | `unsupported_class_index`（`details="EDGE_UNSUPPORTED_CLASS"`） | `Aero-Class-Index` 取值非法、不小于节点的 `r_sessions`，或用在了 `ai` 以外的类别上 | 属于客户端缺陷，不重试；该条会话不建立，其余会话不受影响（ADR-0023） |
| 403 | `class_not_allowed`（`details="EDGE_CLASS_NOT_ALLOWED"`） | token 未授权该类别 | 不重试；该类别的流量 fail-closed，刷新订阅后再试 |

客户端把拒绝原因反映到状态的 `error_code`（取 `details` 中的 `EDGE_*` 错误码，或按上表映射，见 `api/errors.yaml`）。

## 8. 多跳转发（入口 ingress → 出口 egress）
状态：第 1 步已实现并有测试（`internal/edge/hop_doh_test.go`、`TestPhase7Gate_MultiHopChaining`）。**生产不启用**：edge 对 `role=ingress` 默认拒绝启动，只有配置里显式写 `experimental_ingress: true` 才允许（`aero-edge check` 同样报 FAIL）；2026-12-01 用户决定，整套删除另行立项。
- 角色（edge 配置 `role`）：`single`（默认）、`ingress`、`egress`。客户端只连入口，不感知出口；订阅里只出现入口。
- 入口配置：`next_hop_addr`（出口 `host:port`，必填）、`next_hop_sni`（可选，默认取 `next_hop_addr` 的主机名）、`hop_credential`（必填）。
  出口配置：`hop_credential`（必填，与入口相同）。`aero-edge check` 在入口缺任一项时报 FAIL。
- 认证：用户 token 只在入口校验。入口向出口发请求时带 `Aero-Hop-Token: <hop_credential>`；出口只接受跳间凭证（请求头 `Aero-Hop-Token` 或 `Authorization: Bearer`），
  用户 token 直连出口一律 401（`details="invalid hop credential"`）。跳间凭证不得与配置的用户 token 相同（启动时拒绝）；出口不保存用户 token。
- 入口到出口的连接按出口的证书与 SNI 严格校验（与客户端到入口相同，系统根证书）。
- 各请求类型经入口的行为：

| 请求 | 入口行为 |
|---|---|
| TCP `CONNECT`、UDP `connect-udp` | 校验用户 token 后经 HTTP/3 转给出口，由出口出网；入口不直接连目标。出口的任何拒绝（含 403 `destination_ip_prohibited`）在入口表现为 502 `connection_refused` |
| DoH `POST /dns-query` | 校验用户 token、限流（每 token 每秒 50 次）后原样转给出口，应答原样返回（所有记录类型与 rcode 保持）；出口拒绝、不可达或应答 ID 不符时返回 SERVFAIL；入口不查自己的上游，也不替出口判断 AAAA 策略 |
| CONNECT-IP | 暂不支持：入口强制按 `connect_ip=false` 运行（不建 TUN、不改宿主），返回 503 `connect_ip_disabled`，客户端按 §7 换节点。否则 TUN 流量会从入口直接出网，暴露入口为出口 |

- 出口收到的 token 都是跳间凭证（所有用户共用），因此出口对 DoH 不再按 token 限流（用户级限流在入口）。
- 出口的容量：出口收到的 token 都是同一个跳间凭证，因此出口的“每 token”并发上限（TCP 连接、拨号、UDP 上下文）放宽到全局上限，只受全局上限约束；用户级限额在入口执行。
- 已知限制：
  - TCP `CONNECT` 按用户共用入口到出口的 QUIC 连接：同一用户的请求共用一条连接、每个请求一个 HTTP/3 流，不同用户各用各的连接。这样一个用户读不动的流只占自己连接的流控窗口，不会拖住其他用户（队头阻塞隔离）。
    - 同一用户的并发请求共用同一次握手；出口不可达时共享同一个错误。出口拒绝某个请求只结束该流，不影响共享连接；连接被对端关闭后下一个请求自动重建。
    - 用户连接没有任何流 60 秒后关闭；共享连接总数上限 256，满了先回收空闲连接，仍满则该请求改用独立连接（结束即关闭），不会失败。
    - 隔离单位是用户 token，不是 uid：同一用户的多个 token（多设备、刷新后新旧并存）各占一条连接，旧 token 的连接空闲 60 秒后回收。回退的独立连接受入口全局并发上限（`max_conn`，默认 4096）与每 token 上限约束；是否改按 uid 分池待 C4（uid 随签名 token 下发）后决定。
    - 每条连接最多 1000 个并发流（`MaxIncomingStreams`）；流满时新请求 10 秒后失败（入口表现为 502），不会另开连接。单个请求从取连接、开流到读到出口响应头最长约 10 秒（拨号失败后重试一次的最坏情况可达约 30 秒）。
  - DoH 另有自己的一条复用连接（所有用户共用；DoH 报文小、单次应答不超过 64 KiB，不存在长期占窗口的流）。
  - UDP `connect-udp` 仍然每个请求向出口新建一条 QUIC 连接（复用留待第 2 步 b）。出口按来源 IP 限制新连接速率（`rate_ip`，默认每秒 200；IPv6 按 /64 共用一个额度），所有入口流量来自入口的同一个 IP，所以在 UDP 复用之前，入口整体每秒最多向出口新建约 200 条 UDP 连接；超出的请求在入口表现为 502。UDP 量大时需调高出口的 `rate_ip`。
  - 入口的 `hop_credential` 配错时，出口会把入口的 IP 记入认证失败封禁表（最长 900 秒）；改对凭证后需等解封，或重启出口。
  - 出口先比对跳间凭证、再查封禁：持有正确凭证的入口不受封禁影响。封禁按 IPv6 /64 计，若出口与其他租户共用一个 /64，对方对出口认证失败不会连带封掉凭证正确的入口；凭证错误的请求在被封地址上仍得到 429。
  - 出口宕机时，入口的 DoH 失败日志（`[HOP] DoH forward … failed`）每 10 秒最多打印一条，并附带期间被压掉的条数。

## 9. 未定稿
- CONNECT-IP 经入口中继到出口（入口不建 TUN，转发 IP 数据报；涉及地址分配、源地址校验与两跳 MTU）与 UDP 的 QUIC 连接复用：多跳第 2 步（b、c）。
- 场景 `browser`、`game`（保留值）的会话与出口：待 ADR-0006（出口模块）与 ADR-0017 后续步骤。`default`、`ai` 已按 §4.1 实现。
- 账户状态（C4 `api/sub-revocation.yaml`，2026-12-03）：开启 C4 拉取的节点按账户状态拒绝并在 5 秒内断开已有连接——账户到期 401 `EDGE_AUTH_TOKEN_EXPIRED`；本周期流量用尽（含单节点硬限）403 `EDGE_QUOTA_EXCEEDED`；账户停用或 `jti` 被吊销 401 `EDGE_AUTH_TOKEN_REVOKED`。这三类是已知 token，**不计入**失败封禁；未知 token 仍计入（§7）。不透明 token 已过期同样返回 `EDGE_AUTH_TOKEN_EXPIRED` 且不计封禁。客户端收到这三类错误时退避 60 秒并刷新订阅。
- 按 uid 的带宽 `bw_bps` 尚未在 edge 执行；token 载荷里的 `quota_bytes` 保留但 edge 忽略（配额经 C4 下发）。
