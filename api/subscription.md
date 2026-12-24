# C5 订阅文档（edge、sub → client）

状态：draft（2026-11-17 起草）。机器可读定义：`api/subscription.schema.json`；示例：`api/testdata/subscription-*.json`。

## 1. 获取
- 客户端只通过 `https://` 获取订阅，并按系统根证书严格校验服务端证书（节点为真实域名 + Let's Encrypt）。
  完整性与来源由 TLS 保证；客户端不得为获取订阅跳过证书校验。
- 订阅 URL 不得指向私网、回环、链路本地地址（防 SSRF）。
- 响应体为 JSON（UTF-8）；为兼容旧客户端，生产方也可返回整个 JSON 的标准 Base64 编码。

### 1.1 订阅 URL 形式（ADR-0021）
只有两种：用户 `https://<domain>/sub/{用户名}{6位随机码}`；管理员 `https://<domain>/sub/{管理员用户名}{3位随机码}`（位数不同用于区分，管理员订阅只给维护人员）。管理员 slug 与中台生成的用户 slug 只含 `[a-z0-9]`；节点控制台本地创建的用户名沿用 `^[A-Za-z0-9_@.-]{2,64}$`。其余形式（32 位十六进制 secret、`/sub/admin`、带端口的直连 URL）一律不存在，返回 404。客户端对无端口 URL 的端口探测（ADR-0005）是取订阅的容错，不属于订阅形式；只有订阅声明了 `failover: true` 时，客户端才把订阅路径发往其他节点（2026-12-23，ADR-0035 备用规则 4、5，修订 2026-12-03 的裁决）；没有声明的订阅行为不变。

主备订阅（`failover: true`，`servers` 首个为主节点）：
- 主链接取不到时，依次向上次订阅里其他节点的域名（`https://<域名>` 加原订阅路径）重取；应答也须声明 `failover`。保存的订阅地址不变，新订阅落地后旧的备用域名随缓存一起丢弃。
- 403（到期或超额）对账户的所有节点成立，不试备用。主链接 404 且每个备用节点都回 404 才按吊销处理；有备用节点连不上时保留缓存。
- 顺序即主备顺序，客户端不按运营商重排；只用一个节点服务，主节点连不上才用备用，主节点连续两次连通后切回；不允许手动切到备用节点。

### 1.2 端口（2026-12-22，ADR-0034）
订阅任何位置都不出现端口。
- 生产方：节点的 `address`、`host` 只写主机名（或缺省），**不下发** `alt_ports`，订阅内的链接不带端口。中台与节点
  已按此实现（ADR-0034 批次 2）；更早版本的生产方仍带端口与 `alt_ports`。
- 节点主端口必须是 443 或端口表内的端口；表外端口的节点，客户端按无端口订阅找不到它。
- 消费方：两种形式都 **MUST** 接受。`address` 不带端口时先用 443；没有 `alt_ports` 时按 ADR-0005 的固定端口表轮试。
  客户端把试通的端口按节点主机名存盘，下次直接用；节点换了端口时按表重试并覆盖记录（2026-12-23 用户指定）。

## 2. 文档（version = `aero/3.0`）
字段名以下表为准（顶层 camelCase、节点 snake_case 是历史线上格式，保持不变以免影响已部署客户端）。

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `paidUntil` | int64 | 否 | 给用户看的已付到期日 Unix 秒；显示用它，缺省用 `expireAt`。是否可用仍按 `expireAt`（服务期限，自动续费时含宽限） |
| `failover` | bool | 否 | true：`servers` 是主备关系（首个为主节点），其域名同时是备用订阅地址（§1.1）。缺省：普通列表 |
| `version` | string | 是 | 固定 `aero/3.0` |
| `userId` | string | 否 | 订阅所属用户（管理员订阅为 `admin`） |
| `expireAt` | int | 否 | 到期，Unix 秒；0 或缺省为不限期 |
| `trafficLimitBytes` | int | 否 | 流量上限；0 或缺省为不限 |
| `trafficUsedBytes` | int | 否 | 已用流量（展示用） |
| `createdAt` | int | 否 | 文档生成时间，Unix 秒 |
| `servers` | array | 是 | 至少 1 个节点（见 §3） |
| `switchStatus` | string | 否 | `on` / `off`；`off` 表示订阅被停用，客户端视为失效 |
| `optimization` | object | 否 | 场景节点提示（`aiNodes`、`gameNodes` 等），客户端可忽略 |
| `signature` | string | 否 | **已废弃**：生产方不再输出；客户端忽略（见 §5） |

## 3. 节点（servers[]）
| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `name` | string | 是 | 显示名 |
| `host` | string | 是 | 节点域名（或 IP），客户端据此拨号 |
| `address` | string | 否 | 主机名；旧生产方写 `host:port`（§1.2）。缺省端口为 443 |
| `ip` | string | 否 | 节点 IP（域名解析失败时的备选） |
| `token` | string | 是 | 用户 token（C3：`aero1.` 签名 token 或过渡期的不透明 token） |
| `sni` | string | 是 | TLS SNI 与证书校验名，通常等于节点域名。客户端实现：当节点地址（`address`/`host`）是域名时，**SNI 与证书校验名强制取该域名**，订阅里的 `sni` 仅在地址是 IP 时生效（2026-12-01 用户决定保留此行为） |
| `protocol` | string | 是 | `connect-ip`（HTTP/3 MASQUE；不降级到 TCP） |
| `alt_ports` | int[] | 否 | 主端口不可用时的候选端口。新生产方不下发（§1.2），消费方用固定端口表 |
| `transports` | string[] | 否 | 节点支持的 CONNECT-IP 传输方式：`datagram`、`capsule`（C1 §4.1）。缺省表示只支持 `datagram`；客户端不得在没有 `capsule` 的节点上开 `ai` 会话 |
| `r_sessions` | int | 否 | 节点允许的 `ai` 类 capsule 会话数，1..16（ADR-0023）；edge 一律输出，由节点配置 `connect_ip_r_sessions` 决定（缺省 1）。客户端实际开 `min(自己的上限, r_sessions)` 条；没有该字段的旧节点按 1 条 |
| `tcp_proxy` | string[] | 否 | 节点支持的 TCP 代理方式：`connect`（RFC 9114 §4.4 标准 CONNECT）、`connect-tcp`（draft-ietf-httpbis-connect-tcp，C1 §3.1，ADR-0030）。缺省表示只支持 `connect`；客户端只在声明了 `connect-tcp` 的节点上使用它，否则用标准 CONNECT（不探测、不降级到别的传输）。edge 一律输出 |
| `pin_spki` | string[] | 否 | 证书公钥固定（base64 SHA-256）；空表示只做常规校验。edge 不再下发（2026-12-23），消费方仍须支持 |
| `line_type`、`isp_affinity` | string | 否 | 线路类型与运营商亲和，用于排序 |
| `ech` | string | 否 | ECH 配置（base64）；`ech_config` 为同义旧名 |
| `country`、`purityScore`、`aiBlocked`、`warp_active`、`tags` | | 否 | 展示与排序用元数据 |

## 4. 兼容（只读）
客户端在过渡期接受下列旧名，生产方不得再输出：
`serverName`（= `sni`）、`echConfig`/`ech_config`（= `ech`）、`ispAffinity`、`lineType`、`altPorts`、`purity_score`、`ai_blocked`、
`warpActive`/`warp`/`is_warp_egress`/`isWarpEgress`、`countryCode`/`country_code`、`tag`、顶层 `traffic_limit_bytes`、`traffic_used_bytes`、`expire_at`。
过渡期结束（与 C3 相同，2026-12-10）后删除。

## 5. 为什么去掉 `signature`
旧格式用第一个节点的 token 作 HMAC 密钥签名整个节点列表：
- 不防伪：持有 token（即订阅本身）的任何人都能重新签名；
- 极易误判：签名覆盖 Go 序列化后的节点结构，edge、sub、client 三处必须维护完全相同的字段集合与顺序，任何一处增减字段，
  客户端即报 `ERR_SUB_TAMPERED` 并拒绝订阅（用户断连）。
完整性由 HTTPS 严格证书校验保证。若将来需要离线或经第三方分发订阅，改为由签发方密钥（Ed25519，同 C3 的 `kid` 机制）签名，
届时新增字段而不复用 `signature`。

## 6. 待清理（中台，之后处理）
sub 目前还输出 `slug`、`sub_url`、`subUrl`、顶层 `token`、`subTicketSeed`、`expire_at`、`role`、`unrestricted`、
`riskWarning`、节点的 `serverName`、`ech_config`；客户端不使用它们。sub 收敛到本契约后再启用 sub 侧的一致性测试。

## 7. 一致性
- edge 的测试校验其输出符合 `subscription.schema.json`（只含已定义字段、必填齐全）；sub 见 §6。
- client 的测试解析 `api/testdata/subscription-*.json` 并核对结果。
- `subscription-node.json`、`subscription-node-altport.json` 是节点的实际输出（节点测试保证逐字段一致，
  `AERO_WRITE_GOLDEN=1` 重新生成）；`subscription-mid.json` 是旧版中台订阅的冻结样本（中台不再回订阅，ADR-0035），只用于客户端兼容；`tests/contract` 扫描它们是否出现端口。

## 苹果描述文件（3.1.0 追加）

`GET https://{节点}/sub/{订阅码}.mobileconfig` 返回 `application/x-apple-aspen-config`：iOS 17 / macOS 14 起的系统中继
（`com.apple.relay.managed`），`HTTP3RelayURL` 指向本节点数据面主端口，凭据为该账户的 token（`Authorization: Bearer`），
排除项是节点自己的域名与直连名单里的域名。账户校验与订阅相同：到期、超额回 403，未命中、节点没有域名回伪装页 404。
限制：只含本节点（没有主备）；按 IP 的直连规则系统中继表达不了；节点换主端口后须重新安装。

