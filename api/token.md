# C3 用户 token（draft）

状态：`final`（2026-11-10，用户确认）。变更须按 L0 §4.6 进行。flag `auth_signed_token` 默认 `OFF`，实现通过 §4.3 校验后方可 `ON`。依据：ADR-0002。

## 1. 线上格式

```
aero1.<payload>.<signature>
```

- `payload`：UTF-8 JSON 对象的 base64url（RFC 4648 §5，无填充）。字段见 `api/token.schema.json`。
- `signature`：Ed25519（RFC 8032）对 **`aero1.` + payload 的 ASCII 字节** 的签名，base64url 无填充，解码后必须为 64 字节。
- 签名覆盖的是编码后的原始字节，签发方与校验方 **不需要** 对 JSON 做规范化；校验方 **MUST** 先验签，再解析 JSON。
- 整个 token 长度上限 2048 字节；超出直接拒绝。
- 传输：`Authorization: Bearer <token>`。`Aero-Timestamp`、`Aero-Nonce` 废弃，服务端忽略（TLS 已提供防重放；原全局 nonce 表可被单个用户耗尽，审查 P0-8）。

## 2. 签发方与密钥

| `iss` | 私钥持有方 | 公钥位置 | 用途 |
|---|---|---|---|
| `sub` | 只有 sub | edge 配置 `token_issuers`（`kid` → 32 字节公钥 base64） | 商业订阅用户 |
| `edge` | 只有该 edge 节点（首次启动生成，0600 存于数据目录） | 该 edge 自身 | 节点控制台创建的用户；没有 sub 时 edge 独立可用 |

- 一个 `kid` 只对应一把公钥；轮换时先在 edge 配置中加入新 `kid`，sub 改用新私钥签发，旧 token 全部过期后再删除旧 `kid`。
- `iss=edge` 的 token 只在签发它的节点有效。
- 私钥 **MUST NOT** 出现在订阅、日志、管理接口响应中。
- **uid 命名空间（2026-12-16，ADR-0031/0032；追加规则）**：前缀 `edge_` 保留给节点本地用户（`iss=edge`）。`iss=sub` 的 token 与 C4 条目的 `uid` **不得**以 `edge_` 开头；edge 收到这样的 token 按 `EDGE_AUTH_INVALID_TOKEN` 拒绝、收到这样的 C4 条目则忽略该条目并记日志（不影响其他条目）。现有中台 uid 形如 `<user_uuid>-<用户ID>`，其中 `user_uuid` 是 `u_` 加 6 位十六进制随机数（`internal/sub/user.go` `GenerateShortUUID`），所以以 `u_` 开头、不会以 `edge_` 开头；但这是现状而非构造保证，本条规则就是把它变成保证。对现有部署无影响（兼容变更，L0 §4.6）。本地用户 uid 创建后不可变，与订阅码（slug）解耦。

## 3. 校验规则（edge）

按顺序执行，任一步失败即拒绝，返回对应错误码（`api/errors.yaml`）：

| 步骤 | 条件 | 错误码 |
|---|---|---|
| 1 | 前缀为 `aero1.`，三段，长度 ≤ 2048，base64url 合法 | `EDGE_AUTH_INVALID_TOKEN` |
| 2 | `kid` 已配置且属于 `iss`；Ed25519 验签通过 | `EDGE_AUTH_INVALID_TOKEN` |
| 3 | 载荷符合 schema；`exp - iat` ≤ 604800 | `EDGE_AUTH_INVALID_TOKEN` |
| 4 | `iat` ≤ 当前时间 + 300 秒；当前时间 < `exp` + 0（不放宽过期） | `EDGE_AUTH_TOKEN_EXPIRED` |
| 5 | `jti` 不在吊销列表，且账户状态为 active（C4 `api/sub-revocation.yaml`；2026-12-03 扩充）：账户到期 → `EDGE_AUTH_TOKEN_EXPIRED`；本周期流量用尽（含单节点硬限）→ `EDGE_QUOTA_EXCEEDED`；账户停用或 `jti` 吊销 → `EDGE_AUTH_TOKEN_REVOKED`。这些是已知 token，**不计入**失败封禁 | 见左 |
| 6 | 请求的场景在 `classes` 内 | `EDGE_CLASS_NOT_ALLOWED` |
| 7 | 该 `uid` 在本节点的存活 QUIC 连接数达到 `max_devices` 时，**接受新连接并断开该 uid 最早的连接**（服务端原子计数，L0 §7.5；修订 2026-11-11，用户决定） | 被断开的连接以 `EDGE_DEVICE_LIMIT` 为关闭原因 |

- 校验通过的 token 绑定到该 QUIC 连接；连接存续期间 token 过期或被吊销时，edge 在 10 秒内断开该连接（已由 M1-4a 的执行器实现）。
- 第 7 步修订理由：客户端换网络后立即重连，而服务端最长 90 秒（QUIC 空闲超时）才能发现旧连接已断，期间无法区分“同一设备重连”与“另一设备上线”；拒绝新连接会让 `max_devices=1` 的用户换网后长时间无法使用。修订对客户端是兼容变更（L0 §4.6）。
- 时钟容差只用于 `iat`（容忍签发方时钟略快），不用于 `exp`。
- 日志只记录 `jti` 的前 8 个字符与 `uid`，不记录完整 token。

## 4. 推荐取值（估算，M3 实测后替换）

| 项 | 值 |
|---|---|
| token 有效期 | 24 小时；client 在剩余 25% 时刷新 |
| 最长有效期 | 7 天（硬上限） |
| 账户状态/吊销列表拉取 | 长轮询（≤25 秒；C4，2026-12-03 ADR-0022）；中台侧变化下发到节点实测约 0.1 秒，应用后立即断开已建立连接（实测 ≤10 毫秒；本地到期与单节点硬限由 5 秒执行器断开；2026-12-04 本机命名空间端到端） |

## 5. 迁移

1. 本契约定稿后实现校验与 `iss=edge` 签发；flag `auth_signed_token` 默认 `OFF`。
2. `OFF` 时继续接受旧的不透明 token（`aero_<hex>`），同时 **立即** 停止要求与记录 `Aero-Timestamp`/`Aero-Nonce`（不改变客户端行为，属于兼容变更）。
3. `ON` 后同时接受新旧两种 token 30 天（§8），过渡期结束后删除旧 token 路径与 `tokens.json`。

## 6. 档位与执行参数（用户决定，2026-11-10）

- 档位（`tier`）由中台定义和命名，edge **不解析**、不保存档位表；`tier` 仅用于展示与日志。
- 中台签发 token 时把执行所需的全部参数写入载荷：`classes`、`max_devices`、`bw_bps`。edge 只执行这些数字。`quota_bytes` 保留（兼容），edge 忽略；流量配额经 C4 下发（2026-12-03）。
- 中台修改档位参数后：新参数随用户下一次 token 刷新（≤ 24 小时）生效；需立即生效时，中台吊销旧 token（C4）。
- 新增限制项 = 在载荷中新增字段（兼容变更，L0 §4.6）；edge 不认识的字段忽略。

## 7. 多节点下的限制执行

| 限制 | 单节点（立即，硬限制） | 跨节点（延迟一个拉取周期，软限制） |
|---|---|---|
| 设备数 `max_devices` | 本节点同一 `uid` 并发 QUIC 连接原子计数，超限时新连接优先、断开最早连接 | sub 汇总各节点 `/v1/status` 的每用户在线会话数，超限则吊销最早签发的 `jti` |
| 流量（C4 `quota`） | 本节点本周期计量 + `used_elsewhere_bytes` ≥ 限额即断开（≤5 秒） | sub 汇总 `/v1/usage`，跨节点合计超限即下发 `quota_exceeded`（约一个计量周期） |
| 带宽 `bw_bps` | 本节点按 `uid` 令牌桶 | 不做跨节点合计 |

节点之间不互相通信（ADR-0001）；跨节点一致性只经 sub 的只读拉取与 C4 账户状态拉取实现（ADR-0022）。

## 8. 过渡期

`auth_signed_token` 打开后，新旧 token 并存 **30 天**，之后删除旧 token 路径与 `tokens.json`。
