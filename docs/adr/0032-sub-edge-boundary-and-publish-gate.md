# ADR-0032 中台与节点的边界、节点身份与发布门禁、中台库整理

状态：proposed（2026-12-16，待用户裁决 §7；裁决前不写代码）
关系：不改 ADR-0001/0011/0016/0022 的结论；把它们落成可检查的规则与结构。与 ADR-0031（节点控制台与节点库）配套：**节点先做，中台后做**。

## 1. 要解决的问题（用户 12-16）
1. 中台 `aero.db` 里的订阅数据怎么**实时**到服务端？
2. 按节点**域名**把中台里的节点和真实服务端对上，**不能对错**——对错了用户拿到订阅却用不了。
3. 全部走接口，**模块之间不穿插**，避免日后的维护与边界问题。
4. 中台数据库要设计好（牵涉商用订阅）。

## 2. 已核对的现状（证据）
**A. "实时"其实已有，而且不需要同步数据库**
- 账户能不能用：中台签发的 token 自带签名（C3），节点**离线验签**，订阅一生成立刻可用，**不需要先把账户推到节点**。
- 账户状态变化（到期、停用、续费、超额、重置流量）：节点经 C4 **长轮询拉取**，中台侧变化到节点约 0.1 秒、已建立连接立即断开（`api/sub-revocation.yaml` 实测记录）。
- 用量：中台经 C6 `/v1/usage` 每 60 秒拉取；节点用 `used_elsewhere_bytes` 做单节点硬限。
- 结论：**中台库的内容不需要"实时进入"节点库**；节点只持有由 C4 拉来的、可丢弃可重建的缓存（`account_state.json`）。这正是"节点库与中台库互不相干"能成立的原因。

**B. 薄弱处（会造成"订阅发出去了却用不了"）**
1. **同一个节点存了三份**：`aero.db` 的 `node` 表（`internal/sub/db.go:150`）、`vps` 表（`:167`）、独立文件 `aero_endpoints.json`（`node.go:1408` `EndpointStore`，含 `admin_key`、`metering_key`、`ech_config`、`installed`）。三者的关联是 `node.vps_id INTEGER DEFAULT 0`（无外键，允许未绑定）、`vps.domain`、`EndpointInfo.Host` 三处各存一份域名/地址。
2. **订阅文档的节点从 `EndpointStore` 取，匹配靠回落**（`internal/sub/sub.go:205 BuildSubscriptionDoc`）：先按 `ep.VPSID` 找 `vps`，找不到再按 **IP 回落**；用户的"指定节点"按**名称或域名字符串**（`EqualFold`）比对；运营商亲和靠 **备注里的子串**（`"ct"`、`"cm"` 等）判断。
3. **发布门槛太低**：只要 `ep.Installed` 且 `vps.Status=="online"` 就进订阅。**不检查**该节点是否信任中台的签名公钥（`token_issuers` 里有没有对应 `kid`）、是否配置了 C4（`feed_url/feed_key`）、`usage_api` 是否开启（没开则配额不计量）、ECH 配置是否与节点当前一致、域名实际指向的是不是登记的那台机器。同一个签名 token 会发给**所有**入选节点。
4. **节点身份不稳定**：C13 `status.node_id` 在 `usage_api` 从未开启时为空；C4 的 `node_id` 是另一个值（`fk-`+feed_key 哈希前 16 位）。中台没有一个"这台机器始终是它"的标识，**域名被改指向另一台机器、或节点重装丢了数据，中台发现不了**。
5. **feed 的 rev 与账户写入不在同一个事务**：`FeedService` 在 `usage.db` 里维护 rev，账户在 `aero.db`；靠 `FeedNotifyStore` 包装 `UserStore` 的每个写方法去通知，再加每 60 秒全量对账兜底（`feed.go:27-32`）。漏掉一条写路径，最坏 60 秒后才补发。`render` 还要跨库读 `used_elsewhere`。
6. **密钥散落**：SSH 密码加密存 `aero.db`，管理密钥/计量密钥在 `aero_endpoints.json`（权限 0600、原子写，但**未加密**，`node.go:1502` 直接 `json.MarshalIndent`）。
7. **用户与订阅重复字段**：`user` 表与 `subscription` 表都有 `sub_slug/sub_token/sub_ticket_seed/plan_name/assigned_nodes_json/expire_at`；`plan/order_record/subscription/user` 四处各存一份 `assigned_nodes_json`（节点名字符串 JSON，没有关系约束）；时间戳全是 `TEXT`。
8. 中台现有 4 个持久化位置：`aero.db`、`aeropay.db`（收付款与复式账本，**有意独立**）、`usage.db`（用量与 feed 状态，`OpenUsageCollector` 注释写"不与 aero.db 共享表结构"）、`aero_endpoints.json`，另有遗留 `users.json/vps.json`。

## 3. 边界规则（硬规则，可检查）
| # | 规则 | 检查方式 |
|---|---|---|
| R1 | **每份数据只有一个主人**，另一方只能经契约接口取得（见 §4 表） | 评审 + R3/R4 |
| R2 | 中台**不读写**节点的任何文件或库；节点**不读写**中台的任何文件或库；SSH 仅用于安装/升级/卸载程序本身（ADR-0016） | 新增 `tools/check-boundaries.sh`：edge 代码里不得出现 `aero.db`/`aeropay.db`/`aero_endpoints`；sub 代码里不得出现 `users.db`/`sub_meta.json`/`account_state.json`/`tokens.json` |
| R3 | 中台访问节点的 HTTP 出口**只在一个文件**（`edge_client.go` 一族），节点访问中台**只有 C4**（`feed.go`） | `check-boundaries.sh` 用 `go list`/grep 检查 `net/http` 客户端调用点（实施前先核对现状：`usage_poll.go:203` 目前自己拼 URL 拉 `/v1/usage`，要收拢） |
| R4 | 包隔离：`internal/edge` ↔ `internal/sub` 不得互相引用（**已有门禁** `check-imports.sh`） | 已有 |
| R5 | 接口只追加字段；破坏性变更走弃用流程 | 已有 `check-api-compat.sh` |
| R6 | **同一事实只在一处派生**：订阅文档里节点的域名、端口、ECH，来自节点自己报告的状态，**不手填** | §5 |
| R7 | 契约一致性用黑盒测试证明：新增 `tests/contract/`（沿用 `tests/e2e` 的命名空间夹具），用**真实 edge 与 sub 二进制**跑完整链路：登记 → 验证 → 发布 → 取订阅 → 连接 → 停用/到期 → 断开 | 门禁 |

## 4. 数据主人与交换（取代散落的"约定"）
| 数据 | 主人 | 另一方如何得到 | 通道 |
|---|---|---|---|
| 商业账户、订单、权益（订阅）、套餐 | 中台 `aero.db` / `aeropay.db` | 节点：C3 token（离线验签）+ C4 账户状态（拉取） | 已有 |
| 节点登记、域名、验证结果、发布状态 | 中台 | — | 中台内部 |
| 节点真实身份、版本、证书、端口、是否信任中台、C4 是否正常、ECH | **节点** | 中台：C13 `/admin/v1/status`（本 ADR 追加字段） | C13 |
| 节点本地用户、节点计量 | 节点 `users.db`（ADR-0031） | 中台：C13 用户只读列表、C6 用量 | C13 / C6 |
| 订阅文档（节点列表 + token） | 中台构建 | 用户客户端：中台订阅接口 | 已有 |
| 节点配置（WARP、计量开关、证书、路由规则、游戏名单） | 节点 | 中台改：C13 `/admin/v1/*` | C13 |

## 5. 决定（草案）

### D1 节点有稳定身份，并且自报家门
- 节点首次启动生成随机 `instance_id`，存进 `users.db` 的 `meta`，**永不变、一直有值**（不再依赖 `usage_api`）。
- C13 `status`（只追加字段）：`instance_id`、`bind_id`（= C4 的 `fk-…`，即由 feed_key 派生，证明"这台机器拿着中台给它的那把钥匙"）、`issuer_kids`（本节点信任的中台签名 `kid` 列表）、`ech_digest`（当前 ECH 配置的 SHA-256 前 16 位）、`domain`（= `cert.domain`，已有）。
- 订阅文档里的域名/端口/ECH 由中台**从验证通过的状态里取**，不再以 `aero_endpoints.json` 里手工或安装时写入的值为准（R6）。

### D2 登记即绑定，发布有门禁（"不能注入错误"的核心）
节点在中台的生命周期（`node.state`）：`registered → verifying → verified(已发布) ⇄ degraded(暂停发布) → suspended(人工停用)`，另有 `identity_changed`（需人工确认）。
- **登记**：管理员填域名（唯一）；中台生成 `feed_key`，经安装脚本写入节点（现有流程）。**一个域名只能对应一个节点，一个节点只有一个域名**（唯一约束，取代 `vps_id DEFAULT 0` 与 IP 回落）。
- **验证**（登记后立即、之后每 60 秒与状态刷新同一次调用）：中台按**域名**做 TLS 校验连接 C13 `status`，全部满足才算通过：
  1. `cert.domain` 与登记域名一致、证书有效；
  2. `bind_id` 等于中台按该节点 `feed_key` 计算的值；
  3. `issuer_kids` 包含中台**当前**签发用的 `kid`（换密钥轮换期间新旧都信任才通过）；
  4. `feed_enabled` 且 `feed_last_ok` 在 3 个轮询周期内；
  5. `usage_api` 为 true（否则配额无法计量）；
  6. `ready` 为 true，`version` 不低于中台要求的最低版本，登记端口在 `listen_ports` 内。
- **首次通过**记录 `instance_id`；**之后 `instance_id` 变了**（域名被指到别的机器、节点重装）→ `identity_changed`：立即摘除，**需管理员确认**才能恢复，防止静默把用户导到另一台机器或丢了账户状态的机器。
- **发布门禁**：订阅文档**只包含 `verified` 的节点**。连续 3 次验证失败 → `degraded`（只影响**新下发**的订阅文档，已连接用户不受影响）；连续 2 次通过恢复。管理员界面显示是哪一条没通过，一句话原因。
- 订阅里的"指定节点""运营商亲和"改为关系与显式字段：`plan_node(plan_id, node_id)`、`subscription_node(sub_id, node_id)` 主键引用；`isp_tags` 是节点的显式属性，不再从备注里猜子串。
- 可选后续（本轮不做）：数据面响应头带 `instance_id`，客户端发现与订阅里记录的不符就报"节点身份不符"。

### D3 "实时"保持现状，把漏洞结构性堵上
- 订阅/续费/停用/重置流量：**账户写入与 feed 变更记录放在同一个数据库事务里**（outbox）；`FeedNotifyStore` 装饰器与"60 秒对账兜底"降级为**一致性检查并告警**，不再承担修复。这要求 feed 状态与账户同库（见 D4）。
- 用量与 `used_elsewhere` 的计算与账户同库同快照读取，不再跨库。
- 节点侧不变：C4 长轮询、离线验签、`account_state.json` 作为可重建缓存。

### D4 中台库整理（目标：4 个持久化位置 → 2 个文件）
- **`aero.db`**（账户、订阅、节点、feed、用量）：并入原 `usage.db`（用量 + feed 状态），并入 `aero_endpoints.json` 里的节点密钥（`admin_key`、`metering_key` 用现有 `SecretBox` 加密列存放）。
- **`aeropay.db` 保持独立**（收付款与复式账本；资金数据与权益数据分库是有意的，不动）。
- 节点：`node`（服务端点：域名唯一、端口、`state`、`instance_id`、验证结果、`isp_tags`、密钥列）与 `host`（可选的 VPS/SSH 信息，仅用于安装/升级，不参与订阅）；取代现在的 `node` + `vps` + JSON 三份。
- 权益单一主人：`subscription` 是唯一的权益记录；`user` 只保留登录资料。`user` 表里的 `plan_name/plan_months/price_cents/sub_slug/sub_token/sub_ticket_seed/assigned_nodes_json/expire_at` 视为重复列，**先查清全部读写点再决定删除或改为只读视图**（现在未核对，列入下一轮，不在本轮做）。
- 新表时间用 `INTEGER` Unix 秒；旧表 `TEXT` 时间列本轮不动（改动面大、收益小）。
- 迁移：一次性、事务、迁移前整库备份（中台已有 `backup.go`）、可回滚、幂等；遗留 `users.json/vps.json` 一并确认是否已无引用后清理。

## 6. 实施步骤（节点侧随 ADR-0031 做 2.1.0；中台侧单独成版）
**节点侧（并入 ADR-0031 的步骤）**
1. 契约：C13 `status` 追加 `instance_id/bind_id/issuer_kids/ech_digest`；`node_id` 语义说明。
2. `users.db` 的 `meta.instance_id`；`status` 输出；测试：重启不变、迁移不变、删库重建会变。

**中台侧（新版本，待裁决 §7-B）**
3. 先写**黑盒契约测试夹具** `tests/contract/`（R7）与 `tools/check-boundaries.sh`（R2/R3），**先让它们对现状红灯**，作为改造的靠山。
4. 节点登记与验证：`node` 表重建（含迁移）、验证器、状态机、管理界面显示原因；`BuildSubscriptionDoc` 只取 `verified` 节点；收拢 HTTP 出口。
5. feed 同事务（outbox）：feed 状态并入 `aero.db`；装饰器降级为检查告警。
6. 库合并：`usage.db`、`aero_endpoints.json` 并入 `aero.db`（备份 + 迁移 + 回滚演练）。
7. 订阅与用户去重（下一轮，先出读写点清单）。
8. 发布：推送、发布、升级各自须用户同意；中台升级前整库备份；**先在数据副本上演练迁移**。

## 7. 待用户裁决
- **A**：中台把 feed 状态与用量并入 `aero.db`（这推翻了 `OpenUsageCollector` 注释里"独立 SQLite"的旧选择，理由是 D3 的同事务与同快照）——是否同意？我建议同意。
- **B**：中台侧是否**单独成版**（建议 2.2.0），与节点 2.1.0 分开发布——因为中台迁移涉及订阅与订单相关数据，需要单独的备份、演练和回滚。
- **C**：`instance_id` 变化时**必须管理员确认**才恢复发布（建议是）。
- **D**：订阅发布门禁里"`usage_api` 必须开启"是否作为硬条件（建议是：不开则配额不计量，限额形同虚设；中台纳管时本来就会自动开启，ADR-0022 #9）。
- **E**：`user`/`subscription` 重复字段的去重放到下一轮（建议），本轮只做节点身份、发布门禁、feed 同事务、库合并。
