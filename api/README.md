# api/：契约清单（M0 草稿）

本目录是组件之间唯一的接口真相源（L0 §4.1）。错误码注册表：`api/errors.yaml`；就绪矩阵：`docs/contract/readiness.md`。

所有契约初始状态为 `draft`；`draft` 契约不得用于生产构建（§4.1）。类型 **MUST** 由契约生成，删除所有 snake_case / camelCase 双字段兼容。

| # | 边界 | 提供方 → 消费方 | 载体 | 文件 | 关键内容 | 状态机 |
|---|---|---|---|---|---|---|
| C1 | 数据面 CONNECT-IP | edge → client | RFC 9484 + 扩展参数 | `api/dataplane.md` | URI 模板、`class`/`env` 参数、地址分配、路由通告、Proxy-Status 错误映射 | 会话：请求中 → 已分配 → 运行 → 断开（按原因细分：吊销 / 过期 / 超配额 / 超设备 / 出口失效 / 网络） |
| C2 | DoH | edge → client | RFC 8484（POST + GET） | 同上 | 记录类型全覆盖、SERVFAIL/NXDOMAIN 语义、体积上限 | — |
| C3 | 用户 token | sub、edge（本地签发）→ edge、client | JSON Schema + Ed25519 签名规范 | `api/token.md`、`api/token.schema.json` | 线上格式 `aero1.<payload>.<sig>`（签原始字节，无需规范化）、两个签发方、校验顺序与错误码、`kid` 轮换、迁移 | — |
| C4 | 账户状态 / 吊销列表（draft，2026-12-03，ADR-0022） | sub → edge | OpenAPI（edge 拉取；“edge 不调用中台”的唯一例外） | `api/sub-revocation.yaml` | 签名（`aero-feed1.`）、全局 rev 增量游标与全量快照、长轮询（≤25 秒，挂起数上限）、账户状态（active/expired/quota_exceeded/disabled）、不透明 token 哈希、按节点渲染的 `used_elsewhere_bytes`、中台不可达沿用最后状态 | 账户：active → expired / quota_exceeded / disabled（续费或重置流量回到 active） |
| C5 | 订阅文档 | edge → client | JSON Schema | `api/subscription.md`、`api/subscription.schema.json` | 节点、候选端口、档位（标准 / 混淆）、ECH 配置、IPv6 声明、场景能力；签名由 edge 节点密钥完成（不再用 token 当 HMAC 密钥） | — |
| C6 | edge 只读外部接口 | edge → sub（sub 拉取） | OpenAPI 3.1 `/v1/usage`、`/v1/status` | `api/edge-public.yaml` | 按小时聚合的累计值（按 node_id+uid+period_start 覆盖写入，幂等）、游标分页、独立计量只读密钥、未鉴权返回伪装站、限流 60 次/分钟 | — |
| C7 | edge 本地管理接口 | edge → CLI（deploy/aero）、控制台 | OpenAPI 3.1（仅 unix socket，SO_PEERCRED 限 root/edge uid） | `api/edge-admin.yaml` | 状态、配置修改（edge 原子写入）、管理密钥轮换、本地用户增删、管理员订阅 URL、geo 刷新；CLI 不再直接改文件 | 配置修改 → restart_required |
| C8 | geo 数据 | edge → client | OpenAPI + 文件格式 | `api/geo.yaml`（未创建） | 域名列表 + CN IP 段、ETag、签名、鉴权 | — |
| C9 | 出口模块 | aero-egress → edge | OpenAPI（unix socket） | `api/egress.yaml`（未创建） | 出口列表、健康分、场景 → 出口映射、环境粘性绑定 | 出口：未就绪 → 健康 → 降级 → 摘除 |
| C10 | 环境绑定 | client ↔ desk | OpenAPI（`127.0.0.1:19877`） | `api/desk-env.yaml`（未创建） | 环境 ID、出口 IP、时区、出口变更通知 | 绑定中 → 已绑定 → 出口失效 → 已重绑定 |
| C11 | 客户端本地 UI | client 后端 → 内嵌 UI | OpenAPI | `api/client-ui.yaml`（未创建） | 连接状态、错误码、场景开关 | 连接：未连接 → 连接中 → 已连接 → 重连中 → 失败（按错误码细分） |
| C12 | 候选端口列表 | 共享常量 | 生成代码 | `api/ports.yaml`（未创建） | 端口顺序 | — |
| C13 | edge 远程管理接口 | edge → sub（sub 调用） | OpenAPI 3.1（HTTPS，管理密钥 Bearer，未鉴权返回伪装站） | `api/edge-remote.yaml` | 状态（含主机负载、证书、端口）、纯净度、计量开关与密钥、WARP 开关、证书重新加载、优雅重启；中台不再经 SSH 读写 edge 文件（ADR-0016）；1.1.0 追加：用户资源（owner=local/sub，sub 只读）、user-defaults、控制台会话 token 作为并列凭据、节点身份字段（ADR-0031/0032） | — |
| C14 | 节点控制台（draft，实现先于契约，待用户确认定稿） | 浏览器 → edge | OpenAPI 3.1（HTTPS，隐藏路径；用户名 + 密码换会话 token，Bearer；未鉴权返回伪装站） | `api/edge-console.yaml` | 登录与会话、账号库、改密码使旧会话失效、控制台 API 鉴权；`admin_key` 只留给机器调用（ADR-0021） | — |
| C15 | 游戏名单（draft，ADR-0028） | edge → client | 文本文件格式（`GET /api/v1/geodata/game`，与 C8 同鉴权，ETag） | `api/gamedata.md`、`api/gamedata.sample.txt` | 端口段、IPv4 地址段、进程名；节点内置默认+可替换；客户端另有本地补充 | — |

## 删除的旧接口
- 2026-12-01（ADR-0021）：订阅 URL 只有两种——用户 `/sub/{用户名}{6位随机码}`、管理员 `/sub/{管理员用户名}{3位随机码}`（管理员用户名来自节点管理员账号，只给维护人员）。`/sub/admin` 匿名访问、32 位十六进制 `/sub/{secret}`、带端口的“直连”订阅 URL 均已删除（返回 404，与未知路径不可区分）；`/admin/subs` 的 `legacy_sub` 字段已删除，`admin_sub` 为 `/sub/{管理员 slug}`（没有管理员账号时为空）。
- `/sub/admin` 匿名访问、`/sub/{32位hex secret}`、`direct_sub_url`、`legacy_sub`、`/admin/ech` 写入（`/admin/subs` 仍保留：中台写节点用户订阅，机器调用，管理密钥鉴权）、`/console/api/warp/install|uninstall`、`Aero-Timestamp`/`Aero-Nonce`。
- 2026-12-01 用户裁决（豁免）：`GET /geodata/direct-list`、`GET /api/v1/geodata/direct`（HEAD 同）是公开的直连规则数据，客户端不带凭据、经物理网卡直接拉取。**2026-12-10 用户修订（S2）：撤销该豁免**——这两个路径是本系统独有的（仓库公开），无鉴权时一次 GET 就能认出节点。现在只有带有效节点 token（`Authorization: Bearer`，与数据面同一套校验）的请求能取到名单；未带、带错、过期、被封来源一律返回伪装站，与随机路径同形；带错 token 计入认证失败封禁，已知 token 的过期/吊销/超额不计。客户端仍经物理网卡拉取，只对 https 来源发送节点 token，订阅主机来源不带。1.0.8 及更早的客户端不带 token，取不到新名单，继续使用已落盘的旧副本，升级客户端后恢复。
- 2026-11-12 已删除（C13 取代）：`/admin/status`、`/admin/version`、`/admin/reload`、`/admin/tokens`、`/admin/ech`；旧 `/admin/*` 未鉴权返回伪装站。`/admin/subs` 保留至签名 token 过渡期结束。
