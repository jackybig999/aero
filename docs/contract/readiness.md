# 接口就绪矩阵（附录 D.1）

| 契约点 | 契约状态 | 后端状态 | 一致性校验（§4.3） | 对应 flag | flag 状态 | 备注 |
|---|---|---|---|---|---|---|
| C1 CONNECT-IP `class=default` | draft（api/dataplane.md） | 已实现：认证、地址分配、目的地址策略、拒绝原因（Proxy-Status）；客户端按拒绝类型处理重连（换 token、Retry-After、节点不可用） | tests/e2e：真实 TCP/UDP/CONNECT-IP（CI 必跑） | `class_default` | OFF | 场景参数待定（§9）；多跳第 1 步已实现，入口转发生产默认拒绝（实验开关 experimental_ingress）（§8：入口转发 TCP/UDP/DoH，入口禁用 CONNECT-IP），CONNECT-IP 中继不做（2026-12-10 用户决定：每台 VPS 独立服务，不做多跳；已有的入口转发保持实验开关、生产默认拒绝，不计划启用）；503 换节点已实现（10 分钟冷却）；出站 TCP 25 三条路径一致拦截；CONNECT-IP 每连接 1 个、每 token 不超过设备数、全局上限；token 吊销与配额待 C4（§9） |
| C1 `class=ai` | 已取消（ADR-0028 修订 1，2026-12-28） | 已删除 | — | `class_ai` | OFF | — |
| C1 `class=game` | draft | 未开始 | 未执行 | `class_game` | OFF | |
| C1 `class=browser` | draft | 未开始 | 未执行 | `class_browser` | OFF | 依赖 C9、C10 |
| C2 DoH | draft（api/dataplane.md §6） | 已重写为原样转发：全记录类型、NXDOMAIN 保留、截断改 TCP、上游失败 SERVFAIL、无 IPv6 出口时 AAAA 空应答、每 token 50 次/秒 | doh_test 以本地假上游验证；e2e 待加 | `doh` | OFF | 旧实现只解析 A 且只返回一个地址，其他类型与上游失败一律返回“无记录” |
| C3 签名 token | final | edge 校验已接入（§3 第 1–5、7 步；过期断连；账户状态与 jti 吊销经 C4），第 6 步依赖 C1 场景。中台不再签发 C3 token（ADR-0035，凭据改为每账户随机 token） | 黄金向量 api/testdata/c3-golden.json（sub 签、edge 验） | `auth_signed_token` | OFF | 档位由中台定义，token 携带执行参数。设备数超限时新连接优先、断开最早连接（2026-11-11 修订）。已核实 client 的鉴权流量只走主会话一条连接（连接池仅预热握手、不鉴权，不计数） |
| C4 账户状态 / 吊销列表 | draft（api/sub-revocation.yaml，ADR-0022） | 中台（ADR-0035）：`internal/sub/dispatch.go` 按节点下发（feed_key 鉴权、404 伪装、限速；Ed25519 `aero-feed1.` 签名；按节点 rev 增量与全量快照；长轮询 ≤25 秒）；条目带 slug/token/hosts/max_devices；`used_elsewhere_bytes` 恒 0。节点：拉取器、验签、防重放回滚、持久化、应用后立即断开、单节点硬限（2026-12-04 旧中台下实测断开延迟 ≤10 毫秒、硬限 0.83 秒；新中台下未重测） | 黄金向量 api/testdata/c4-golden.json（sub 签、edge 验）、feed-mid.json；sub dispatch_test、edge account_state_test；tests TestMidE2E | feed_url + feed_key（节点）、-feed-url（中台） | 未配置即关闭 | 存量节点须重新安装（或 configcli 写入 feed_url/feed_key）才开启 C4；跨节点合计依赖各节点 usage_api |
| C5 订阅 | draft（api/subscription.md + schema） | edge 输出已收敛到契约（不再输出 token-HMAC 签名与 ech_config）；client 去掉签名校验、接受过渡期别名；sub 待收敛（§6） | edge 输出按 schema 校验；client 解析 api/testdata 示例；tests/e2e 真实 edge→client | `subscription_v2` | OFF | 签名改由 HTTPS 严格校验保证；离线分发需要时再加 Ed25519 签名 |
| C5 ECH | draft | 未开始 | 未执行 | `ech_enabled` | OFF | 先验证 quic-go 路径与国内网络 |
| C5 内层 IPv6 | draft | 部分实现（需重写） | 未执行 | `ipv6_inner` | OFF | 启动自检门禁 |
| C6 计量 | final | edge 已实现：按 uid/小时累计（usage.db，90 天保留，单调 seq）；`/v1/usage`、`/v1/status`（计量只读密钥、60 次/分钟、未鉴权返回伪装站）；中台不拉取用量（ADR-0035 重写删除），配额由各节点执行 | 结构字段与错误码由 usage_api_test 对照契约 | `usage_api` | OFF | 签名 token 按载荷 uid、不透明 token 经 C4 哈希映射 uid 计量；C4 开启时与 usage_api 解耦（总是计量）。CONNECT-IP 按 IP 报文长度；TCP/UDP relay 按 payload 字节（不含 IP/传输层头，低于契约“IP 层”口径，待用户决定是否接受或补估算）。无法识别的游标按 410 处理。`classes` 字段待出口健康检查落地后输出 |
| C9 出口 warp | draft | 插件形态已实现：只读状态 + 持久化开关（ADR-0012 §6） | 未执行 | `warp_proxy` 非空即开 | 按节点配置 | edge 不安装 WARP |
| 端口中途跳变 | draft | 进程内多端口监听已实现 | 未执行 | `port_hopping` | OFF | 不使用 DNAT（ADR-0012） |
| C7 本地管理接口 | final | 未开始 | 未执行 | `local_admin_api` | OFF | 落地后 deploy/aero 改为调用本接口 |
| C13 远程管理接口 | final | edge 已实现（/admin/v1/*；计量运行时开关；证书重新加载；重启经排空退出）；中台已切换：状态/诊断/指标/纯净度/证书/重启/刷新节点均经 C13（中台不再获取计量密钥，ADR-0035），SSH 只剩安装、升级、卸载 | remote_admin_test 对照 schema 与错误码 | `remote_admin_v1` | ON（默认，用户 2026-11-12；显式 false 关闭） | 已有节点升级后即可由中台管理；中台已删除 SSH 版状态/诊断/纯净度/证书/重启/密钥回读（ADR-0016） |
| C13 1.1.0 用户资源与节点身份字段（ADR-0031/0032） | **draft**（只追加；契约已写，待用户确认定稿；依赖 C14 draft 的会话 token） | **未开始**（契约先行，实现按 ADR-0031 §5 分部进行） | 未执行 | — | — | 控制台与中台调同一套；sub 用户只读；节点身份字段是给中台的留口，节点不实现中台逻辑 |
| C14 节点控制台 | draft（api/edge-console.yaml，实现先于契约，待用户确认定稿） | edge 已实现：隐藏路径登录、会话 token、改密码使旧会话失效、控制台 API 未鉴权返回伪装站（ADR-0021） | console_test、console_session_test、admin_account_test 对照契约 | 无（随控制台默认开启） | — | 前端未做浏览器手测 |
