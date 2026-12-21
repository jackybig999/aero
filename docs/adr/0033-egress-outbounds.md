# ADR-0033 出站独立：服务端只认识“出站”，WARP 只是名字；WARP 不通回落直连并明显提示

状态：accepted（2026-12-21，用户裁决；实现按 `tmp/plan-2.2.0.md` 步骤 A1~A5，随 2.2.0 发布）
关系：取代 ADR-0006（proposed，从未实现）；澄清 ADR-0012 第 6 条（“edge 只提供一个通用出口接口，不认识 WARP”）；**取代 2026-12-01 审计的 fail-closed 决定**（见 §4）。不动：C1 数据面、C5 订阅（`warp_active` 展示字段保留）、客户端（含 chain/住宅跳转）、CONNECT-IP 路径。

## 1. 要解决的问题
- 现状：`limit.go` 里硬编码了 AI 域名/CIDR 名单（`isTargetAIDomain`、`googleAICIDRs`）、WARP 熔断、`errWarpFailClosed`；配置键 `warp_proxy`/`warp_all`、`aero warp off|ai|all`、控制台“仅 AI/全部”三档。服务端“认识 WARP”，违反 ADR-0012 §6，也让“出口”只能是 WARP 一种。
- 2026-12-21 09:07 的事故：目标站点特定的 SOCKS 拒绝触发了**全局**熔断，之后所有走 WARP 的新连接都被 fail-closed 拒绝，网络整体不通。
- 用户要的是：**夯实服务端与客户端基石**；WARP 只留两种模式；出站用配置文件描述，以后加住宅/别的出站不必再改服务端拨号代码。

## 2. 决定（用户 12-21）
1. **只有两种模式**：关闭 = VPS 自己的 IP 直连（快，默认）；接管 = 全部流量走 WARP。**不再有“仅 AI”**，旧 AI 配置不保留语义，都按新规则执行。
2. **UDP 不增加多余边界**：按框架与 HTTP/3 标准走，不加 UDP/443 拦截之类的规则。接管覆盖 TCP 与 `connect-udp`；TUN 里 `CONNECT-IP` 的 IP 数据报按标准由节点网络直接转发（代码核对：`global_tunnel_reader.go`、`nat_linux.go` 不问 WARP；**真机未抓包**）。
3. **WARP 不通 → 回落 VPS IP 直连保证网络畅通，同时必须有明显提示便于维护**（§4）。
4. 出站与路由写进配置文件（sing-box 出站写法的子集），服务端不认识 WARP。
5. 版本：2.1.6 只带小修；本 ADR 的出站改造按 2.2.0 发。

## 3. 设计
### 3.1 配置文件 `egress.json`
位置：与 `edge.json` 同目录（默认 `/etc/aero/egress.json`），权限 0600。sing-box 出站写法的**子集**，严格校验：

```json
{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "socks", "tag": "warp", "server": "127.0.0.1", "server_port": 40000}
  ],
  "route": {"final": "direct"}
}
```

- 出站类型只有 `direct` 与 `socks`；**未知 `type`、未知字段直接报错**（不静默忽略）。以后加 `http`、住宅出站是加类型，不加“模式”。
- `final` 是出站 tag：`direct` = 关闭，`warp` = 接管。`warp` 只是一个普通的 tag 名，服务端拨号代码里不得出现它。
- 必须至少有一个 `direct` 出站（回落目标）；tag 唯一、字符集 `[a-z0-9_-]{1,32}`；`final` 必须指向已有 tag；出站数量与文件大小有上限。
- `socks` 出站的 `server` 目前**仅允许回环 IP 字面量**（本地插件，如官方 WARP proxy 模式的 127.0.0.1:40000）；不接受主机名（避免解析绕过）。以后住宅出站（远端）另行放开，并要求凭据。
- 写入：同目录临时文件 → fsync → rename，复用 `edge.json` 的跨进程文件锁（`<edge.json>.lock`），使“写 `egress.json` + 镜像旧键”在同一把锁内完成。
- 加载：解析或校验失败**沿用上一份可用配置**并记录错误；文件改动后 ≤5 秒热加载（轮询内容，不依赖 mtime）。

### 3.2 优先级与迁移（行为在 A1 不变）
- `egress.json` 存在且有效 → 以它为准。不存在 → 由旧键推导（内存中，不自动写文件）：
  - 旧 `warp_proxy` 是**回环 IP 字面量**:端口（如 `127.0.0.1:40000`、`[::1]:40000`；`localhost` 这类主机名不算）且 `warp_all=true` → `outbounds=[direct, warp(socks 该地址)]`，`final=warp`（接管）。
  - 旧 `warp_proxy` 为回环 IP 字面量且 `warp_all=false`（旧“仅 AI”）→ 出站里保留 `warp`，`final=direct`（关闭）。
  - 旧 `warp_proxy` 为空 → 只有 `direct`，`final=direct`。
  - 旧 `warp_proxy` 非空却不是回环 IP 字面量（远端地址、主机名、坏格式）→ 无法按新规则接管，推导为关闭并给出警告（不静默放行到远端代理）。
  - 校验另规定：tag `direct` 只能用于 `direct` 类型出站；字段名严格区分大小写。
- **这是我对“旧 AI 配置不管了，都按新规则执行”的解读**：只有“`warp_proxy` 非空且 `warp_all=true`”才继续接管，其余一律关闭。线上 VPS 的现状（`warp_proxy=127.0.0.1:40000`、`warp_all=true`）升级后**必须仍是接管**，有专门的迁移测试。
- 兼容期（至少一个版本）：旧键 `warp_proxy`/`warp_all`、`aero warp off|ai|all`、C13 `PUT /admin/v1/warp`、控制台 `/console/api/warp/*` 保留并标 deprecated，行为映射到新模型；**兼容期内继续镜像写旧键**，防止降级回 2.1.x 后“接管”静默变成“关闭”（暴露 VPS IP）。

### 3.3 拨号与统一目的地址检查
- 目的地址策略（SSRF：回环/私网/链路本地/元数据/本机地址）原来只对 WARP 路径做，改为对**所有出站**同一套规则（`IsBlockedIP`）：经代理的出站（socks）在拨号**之前**先做本地检查（解析失败、非规范 IP 写法一律拒绝，因为代理会在远端自行解析）；直连出站由 `safeDial` 在**实际连接的 IP** 上检查（连接时检查没有“先解析后连接”的时间差，比拨号前再解析一遍更强，也省一次 DNS）。回落直连时同样走 `safeDial`。**局限（如实写明）**：经代理的出站由代理在 VPS 上远端解析域名，本地检查与远端解析结果可能不一致（DNS rebinding），所以这一层是尽力而为；官方 WARP 的 proxy 模式解析发生在 Cloudflare 一侧，目标是 WARP 网络而非 VPS 内网，实际风险较低。以后加住宅等远端出站时再评估改为“本地解析后以 IP 发 CONNECT”。
- 拨号并发上限（全局信号量与单 token 上限）对所有出站一视同仁。
- 失败日志不再打印完整目标地址，只写出站 tag 与错误类别（`[EGRESS]`）。

### 3.4 删除
`isTargetAIDomain`、`googleAICIDRs`、`warp_all` 的“仅 AI”语义、控制台/CLI 的 ai 档、`purity.go` 里的 `exec.LookPath("warp-cli")`（WARP 状态探测外移到 `deploy/aero` 脚本，edge 不执行第三方命令；纯净度检测里与 WARP 无关的部分保留）。

## 4. 健康与回落（取代 fail-closed）
旧规则（2026-12-01 审计移除 fail-open 开关后）：进入 WARP 的流量在 WARP 不可用时**拒绝**，不回落直连，理由是防止 AI 区域泄露。用户 2026-12-21 明确推翻：**网络畅通优先，同时必须有明显提示**。代价（写明）：WARP 故障期间新连接会用 VPS 的 IP 出去，目标站点能看到数据中心 IP；这正是提示要醒目的原因。

状态机 `healthy → degraded → healthy`：
- **触发 degraded**：连不上上游本身（TCP 连 `127.0.0.1:40000` 失败，或 SOCKS 问候/认证阶段失败或超时）。该次请求立即回落直连，此后新连接直接走 `direct`，进行中的连接不受影响。
- **端口通但上游已断**（如 `warp-cli disconnect`：代理仍应答握手，对所有目标回 0x01）：普通请求的拒绝码不能证明这一点，所以健康时也有后台端到端探测（约 15 秒一次，经出站真实连 `1.1.1.1:443`），**连续 3 次失败**才降级（防抖，估算值，待真机实测）。
- **代理已完成握手后给出的任何拒绝码（0x01~0x08，含 0x02/0x04/0x05）只算该请求失败，不触发降级、不回落**；握手之后读应答超时同样不降级（目标不响应与代理故障无法区分，交给探测判断）（12-21 09:07 事故正是这种情形触发了旧的全局熔断）。
- **恢复**：后台**端到端探测**（经出站真实连一个固定公网地址，不只是端口通），连续 N 次成功才恢复，防抖动（N 与间隔为估算，待实测）。
- 已知取舍：`UDP ASSOCIATE` 被代理回 0x07（不支持 UDP）属于代理能力问题，按“握手后的拒绝码”处理——只算该请求失败、不回落；接管模式下这类 `connect-udp` 会一直失败（QUIC 应用通常会退回 TCP）。真机若发现 WARP proxy 不支持 UDP 再另行裁决。
- **提示（必须）**：日志 `[EGRESS] degraded: …` 状态变化时各一行，降级期间每 5 分钟提醒一次（限频）；C13 `/admin/v1/status` 追加 `egress{final,active,healthy,degraded_since,last_error}`；`aero-edge check` 与 `aero warp status` 显示 WARN；控制台出现醒目横幅；中台读取状态后显示红色标记（中台只读，不做 SSH 探测）。

## 5. 自动化
`aero warp on|off|status`（`on` 先确认 40000 端口可连且 `warp-cli status` 已连接，再写 `final`）；`aero-edge egress show|set-final|import`。`import` 接受 `socks5://user:pass@host:port`、`host:port:user:pass`、sing-box 出站片段、Clash 代理片段（各自实现，组件隔离不得跨 import）。**不做端口自动探测**（ADR-0012 教训）。

## 6. 契约与测试
- 契约只追加不删：`api/edge-remote.yaml` 追加 `egress` 状态与 `/admin/v1/egress`；`errWarpFailClosed` 对应的 502 映射不再产生，契约条目标注弃用。
- 守卫测试 `tests/egressguard`（黑盒读源码，仿 `tests/logguard`）：拨号相关源文件中不得出现 `warp` 标识（兼容别名文件白名单）、不得硬编码域名/CIDR 名单、`socks` 出站拨号必须经统一目的地址检查。
- A2 的并发/SSRF/凭据部分每步 Opus 审核；变异测试：去掉回落、去掉目的地址检查、把目标拒绝当上游故障，均须被测试抓到。

## 7. 回滚
`aero update 2.1.6`。兼容期镜像旧键，接管不会因降级而静默变成关闭；`egress.json` 旧版本不读取，留在磁盘上无害。

## 8. 没做（另议）
客户端住宅跳转（`internal/client/chainproxy.go`、`routing.go`）先不动；完成后再给用户建议（节点侧住宅出站 + 客户端只发出站 tag 头、节点授权与计量、域名规则留在客户端）。
