# 出站（egress）：关闭 / 接管，WARP 不通自动回落

节点只有两种出站模式（ADR-0033，2.2.0 起）：

| 模式 | 含义 | 命令 |
|---|---|---|
| **关闭**（默认） | 用 VPS 自己的 IP 直连，速度最快 | `aero warp off` |
| **接管** | 全部出站流量经本机官方 WARP 客户端（proxy 模式 `127.0.0.1:40000`）转发 | `aero warp on` |

旧的“仅 AI 场景”档已取消：旧配置里 `warp_all=false` 升级后按“关闭”处理。

## WARP 不通时（回落并提示）
接管模式下，只要连不上本机代理（端口不通、SOCKS 握手失败），节点会**立刻让新连接直连**，网络不会中断，同时：

- 节点日志出现 `[EGRESS] degraded: …`（状态变化各一行；降级期间每 5 分钟再提醒一次 `still degraded`，恢复时 `recovered`）；
- 控制台出站卡片显示红色“已降级”，总览出现“需要注意”告警；
- `aero warp status` 与 `aero-edge check` 显示 WARN；中台“出站模式”旁显示红色提示；
- C13 `GET /admin/v1/egress`、`status.egress` 里 `healthy=false`、`active=direct`、`last_error` 是错误类别。

**代价要清楚**：降级期间新连接会用这台 VPS 的 IP 出去，目标站点能看到数据中心 IP（这是用户 2026-12-21 的明确取舍：网络畅通优先）。进行中的连接不受影响。

恢复：后台每 3 秒经代理做一次**端到端探测**（真实连 `1.1.1.1:443`），连续 3 次成功才切回；健康时每 15 秒探测一次，连续 3 次失败才判定“端口通但上游已断”（如 `warp-cli disconnect`）。这些间隔与次数是估算值，待真机实测。

**不会触发降级**：代理已完成握手后给出的任何拒绝码（目标站点不可达、被拒等）只算该请求失败，不回落、不降级。

## 配置文件 `egress.json`
位置与 `edge.json` 同目录（默认 `/etc/aero/egress.json`，0600），sing-box 出站写法的子集：

```json
{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "socks", "tag": "warp", "server": "127.0.0.1", "server_port": 40000}
  ],
  "route": {"final": "direct"}
}
```

- `final` 是出站 tag：`direct` = 关闭，`warp`（socks 出站的 tag）= 接管；服务端不认识“WARP”，它只是个名字。
- 严格校验：未知 `type`/字段、重名 tag、悬空 `final`、缺少 `direct`、字段名大小写不对都会报错；`socks` 的 `server` 目前只允许回环 IP 字面量。
- 改文件后 ≤5 秒热加载；写坏时节点沿用上一份可用配置并在状态里给出 `config_error`；一直没有该文件时由旧键 `warp_proxy`/`warp_all` 推导（只有“回环地址 且 warp_all=true”才是接管）。
- 命令：`aero-edge egress show`、`aero-edge egress set-final <tag>`、`aero-edge egress import <socks5://127.0.0.1:1080 | host:port | sing-box/Clash 片段>`（2.2.0 只收本机回环、不带凭据的 SOCKS5；远端/住宅出站另行放开）。

## UDP 与 TUN
UDP 不加额外规则，按 HTTP/3 标准走：接管模式覆盖 TCP 与 `connect-udp`；TUN 里 `CONNECT-IP` 的 IP 数据报按标准由节点网络直接转发（代码核对：`global_tunnel_reader.go`、`nat_linux.go` 不问出站配置；**真机未抓包**）。`UDP ASSOCIATE` 被代理回 0x07（不支持 UDP）时按“握手后的拒绝”处理，该请求失败、不回落。
