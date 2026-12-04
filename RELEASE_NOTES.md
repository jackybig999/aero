## AERO 1.0.0

**首个正式版本，此后从 1.0.0 重新迭代。** 版本号归一为 1.0.0（客户端、桌面端、节点、中台、安装脚本一致）。已装 1.8.x 的节点请运行 `aero update` 或重装；更新按 GitHub 最新发布（latest）获取，版本号数值变小不影响。

### 本版主要内容

- **收付款修复（中台）**：Creem 新旧两种回调签名；退款先于到账时先记账（early_refund）；履约与吊销同锁；按 external_id 反查订单；Lemon Squeezy 按累计退款额处理；续费走与首单相同的履约路径；结算账户去掉占位值并加密存储；对账分页；下单拒绝配置不合法的套餐（409）；约 20 处被吞掉的错误改为如实报错。
- **账户流量配额（ADR-0022）**：按周期累加流量，超额或到期时断开，续费后重新计量；节点向中台拉取（长轮询）；单节点硬限，周期上限 90 天。跨节点合计超额存在约 3 分钟的窗口（估算，未实测）。
- **中台管理端**：去掉 `/sub/superadmin`；中台密钥链改为 `SSH_CRED_KEY` 环境变量或数据目录 `cred.key`，不再有内置默认口令，解密失败不再被吞。
- **Windows**：启动 claude 改用 `cmd /d /v:off /s /k` 并在新控制台中启动。
- **节点**：管理员账号文件加锁（flock，10 秒超时）。
- **其他**：下线 WebRTC 旧实现，保留链式出站（主页勾选才生效，失败不回落 VPS 出口），修复 `connect-ip-go` 在对端先关闭时 `WritePacket` 偶发返回 nil。

### 已知问题

- client 测试 `TestPhysicalDefaultGatewayCommandTimeout` 偶发 race（测试间全局钩子竞争，非产品行为）。
- 吊销列表拉取尚未实现（见 `api/token.md` 的已知缺口）。
- Creem 折扣校验、Lemon Squeezy X-Event-Id 重放防护：本版不改。

### 尚待实机验证

本机无法验证以下项，请发布后实测：

- Windows IPv6、macOS（darwin）netmon。
- Windows 启动 claude：路径含空格、`&`、`!`，以及 Ctrl+C。
- Creem / Lemon Squeezy 真实回调（沙盒）。
- 中台需要域名和有效证书（节点使用严格 TLS）。
