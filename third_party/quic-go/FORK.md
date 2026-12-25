# AERO 对 quic-go 的 fork

- 上游：`github.com/quic-go/quic-go` **v0.63.0**（MIT，版权 Marten Seemann；`LICENSE` 保持不变）
- 上游模块校验（主模块 go.sum 原值）见主模块 `go.sum` 中 `github.com/quic-go/quic-go v0.63.0` 两行
- 引入方式：主模块 `go.mod` 里 `replace github.com/quic-go/quic-go => ./third_party/quic-go`
- 授权：本目录保持上游的 MIT 许可，不改为 AGPL（ADR-0018、`LICENSING.md`）。新增或修改的文件在头部或本文件注明。
- 裁剪：去掉了上游的 `integrationtests/`、`interop/`、`assets/`、`example/`、`docs/`（体积与依赖，运行时代码与单元测试保持完整）。

## 为什么要 fork
上游的拥塞控制只有一种基于丢包的实现（`internal/congestion`，实际是 NewReno，见下），没有对外的替换接口。它把每一次丢包都当作链路拥塞并降低发送窗口，
在往返约 190ms、随机丢包 ≥0.1% 的跨境链路上，吞吐只有 1~5 Mbit/s（本地 netem 复现：无损 156 Mbit/s，
每方向 0.1% 丢包 3~5 Mbit/s，0.5% 丢包 1.9 Mbit/s；让发送方忽略随机丢包后同一链路 97~128 Mbit/s）。
IP 数据报（DATAGRAM 帧）同样受它约束，所以经 TUN 与经 SOCKS（QUIC 流）一样慢。详见 ADR-0019。

## 相对上游的全部改动
上游实际使用的是 **NewReno**（`sent_packet_handler.go` 里 `NewCubicSender(..., true /* use Reno */, ...)`），不是 CUBIC：丢包乘 0.7，拥塞避免期每个往返只加一个包。

| 文件 | 性质 | 内容 |
|---|---|---|
| `internal/congestion/loss_tolerant.go` | 新增 | “lossy” 发送方的常量与判定：`lossStats`（最近 128 个包结果的衰减丢包率，样本不足按 32 计）、`rttFloor`（最近约 1~2 个往返内最小的 RTT 样本）、`rttInflated`（该下沿超过最小 RTT 加 `max(minRTT/8, 10ms)`；还没有样本时退回平滑 RTT；2026-12-22 前用平滑 RTT，抖动会被误判为排队）；分级阈值：丢包率 `< 30%`（`lossTolerantRatio`，2026-12-18 由 10% 调高）且没有排队不降窗口，`30%~50%`（`lossHardRatio`，原 25%）只轻降 ×0.85（`lossMildCutFactor`），更高或在排队按原行为降窗口 |
| `internal/congestion/cubic_sender.go` | 修改 | `cubicSender` 增加 `lossTolerant`、`outcomes`、`recentRTT`、`largestSentAtMildCut`；`OnPacketAcked` 记录 RTT 下沿，`OnConnectionMigration` 清空它；新增 `NewLossTolerantSender`（CUBIC 增长曲线）；`OnPacketAcked` 统计确认；`OnCongestionEvent` 统计丢失，并在没有排队时按丢包率分级响应（不降 / 轻降 / 原行为）。轻降只在同一批丢失里做一次（`largestSentAtMildCut`，与原行为的 `largestSentAtLastCutback` 分开记），同一批里丢包率升到 `lossHardRatio` 以上会升级为原行为的降窗。`lostBytes == 0` 的事件是 ECN-CE（`sent_packet_handler.go` 里 `OnCongestionEvent(largestAcked, 0, …)`），始终按原行为处理，不计入丢包统计 |
| `internal/utils/connstats.go`、`connection.go` | 修改（2.1.5 观测） | `ConnectionStats` 追加只读计数 `LossyInflatedLosses`（lossy 发送方因 RTT 膨胀绕过丢包容忍的丢包事件数，经 NewReno 同批去重）与 `LossyInflatedCuts`（其中丢包率低于 `lossTolerantRatio`、即“没有膨胀就完全不会降窗”的次数；30%~50% 区间没有膨胀也会轻降 ×0.85，不计入）；每个计入 Losses 的事件都按原行为降窗。对应 4 个用例见 `loss_tolerant_test.go` 一行（`InflationCounters*`）；`cubic_sender.go` 的 `OnCongestionEvent` 只在判断处加两行计数，不改任何分支条件。用途：上线后看真机数据，判断最小 RTT 永不过期是否让 lossy 长期退回原行为（是否值得做 minRTT 窗口化）；节点 `[QSTAT]` 每 5 秒打印 `infl=<事件>/<降窗>` 增量（客户端上行的 QSTAT 暂无此段） |
| `internal/congestion/cubic_sender.go`、`cubic.go` | 修复（2026-12-25） | 启用 CUBIC 增长后暴露的两个缺陷（上游固定用 Reno，走不到）。①差几个包没用满窗口就把 `epoch` 清零，曲线时间永远接近 0，窗口几乎不增长（真机表现：下载速率每 5 秒只加约 45KB/s，见 2026-12-25 客户端日志 09:37:57~09:41:02 的 [QSTAT] rx 124→1610KB/s）：改为只扣除应用受限时段——两次“用满窗口”的确认相隔超过一个 SRTT、且其间出现过没用满或发送端空闲时，`OnApplicationLimited(idle)` 把超出部分从曲线时间里扣掉（RFC 9438 §4.2、§5.8；RFC 9002 §7.8 发送节奏缺口不算应用受限）。②三次项用整数连乘，距上次降窗约 25 秒后溢出、窗口反而变小：改为浮点计算并设上限 |
| `frame_sorter.go`、`internal/protocol/params.go` | 修改（2026-12-25） | 大带宽时延积链路上一次突发丢包可留下超过 1000 个空洞，上游直接断开连接（100Mbit/s、往返 200ms 实测复现）。超过 `MaxStreamFrameSorterGaps` 后，只要第一个空洞之后的缓存平均每洞不少于 `MinStreamBytesPerGap`(512) 字节就继续接收，上限 `MaxStreamFrameSorterGapsBulk`(20000)；极小帧制造空洞仍在 1000 处拒绝。`findStartGap` 增加按序数据直达末尾空洞的快路径。`MaxCongestionWindowPackets` 10000→20000（往返 200ms 时约 500Mbit/s → 1Gbit/s） |
| `gap_index.go`、`frame_sorter.go` | 新增/修改 | 空洞按起点分块索引，查找由链表遍历改二分（上限放宽后，遍历会让对端用很低带宽占满 CPU） |
| `transport.go`、`transport_test.go` | 修改 | stateless reset 的触发下限由 42 字节降到 21，reset 长度取 `min(42, 触发包-1)`（RFC 9000 §10.3）：只含 PING 的心跳约 25 字节，上游不回，空闲连接发现不了节点重启 |
| `stateless_reset_aero_test.go` | 新增 | 节点强杀重启后，只发心跳的连接 5 秒内收到 reset |
| `frame_sorter_aero_test.go` | 新增 | 整包空洞放宽到 20000、极小帧仍在 1000 拒绝、乱序重叠后内容与缓存记账正确 |
| `internal/congestion/cubic_growth_test.go` | 新增 | 上面两个缺陷的回归测试，以及“空闲、七成窗口、静默后不能猛涨”三种对照 |
| `internal/congestion/cubic.go` | 修改 | 新增 `CongestionWindowAfterMildLoss(cwnd, factor)`：与 `CongestionWindowAfterPacketLoss` 共用 `windowAfterLoss`，同样更新 `lastMaxCongestionWindow` 并重置 `epoch`，只是降幅可调。没有这一步时轻降一个往返后窗口就回到降之前的值 |
| `internal/ackhandler/sent_packet_handler.go` | 修改 | 新增 `NewSentPacketHandlerWithCongestionControl` 与 `newSendAlgorithm`；`NewSentPacketHandler` 签名不变（上游测试无需改）；连接迁移后重建拥塞控制时沿用所选发送方 |
| `connection.go` | 修改 | 两处创建 `SentPacketHandler` 的位置改用新构造函数，按 `Config.CongestionControl == "lossy"` 选择 |
| `interface.go`、`config.go` | 修改 | `Config.CongestionControl string`（`""`/`"cubic"` 为上游行为，`"lossy"` 为新行为，未知值按 `"cubic"`）；`populateConfig` 拷贝该字段 |
| `config_test.go` | 修改 | `configWithNonZeroNonFunctionFields` 给新字段赋非零值（Clone 往返测试） |
| `internal/congestion/loss_tolerant_test.go` | 新增 | 观测计数的 4 个用例（`TestLossTolerantInflationCounters*`：同批去重、随机丢包不计、30% 以上口径、非 lossy/ECN 不计）；随机丢包不降窗口（对照上游行为窗口被压低）、RTT 膨胀时降窗口、高丢包率时按原行为降窗口、轻降的具体幅度与“一个往返后不弹回”、同批严重丢包升级为原行为降窗、ECN 始终降窗、默认关闭时与上游一致、构造函数用 CUBIC 增长曲线 |
| `send_queue.go`、`sys_conn_df*.go` | 修改 | 发送循环遇到“系统发送缓冲暂时用尽”（Windows `WSAENOBUFS`、Linux/macOS `ENOBUFS`，新增 `isTransientSendErr`）只丢这一个包，不再当致命错误拆连接；上游只放过 `EMSGSIZE`。真机现象（2026-12-16）：Windows 偶发 `wsasendto: ... lacked sufficient buffer space`，整条隧道和全部 R 会话被拆，重连后地址还变了，网页转圈 |
| `send_queue_transient_test.go`（及 `_linux/_windows/_darwin_test.go`） | 新增 | 瞬时发送错误后发送循环继续运行、后一个包照常发出；还原修改后该测试失败（2026-12-16 变异回测：去掉 `&& !isTransientSendErr(err)` 后 `go test -run TransientWrite .` 退出码 1，缺少第二次 Write；还原后 `go test -race -run SendQueue .` 通过） |

## 删除条件（L0 §1.8）
| 改动 | 什么时候删 |
|---|---|
| lossy 发送方、其观测计数、`Config.CongestionControl`、CUBIC 增长与溢出修复 | 阶段 1 接上独立 BBR 模块（经拥塞控制小接口）后整组删除 |
| `frame_sorter.go` 空洞上限、`gap_index.go` | 升到上游 ≥0.67（已自带分块空洞查找）时删除 |
| `transport.go` 的 stateless reset 触发下限 | 上游能对 25 字节级心跳包回 reset 时删除 |
| `send_queue.go`、`sys_conn_df*.go` 的瞬时发送错误 | 上游不再因 `ENOBUFS`/`WSAENOBUFS` 拆连接时删除 |

## 运行测试
fork 目录有自己的 `go.mod`，主模块的 `go test ./...` 不会包含它；CI 另有一步运行下面的命令（只跑被改动的包与编译检查，上游全量测试体积大且部分依赖不在离线缓存里）：
```bash
cd third_party/quic-go
go vet ./...
go test -race -shuffle=on ./internal/congestion/... ./internal/ackhandler/...
```

## 升级上游时
1. 对比上游新版本与 v0.63.0 在上表所列文件的差异，重放表中的改动。
2. 运行上面的测试与主模块全量门禁（含 `tests/e2e` 的 netem 吞吐矩阵）。
3. 更新本文件的“上游”行。

## 已知限制
- quic-go 本身不会调用 `OnRetransmissionTimeout`（持续拥塞处理在上游和本分叉里都不存在），本分叉没有改变这一点。
- **没有测与其他流共用瓶颈时的公平性**：`tests/e2e` 的瓶颈只被隧道自己占用。已测的只有单流、单配置：20 Mbit/s、30 KB 缓冲、60 MiB 传输、无随机丢包时，
  瓶颈丢包 0.38%（原行为 0.25%），吞吐 18.4 对 16.0 Mbit/s——只能说明这一配置下没有失控，**不能**推出“不会稳定在高丢包率”。
  没测到：竞争的 TCP 流、AQM（CoDel/RED）与运营商限速（丢包分散、不成突发）、浅缓冲加随机丢包、多条并发连接。
- RTT 排队信号的余量 `max(minRTT/8, 10ms)`：往返 190ms 时约 24ms，比它短的排队（浅缓冲、CoDel）不会触发，这时退让只靠丢包率阈值与瓶颈丢包的突发性；
  往返小于 80ms 或抖动大（Wi-Fi、跨境 ±30ms）时容易被判为排队而退回原行为降窗（偏保守，收益会下降）；quic-go 的最小 RTT 不过期，路由变长后会一直判为排队。
- 阈值（30%、50%、×0.85、128 个包的窗口、RTT 余量）是估算，由 `tests/e2e` 的 netem 矩阵标定，没有在真实网络上长期验证。
- 统计窗口只有 128 个包，对突发丢包敏感；真正的解决办法是用 BBR 取代本发送方（ADR-0019 方案 A）。
- 包乱序（RFC 9002 的包数量阈值为 3）会被 QUIC 当作丢包。`tc netem` 的抖动会让高速流量大量乱序，所以 `delay 95ms 15ms` 这类测试会很慢；
  真实链路上排队抖动是 FIFO，几乎不乱序，但不排除多路径造成的乱序。需要真机确认。
