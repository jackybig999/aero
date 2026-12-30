# AERO 的 BBR 拥塞控制模块

两端（client、edge）共用的发送方，经 `third_party/quic-go` 的拥塞控制接口接入。是 BBRv1 模型，**不符合** IETF 草案 BBRv3。属于主模块，没有自己的 `go.mod`。没有运行时开关、不响应 ECN-CE（ADR-0037）。

跟踪的草案版本：draft-ietf-ccwg-bbr-07（`tools/upstream.txt` 从本文件取版本号；出新版时 `tools/check-upstream.sh` 失败，看过改动后更新这里）。

## 来源与许可
- 来自 Hysteria `github.com/apernet/hysteria/core/v2` **v2.14.1** 的 `internal/congestion/bbr` 与 `internal/congestion/common/pacer.go`（MIT，版权 Toby；见 `LICENSE.md`）。
- 其中 BBR 部分移植自 Chromium / QUICHE 的 `bbr_sender`（BSD-3-Clause，版权 The Chromium Authors；见 `LICENSE.chromium.md`，2026-12-25 对照 google/quiche 核实）。
- 授权保持上述两项，不改为 AGPL（ADR-0018、`LICENSING.md`）。改得再多也保留这两份版权声明。

## 相对上游的全部改动
| 文件 | 内容 |
|---|---|
| 全部 | 导入路径由 `apernet/quic-go` 改为 `quic-go/quic-go` |
| `pacer.go` | 从 `common` 包移入本包 |
| `bbr_sender.go` | 随之把 `common.Pacer` 改为本包 `Pacer` |
| `windowed_filter.go` | `golang.org/x/exp/constraints` 改为标准库 `cmp` 与等价的类型集合（不新增依赖） |
| `bbr_sender.go`、`bandwidth_sampler.go` | 只保留标准档位：删 conservative/aggressive 档及只有它们打开的分支（超冲检测、drain-to-target、ACK 聚合的 STARTUP 处理、overestimate avoidance 与 A0 候选点）、无读者的字段与访问器、`HYSTERIA_BBR_DEBUG` 打印 |
| 同上与辅助文件 | 删无调用方的函数、`clock.go`（时间都由事件带入）；接口方法收到实际用到的几个，`OnCongestionEventEx` 改名 `OnCongestionEvent`；构造函数 `New` 签名即 `congestion.Factory` |
| `bbr_sender.go` | PROBE_BW 起始相位改用 `math/rand/v2` |
| `bbr_sender.go` | 应用受限另外接收连接上报（`OnApplicationLimited`：没有可发数据），与原有“确认事件时在途量低于一个 BDP”的判断并存、界限相同。界限不能放宽到拥塞窗口（QUICHE 的做法）：quic-go 几乎没有发送缓冲，大下载会停在 STARTUP、丢包 22%~34%。原判断不能删：删掉后高带宽丢包场景速率低约 3%~6% |
| `bbr_sender.go` | 采样状态按连接给出的最小未了结包号清理（`OnCongestionEvent` 的 `leastUnacked`，同 QUICHE 的 `GetLeastUnacked`），替换上游的“最后确认-2”估计：quic-go 发现误判丢包后停用包阈值，乱序超过 2 个包时迟到的确认拿不到带宽样本，回测乱序场景速率只有改后的约三分之一到六分之一 |
| `bbr_sender.go` | PROBE_RTT 窗口由固定 4 个包改为半个 BDP：min(当前值, 按过期前 min_rtt 算的值)，下限 4 个包，恢复期窗口仍生效（draft-ietf-ccwg-bbr-07 §5.3.4、§5.6.4.5）。只借这一项，不代表符合 BBRv3 |
| `bbr_sender_test.go` | 新增：标准库写法的单元测试（上游原测试依赖 testify，未带入） |

除“应用受限另外接收连接上报”“按最小未了结包号清理采样状态”“PROBE_RTT 窗口”这三行外，以上清理不改行为：2026-12-25 用模拟链路把清理前后两版对跑（600 组随机参数、175 万次拥塞事件，固定起始相位），状态逐次一致（对跑脚本是一次性的，未入库）。

## 与 QUICHE 的已知出入（沿用 Hysteria）
`OnPacketSent` 只按 `bytesInFlight == 0` 置 `exitingQuiescence`，QUICHE 还要求采样器处于应用受限（2026-12-28 对照 google/quiche 源码）。后果是个别情况少进一次 PROBE_RTT；要对齐须单独一步并回测。

## 删除条件（L0 §1.8）
官方 quic-go 自带可用的 BBR 时，整个目录删除。

## 升级上游时
对比 Hysteria 新版本这两个目录与 v2.14.1 的差异，挑对标准档位有影响的改动手工移植（代码已裁剪，补丁不能直接套），重放上表，跑门禁与 `tools/ccbench`。
