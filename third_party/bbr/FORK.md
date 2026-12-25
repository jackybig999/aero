# AERO 的 BBR 拥塞控制模块

两端（client、edge）共用的发送方，经 `third_party/quic-go` 的拥塞控制接口接入。是 BBRv1 模型，**不符合** IETF 草案 BBRv3。属于主模块，没有自己的 `go.mod`。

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

没有带入上游的 `bbr_sender_test.go`（依赖 testify）；单元测试待补。

## 删除条件（L0 §1.8）
官方 quic-go 自带可用的 BBR 时，整个目录删除。

## 升级上游时
对比 Hysteria 新版本这两个目录与 v2.14.1 的差异，重放上表，跑门禁与 `tools/ccbench`。
