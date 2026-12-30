# AERO 对 quic-go 的 fork

- 上游：`github.com/quic-go/quic-go` **v0.67.0**（MIT，版权 Marten Seemann；`LICENSE` 保持不变）
- 上游模块校验：`h1:Hkbp3hI0oyGE3yAo/+HlqLNnxhoxwdW397waplyrXCQ=`
- 引入方式：主模块 `go.mod` 里 `replace github.com/quic-go/quic-go => ./third_party/quic-go`
- 授权：本目录保持上游的 MIT 许可，不改为 AGPL（ADR-0018、`LICENSING.md`）。
- 裁剪：去掉了上游的 `integrationtests/`、`interop/`、`assets/`、`example/`、`docs/`。

## 为什么要 fork
上游只有内置发送方（默认 NewReno），没有对外的替换接口；长距离丢包链路需要接 BBR（`third_party/bbr`，ADR-0037）。另有两处上游缺陷影响真机。

## 相对上游的全部改动
| 文件 | 性质 | 内容 |
|---|---|---|
| `congestion/congestion.go`、`monotime/monotime.go` | 新增 | 对外的拥塞控制接口（形状取自 `apernet/quic-go`，MIT；只留本仓库用到的方法）与单调时钟类型 |
| `internal/ackhandler/external_cc.go` | 新增 | 把外部控制器适配成内部 `SendAlgorithm`；握手确认后才接管；确认与丢包按批上报；`OnPacketSent` 传发送前的在途量（不含本包）；批量上报时附最小未了结包号（发送历史首包，历史为空时为下一个包号） |
| `internal/ackhandler/sent_packet_handler.go` | 修改 | 记录工厂与数据报大小；握手确认、连接迁移时建外部控制器；收集丢包字节数 |
| `connection.go`、`interface.go`、`config.go`、`config_test.go` | 修改 | `Config.NewCongestionController` 字段及传递 |
| `connection.go`（两个发送循环）、`internal/ackhandler/external_cc.go` | 修改 | 打包拿到 `errNothingToPack` 时向外部控制器上报应用受限（时机取自 QUICHE `CheckIfApplicationLimited`） |
| `app_limited_aero_test.go` | 新增 | 上一项在有、无 GSO 两条发送路径上的测试 |
| `send_queue.go`、`internal/udp/transient_*.go` | 修改/新增 | 系统发送缓冲暂时用尽（`ENOBUFS`、`WSAENOBUFS`）只丢这一个包，不拆连接 |
| `connection.go` | 修改 | 握手初期直接写套接字的路径同样放过瞬时发送错误 |
| `send_queue_transient*_test.go`、`initial_write_aero_test.go` | 新增 | 上两项的回归测试 |
| `internal/ackhandler/sent_packet_handler.go`（`ECNMode`） | 修改 | 外部控制器接管后不打 ECT 标记：它不响应 ECN-CE（RFC 9002 §7.1） |
| `internal/ackhandler/external_cc_test.go` | 新增 | 适配层测试：接管时机、按批上报、MTU 探测包不上报、迁移后重建 |
| `internal/protocol/params.go` | 修改 | `MaxCongestionWindowPackets` 10000→20000（BBR 窗口上限随它） |
| `transport.go`、`transport_test.go`、`stateless_reset_aero_test.go` | 修改/新增 | stateless reset 触发下限降到 21 字节，reset 长度取 `min(42, 触发包-1)`（RFC 9000 §10.3），空闲连接靠心跳发现节点重启 |

## 删除条件（L0 §1.8）
| 改动 | 什么时候删 |
|---|---|
| 拥塞控制接口与适配层 | 上游提供可替换拥塞控制的接口，或自带可用的 BBR |
| 瞬时发送错误 | 上游不再因 `ENOBUFS`/`WSAENOBUFS` 拆连接 |
| 拥塞窗口上限 | 上游上限不低于 20000 |
| stateless reset 触发下限 | 上游能对 25 字节级心跳包回 reset |

## 运行测试
fork 目录有自己的 `go.mod`，主模块的 `go test ./...` 不包含它：
```bash
cd third_party/quic-go
go vet ./...
go test -race -shuffle=on ./internal/congestion/... ./internal/ackhandler/...
go test -count=1 -race -shuffle=on -run 'SendQueue|AeroAppLimited|AeroStatelessReset|TransportStatelessReset|^TestConfig' .
```

## 升级上游时
1. 对比上游新版本与 v0.67.0 在上表文件的差异，重放改动。
2. 运行上面的测试、主模块全量门禁与 `tools/ccbench`。
3. 更新本文件的“上游”与校验行。
