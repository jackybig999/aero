# 许可说明

版权所有者：**Aero AI System**。本仓库的源代码按 **GNU Affero 通用公共许可证第 3 版或更高版本（AGPL-3.0-or-later）** 授权，全文见 `LICENSE`。每个 Go 源文件头用 SPDX 标识 `AGPL-3.0-or-later`；没有文件头的其他文件（脚本、前端资源、文档等）同样适用本许可。

## 谁可以免费使用
- **个人**：为自己使用而运行、学习、修改本软件，免费。
- **遵守 AGPL 的任何人**：可以使用、修改、再分发。若你修改后通过网络向他人提供服务（包括自建节点或中台给他人使用），必须按 AGPL 第 13 条向这些用户提供你修改后的完整对应源码。

## 谁需要商业授权
不能或不愿遵守 AGPL 的使用，例如：把本软件或其修改版本集成进闭源产品、作为闭源商业服务运营而不公开修改后的源码、分发时不提供源码。这类使用需要另行取得**商业授权**。

- 授权主体：Aero AI System（签约人：jacky）
- 商业授权咨询：jacky_big@outlook.com

## 贡献
接收外部贡献之前，必须先建立贡献者许可协议（CLA），使项目所有者可以同时以 AGPL 与商业授权发行代码。在 CLA 建立前，不接受外部代码合并，详见 `CONTRIBUTING.md`。

## 第三方代码
第三方依赖保留各自的许可证，见 `go.mod` 与各依赖自带的 LICENSE。准入规则见 L0 §7.6 与 ADR-0018，白名单在 `tools/licenses-allowed.txt`，由 CI 的 `tools/check-licenses.sh` 检查。第三方代码若被 fork 进本仓库（如 `third_party/`），保留原许可证文件与版权声明，不改授权。

- `third_party/quic-go`、`third_party/connect-ip-go`：上游 MIT。
- `third_party/bbr`：源自 Hysteria（MIT，版权 Toby），其中 BBR 部分移植自 Chromium / QUICHE（BSD-3-Clause，版权 The Chromium Authors）。见该目录的 `LICENSE.md`、`LICENSE.chromium.md`、`FORK.md`。

## 说明
本文件说明授权意图，不是法律意见；正式条款以 `LICENSE` 与商业授权合同为准。
