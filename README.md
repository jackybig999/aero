# AERO

基于 HTTP/3 MASQUE（RFC 9298 / RFC 9484）的多用户加密隧道：节点、客户端、可选的中台（账号、套餐、订单）。

## 安装节点

域名先解析到服务器（Cloudflare 灰云），root 执行一行：

```bash
cd "$(mktemp -d)" && curl -fLo aero "https://github.com/jackybig999/aero/releases/latest/download/edge_linux_$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')" && chmod +x aero && ./aero install
```

按提示填域名（没有证书时会询问邮箱并签发，需要 80 端口空闲并装好 `socat`）。装到一半失败了，处理后重跑同一行即可。之后：

| 命令 | 作用 |
|---|---|
| `aero status` | 状态、检查结果、控制台地址 |
| `aero update` | 升级 |
| `aero uninstall` | 卸载 |
| `aero help` | 全部命令 |

## 安装中台（可选）

```bash
cd "$(mktemp -d)" && curl -fLo aero-mid "https://github.com/jackybig999/aero/releases/latest/download/mid_linux_$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')" && chmod +x aero-mid && ./aero-mid install --domain mid.example.com --email you@example.com
```

中台签发证书同样需要 80 端口与 `socat`。已装过旧版的机器执行同一行命令即可升级（去掉 `--domain` 与 `--email`）。之后升级 `aero-mid update`，卸载 `aero-mid uninstall`。备份、恢复、密钥见 [docs/deploy-mid.md](docs/deploy-mid.md)。

## 客户端

| 设备 | 做法 |
|---|---|
| Windows | 下载 [`aeroprot_win_amd64.zip`](https://github.com/jackybig999/aero/releases/latest)，解压运行 `aeroprot.exe`，导入订阅链接 |
| iPhone / Mac（iOS 17、macOS 14 起） | Safari 打开 `订阅链接.mobileconfig`，到“设置”安装描述文件 |
| Mac（本地代理） | `aeroprot_mac_arm64` 或 `aeroprot_mac_amd64`，加 `-mode sysproxy` 运行，浏览器访问 `127.0.0.1:19877` |

`aeroos_win_amd64.exe` 是桌面工作台（多浏览器环境），按需下载。

## 开发

```bash
go build ./... && go vet ./... && go test -shuffle=on ./...
```

版本号见 `VERSION`。组件之间只通过 `api/` 里的契约通信，设计记录在 `docs/adr/`。

## 许可

AGPL-3.0-or-later，个人免费使用；商业使用需另取授权，见 [LICENSING.md](LICENSING.md)。
