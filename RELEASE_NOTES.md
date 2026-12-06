## AERO 1.0.6

**服务端小加固：减少主动探测可见的特征。客户端与桌面端无变化，服务端升级后客户端无需配合；回退到 1.0.3 / 1.0.5 随时可行。**

- **无 token / 无效 token 的 401**：响应里不再出现 `aero` 字样（原来是 `WWW-Authenticate: Bearer realm="aero"` 加 `Proxy-Status: aero; error=proxy_authorization_required`，任何人发一个无鉴权请求就能认出节点；无效 token 时 `details` 还会回显内部错误文本）。现在只返回 401 与 `WWW-Authenticate: Bearer`。**状态码不变**，客户端只凭 401 判断“需要新 token”，所以旧版客户端不受影响。已知 token 的过期、吊销、超额拒绝（`EDGE_AUTH_TOKEN_EXPIRED` 等）保持原样，客户端据此刷新订阅。
- **TCP/443 对 `CONNECT` 与 `POST /dns-query` 的 405**：加上 `Allow` 头和伪装页正文（原来是空 body）。状态码不变，TCP 仍然不做任何代理。
- **订阅路径限速**：IPv6 来源按 /64 归并（与认证失败封禁一致），同一 /64 内换地址不能再绕过限速。
- **未改**：协议、数据面行为、拥塞控制默认值、ECH、Salamander、伪装页反代。

## AERO 1.0.5

**节点伪装页去掉产品标识；客户端不再把“查本机 IP/测 DNS”类站点直连。功能与协议无变化，可不急着升级。**

- **节点伪装页**：页面里不再出现 AERO、Aero AI System 与“ECH Ready”字样（此前主动探测者可据此批量识别节点，且 ECH 实际并未开启）。默认站点名为 `CloudEdge CDN`，两条路径共用同一个渲染函数，自定义名（`-cover-name`）按 HTML 转义。
- **客户端直连名单**：上游中国直连名单收录了 `whoami.akamai.net`、`ifconfig.cc`、`myip.la`、`ip138.com` 等“报告调用者 IP/解析器”的站点，直连后会显示本地 IP 与运营商 DNS，容易把正常分流误判成泄漏。这些域名现在不进直连索引，内置直连规则里的 `ip138.com` 也已移除（内置规则先于下发名单匹配，原先留着会让过滤对它无效）。`.cn` 整个顶级域都按直连处理，所以 `ip.cn` 之类的 `.cn` 查 IP 站点仍直连。只过滤域名与 `full:` 行，不过滤 `keyword:` 行。TUN 模式下，托管在中国网段的站点仍按目的 IP 直连，这是分流设计，不变。
- **桌面端浏览器中继**：SOCKS5 握手被拒绝（非法域名、不支持的命令）后，先排空对端未发完的数据再关闭连接。此前带着未读数据直接关闭会发 RST，Windows 上浏览器一侧会丢掉已收到的拒绝回复，读到“连接被重置”而不是明确的错误码；CI 的 Windows 任务因此偶发失败（`TestRelayRejectsInjectedHostname`）。
- **版本号**：直接从 1.0.3 升到 1.0.5（跳过 1.0.4，便于记住 1.0.3 是基础版本）。
- **未改**：协议、鉴权、`Proxy-Status`/`WWW-Authenticate` 响应头（属 C1 契约，改动需先出决定）、拥塞控制默认值。

## AERO 1.0.3

**中台一条命令安装；同机测试用 `aero mid install`。节点程序无功能变化（要用 `aero mid` 需 `aero update` 取新的 `aero` 命令）；客户端与桌面端无变化。**

- **分离部署一条命令**：`curl -fsSL …/mid-install.sh | bash -s -- --domain <域名> --email <邮箱>`。安装后自动 `setup`：没有证书时用 acme.sh（80 端口）签发，启动并 HTTPS 自检，打印 FEED_URL 与管理员初始密码。
- **同机测试**：节点上 `aero mid install` 复用节点的域名与证书，443 被占用时中台用 8443；`aero mid <子命令>` 转交给 `aero-midctl`。
- **证书**：自动发现范围加上 certbot 默认目录；`--cert/--key` 指定的文件会被记住，续期后每日同步不再丢（此前只有 acme.sh 默认目录能同步）。
- **换域名**：`aero-midctl setup --domain 新域名` 可重复执行；域名不在数据库里。文档补充了换域名需要改的三处（setup、网关 webhook、节点 feed_url）。
- **测试**：`tools/test-mid-scripts.sh` 新增带参数安装、证书发现与签发、续期同步、`aero mid install` 场景。

## AERO 1.0.2

**中台可以从 GitHub 安装和升级（`aero-midctl`）；节点在 ≤768MB 的小内存机器上自动用更收紧的档位。节点可不升级（除非是 ≤768MB 的小机器想要新档位）；桌面端与客户端无变化。**

- **中台部署**：Release 新增 `mid-install.sh` 与 `aero-midctl`（与节点的 `edge-install.sh`、`aero` 同样按 `SHA256SUMS` 校验）。`aero-midctl setup --domain <域名>` 同步证书、写配置、启动并做 HTTPS 自检；`update` 从 GitHub 升级；`backup`、`backups`、`restore`、`keys`、`cert-sync`、`status`、`uninstall`。分离部署（中台独占一台，443）与同机部署（与节点同机，443 被占用时自动用 8443，**仅用于测试**）用同一套脚本，见 `docs/deploy-mid.md`。
- **中台自带 TLS**：`-tls-cert` / `-tls-key`，证书续期后自动热加载（失败时保留旧证书并记日志）；收到 SIGTERM 后排空连接再退出，C4 长轮询被立即唤醒，数据库正常关闭。
- **备份与升级安全**：每日在线一致性备份（只含数据库，不含密钥），升级前强制备份（失败放弃升级）；升级后 15 秒内连续 5 次检查（服务 active 且 HTTPS 自检通过）才算成功，否则自动还原旧程序。`restore` 先做完整性检查、停服务、失败回滚。数据库迁移不回滚，需要回到升级前的数据请用 `restore`。
- **运行用户与隔离**：中台以专用用户 `aero-mid` 运行（旧版以 root 运行），systemd 隔离；`mid.env` 权限 0600。**检测到旧版部署（`/opt/aero/data`）会拒绝安装**，迁移步骤见文档。
- **节点内存档位**：`profile` 没配置（命令行与配置文件都没写）时，内存 ≤768MB 的机器自动用 `tiny`（QUIC 连接窗口最大 8MB；连接上限 512、每 token 128 条、每 IP 50 次/秒），其余机器仍是 `small`，与此前一致。多设备的重度用户在小内存机器上可能碰到每 token 128 条的上限，可在配置里写 `"profile": "small"` 覆盖。另外，未设置 `GOMEMLIMIT` 时 Go 运行时的软内存上限设为本机内存的 75%。
- **测试**：新增 `tools/test-mid-scripts.sh`（隔离环境测试安装、升级、回滚、备份、恢复，已接入门禁）。

### 已知限制
- 中台是 SQLite 单实例，不能多机并行写；目前没有压测数据，不给用户数与节点数上限。
- 同机部署时收付款网关的 webhook 是否接受非 443 端口，需在网关后台确认。

## AERO 1.0.1

**修复 1.0.0 的桌面端界面无样式问题；节点与中台无功能变化，节点可不升级。**

- **桌面端（AERO OS）**：1.0.0 打开后页面没有样式（共享样式表 `aero-ui.css` 没有加载）。原因是桌面端以内嵌页面方式加载，相对路径的样式表解析不到，现在把它内联进页面。客户端的退路页（本机服务没就绪时）同理一并修复。
- **测试**：新增桌面端与客户端的界面装配测试，断言装配后的页面不再引用外部样式表或脚本。
- **CI 测试修复**：`cmd/desk` portable 测试还原临时目录变量；Windows 上待命连接被对端关闭后改走新建的判断补全；WARP 目标校验测试不再把健康探测误计为拨号。
- **版本号**：后续待系统稳定后由维护者重新指定。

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
