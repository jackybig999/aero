# ADR-0031 节点控制台重做：一套接口、用户归属、独立用户库、与中台共存

状态：accepted（2026-12-16，用户已裁决第 6 节四项；**实施尚未开始**，开始前须用户说"动手"）
关系：不改 ADR-0001/0011/0016/0021/0022 的结论；**订正 ADR-0010 的实现落差**（见 §2-3），并落实 ADR-0008（SQLite）中"用户"与"计量"这两部分。中台与节点的边界、节点身份与发布门禁、中台库整理见 **ADR-0032**。

## 1. 背景（用户 12-16 要求）
- 节点控制台要重做：功能完整、基本自动化、有自己的风格（参考 3x-ui"客户端"页，不复制其繁多设置）。
- 用户模块要周全：**私有部署能完整使用，接入中台后与中台控制不冲突**；订阅归中台管。
- UI 做好后，中台只调接口、不再为节点功能写业务代码。
- 用户裁决（12-16）：①中台只读可见节点本地用户；②新用户缺省值与"即将耗尽"阈值按草案；③本地用户**直接迁 SQLite**，且**必须与中台数据库分开**（客户端、服务端会私人使用，数据库不能搅在一起）；④版本 2.1.0；⑤（12-16 再次裁决）**节点的 `usage.db` 并入 `users.db`**，一个文件管用户、流量限额与计量。

## 2. 已核对的现状
1. 三套接口重叠：C7 `api/edge-admin.yaml`（unix socket）、C13 `api/edge-remote.yaml`（`/admin/v1/*`，admin_key，中台用）、C14 `api/edge-console.yaml`（`/console/api/*`，会话 token，draft）。控制台用户逻辑在 `console.go`，与 C7 的 `/v1/users` 各写一份。
2. 本地用户只有 创建/列表/删除；**没有** 编辑、启停、重置流量、在线与实时速度、踢下线、批量。
3. 本地用户现在存在两个 JSON 文件：`sub_meta.json`（`UserSub`，`internal/edge/sub.go:157`，含 `Token`、`Servers`）和 `tokens.json`（`auth.go:163` 的 TokenStore，校验用）。ADR-0010 写的是"SQLite 表"，**实际没做**，是文档与实现不一致。`UserSub` 没有 uid/enabled/max_devices 字段，周期起点固定为 `CreatedAt`。
4. 本地 uid = `"edge_" + sha256(slug)` 前 8 字节十六进制（`account_state.go:483`）。**uid 随 slug 变**：以后做"换订阅链接"若改 slug，会让该用户的用量历史（`usage.db` 按 uid 记）断开。中台 uid = `<user_uuid>-<用户ID>`（`internal/sub/token_issuer.go:156`），其中 `user_uuid` 是 `u_`+6 位十六进制（`GenerateShortUUID`）。两者现状下不会相撞，但**没有按构造保证**，所以要加保留前缀规则。
5. 两个签发方互不依赖：中台 `iss=sub`（节点离线验签，不留副本）；节点 `iss=edge`（仅本节点有效）。账户状态经 C4 由节点拉取，用量经 C6 由中台拉取（ADR-0022）。
6. **中台自己构建并发放订阅文档**：`internal/sub/sub.go:205 BuildSubscriptionDoc`，用户经中台 `GET /api/v1/user/subscription` 取得。所以"订阅归中台"在代码里已经成立，节点不需要为 `sub` 用户出订阅。
7. 隔离已有门禁：`tools/check-imports.sh` 禁止 `internal/<A>` 引用 `internal/<B>`，edge 与 sub 不可能互相引用代码。数据库现状：中台 `aero.db`/`aeropay.db`（中台自己的数据目录），节点 `usage.db`（节点数据目录，`modernc.org/sqlite`，单写连接 + `user_version` 迁移，`usage.go:388`）。**节点与中台是不同进程、不同目录、不同文件。**
8. 旧 `/admin/subs`（`admin.go:56`）是过渡期遗留；中台 `edge_client.go` 里仍有对它的认证分类逻辑，是否还在调用，实施第 7 步先查。

## 3. 决定

### D1 一个业务层，多个入口
- 所有节点功能只实现一次（业务函数），资源接口统一放在 **C13 `/admin/v1/*`**。
- 入口只是鉴权不同：`admin_key`（中台、机器）；控制台登录得到的**会话 token**（浏览器）；unix socket（CLI，同一业务函数）。`/admin/v1/*` 同时接受 admin_key 与会话 token，未鉴权仍返回伪装站。
- 控制台前端**只调 `/admin/v1/*`**：UI 能做的，中台调同一个接口一定也能做，行为不会分叉。
- C14 收缩为登录/会话/账号库/改密码；`/console/api/users|status|purity|warp|geodata` 旧路径保留一个版本作别名并标 deprecated（L0 §4.6），之后删除。C7 的 `/v1/users` 改为调同一业务函数。
- 新增字段一律"只追加"（`tools/check-api-compat.sh` 守住）。

### D2 用户归属：每个用户只有一个主人（用户裁决①）
- 用户视图每行有 `owner`：`local`（节点用户，iss=edge）或 `sub`（中台账户，iss=sub，节点不留副本）。
- `local`：节点完全可管（增删改、启停、重置、踢下线、换链接）。中台**只读可见**，不写。
- `sub`：节点只读（uid、状态 active/expired/quota_exceeded/disabled、本节点用量、在线会话数、`used_elsewhere`），不能改到期/流量/启停（以 C4 为准）。唯一动作：踢下线（只关当前连接，账户状态不变；用户 12-18 确认可以）。**设备数限制与现有数据面完全一致**：节点只执行 token 里的 `max_devices`（本地用户缺省 3 台），超限时接受新连接并断开最早的（C3 §3 第 7 步）；踢下线、控制台改 `max_devices` 都不改变这条规则，也不为 `sub` 用户另设限制。
- 私有部署（没配 `feed_url`）：只有 `local` 用户，全功能；接入中台（配了 `feed_url`）：`local` 继续可用，`sub` 用户自动出现在列表。**不需要模式开关。**
- 以后若要中台远程管理 `local` 用户：把 `owner` 扩为 `remote:<中台ID>`，节点界面对其只读。本次不做。

### D3 用户资源与动作（C13 追加；字段对齐中台 subscription，ADR-0010）
- `GET /admin/v1/users`：分页、搜索（名称/slug/uid）、筛选（owner、状态、在线）、排序。每项：`uid, owner, username, slug, enabled, status, expire_at, traffic_limit_bytes, traffic_used_bytes, period_start, max_devices, bw_bps, tier, classes, online_sessions, rate_up_bps, rate_down_bps, last_seen, created_at`。同一次响应带 `summary{total,online,exhausted,expiring_soon,disabled,enabled}`（3x-ui 同样的六个数）。
- `POST /admin/v1/users`：只需 `username`；其余用节点配置"新用户缺省"（用户裁决②：**不限期、不限量、3 台设备**，可在节点设置里改）；响应带订阅 URL。
- `PATCH /admin/v1/users/{uid}`：改 `username/enabled/expire_at/traffic_limit_bytes/max_devices/bw_bps/tier/classes`（仅 `local`）；改 username 不改 slug。
- `POST /admin/v1/users/{uid}/reset-traffic`（周期起点=现在）、`/kick`（`local` 与 `sub`）、`/rotate-link`（换订阅码**并同时换 token**，旧链接与旧 token 立即失效，该用户所有设备需重新取订阅，**uid 不变**）、`DELETE`；批量 `POST /admin/v1/users/batch`（`enable|disable|extend|reset-traffic|delete`，仅 `local`，逐项返回结果）。
- 对 `sub` 用户做写操作：`403 EDGE_USER_NOT_OWNED`（错误码进 `api/errors.yaml`）。**列表不返回 slug 与订阅链接**（二者含订阅码，中台也能调列表）。
- 会话 token 权限范围：除 `usage-api`（会返回中台用的计量密钥）与 `restart` 外都可用（对这两项返回 403 `EDGE_SESSION_SCOPE`）——**用户 12-18 已确认按此默认**。
- **字段归属与合并语义（第 3a 块，已实现）**：用户字段分两类。**中台拥有**：`username`、`token`、`expireAt`、`trafficLimitBytes`、`servers`（以及推送明确给出的 `createdAt`）；**节点拥有**：`disabled`、`max_devices`、`bw_bps`、`tier`、`classes`、`period_start`。旧 `/admin/subs` 全量推送（`SubStore.PushUserSub`）对**已存在**的用户只覆盖中台拥有的字段，节点拥有的字段保持原值（推送里带了也忽略），推送没带 `createdAt` 时保持原值（否则没有显式周期起点的用户每次推送都会重置本周期流量）；对**新**用户按推送里的值创建（含初值）。节点自己的入口（控制台、CLI、将来的 PATCH）走 `UpsertUserSub`，整条写入，可改节点拥有的字段。
- **执行范围与"只有一套方案"原则（用户 12-18 裁决）**：客户端与服务端是基石，方案只有一套；中台只做调度与收付款，按注册的 VPS 对接服务端接口、尽量自动化，**不重复实现服务端功能**，服务端已定的语义中台对齐调用。所以本地用户的字段与签名 token 载荷**同一语义**，不另立规则：`disabled` → 账户条目 `disabled`（新连接被拒，执行器 ≤5 秒断开在线会话）；`max_devices` → 设备数上限（0 取缺省 3，超限踢最早）；`period_start` → 计量周期起点；**`classes` → 场景白名单**（未授权的场景 403 `EDGE_CLASS_NOT_ALLOWED`，与签名 token 的第 6 步一致；**空 = 不限制**，与旧版本一致、升级不改变行为）；**`tier` → `admin` 不受带宽公平分配约束**（带宽键 `adm:` 前缀，只计量），其他档位名节点不解析、只展示。**`bw_bps` 对谁都不执行，也不做每用户硬上限**：带宽按 `bw_total_mbps` 自动公平分配（ADR-0024，用户少不限速，拥塞才均分），字段仅为兼容保留。
- **classes/tier 的升级兼容（Opus 复审核实）**：2.0.1 的 `UserSub` 没有 `classes`/`tier` 字段，已发布版本的存量数据里不存在非空值，所以执行它们不会改变任何现有用户的行为；字段只存在于未发布的 2.1.0。`classes` 的校验与签名 token 同一规则：值已知、不重复、非空时至少含一个已实现类别（default 或 ai），否则该用户所有连接都会被拒。
- **`bw_bps` 不暴露（用户 12-18 裁决）**：C13 草案已从 `User`、`UserCreate`、`UserPatch` 删除 `bw_bps`；数据库列与旧推送字段保留以兼容。**列表追加 `token_conflict`**：本地用户 token 与节点主人 token 同一字符串（主人优先，该用户连不上），由 `TokenStore.HasOwnerToken` 判定。**速度与在线**：`online_sessions` 取自 `ConnTracker.Sessions`；`rate_up_bps/rate_down_bps/last_seen` 由第 4 部分填入（见下）。
- **3b-1 复审注记**：local 用户的 uid 是 `edge_` + sha256(slug) 前 8 字节（迁移来的旧用户），slug 熵低时可从 uid 反推，所以 uid 只用于接口与界面，不写进日志或交给外部系统；快照依次取各把锁、每把都在取下一把前释放，3c 不要在持有 `cfgMu` 时调用 `listUsers`；`getUser` 现在做全量快照，若 3c 有高频单查再改为按 uid 查。
- **第 4 部分：实时速率与 last_seen（已实现，`user_rate.go`）**：①与 C6 计量独立——没开计量也统计（计量只在有配额账户或 `usage_api` 开启时运行，而控制台随时要看速度）；`QUICServer.usageCell` 在没开计量时返回游离单元（不落盘、只喂速率），开了计量则与计量单元共用一个调用点，热路径多一次原子读与两次原子加；②计数点核对过：`relayTCP`、`serveConnectUDP`、全局隧道（上行在写入 TUN 后、下行在写回客户端成功后）各方向各计一次，口径与 C6 相同（payload 字节，管理员/引导 token 没有 uid 不统计），没有重复计数；③后台每 5 秒采样（`startRateSampler`，随 `Start` 启动、随 `Close` 退出），速率 = 增量 ÷ 实际间隔；在线判定与用户列表同一口径（`CountByAccount`，含 sub 不透明 token 经账户表解析）；④`last_seen`（最近一次在线或有流量，5 秒粒度）**跨重启保留**（12-18 用户要求不留尾巴）：库 schema v6 加 `last_seen(uid PK, at)` 表；采样协程每分钟只写有变化的 uid（单事务，先删后写；失败保持“脏”下次重试，日志每个间隔最多一条 WARN），`Server.Close` 在节点库关闭前再落一次，启动时读回（同时删掉超过 30 天的记录）；崩溃最多丢最后一分钟。它不是计费数据，读写失败都不阻止启动与服务；启动读失败时仍接上后端（本次运行见到的用户照常落盘，只是读不回旧记录）；落盘进行中又被清理的 uid 会留到下一次落盘删除（复审后修复）。已删除的本地用户若按旧 slug 重建（旧推送用户的 uid 由 slug 推导）会继承旧的 last_seen，与计量按 uid 的口径一致。**回退到前一个 2.1.0 开发提交**（只认 v5）须先把 `PRAGMA user_version` 改回 5 或删掉 `last_seen` 表；users.db 尚未随正式版发布，所以只影响开发版。速率仍不落盘（没有连接就没有速度），重启后从 0 开始；⑤离线且无流量超过 30 天的 uid 从内存清除（sub 用户会增减，否则无界增长）；⑥速率是上一次采样的结果，最多滞后 5 秒；列表里 `online_sessions` 仍是实时值，所以刚连上的用户会先显示在线、速率 0，几秒后才有速度。
- **第 5 部分：控制台用户页（已实现，`internal/edge/web/{console.html,console.css,console.js,users.js,qr.js}`）**：①控制台改成侧栏外壳（沿用 AERO 基座的 `.sidebar/.nav-item/.view-panel`），目前两页：**总览**（原有的硬件、体检、WARP、GeoData、证书、管理员订阅卡片原样保留）与**用户**；其余页在第 6 部分；②用户页**只调 C13 `/admin/v1/*`**（会话 token），不再用旧 `/console/api/users`（旧的创建表单与表格已从页面删除，旧接口仍按弃用别名保留一个版本）；③内容：六个统计磁贴（点击即筛选：在线/即将耗尽/已耗尽/已停用；“已启用”只显示）、一行创建（回车；缺省值在旁边显示）、搜索 + 来源/状态/排序筛选、分页 50、批量（启用/停用/延期 N 天/重置流量/删除，逐项结果汇总，失败项保持选中）、行内写原因（“3 天后到期”“流量已用 90%”“本周期流量已用完，连接已被拒绝”）、在线连接数与实时速度、最近在线（0 显示“暂无记录”）、右侧抽屉（详情、编辑、订阅链接、二维码、重置流量、踢下线、换订阅码、删除）；每 5 秒刷新列表，抽屉里只刷新实时数字、不动表单；④编辑只提交改过的字段（PATCH + `If-Match`，412 提示并重新载入）；⑤**`center_managed` 用户**：用户名、到期、流量上限锁定并写明原因，“换订阅码”禁用（提示“中台推送来的用户请在中台操作”）；中台账户（owner=sub）整页只读，只有“踢下线”；token 与主人 token 冲突的用户有醒目提示；⑥换订阅码与删除用确认框，文案写明“该用户所有设备需要重新获取订阅”；⑦二维码：自带零依赖编码器 `qr.js`（字节模式、纠错 M、版本 1–10、≤213 字节），固定白底黑码（`color-scheme: light`，与主题无关；反色码很多扫码器认不出），测试用客户端自带的 jsQR 解码做往返验证；⑧**修了一处会话处理缺陷**：`console.js` 的 fetch 外壳原来把任何 403 都当作登录失效并退回登录页，而 C13 的 403（`EDGE_USER_NOT_OWNED`、`EDGE_SESSION_SCOPE`）是业务错误（`application/problem+json`），现在只有 401、非 problem 的 403、或收到伪装网页才退回登录页；⑨C13 列表追加查询参数 `exhausted`（status 为 expired 或 quota_exceeded，与汇总同口径，磁贴“已耗尽”用）；⑩验证：脚本语法、元素 id 与 HTML 对照、QR 往返、C13-only 与文案断言都有 Go 测试（没装 node 则跳过）；另用无头 Chromium（CDP）在真实浏览器里手测过：登录态注入、列表/筛选/搜索/批量/创建/编辑/换码/二维码解码/浅深主题，全部通过。⑪Opus 复审后补：批量删除后若抽屉里正是被删用户则关闭抽屉；流量上限填 0 或舍入成 0 字节会变成“不限量”，所以非空必须 > 0（留空才是不限量，`buildPatch` 纯函数有 node 测试）；ETag 缺失时拒绝保存并重新载入（不发 `If-Match: *`）；批量删除确认框写明跨页勾选与中台推送用户；toast 取消旧定时器、长文本停留更久；确认框与抽屉有 aria、焦点陷阱与关闭后焦点回到触发处。**已知**：新用户缺省值在本页只读展示，修改入口在第 6 部分“节点设置”；抽屉不做离线编辑冲突合并（412 时重新载入）。
- **第 6a 块：控制台其余页所需的 C13 接口（已实现，`node_admin.go`；控制台前端只调 `/admin/v1/*`，旧 `/console/api/{status,purity,warp,geodata}` 保留为弃用别名）**：①`GET /admin/v1/node`：节点当前生效设置与身份，**只读**——端口、域名、限速、拥塞控制等要重启才生效的配置仍用节点上的 `aero-edge config`（用户 2026-11-17 决定），界面只如实显示并给出命令；不含密钥、token、数据目录，`feed_host` 只给主机，`admin_subscription_url` 含管理员订阅码按凭据对待；②`GET /admin/v1/geodata` 与 `POST /admin/v1/geodata/update`（每 30 秒至多一次，429 + `Retry-After`；全部上游失败 502 `EDGE_UPSTREAM_FAILED`，现有数据不变）；③`GET/PUT/DELETE /admin/v1/gamedata`：查看（`?text=true` 附原文）、替换（校验同 C15：≤256 KiB、至少一条有效规则，失败不动现有文件，413 `EDGE_PAYLOAD_TOO_LARGE`；写 `geodata_game.txt` 0600 原子替换并**直接设为生效内容**，不依赖修改时间+大小的缓存比较）、恢复内置（删覆盖文件，重复删除也 200）；`ignored_lines` 报告被忽略的无效行数；手工写坏的覆盖文件如实报告 `builtin`（原先内部缓存会把它记成 override）；管理接口读状态时强制重读磁盘，不等 30 秒节流；④`status.host` 追加 `load5/load15/net_rx_bps/net_tx_bps/net_rx_total/net_tx_total`（控制台总览要网速）；⑤会话 token 可用上述全部接口（只有 `usage-api` 与 `restart` 不可用，不变）；⑥Opus 复审后补：PUT 必须是 UTF-8（否则 `text=true` 的 JSON 往返会悄悄改字节）；替换成功后 stat 失败不返回错误（用当前时间代替）；速率落盘间隔在采样协程启动时读一次（修了与测试恢复包级变量的竞态）；⑦测试：契约对照（含 `status.host` 内联 schema，字段多一个少一个都失败）、游戏名单全生命周期与变异、直连名单假上游成功/502/429、手工改文件、会话 token。
- **第 6b 块：控制台其余页前端（已实现，`web/{logic,overview,pages}.js` + `console.html`）**：①侧栏六页：**总览 | 用户 | 出站与路由 | 游戏与分流 | 节点设置 | 账号与安全**；前端**只调 C13**（账号与改密码是控制台自己的 C14），有 Go 测试守住（脚本里出现 `/console/api/` 旧路径除 account 外一律失败）；②**总览**：在线连接/活动隧道/用户数/已运行/证书剩余天数磁贴；“需要注意”清单（纯函数 `collectAlerts`，按严重度排序，每条带“去处理”）——未就绪、证书 ≤14/≤3 天或无证书、WARP 已开但本机没有代理、磁盘 ≥90%、内存 ≥92%、中台同步停滞 >10 分钟、直连名单未同步或 >7 天、出口纯净度 <60、即将耗尽/已耗尽用户；缺哪块数据就跳过哪块；主机状态（CPU/内存/磁盘/网速/累计/负载）；管理员订阅；③**出站与路由**：WARP 接管范围（本机没有 WARP 时选项禁用并写明 `aero warp install`）、出口 IP 体检（重新体检受服务端 10 分钟限制）、多跳只读状态；④**游戏与分流**：直连名单状态与立即同步（429 提示等待秒数）；游戏名单编辑器（载入原文、本地统计行数/字节、未保存提示、保存并生效、恢复内置带确认；无效/空/超大不可保存，服务端拒绝时明说未保存）；⑤**节点设置**：新用户缺省值与提醒阈值（五项必须全给；流量上限留空=不限量，填 0 或负数报错，极小的数夹成 1 字节（不会变成“不限量”），上限 1000000 GB（防 1e300 算出 Infinity），整数项只收十进制整数；保存后用户页的提示立即更新）、证书（域名/签发者/到期/重新加载）、三组只读生效设置（基本、性能与限速、功能与对接）、“怎么修改只读项”的命令说明（`aero-edge config set …` → `aero-edge check` → `aero restart`）；⑥**账号与安全**：管理员名、本次登录有效至（只解码 token 载荷里的 exp 用于显示）、改密码（两次输入一致、10–128 位；成功后换新 token、其他设备立即失效，旧 token 返回 401 `EDGE_SESSION_EXPIRED`；当前密码错只提示不登出）、安全状态（管理密钥入口、计量接口、签名 token、信任的中台密钥、节点标识）与“管理密钥用 `aero key` 更换”的说明；⑦无头 Chromium 真机手测通过：各页数据、游戏名单保存/无效/恢复、直连名单同步、缺省值保存与用户页提示联动、证书重载、改密码成功/不一致/旧密码错、旧 token 失效；⑧Opus 复审后补：切走再回“游戏与分流”页不覆盖未保存的修改（有修改只刷新状态）、关闭页面有未保存修改会提醒；保存期间编辑框只读，保存的是请求发出时的快照；恢复内置后重读失败不留旧内容；总览的出口体检只在首屏取一次（服务端缓存过期后的 GET 会触发真实出站探测，总览开着不能让 VPS 每 5 分钟探一次）、慢请求不叠加；体检按钮并发保护；改密码长度按字节算（与服务端一致，中文约 3 字节一个）；“中台同步从启动以来一直没成功过”（启动 3 分钟后）也告警；游戏名单统计末尾换行不算一行；测试补了 pages.js/overview.js 的行为用例（假 DOM + 脚本化 fetch，脚本没打印 DONE 即失败，防 node 在 Promise 卡住时静默退出）；⑨已知：`users.js` 与 `logic.js` 各有一份字节格式化（行为相同，后续可合并）。
- **第 7 部分：客户端界面（已实现，`cmd/client/{logtail.go,main.go}` + `cmd/client/ui/{index.html,app.js,i18n.js,style.css}`）**：客户端界面本来就在 AERO 基座上（三标签：主页/线路/设置），本部分补齐三件事，**不写系统代理**（有测试守住：`app.js` 不得调用任何 sysproxy/PAC 接口）：①**本地代理“怎么用”**：主页常驻端口徽章下新增可折叠说明，给出可复制的 `socks5://…` 与 `http://…` 两个地址（跟随引擎真实监听地址），并明说“AERO 不会修改系统代理或 PAC，也不会替你改其他软件的设置，需要时手动填写或用浏览器代理插件”；默认端口 55555 被占用、引擎改用备用端口时（`/api/v1/status` 新增 `resident_fallback`，由引擎明确报告；用户用 `-listen` 指定别的地址不算，界面不自己比较字符串以免误报），徽章下出现“上面的地址已更新，其他软件里填的代理地址也要改成它”的提示（没在监听时不显示该提示，徽章照旧给出常驻代理未启动的说明）；②**日志入口**：设置页新增“诊断”——查看最近 200 行日志、刷新、复制、显示日志文件路径；后端 `GET /api/v1/log?lines=N`（1..1000，其他值 400，非 GET 405，`no-store`）只读 `client.log` 末尾 256 KiB（从中间读时丢掉被截断的首行），**读出时再脱敏一遍**（旧版本写下的日志里订阅链接的路径与参数可能还没打码，不能因为多了“查看/复制”入口就原样展示）；Opus 复审发现原脱敏正则漏掉 `user:pass@host`（userinfo）、只有查询串/片段（`https://h?token=…`）、大写 `HTTPS://`、路径里的 `)` 之后的部分，已改写：userinfo 换成 `***@`、路径/查询串/片段一律换成 `/…`、scheme 不分大小写、宁可多遮；界面提示明说“服务器地址（域名/IP）没有打码，发给别人前自己看一遍”；日志路径不是常规文件（FIFO、符号链接）一律拒绝（对 FIFO 的 `os.Open` 会一直阻塞）、短读只用真正读到的部分、前端用序号丢弃过期响应、失败时清掉旧路径与提示、复制空日志也给反馈，文件不存在返回 `enabled=false`（界面写明“日志文件不可用”），读失败 500 不泄露路径；该接口与其他 `/api/` 一样受本机 Host 校验保护（防 DNS 重绑定）；③三语言（简/繁/英）新增 i18n 键，有测试守住三种语言键完全一致、`index.html` 用到的 `data-i18n` 键每种语言都有；④测试：日志读取边界/脱敏/大文件、处理器方法与参数、路由接线、界面行为（假 DOM + 脚本化 fetch：地址跟随、备用端口提示、日志查看/复制/空/截断/出错）；无头 Chromium 手测（模拟备用端口与日志）通过。**已知**：Windows 上日志路径含用户名，只在本机界面显示；“打开日志文件夹”需要调用系统命令，没做（界面显示路径，用户自行打开）。
- **3b-2 写操作的约束（已实现）**：①所有写操作由 `Server.userOpMu` 串行化，真正的"读-核对 rev-写"原子性在 `SubStore.UpdateUserByUID` 的写锁内（并发 PATCH 同一个 If-Match 恰好一个成功；与旧推送并发也不互相冲掉）；②只有 `owner=local` 能改，sub 用户一律 `EDGE_USER_NOT_OWNED`，唯一例外是踢下线；③用户名在本地用户内唯一（大小写不敏感，只对新建与改名强制，旧数据允许重名）；④创建先写库、再登记 token，失败不留孤儿 token；⑤改到期/停用/限额后立即 `EnforceNow`（不等 5 秒 tick），token 有效期跟随到期时间，到期改到过去则撤销 token；⑥删除保留计量记录（中台按 seq 增量拉取，历史不能丢）；⑦**换订阅码同时换 token（用户 12-18 裁决）**：订阅链接里就带着 token，只换链接则泄露方手里的 token 仍然有效。所以 `rotate-link` 生成新 slug 与新 token（订阅文档里各节点条目的 token 一起换），旧 token 立即撤销、持旧 token 的在线连接被断开，该用户**所有设备要重新取订阅**（界面文案要明说，不要写成"只换链接"）；uid、历史计量、到期、限额、`created_at` 不变；token 与主人 token 同串的旧用户换码不会连带撤销主人 token；⑧踢下线用 0x100（与关机相同），客户端立即重连，不触发"设备被顶替"熔断；⑨sub 签发的不透明 token 不按 uid 绑定连接，在线数与踢下线都经账户表按 token 哈希解析；⑩批量：重复 uid 整体 400，extend 已过期的从现在起算、不限期的 ok=false。
- **3b-2 复审后补充（Opus）**：①旧 `/admin/subs` 的推送与删除现在和新接口共用 `SubStore.userOpMu`（修复：PATCH 落库后、挂 token 前被推送换 token，已撤销的旧 token 被挂回）；②**已知限制**：中台（`internal/sub/sub.go` 的 OpenAPI 同步）仍在用旧 `POST /admin/subs`，所以对**中台推送来的用户**做 rotate-link 后，中台下一次仍用旧 slug 推送，会被当成"新用户"，其 token 与现有用户重复而整批 400（`tokenUsedByOther`）——（12-18 已处理：中台推送来的用户标 `center_managed`，换码被拒；退役 token 的推送只跳过该条，不再整批 400，旧 token 不会被重新挂回去；见“已退役 token”一节的“运维后果”）；③token 与主人 token 同一字符串的旧用户：PATCH/重置/批量照常落库，不再因挂不上 token 返回 500（主人优先，本来就连不上，日志不输出 token）；④C4 条目 uid 带保留前缀 `edge_` 一律忽略（`valid()`），并记 WARN，补上了 C3/C4 契约里要求但此前没实现的规则；⑤`EnforceNow` 串行化（5 秒 tick、C4 应用、用户写操作都会调用，`RefreshQuota` 的"取窗口→同步→写回"不能交错）；⑥界面文案：换订阅码会让该用户所有设备重新取订阅（旧 token 立即撤销）。本地用户 tier 设成 `admin` 只有已鉴权的管理入口能做，3c 控制台要确认只有管理员角色可用。
- **3c-1 HTTP 层（已实现）**：①`/admin/v1/*` 同时接受管理密钥与控制台会话 token（会话 token 形如 `v1.<载荷>.<签名>`，形状匹配才按会话校验；伪造的会话形 token 计入封禁表、有效的从不计入）；②会话 token 访问 `usage-api`（GET/PUT）与 `restart` 一律 403 `EDGE_SESSION_SCOPE`，其余接口可用；③两种凭据各自限流（各 120 次/分钟）；④会话过期返回 401 `EDGE_SESSION_EXPIRED`（新错误码，只给持有本节点签发过的 token 的请求），其余未鉴权仍是伪装站；⑤**`remote_admin_v1=false` 现在只关闭管理密钥入口**，控制台会话 token 仍可用（否则控制台前端整个失效）；管理密钥短于最小长度时既没有控制台也没有 C13；⑥请求体严格解码（未知字段与尾随内容 400），创建/PATCH/缺省值上限 4 KiB，批量 16 KiB（200 个 uid）；⑦单个用户响应带强校验 `ETag: "<rev>"`；格式不符的 uid 路径与不存在的路径一样回伪装站；⑧`PUT /user-defaults` 五项必须全给，缺项按范围校验 400；⑨管理密钥入口关闭（`remote_admin_v1=false`）时，错误的 Bearer（含伪造的会话 token）仍计入封禁表，与 `/console/api` 一致；⑩PATCH 里值为 `null` 的字段等同于不传，清空 `classes` 要传 `[]`；⑪401 `EDGE_SESSION_EXPIRED` 带 `Cache-Control: no-store`。
- **3c-2 与 C7 的实际状态（订正 D1）**：①**C7（`api/edge-admin.yaml`，unix socket 本地管理接口）在代码里至今没有实现**（`docs/contract/readiness.md`：C7 "未开始"，`local_admin_api` 默认 OFF，全仓没有 unix 监听），所以 D1 里"C7 的 `/v1/users` 改调同一业务函数"在现有代码里没有对象可改；将来实现 C7 时，`/v1/users` 必须调用 `users_view.go`/`users_ops.go` 的同一批函数（契约 1.2.0 已写明行为不变、不弃用、不删除）。②旧控制台 `/console/api/users`（GET/POST/DELETE）已改为薄包装：创建走 `createUser`（取 user-defaults，同名 409，登记 token），列表走 `userSnapshot`（只本地用户，状态口径与 C13 一致，旧响应保留 `slug`、`sub_url`、`is_expired`、`is_traffic_exceeded`、创建响应里的 `token`），删除走 `deleteUser`（撤销 token、断开在线会话）；响应带 `Deprecation: true` 与 `Link: </admin/v1/users>; rel="successor-version"`，下一个次版本删除。③行为差异（有意）：列表的 `status` 现在可能是 `disabled`（并多一个 `enabled` 字段）；创建对同名用户（大小写不敏感）返回 409，不再只按 slug 判重；创建在**没给**到期/限额时取节点缺省值，**显式给了（含旧前端每次都发的 `expire_days:0`、`traffic_limit_gb:0` = 永久/无限）就照给的值**，`null`（输入框留空）按没给处理，所以节点缺省值非 0 时旧表单仍能建出不限期、不限量的用户；创建响应里的 `token` 在创建时取得，不再事后按 slug 查（期间用户可能被换码或删除）。旧控制台的列表与删除只涉及 `UserSub` 行（节点本地用户，包括旧版中台经 `/admin/subs` 推送来的用户，它们在节点上同样是 `owner=local`）；C4 账户（`owner=sub`）在账户表里，本来就不在旧列表里，也不会被它删除。④旧控制台 JS 对 `disabled` 状态不认识（显示成正常），第 5 部分重做用户页时一并处理。⑤`slug conflicts with admin subscription` 的错误不再回显 slug。
- **已退役 token（schema v4，换码复审后补）**：`rotate-link` 把被换掉的旧 token 的 **SHA-256**（不存明文）在更新用户行的**同一事务**里写入 `retired_tokens` 表；之后任何写入口（旧 `/admin/subs` 推送、整条写入、创建）遇到退役 token 一律拒绝（推送在整批预检阶段 400，不部分写入）。原因：中台推送来的用户被换码后，中台仍会用旧 slug 与旧 token 推送，若没有这张表，旧 token 会被当成"新用户"重新挂回去，泄露方手里的旧 token 复活。只有换 token 才退役；PATCH 等不改 token 的修改不退役任何 token。读表失败按"已退役"处理（fail closed）；退役写入前读不出旧 token 同样回滚整个事务；`UpdateUserByUID` 也拒绝把 token 改回退役值（纵深防御）。库 schema 3→4 自动迁移（开发版 v3 二进制打不开 v4 库；已发布的 2.0.x 没有 users.db，降级条款不变）。**运维后果（12-18 收口，用户要求不留隐患）**：中台（`SyncAllUsersToVPS`）按 500 人一页经旧 `/admin/subs` 推送，**遇错即停**，所以若退役 token 让整批 400，一个被换码的用户会让它之后所有页的用户都同步不上（续费、新建不生效），且中台发给该用户的订阅里还是已失效的旧 token。处理分三层：①**预防**：库 v5 加 `users.pushed_at`（最近一次被旧推送写入的时刻，只有推送写、其它写入不改，不进 JSON），非 0 即视图 `center_managed`；对这类用户，**换订阅码、PATCH 中台拥有的字段（username/expire_at/traffic_limit_bytes）、批量延期**一律 `409 EDGE_USER_CENTER_MANAGED`（后者否则会被下次推送静默还原）；节点拥有的字段（enabled/max_devices/tier/classes）、重置流量仍可改，删除仍允许（中台下次推送会把它当新用户重建，要永久移除须在中台删）；PATCH 里中台拥有字段的值与当前相同不算修改（整表单提交的前端不受影响）；**标记没有清除途径**（中台不再管理该用户时，只能删除后在节点重建）；②**隔离**：旧推送遇退役 token 不再整批 400，而是**只跳过该条**，响应 `200 {"ok":true,"synced_count":n,"skipped":[{"slug":…,"reason":"token_retired"}]}`，节点日志 WARN（只写用户名，不写 slug/token），其余用户照常同步；读退役表失败返回 500 且不写任何东西（不能当“没退役”放行，也不能静默当“已退役”跳过）；③**已知窗口**：升级前就由中台推送的存量用户在库里没有标记，要到中台**下一次**推送才被标记——这段时间内对它们换码仍可能成功，之后中台的推送对该用户会被跳过（只影响该用户，不再拖累别人）；界面在换码前仍要提示“中台推送来的用户请在中台操作”，并读 `center_managed`。
- **3a 已知行为（Opus 复审，均不阻断）**：①推送里带了**越界**的节点字段（如 `max_devices=99`）对已存在用户同样返回 400（信任边界一次拒绝，字段合法才会被"忽略"）；②调低 `max_devices` 后，已在线、超出新上限的连接**不会立即淘汰**，在该用户下次有新连接绑定时收敛（与签名 token 的行为一致）；③停用用户仍能下载 `/sub/{slug}`（拿到 token，但连接会被拒、拒绝不计封禁），是否改为 404 在 3b/3c 决定；④旧 `/admin/subs` 读 `oldToken` 与写入不在同一把锁内（改动前就有）：同一 slug 两批推送并发时可能撤销错 token，3b 的业务层要把"读旧 token→写入→撤销"收进同一临界区。
- 并发编辑：用户资源返回 `ETag`（= `rev`），`PATCH` 必须带 `If-Match`（缺失 428、不符 412），不静默覆盖。
- **契约已写**：`api/edge-remote.yaml` 1.1.0（上面全部路径与 schema）、`api/edge-admin.yaml` 1.2.0、`api/edge-console.yaml` 0.2.0、`api/errors.yaml`（5 个新错误码）、`api/token.md` 与 `api/sub-revocation.yaml`（`edge_` 前缀保留规则）。注意 C7 的 `status` 枚举不扩（扩响应枚举是破坏性变更，门禁会拦），停用在 C7 里看 `enabled`，完整状态在 C13。

### D4 节点库：一个文件 `users.db`（用户裁决③⑤）
**隔离原则（用户硬要求）**
- 文件：节点数据目录 `<data_dir>/users.db`（权限 0600），**节点的全部持久业务数据只在这一个库里**：用户、流量限额、计量。原 `usage.db` 并入，不再有第二个节点库。
- 与中台的库没有任何关系：中台的库在中台自己的目录、自己的进程里；`internal/edge` 与 `internal/sub` 已被 `tools/check-imports.sh` 隔开，不共享包、schema、连接。中台读取节点数据只走 C13/C6 HTTP，**从不碰这个文件**（ADR-0032 另加门禁）。
- 私有部署（只装 edge 或 client）完全不需要中台的任何库。

**表（草案；`PRAGMA user_version` 迁移，同 `usage.go` 的写法）**
- `users(uid PK, username（**不加 UNIQUE**：旧版本允许同名用户，slug=用户名+订阅码才唯一，迁移不能因历史重名失败；用户名唯一性在接口层对新建/改名强制，EDGE_USER_EXISTS）, slug UNIQUE, token, tier, classes, enabled, max_devices, bw_bps, expire_at, traffic_limit_bytes, period_start, created_at, updated_at)`；`servers` 列存订阅里本节点条目（JSON，沿用 `SubServer`）。
- 计量三张表原样并入：`usage(uid, iss, period_start, bytes_up, bytes_down, seq UNIQUE, PK(uid,period_start))`、`usage_meta(k,v)`、`period_usage(uid PK, window_start, bytes)`。**C6 契约不变**（`seq` 游标、按 `node_id+uid+period_start` 幂等覆盖、清理水位都保留）。
- `last_seen(uid PK, at)`（schema v6，第 4 部分）：每 uid 最近一次在线或有流量的 Unix 秒；非计费数据，30 天无活动清理；不加外键（sub 账户没有 users 行）。
- `meta(k, v)`：迁移记录与节点 `instance_id`（ADR-0032）。**`instance_id`（2b-2）**：`ni_` + 32 位随机十六进制，首次打开节点库时生成并写入，之后永不变（非空值绝不覆盖）；删除数据目录重装会变——这正是中台要发现的。经 C13 `/admin/v1/status` 的 `instance_id` 报告，同时追加 `bind_id`（`feedNodeID(feed_key)`，未配置为空）、`issuer_kids`（`token_issuers` 的键，排序，无则 `[]`）、`ech_digest`（ECHConfigList 原始字节 SHA-256 前 16 位，未启用为空）；节点只如实报告，不含密钥或公钥。
- **流量限额与用量放在一起的好处**：用户列表的"已用/上限/百分比"是 `users LEFT JOIN period_usage` 一条查询；`usage`/`period_usage` 以 uid 为键、**不加外键**（中台账户 `iss=sub` 在节点没有 `users` 行，但同样要计量）。
- **读写分离**：一个写连接（沿用 PROJECT_RULES §6.10）+ 只读连接池（WAL 下读不阻塞写）。计量每分钟落盘一次、用户编辑是人工操作，写入量都很小；控制台列表查询走只读连接，不会被计量写入卡住。
- 计量开关语义不变：有配额账户或 `usage_api` 开启时才计量；变化的只是库一直是打开的，`usage_api` 只控制 `/v1/usage` 是否暴露（`remote_admin.go:296` 现在"开启时才打开 usage.db"的热打开逻辑随之简化）。
- 不新增依赖（`modernc.org/sqlite` 已在 go.mod，§7.6 无新增）。`token` 需要明文保存（订阅文档要把 token 交给用户客户端）；文件 0600，日志与接口列表不输出 token（沿用现状）。

**token 归属（2a-2：避免 `users.token` 与 `tokens.json` 各存一份而冲突）**
- **用户 token 只有一个真相源：`users.token`。** 它们由用户行推导：启动时 `syncUserTokensFromSubs` 把每个未过期用户的 token 挂进校验器（标签 `user:<slug>`），运行时控制台与管理接口登记；**不写入 `tokens` 表**。
- `tokens` 表只存**非用户 token**（引导用的 `default`、运维手工加的等，标签不以 `user:` 开头）。
- **迁移 `tokens.json`**：只导入非用户、未过期的记录；`user:` 标签的（镜像）不导入；孤儿用户 token（用户已不存在）因此失效——这是收紧，归档里留有原文件；迁移成功后原文件归档并**删除**（不留第二份活数据）。损坏的 `tokens.json` 拒绝启动（与旧版本一致）。已迁移后又出现 `tokens.json`（降级再升级）：归档、移走、WARN，不导入。
- **冲突规则**：同一个 token 字符串不能既是用户 token 又是主人 token（`errTokenClassConflict`），冲突时**主人 token 优先**；管理接口推送的用户 token 与主人 token 相同返回 400；同一个 token 不能属于两个用户（校验器按 token 索引，撤销一个会连带另一个）；`RemoveUser` 只撤销用户类 token，删除用户不会连带撤销同字符串的主人 token。
- **删除顺序**：先删用户行（库），成功后再撤销内存里的 token。反过来会在删行失败时留下"用户在、token 被撤"的半状态，重启后 token 又被推导回来。
- **SIGHUP 重载**：从库里重新读取非用户 token，原子替换校验器里的非用户部分，内存里的用户 token 原样保留。
- 降级到 2.0.x 同样要从备份/归档恢复 `tokens.json`（见上面的降级说明）。

**计量并入（2b-1：C6 契约不变，中台拉取不受影响）**
- 三张表（`usage`、`usage_meta`、`period_usage`）与原 `usage.db` v2 完全相同，**`seq` 与清理水位 `pruned_below` 原样复制**：中台游标 = 已拉到的最大 seq，迁移后游标不回退、seq 不复用、已拉取的不重复、没拉取的不丢；迁移后新记录从 `max(seq)+1`（或水位+1）继续。
- 流程：`ATTACH` 旧库 → 指纹（行数、最大 seq、字节和）→ `VACUUM INTO` 归档（一致快照，含 WAL 里尚未检查点的内容；`archive/pre-2.1.0-usage-<指纹摘要>/usage.db`，0600；**先写 `.tmp`、刷盘后改名**，崩溃不会留下残缺却像有效的归档；同指纹的归档已存在时**先 ATTACH 它与旧库逐行核对**，不一致就重做）→ 单事务（`BeginTx`，DSN `_txlock=immediate`）复制 → **复制后核对：指纹 + 三张表双向逐行比对（`EXCEPT` 两个方向都为 0；指纹发现不了 `usage_meta` 的值被改、行间字节互换），不符整体回滚** → 写标记 → 提交 → 删除旧文件（含 `-wal/-shm`）。
- 拒绝与失败：目标表（含 `usage_meta`）已有行而没有标记 → 拒绝合并（seq 会冲突）；`stat usage.db` 报**非"不存在"**的错误（权限/IO）→ 拒绝启动，**不当作没有旧库**（否则会写 none 标记，下次启动把真实旧库当陈旧文件丢掉，计费数据丢失）；旧库损坏/不是计量库/版本更新 → 拒绝启动，旧文件原样保留（运维可把它移开以空计量启动，代价是中台尚未拉取的那段丢失）；**0 字节或没有任何表的 usage.db 视为空库**：移进 `archive/`、写标记、照常启动。
- **主文件 0 字节而 `-wal` 有内容**（主文件被截断）：SQLite 一 ATTACH 就会删掉 WAL，所以绝不 ATTACH——未迁移时拒绝启动、两个文件原样保留；陈旧文件则整组原样移进 `archive/`。
- 已迁移后又出现 `usage.db`（降级到 2.0.x 运行过再升级）→ 不导入（seq 冲突）、**不阻止启动**：能读就 `VACUUM INTO` 归档后删除；读不了（损坏、0 字节）就原样移进 `archive/pre-2.1.0-usage-stale-<时间>/`；都 WARN。未迁移的损坏库仍拒绝启动（照常启动 seq 会从 1 重来，中台游标落在新 seq 前面会漏计费）。
- 关闭顺序：`Server.Close` 在 HTTP 排空**之后**才停计量器并做最后一次落盘，同一临界区把节点库句柄置空；之后迟到的 `setUsageAPI` 只得到"节点库已关闭"，不会新建没人停的落盘协程。
- 计量开关语义不变：库一直打开，`usage_api`/C4/本地限额只决定是否计量与是否暴露 `/v1/usage`；计量器在共享连接上运行，Close 只落盘、不关库。
- 此项不改中台任何东西；中台自己的 `usage.db`（中台数据目录里，另一个文件）与此无关。

**uid 规则（补上 §2-4 的缺口）**
- uid 一经创建**不可变**，与 slug 解耦。迁移时沿用旧值 `edge_<sha256(slug) 前 8 字节>`，保证 `usage.db` 的历史与 C4/C6 的账户不断。新用户：`edge_` + 16 位随机十六进制。
- **`edge_` 前缀保留给节点本地用户**：节点拒绝 C4 条目里带 `edge_` 前缀的 uid（记日志，不影响其他条目）；中台签发侧同样禁止。这是 C3/C4 契约里追加的一条规则，按构造杜绝撞号。

**迁移（首次以 2.1.0 启动）**
1. `users.db` 不存在时执行，**单个事务**导入：`sub_meta.json` 的 `UserSubs`、`tokens.json`、以及 `usage.db`（`ATTACH` 后逐表复制，**保留 `seq` 与清理水位**，C6 游标不回退、中台已拉取的不会重复）；`meta` 记 `migrated_from=…@<hash>`。幂等：再次启动不重复导入。
2. 导入前把 `sub_meta.json`、`tokens.json`、`usage.db`（含 `-wal/-shm`）复制到 `<data_dir>/archive/pre-2.1.0-<内容摘要>/`（目录名用内容摘要：失败后重试复用同一份，不堆多份；**第 2a-1 块已实现 sub_meta.json 部分**）（PROJECT_RULES"破坏性变更先归档"），导入失败回滚、旧文件原样保留、节点继续用旧文件启动并报错。
3. 迁移后 `sub_meta.json` 只保留**节点自身的订阅文档**（节点列表、ECH 等，管理员订阅用），不再放用户；`tokens.json` 里与本地用户重复的条目由 `users.db` 取代，**其他来源的 token 条目（例如 CLI 添加的）是否存在、如何归并，实施第 2 步先查清再定**（现在未核对）。
4. **降级与再升级（要写进发布说明；2a-1 复审补充）**：
   - 回到 2.0.x **必须连同 `sub_meta.json` 一起从升级前备份（`restore.sh`）或 `archive/pre-2.1.0-*/` 恢复**。只换二进制：2.0.x 看不到本地用户，但 `tokens.json` 里的用户 token 仍然有效——这些用户能连上却**不受流量限额约束**（因为限额来自看不到的 `user_subs`）。这是已知风险，所以发布说明与 `aero update` 的降级提示都要写明。
   - 降回 2.0.x 期间新增的用户写在 2.0.x 的 `sub_meta.json`；再次升级时**不会**导入（标记已存在，导入会让已在新版删除的用户复活），节点会**先归档**这份文件并在日志里 WARN 条数，运维可据此在控制台重建。
   - `users.db` 被误删而 `archive/` 还在：启动时 WARN，提示从归档恢复。
   - `archive/` 里是明文 token（0700 目录、0600 文件）：运维说明要提醒确认迁移无误后自行清理。
   - 原降级代价说明：回到 2.0.x 时，2.1.0 期间新建/修改的本地用户**与新增的计量**不会带回（旧版会从归档的 `usage.db` 继续，中台那一段计量会有缺口）；回滚用升级前备份（`aero update` 前的 `restore.sh` 备份已包含数据目录，须确认）。不做"写回 JSON"的双写，避免两个真相源。

### D5 自动化
- 到期/流量用尽：已由执行器 5 秒内断开（ADR-0022 #11）；界面显示状态。
- "即将耗尽"（用户裁决②）：用量 ≥ 80% 或到期 ≤ 7 天；只做显示与顶部计数，不发通知。阈值进节点设置，可改。
- 创建只填名字；订阅链接和二维码创建后立即展示，列表行可随时再看。
- 实时速度：节点内每 uid 滚动计数（5 秒窗口），不落盘。
- 不做：自动续期、定时重置、通知渠道（改产品行为，须另行裁决）。

### D6 订阅归中台：对接点（不新增通道）
| 数据 | 方向 | 通道（已有） |
|---|---|---|
| 账户与 token（谁能用、档位参数） | 中台 → 节点 | C3 签名 token（节点离线验签）+ C4 账户状态（节点拉取） |
| 用量 | 节点 → 中台 | C6 `/v1/usage`（中台拉取） |
| 在线数、状态、证书、负载 | 节点 → 中台 | `/v1/status`、`/admin/v1/status` |
| 节点开关与配置（WARP、计量、重启、证书、路由规则、游戏名单、**用户只读列表**） | 中台 → 节点 | C13 `/admin/v1/*`（本 ADR 把控制台功能补进来） |
| 订阅文档（节点列表+token） | 中台 → 最终用户 | **中台自己构建并发放**（`BuildSubscriptionDoc`）；节点只为 `local` 用户和管理员出订阅（ADR-0021） |
- 以后节点多一个功能，只往 C13 追加资源，控制台与中台同时拿到，不需要新通道。

### D7 前端（特色）
- 左侧栏分页：**总览** | **用户**（六个统计 + 表格 + 右侧抽屉：详情/编辑/二维码）| **出站与路由**（WARP、链式出站、路由规则文件）| **游戏与分流**（游戏名单、GeoData）| **节点设置**（端口、证书、限速、新用户缺省、提醒阈值）| **账号与安全**。
- 视觉沿用 AERO 基座（墨色+薄荷青，`ui/README.md`），不抄 3x-ui 配色；用户行直接写原因（"流量 92%，约 3 天用完"），不让人自己读数字；创建用户是单行快捷输入。
- 零构建：保持嵌入式静态文件（`console.html/js/css`），不引入前端框架和新依赖。`ui/` 基座缺部件由主会话补（`tools/sync-ui.sh`，门禁 `check-ui-colors/vars`）。

## 4. 共存检查清单
| 场景 | 规则 |
|---|---|
| 私有部署，没有中台 | 只有 `local` 用户，全功能；只依赖 `users.db` |
| 接入中台，节点上还有 `local` 用户 | 并存；`local` 只由节点管；中台只读可见 |
| uid 撞号 | `edge_` 前缀保留，节点拒收 C4 里带该前缀的 uid |
| 用户名 | 只在 `local` 内唯一；中台用户不显示邮箱等个人信息（§6.11） |
| 中台故障 | `local` 不受影响；`sub` 沿用最后账户状态（ADR-0022 #2） |
| 同一人既有 `local` 又有 `sub` | 视为两个账户，设备数、流量各算各的 |
| 控制台改 `sub` 用户 | 灰显 + 接口 403 `EDGE_USER_NOT_OWNED` |
| 中台和控制台同时改同一资源 | `If-Match` 版本号，后写者 412 |
| 中台库与节点库 | 不同进程、不同目录、不同文件，代码隔离有门禁；中台只经 C13/C6 读；节点计量并入 `users.db` 不影响 C6 契约 |

## 5. 实施分部（用户 12-16："一次完成一部分，不能贪多"；先做客户端与服务端本地，中台只留口）
每一部分都是独立可验证、可提交的一块；一部分做完、门禁通过、Opus 复审、向用户汇报后，才开始下一部分。**中台侧（ADR-0032）整体延后，本轮只做它在节点上的"口"。**

| 部分 | 内容 | 状态 |
|---|---|---|
| 1 | **契约**：C13 1.1.0（追加部分为 draft，待用户确认定稿）/ C7 1.2.0 / C14 0.2.0 / errors / token.md / C4 / ADR-0010 订正 / readiness | **已写，Opus 复审问题已处理（待用户确认后提交）** |
| 2 | **节点库**，分三块：**2a-1** `users.db` 的用户表 + 从 `sub_meta.json` 迁移（归档、单事务、可重试、uid 沿用）；**2a-2** `tokens.json` 并入（用户 token 只由 `users.token` 推导、不落 tokens 表；tokens 表只存 `default` 等非用户 token；冲突规则见 D4）；**2b-1** `usage.db` 并入（`seq`/清理水位不回退，指纹核对）；**2b-2** `instance_id` + 状态里的身份字段（中台留口） | 2a-1 `38f754b`、2a-2 `5abbc76` 已提交；2b-1 `9a63da1` 已提交；2b-2 已提交（`instance_id` + 状态四字段）；**第 2 部分完成** |
| 3 | **用户接口**：列表/汇总/PATCH/重置/踢下线/换链接/批量/user-defaults；**必须先定“旧 `/admin/subs` 全量推送 vs 节点侧字段”的合并语义**（2a-1 复审：现在 upsert 是整条覆盖，一旦 `Disabled/MaxDevices/BwBps/Tier/Classes/PeriodStart` 开始被执行，中台全量推送会把它们清零；方案：推送只覆盖中台拥有的字段 token/expireAt/限额/servers，节点拥有的字段保持，PATCH 才能改）；`/admin/v1/*` 接受会话 token；C7 与旧控制台路径改调同一函数；403/412/428 契约测试 | 3a 已实现（合并语义 + disabled/max_devices/classes/tier 执行，`bw_bps` 不执行）；**3b-1 只读业务层已实现**（`users_view.go`：列表/汇总/详情/缺省值；`UserView` 与契约 `User` 逐字段对照测试）；**3b-2 写业务层已实现**（`users_ops.go`/`sub_users.go`：创建、PATCH+If-Match、重置、踢下线、换订阅码、删除、批量、缺省值 PUT；无 HTTP）；**3c-1 已实现**（`users_http.go`：`/admin/v1/users…`、`/admin/v1/user-defaults` 路由；`remoteAdmin.authenticate` 同时接受管理密钥与控制台会话 token）；**3c-2 已实现**（旧 `/console/api/users` 三个处理函数改为 C13 业务函数的薄包装，弃用别名）；**C7 `/v1/users` 没有实现可改**（见下） |
| 4 | **在线与实时速度**：每 uid 滚动计数（先核对 `sessions_by_uid` 的位置，避免重复计数） | **已实现**（`user_rate.go`，见 D3 “第 4 部分”）；`last_seen` 落库（v6 `last_seen` 表）跨重启保留，速率不落盘 |
| 5 | **控制台·用户页**：六个统计、表格、抽屉、二维码、批量、一行创建 | **已实现**（见 D3 “第 5 部分”；侧栏外壳 + 总览 + 用户两页） |
| 6 | **控制台·其余页**：总览、出站与路由、游戏与分流、节点设置、账号与安全；浏览器手测 | **已实现**（6a C13 接口 `2f15426` + 6b 前端，见 D3） |
| 7 | **客户端界面**：`cmd/client/ui` 同风格整理（55555 地址与说明、状态、日志入口），保持不写系统代理 | **已实现**（见 D3 “第 7 部分”） |
| 8 | **2.1.0**：`VERSION` + `tools/check-version.sh` 列出的各处、发布说明（写明降级代价）、全库门禁；推送/发布/VPS 升级各自须用户同意；VPS 迁移在数据副本上演练 | 待做 |
| 中台 | ADR-0032 整体延后；本轮不动 `internal/sub` | 延后 |

## 6. 裁决记录与仍待定
已裁决（12-16；12-18 追加：会话 token 权限范围按默认、对 `sub` 用户允许踢下线且设备数限制与服务端一致）：①中台只读；②缺省值（不限期/不限量/3 台）与阈值（80% 或 7 天）；③迁 SQLite、与中台库分离；④版本 2.1.0；⑤节点 `usage.db` 并入 `users.db`（一个文件管用户、限额、计量）。
仍待定（实施中遇到再问，不阻塞开始）：`tokens.json` 非本地用户条目的归并（步骤 2 查清后给方案）；`users.db` 是否纳入 `aero backup`（我倾向纳入）。
