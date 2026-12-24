# 中台（aero-mid）部署与运维

中台与节点独立部署（ADR-0016）。两种形态用同一套安装脚本，区别只在域名与端口：

| | 分离部署（正式） | 同机部署（仅测试） |
|---|---|---|
| 机器 | 中台独占一台 | 与 aero-edge 同机 |
| 端口 | 443 | 8443（`setup` 检测到 443 被占用时自动选） |
| 安装 | `mid-install.sh --domain ...` | `aero mid install`（复用节点域名与证书） |
| 域名 | 专用域名，如 `mid.example.com` | 同左（建议同样用专用子域） |

同机的限制：节点占着 443，中台只能用 8443；收款渠道的回调是否接受非 443 端口须先在渠道后台确认；
节点 IP 被封时中台一并失联。正式环境请分离。

**中台须直连**，不要放在反向代理或 CDN 后面：登录与回调按来源 IP 限速，代理后面所有人会共用一个限额。

## 安装

### 分离部署（中台独占一台机器）：一条命令

先把中台域名（如 `mid.example.com`）的 DNS 指向这台机器，并保证 80 端口空闲、已安装 `socat`（acme.sh 签发证书用；Debian/Ubuntu: `apt install socat`；已有证书则都不需要）。root 执行：

```bash
curl -fsSL https://github.com/jackybig999/aero/releases/latest/download/mid-install.sh \
  | bash -s -- --domain mid.example.com --email you@example.com
```

脚本依次做：下载并按 `SHA256SUMS` 校验程序 → 创建专用用户 `aero-mid`、服务单元与备份/证书同步定时器 →
（没有该域名的证书时）安装官方 acme.sh 并用 80 端口签发 Let's Encrypt 证书 → 写配置、启动、做 HTTPS 自检 →
打印 `FEED_URL` 与管理员初始密码。登录后请改密码并删除初始密码文件。

- 已有证书（acme.sh、certbot 默认目录会自动发现）就不用 `--email`；证书在别处用 `--cert <fullchain.pem> --key <key.pem>`（两个必须同时给；记下的是你给的路径本身，certbot 的 `live/` 链接续期后换目标也能跟上）。
- 对已安装的中台再运行并带 `--domain`：会先升级再重新 `setup`；若升级前服务没在运行，不会启动它，脚本以非 0 退出提示你手工 `setup`。
- 只想安装、之后手工配置：不带参数运行，再 `aero-midctl setup --domain ...`。
- 想先核对脚本再运行：`curl -fLO .../mid-install.sh`、`curl -fLO .../SHA256SUMS`，`sha256sum -c --ignore-missing SHA256SUMS`
  显示 OK 后 `bash mid-install.sh --domain ...`。指定版本时把 `latest/download` 换成 `download/v<版本>`。
- 一条命令的信任基础与节点的 `edge-install.sh` 相同（GitHub 的 HTTPS）；程序本体仍按 `SHA256SUMS` 校验。

### 同机部署（与节点同机，仅测试）：`aero mid install`

在已装好节点并设置了域名的机器上：

```bash
aero mid install          # 复用节点的域名与证书；443 被节点占用，中台用 8443
aero mid status           # 之后 aero mid <子命令> 都转交给 aero-midctl（update、backup、restore、keys ...）
```

默认版本是本节点的版本；也可 `aero mid install 1.0.2`。节点不依赖中台（ADR-0016）：`aero mid` 只是下载并运行中台自己的安装脚本。
同机时节点占着 443，中台只能用 8443。**不要把正式收款渠道的回调指向测试中台。**

### 证书

中台需要域名的有效证书（Let's Encrypt 等公共 CA；节点按域名严格校验，不接受自签名）。证书自动发现范围与节点一致：
`/root/.acme.sh/<域名>_ecc/`、`/root/.acme.sh/<域名>/`、`/etc/letsencrypt/live/<域名>/`。
续期后每日定时器 `aero-mid-certsync.timer` 把新证书复制给中台（`--cert/--key` 指定的文件会被记住并同样同步），
中台在下次握手时自动热加载，无需重启。acme.sh 自己的续期用 80 端口，请保持 80 空闲。

```bash
aero-midctl status
aero-midctl admin-password                   # 管理员 admin 的初始密码；登录后改密码并删除该文件
```

`setup` 输出的 `FEED_URL` 就是节点拉取账户状态的地址。经中台纳管（安装/升级）的节点会自动写入 `feed_url` 与独立的
`feed_key`；手工接入的节点见 ADR-0022 与 `aero-edge config`。

### 以后换域名（测试域名 → 正式域名）

账号、订单、账本都与中台域名无关。换域名要改的只有：

1. 新域名的 DNS 与证书；在中台上 `aero-midctl setup --domain 新域名 [--email 邮箱]`（可重复执行，会重写配置并重启）；
2. 正式收款渠道后台的回调地址 `https://新域名/api/v1/webhooks/<渠道名>`（目前只有人工确认渠道，没有回调）；
3. 各节点的 `feed_url`：中台“安装/升级”重新写入，或节点上 `aero-edge config set feed_url https://新域名/v1/edge/feed`；
4. 客户端“账号登录”里填的中台地址。已导入的订阅链接指向节点域名，不受影响。

切换期间节点拉不到中台时沿用最后一次的账户状态，不会断开用户（ADR-0022）。
正式上线时建议中台从空库开始、装在独立机器；要带着数据迁移用下面的“迁移”流程。

## 添加节点（自动安装）

先把节点域名解析到节点 IP（Cloudflare 灰云），再在管理页“添加 VPS”。保存后中台自动安装，不用再点；
进度与失败原因在 AERO 部署页的任务列表，处理后点“重试”。步骤：

1. 查询与中台**同版本**的 GitHub Release（不装 latest；该版本没发布就停在这里）。
2. SSH 登录（须为 root），安装前检查：中台配了 `-feed-url`；域名解析结果就是所填 IP；节点上已有证书，
   或具备签发条件（中台配了证书邮箱、80 端口空闲、有 `socat`，没装过 acme.sh 时还要有 `crontab`）。
   **这一步不通过不改节点。** 中台不在节点上装系统软件，缺 `socat`、`cron` 时请自行安装。
3. 安装服务端、写入域名与密钥。
4. 节点没有覆盖该域名的证书时，中台以 `AERO_YES=1` 运行节点的 `aero cert`：按需安装官方 acme.sh
   （含它自己的续期 cron）并用 80 端口签发。不想让中台代签就不要配证书邮箱，自己在节点上签好再点“重试”。
5. `aero-edge check` 全部通过才启动，并等节点从中台成功拉到一次账户数据（最多 90 秒）。

证书邮箱：`aero-midctl setup --email <邮箱>`（给中台自己签发时用过 `--email` 就已经记下了）。

已经手工装好的节点添加进中台时同样会走一遍安装：程序换成中台的版本，管理密钥改为中台生成的新值。

## 账号、套餐与收款

全部在管理页操作：“套餐”增改与上下架，“账本”看订单、流水与收款渠道，“用户”里赠送套餐、停用、注销、改密码、
重置订阅链接、换节点。目前只有人工确认渠道（用户按付款说明转账，管理员确认到账），正式渠道尚未接入。
管理员账号 `admin` 由中台首次启动时创建，并自动带一个下架的长期不限量套餐“管理员”，用它登录用户中心即可取订阅链接。

## 节点分配、故障、批量升级与告警

- 每个账户分一台主节点、一台备用节点。主节点故障时客户端改用备用；中台**不自动迁移账户**，需要时管理员在
  “用户”页换节点（换节点后该账号在新节点上的已用流量从 0 计量）。节点从清单移除时备用自动顶上。
- 流量由各节点分别执行限额，中台不汇总用量，网页不显示已用流量（客户端显示）。
- 中台每 60 秒探测已安装节点；连续 3 次失败记故障，连续 2 次成功恢复。
- “VPS”页的“一键逐台升级节点”把版本与中台不同的节点依次装成中台版本，任一台失败即停。先升级中台。
- 告警发 Telegram：向 @BotFather 申请机器人，给机器人发一条消息，取得自己的 chat id，然后在中台执行
  `aero-midctl telegram`（按提示输入，会先发测试消息）；`aero-midctl telegram off` 关闭。

## 升级

```bash
aero-midctl update            # 取 GitHub 最新版；或 aero-midctl update 1.0.2
```

流程：下载并校验 → 停服务并在线备份数据库（失败则放弃升级，旧版本不动并把服务拉回）→ 换程序并重启 →
15 秒内连续 5 次检查通过（服务 active，且已配置域名时本机 HTTPS `/health` 自检通过）才算成功，
否则自动还原旧程序并重启旧版本。服务升级前没在运行的，只换文件、保持停止。
**数据库迁移不回滚**：需要回到升级前的数据时用 `aero-midctl restore`。

### 从 2.3.0 及更早版本升级（中台重写，ADR-0035）

**账号、套餐、订单不迁移**：新中台使用新的库（`pay.db`、`sub.db`），旧的账号与订单库不再读取。VPS 清单、节点登记与
签名密钥沿用。客户端的“账号登录”新旧两端不能交叉，客户端与中台要一起升级。

顺序：**客户端 → 节点 → 中台**。升级中台前确认中台配了 `-feed-url`，且每台节点的 `/admin/v1/status` 里
`feed_enabled` 为 true、`feed_last_ok` 是最近几分钟；没配的节点不会分到账户，经中台“安装/升级”一次即可写好。
节点的主端口须在 443、2083、2087、8443、2053、2096、10443、24443、34443、44443 之内（订阅不带端口）。

升级后：
- 管理员账号 `admin` 按新库重建：密码是 `initial_admin_password` 文件里的那个（已删除则新生成，`aero-midctl admin-password`
  查看），之前改过的密码不再有效，登录后重新修改。
- 重新执行 `aero-midctl keys` 保存密钥（新增 `pay.key`，`token-signing.key` 也改为一并导出）。
- 切换后节点可能有最多 10 分钟拒收账户数据（旧数据的签发时间偏前），之后自动恢复。
- 旧中台装过的节点 `usage_api` 仍开着，不再有人读取。可在节点上 `aero-edge config set usage_api false` 关闭。
- 旧中台推送到节点的用户副本不会删除，**旧订阅链接仍能连这些节点**。到节点控制台删掉这些用户。

## 备份与恢复（涉及账务，请认真对待）

- 每日自动备份到 `/var/backups/aero-mid/<UTC 时间戳>/`，保留 14 份；升级前强制再备份一次。
- 备份含数据库（`*.db`）与 `vps.json`、`aero_endpoints.json`、`ssh_known_hosts.json`，**不含密钥文件**。
  `aero_endpoints.json` 里的节点管理密钥用 `cred.key`（或 `SSH_CRED_KEY`）加密，没有它解不开，中台拒绝启动。
  例外：从 2.3.0 及更早版本升级时自动做的那份备份里是旧的明文文件，按凭据保管。
- 本机备份挡不住整机损坏：在 `/etc/aero-mid/mid.env` 设置 `MID_BACKUP_REMOTE=user@host:/path`（需要 rsync，
  可选 `MID_BACKUP_KEY=<私钥路径>`），每次备份后自动推送到另一台机器。
- 密钥单独备份：`aero-midctl keys /安全位置/mid-keys.tgz`，存离线介质，**不要和数据库备份放一起**。
  丢失 `cred.key`（或 `SSH_CRED_KEY`）解不开 SSH 凭据与节点管理密钥；丢失 `pay.key` 打不开账务库；丢失 `token-signing.key`
  须重新安装全部节点。也可以在**首次启动前**在 `mid.env` 设置 `SSH_CRED_KEY`（32 位以上随机串）代替 `cred.key`
  并独立保管；已经登记过节点后不能新增或更换它（原有密文解不开，中台拒绝启动）。
- 恢复：`aero-midctl backups` 查看，`aero-midctl restore <时间戳>`。当前数据库先移到
  `/var/lib/aero-mid/pre-restore-<时间>/`，不删除。三个 JSON 清单只在缺失时从备份补回，现有的不覆盖（要退回某个旧清单，停服务后删掉现有文件再恢复）。
  补回旧清单后，备份之后装过或升级过的节点须在中台逐台重新安装（“一键逐台升级”不会选中版本相同的节点），
  之后新加的 VPS 须重新添加。**请定期做一次恢复演练**，没演练过的备份不算备份。

## 运行用户与隔离

服务以专用用户 `aero-mid` 运行（非 root），`NoNewPrivileges`、`ProtectSystem=strict`、`ProtectHome` 等，
只对 `/var/lib/aero-mid` 可写；443 端口靠 `CAP_NET_BIND_SERVICE`。数据目录 0700。

## 容量

SQLite 单文件、单实例，**不能多机并行写**。目前没有压测数据，不给用户数/节点数上限；规模上来前先做压测，
再决定是否需要换数据库（需要 ADR）。

## 迁移：同机 → 分离

1. 新机器按上面安装；`aero-midctl stop`（旧机）；
2. 旧机 `aero-midctl backup` 与 `aero-midctl keys`，把最新备份目录和密钥包搬到新机；
3. 新机 `aero-midctl stop`，把密钥文件放进 `/var/lib/aero-mid/` 并执行
   `chown aero-mid:aero-mid /var/lib/aero-mid/*.key && chmod 0600 /var/lib/aero-mid/*.key`（`SSH_CRED_KEY` 写进新机 `mid.env`），
   再 `aero-midctl restore <备份目录>`；
4. 改 DNS 指向新机，`aero-midctl setup --domain ...`（443）；
5. 各节点的 `feed_url` 由 `…:8443/…` 改为不带端口的新地址（中台“安装/升级”重新写入，或节点上 `aero-edge config set feed_url`）。

## 从旧版部署迁移

旧版 `mid-install.sh` 以 root 运行，数据在 `/opt/aero/data`。新安装脚本检测到旧布局会**拒绝安装**（直接装会覆盖旧服务单元，
新服务在空目录里新建数据库与密钥，看起来像数据丢失）。迁移步骤：

1. `systemctl stop aero-mid`，并备份旧数据：`cp -a /opt/aero/data /root/aero-mid-legacy-backup-$(date +%Y%m%d)`；
2. 为了让安装脚本继续，临时让它认不出旧布局：`mv /etc/systemd/system/aero-mid.service /root/aero-mid.service.legacy`，
   并把 `/opt/aero/data` 改名（例如 `mv /opt/aero/data /opt/aero/data.legacy`）；
3. 按上面“安装”装好新版；
4. `aero-midctl stop`，把旧的 `cred.key`、`vps.json`、`aero_endpoints.json`、`ssh_known_hosts.json`、`token-signing.key`
   （有哪个复制哪个）放进 `/var/lib/aero-mid/`，`chown aero-mid:aero-mid` 并 `chmod 0600`（旧版的账号与订单不迁移）；
5. `aero-midctl setup --domain <域名>`，确认可以登录、VPS 清单在，再清理旧目录。

## 卸载

`aero-midctl uninstall`：默认只卸载程序与服务，数据与备份保留；再确认才删除数据。
