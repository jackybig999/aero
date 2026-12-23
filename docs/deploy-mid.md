# 中台（aero-mid）部署与运维

中台与节点独立部署（ADR-0016）。两种形态用同一套安装脚本，区别只在域名与端口：

| | 分离部署（正式） | 同机部署（仅测试） |
|---|---|---|
| 机器 | 中台独占一台 | 与 aero-edge 同机 |
| 端口 | 443 | 8443（`setup` 检测到 443 被占用时自动选） |
| 安装 | `mid-install.sh --domain ...` | `aero mid install`（复用节点域名与证书） |
| 域名 | 专用域名，如 `mid.example.com` | 同左（建议同样用专用子域） |

同机的限制：节点占着 443，中台只能用 8443；收付款网关的 webhook 是否接受非 443 端口须先在网关后台确认；
节点 IP 被封时中台一并失联。正式环境请分离。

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
同机时节点占着 443，中台只能用 8443；收付款网关的 webhook 是否接受非 443 端口须先在网关后台确认。**测试期请用网关沙盒，不要把正式 webhook 指向测试中台。**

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

域名没有写进数据库：订单、账本、用户都与域名无关（支付回跳地址按请求的 Origin/Host 临时生成）。换域名要改的只有：

1. 新域名的 DNS 与证书；在中台上 `aero-midctl setup --domain 新域名 [--email 邮箱]`（可重复执行，会重写配置并重启）；
2. **收付款网关后台的 webhook 地址**（Creem、Lemon Squeezy）——必须手工改，改后用沙盒付一笔验证；
3. 各节点的 `feed_url`：中台“安装/升级”重新写入，或节点上 `aero-edge config set feed_url https://新域名/v1/edge/feed`。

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
5. `aero-edge check` 全部通过才启动；随后开启计量，并等节点从中台成功拉到一次账户数据（最多 90 秒）。

证书邮箱：`aero-midctl setup --email <邮箱>`（给中台自己签发时用过 `--email` 就已经记下了）。

已经手工装好的节点添加进中台时同样会走一遍安装：程序换成中台的版本，管理密钥改为中台生成的新值。

## 节点故障、批量升级与告警

- 中台每 60 秒探测已安装节点；连续 3 次失败记故障（不再分新账户），连续 2 次成功恢复。
- 故障超过 10 分钟，自动分配的账户迁到其他节点；手选节点的账户不动，用户可在用户页“换节点”（10 分钟限一次）。
  超过一半节点同时故障时不迁移（多半是中台自己的网络）。
  客户端要到下次刷新订阅才会用上新节点。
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

### 升级到“按账户分配节点”的版本（ADR-0034）

这一版起中台不再向节点推送用户，节点只经账户状态拉取（`feed_url`/`feed_key`）得知账户。顺序：**客户端 → 节点 → 中台**。

升级中台前确认：
- 中台配了 `-feed-url`（`setup` 输出的 `FEED_URL`）；
- 每台节点的 `/admin/v1/status` 里 `feed_enabled` 为 true、`feed_last_ok` 是最近几分钟。没配的节点**不会分到账户**，
  上面已有的账户在升级后收不到续费、停用等变化。经中台“安装/升级”一次即可写好。
- 每台节点的主端口在 443 或 2083、2087、8443、2053、2096、10443、24443、34443、44443 之内（节点上
  `aero-edge config get listen`）。订阅不再带端口，客户端只在这些端口上找节点；表外端口的节点升级后连不上。

升级后：
- 原来可用全部节点的账户保持全部节点；新账户与续费时选过节点的账户只用一台。
- 节点上以前推送过去的用户副本不会自动删除。先列清单，确认后再清理（节点自建用户不动）：

```bash
sudo aero-mid -data /var/lib/aero-mid -cleanup-pushed list    # 只列节点与用户名
sudo aero-mid -data /var/lib/aero-mid -cleanup-pushed apply   # 先归档到数据目录（含凭据，0600），再删
sudo aero-mid -data /var/lib/aero-mid -restore-pushed /var/lib/aero-mid/pushed-cleanup-<时间>.json   # 撤销清理
```

节点没在拉账户状态时，该节点会被跳过并以非 0 退出。确认一切正常后删除归档文件。

## 备份与恢复（涉及账务，请认真对待）

- 每日自动备份到 `/var/backups/aero-mid/<UTC 时间戳>/`，保留 14 份；升级前强制再备份一次。
- 备份只含数据库（`*.db`），**不含密钥**：备份泄漏不会连带结算账户与 SSH 凭据。
- 本机备份挡不住整机损坏：在 `/etc/aero-mid/mid.env` 设置 `MID_BACKUP_REMOTE=user@host:/path`（需要 rsync，
  可选 `MID_BACKUP_KEY=<私钥路径>`），每次备份后自动推送到另一台机器。
- 密钥单独备份：`aero-midctl keys /安全位置/mid-keys.tgz`，存离线介质，**不要和数据库备份放一起**。
  丢失 `cred.key`（或 `SSH_CRED_KEY`）将无法解开已保存的结算账户与 SSH 凭据。
  正式环境建议在 `mid.env` 设置 `SSH_CRED_KEY`（32 位以上随机串）并独立保管。
- 恢复：`aero-midctl backups` 查看，`aero-midctl restore <时间戳>`。当前数据库先移到
  `/var/lib/aero-mid/pre-restore-<时间>/`，不删除。**请定期做一次恢复演练**，没演练过的备份不算备份。

## 运行用户与隔离

服务以专用用户 `aero-mid` 运行（非 root），`NoNewPrivileges`、`ProtectSystem=strict`、`ProtectHome` 等，
只对 `/var/lib/aero-mid` 可写；443 端口靠 `CAP_NET_BIND_SERVICE`。数据目录 0700。

## 容量

SQLite 单文件、单实例，**不能多机并行写**。目前没有压测数据，不给用户数/节点数上限；规模上来前先做压测，
再决定是否需要换数据库（需要 ADR）。

## 迁移：同机 → 分离

1. 新机器按上面安装；`aero-midctl stop`（旧机）；
2. 旧机 `aero-midctl backup` 与 `aero-midctl keys`，把最新备份目录和密钥包搬到新机；
3. 新机 `aero-midctl restore <备份目录>`，并把密钥文件放回 `/var/lib/aero-mid/`，然后
   `chown aero-mid:aero-mid /var/lib/aero-mid/*.key && chmod 0600 /var/lib/aero-mid/*.key`（或在 `mid.env` 设置同一个 `SSH_CRED_KEY`）；
4. 改 DNS 指向新机，`aero-midctl setup --domain ...`（443）；
5. 各节点的 `feed_url` 由 `…:8443/…` 改为不带端口的新地址（中台“安装/升级”重新写入，或节点上 `aero-edge config set feed_url`）。

## 从旧版部署迁移

旧版 `mid-install.sh` 以 root 运行，数据在 `/opt/aero/data`。新安装脚本检测到旧布局会**拒绝安装**（直接装会覆盖旧服务单元，
新服务在空目录里新建数据库与密钥，看起来像数据丢失）。迁移步骤：

1. `systemctl stop aero-mid`，并备份旧数据：`cp -a /opt/aero/data /root/aero-mid-legacy-backup-$(date +%Y%m%d)`；
2. 为了让安装脚本继续，临时让它认不出旧布局：`mv /etc/systemd/system/aero-mid.service /root/aero-mid.service.legacy`，
   并把 `/opt/aero/data` 改名（例如 `mv /opt/aero/data /opt/aero/data.legacy`）；
3. 按上面“安装”装好新版；
4. 把旧的 `*.db` 与 `hmac.key`、`admin.key`、`cred.key` 复制到 `/var/lib/aero-mid/`，`chown aero-mid:aero-mid`，`*.key` 设 `0600`；
5. `aero-midctl setup --domain <域名>`，确认可以登录、订单与账本数据都在，再删除旧备份之外的旧目录。

## 卸载

`aero-midctl uninstall`：默认只卸载程序与服务，数据与备份保留；再确认才删除数据。
