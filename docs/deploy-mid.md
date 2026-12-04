# 中台（aero-mid）部署与运维

中台与节点独立部署（ADR-0016）。两种形态用同一套安装脚本，区别只在域名与端口：

| | 分离部署（正式） | 同机部署（仅测试） |
|---|---|---|
| 机器 | 中台独占一台 | 与 aero-edge 同机 |
| 端口 | 443 | 8443（`setup` 检测到 443 被占用时自动选） |
| 域名 | 专用域名，如 `mid.example.com` | 同左（建议同样用专用子域） |

同机的限制：节点占着 443，中台只能用 8443；收付款网关的 webhook 是否接受非 443 端口须先在网关后台确认；
节点 IP 被封时中台一并失联。正式环境请分离。

## 安装

```bash
# 在中台所在机器上，root。V 换成要装的版本（见 GitHub Releases）
V=1.0.1
curl -fLO https://github.com/jackybig999/aero/releases/download/v$V/mid-install.sh
curl -fLO https://github.com/jackybig999/aero/releases/download/v$V/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS      # 必须显示 OK
AERO_VERSION=$V bash mid-install.sh           # 下载并校验程序，创建专用用户 aero-mid，写服务单元与备份定时器
```

### 证书与启动

中台需要域名的有效证书（Let's Encrypt 等公共 CA；节点按域名严格校验，不接受自签名）。
用 acme.sh 签发（默认目录 `/root/.acme.sh/<域名>_ecc/`）后：

```bash
aero-midctl setup --domain mid.example.com   # 同步证书、写配置、启动、做 HTTPS 自检
aero-midctl status
aero-midctl admin-password                   # 管理员 admin 的初始密码；登录后改密码并删除该文件
```

已有证书文件不在 acme.sh 目录时：`--cert <fullchain.pem> --key <key.pem>`。
证书续期后，每日定时器 `aero-mid-certsync.timer` 会把新证书复制给中台，中台在下次握手时自动热加载，无需重启。

`setup` 输出的 `FEED_URL` 就是节点拉取账户状态的地址。经中台纳管（安装/升级）的节点会自动写入 `feed_url` 与独立的
`feed_key`；手工接入的节点见 ADR-0022 与 `aero-edge config`。

## 升级

```bash
aero-midctl update            # 取 GitHub 最新版；或 aero-midctl update 1.0.2
```

流程：下载并校验 → 停服务并在线备份数据库（失败则放弃升级，旧版本不动并把服务拉回）→ 换程序并重启 →
15 秒内连续 5 次检查通过（服务 active，且已配置域名时本机 HTTPS `/health` 自检通过）才算成功，
否则自动还原旧程序并重启旧版本。服务升级前没在运行的，只换文件、保持停止。
**数据库迁移不回滚**：需要回到升级前的数据时用 `aero-midctl restore`。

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
