# 中台（aero-mid）部署与运维

中台与节点独立部署（ADR-0016）。正式环境中台独占一台机器用 443；与节点同机只适合测试（自动改用 8443，节点被封时中台一起失联）。
**中台须直连**，不要放在反向代理或 CDN 后面：登录与回调按来源 IP 限速，代理后面所有人会共用一个限额。

## 安装

域名解析到本机，80 端口空闲并装好 `socat`（签发证书用；已有 acme.sh 或 certbot 证书则都不需要）。安装命令见 README。
只装不配置：`./aero-mid install`，之后 `aero-mid setup --domain <域名> [--email <邮箱>] [--port N] [--cert F --key F]`。
`setup` 可重复执行，换域名就用新域名再跑一次，然后让各节点的账户下发地址跟上（中台“安装/升级”一次节点），
客户端“账号登录”里填的中台地址也要改。

```bash
aero-mid status
aero-mid admin-password      # 管理员 admin 的初始密码；登录后修改并删除该文件
```

证书续期后每日定时任务把新证书交给中台，无需重启。

## 账号、套餐与收款

全部在管理页操作：“套餐”增改与上下架，“账本”看订单、流水与收款渠道，“用户”里赠送套餐、停用、注销、改密码、
重置订阅链接、换节点。收款目前只有人工确认渠道（用户按付款说明转账，管理员确认到账）。
管理员账号 `admin` 首次启动时创建，并自带一个下架的长期不限量套餐。

## 节点

先把节点域名解析到节点 IP（Cloudflare 灰云），再在管理页“添加 VPS”。中台自动安装同一版本的节点程序、签发证书
（需要 `setup --email`）、配置账户下发并验收；进度与失败原因在任务列表，处理后点“重试”。中台不在节点上装系统软件。

- 每个账户一台主节点、一台备用。主节点故障时客户端改用备用；中台**不自动迁移账户**，需要时在“用户”页换节点。
- 流量由各节点分别限额，中台不汇总用量。
- “一键逐台升级节点”把版本与中台不同的节点依次装成中台版本，任一台失败即停。先升级中台。
- 告警发 Telegram：`aero-mid telegram`（按提示输入，先发测试消息）；`aero-mid telegram off` 关闭。

## 升级与卸载

```bash
aero-mid update            # 或 aero-mid update 3.1.0
aero-mid uninstall         # 默认保留数据与备份；--purge 一并删除
```

升级先备份数据库，新版本 15 秒内没有稳定运行就还原旧程序与节点清单。回退见 `rollback.md`。

## 备份与恢复

- 每日自动备份到 `/var/backups/aero-mid/<UTC 时间戳>/`，保留 14 份。内容是数据库与节点清单
  （`vps.json`、`aero_endpoints.json`、`ssh_known_hosts.json`），**不含密钥**；节点管理密钥在清单里是加密的。
- 异地备份：`/etc/aero-mid/mid.env` 里设 `MID_BACKUP_REMOTE=user@host:/path`（需要 rsync，可选 `MID_BACKUP_KEY=<私钥>`）。
- **密钥单独备份**：`aero-mid keys /安全位置/mid-keys.tgz`，存离线介质，不要和数据库备份放一起。
  丢失 `cred.key` 解不开 SSH 凭据与节点管理密钥；丢失 `pay.key` 打不开账务库；丢失 `token-signing.key` 须重装全部节点。
  也可以在**首次启动前**在 `mid.env` 设 `SSH_CRED_KEY` 代替 `cred.key`；登记过节点后不能新增或更换。
- 恢复：`aero-mid backups` 查看，`aero-mid restore <时间戳>`。当前数据库移到 `pre-restore-<时间>/`；节点清单只补缺失的、
  不覆盖现有的。补回旧清单后，备份之后装过或升级过的节点要逐台重新安装。定期做一次恢复演练。

## 换机器

1. 旧机 `aero-mid backup` 与 `aero-mid keys`，停服务（`aero-mid stop`），把最新备份目录与密钥包搬到新机。
2. 新机安装（不带 `--domain`），把密钥文件放进 `/var/lib/aero-mid/`，`chown aero-mid:aero-mid`、`chmod 0600`。
3. `aero-mid restore <备份目录>`，改 DNS，`aero-mid setup --domain <域名>`。

## 容量与隔离

单实例 SQLite，不能多机并行写；没有压测数据，不承诺用户数上限。服务以专用用户运行，`ProtectSystem=strict`，只能写数据目录。
