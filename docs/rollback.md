# 回退到上一个版本

**当前基线是 1.0.7**（提交 `8dc5991`，标签 `v1.0.7`）。2026-12-10 负责人决定不再以 1.0.3 作为回滚基线，`rollback-base-1.0.3` 标记已取消；`v1.0.3` 的标签与 Release 作为普通历史版本保留，不再有特殊保护。

1.0.8 退回 1.0.7：持久化格式没有变化，不涉及数据迁移；唯一的行为差别是服务端未显式设置 `congestion_control` 的节点，退回后默认变回 `cubic`（1.0.8 起默认 `lossy`）。

以后每次发布前，先在节点上用 `aero update <版本>` 升级；出问题就用同一条命令退回到上一个已发布的版本。退回前先看该版本到当前版本之间有没有改过持久化格式（token、数据库、配置键、订阅格式）；发布说明（`RELEASE_NOTES.md`）里会写明，没写就按“有改动”处理，先备份数据目录。

## 服务端（节点）

```bash
aero update <版本号>     # 例如 1.0.7
aero status              # 确认版本、各项检查 OK
```

`aero update <版本>` 会下载该版本的 `edge-install.sh` 并按 `SHA256SUMS` 校验，升级失败会自动还原。手动备份过的节点，也可以直接还原备份目录里的 `aero-edge`、`aero` 与 `etc-aero`。

## 客户端（Windows）

从 `https://github.com/jackybig999/aero/releases` 下载目标版本的 `aeroprot_win_amd64.zip`（客户端）或 `aeroos_win_amd64.exe`（桌面端），退出现有程序后覆盖安装。用户数据在各自的数据目录里，覆盖程序文件不会清除。

## 中台

`aero-midctl` 同样支持指定版本重装；升级前会强制备份数据库。
