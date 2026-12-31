# 回退

## 4.0.0 退回 3.2.1

持久化格式没有变化，不用恢复数据。节点和客户端要一起退（新旧混搭没有测过）。

3.2.1 的发布页和远端标签已删除，`aero update 3.2.1` 与 `aero-mid update 3.2.1` 不能用。改用事先存下的 3.2.1 发布资产（维护者本机归档，含 `SHA256SUMS`）。

- 节点与中台：把 `edge_linux_<架构>`、`mid_linux_<架构>`（架构为 `amd64` 或 `arm64`）和 `SHA256SUMS` 传到服务器的同一个空目录，在该目录里以 root 执行（以 amd64 为例）：
  ```bash
  sha256sum -c --ignore-missing SHA256SUMS   # 两个文件都显示 OK 才继续
  chmod +x edge_linux_amd64 mid_linux_amd64
  ./edge_linux_amd64 install
  ./mid_linux_amd64 install
  ```
  `install` 就是 `update` 下载完之后执行的那一步，检查不过时同样自动还原。
- 客户端：装回归档里的 3.2.1 程序（Windows 为 `aeroprot_win_amd64.zip`）。

这套步骤是按 3.2.1 的安装代码写的，没有实际演练过。

3.2.1 节点没有显式设置 `congestion_control` 时用 `lossy`；升级前配置里写过的值原样保留并重新生效。

下面两节只作记录：3.1.1、3.0.0 的发布页也已删除，其中的 `update` 命令不能用了。

## 3.2.0 退回 3.1.1

节点 `aero update 3.1.1`，中台 `aero-mid update 3.1.1`，客户端装回 3.1.1。

**中台改过管理员用户名的，退回前先在后台改回 `admin`**：3.1.1 按这个名字找管理员，找不到会用初始密码另建一个。

## 3.1.0 退回 3.0.0

持久化格式没有变化，不用恢复数据。

- 节点：`aero update 3.0.0`
- 中台：`aero-mid update 3.0.0`
- 客户端：装回 3.0.0 的程序。

两条命令会下载 3.0.0 自己的安装脚本执行。退回后 `aero`、`aero-midctl` 变回 3.0.0 的脚本，命令以当时版本为准。
描述文件链接（`.mobileconfig`）在 3.0.0 节点上不可用，已安装的描述文件仍能连接。

## 升级失败

`install`（以及 `update`）在新版本检查不通过或没有稳定运行时自动还原旧程序；中台同时放回升级前的节点清单。
数据库迁移不自动回滚，需要时用 `aero-mid restore <时间戳>`（见 `deploy-mid.md`）。
