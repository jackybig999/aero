#!/usr/bin/env bash
# AERO 中台（aero-mid）安装/升级——从 GitHub Release 下载并校验，和 edge-install.sh 同一套做法（ADR-0016、ADR-0022）。
#
# 只做：下载同一版本的发布物并按 SHA256SUMS 校验；创建专用系统用户 aero-mid；安装 aero-mid、运维命令 aero-midctl；
# 写入 systemd 服务单元与每日备份定时器。不写域名/证书/端口配置、不安装其他软件、不改防火墙与内核参数。
# 域名、证书、端口、FEED_URL 在安装后由 `aero-midctl setup` 完成，检查通过后再启动服务。
#
# 升级时（已安装且已配置）：先对数据库做一次在线一致性备份，备份失败就放弃升级；
# 换上新程序并重启，15 秒内服务没稳定运行则还原旧程序并重启旧版本（数据库迁移不回滚，
# 需要回到升级前的数据请用 aero-midctl restore，备份路径会在输出中给出）。
#
# 部署形态（同机 / 分离）：安装脚本不区分，端口与域名由 setup 决定——本机已有程序占着 443（例如同机的 aero-edge）时
# setup 默认改用 8443 并提示“仅用于测试”；中台独占一台机器时用 443。
#
# 用法：bash mid-install.sh                   # 安装本脚本对应版本
#       AERO_VERSION=1.0.2 bash mid-install.sh
set -euo pipefail

REPO="jackybig999/aero"
VERSION="1.0.2"
VERSION="${AERO_VERSION:-$VERSION}"
BIN=/usr/local/bin/aero-mid
CLI=/usr/local/bin/aero-midctl
UNITDIR=/etc/systemd/system
ETC=/etc/aero-mid
DATA=/var/lib/aero-mid
BACKUPS=/var/backups/aero-mid
SVC_USER=aero-mid
LEGACY_DATA=/opt/aero/data   # 旧版 mid-install.sh 的数据目录（以 root 运行）

die() { echo "错误: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "需要 root 权限"
command -v systemctl >/dev/null || die "需要 systemd"
command -v curl >/dev/null || die "需要 curl"
command -v sha256sum >/dev/null || die "需要 sha256sum"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "版本号无效: $VERSION"
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "不支持的架构 $(uname -m)" ;;
esac

TMP=$(mktemp -d)
chmod 0755 "$TMP"   # 备份要让 aero-mid 用户执行下载来的新程序；里面只有公开的发布文件
UNITS=(aero-mid.service aero-mid-backup.service aero-mid-backup.timer aero-mid-certsync.service aero-mid-certsync.timer)
PREV_SAVED=0
INSTALL_DONE=0
WAS_ACTIVE=0
STOPPED=0   # 1=本脚本为备份停了服务：失败退出时要拉起
restore_prev() {
  [[ $PREV_SAVED -eq 1 ]] || return 0
  local f
  for f in "$BIN" "$CLI" "${UNITS[@]/#/$UNITDIR/}"; do
    if [[ -f "$f.prev" ]]; then mv -f "$f.prev" "$f"; fi
  done
  systemctl daemon-reload >/dev/null 2>&1 || true
}
drop_prev() { local f; for f in "$BIN" "$CLI" "${UNITS[@]/#/$UNITDIR/}"; do rm -f "$f.prev"; done; }
cleanup() {
  local rc=$?
  if [[ $INSTALL_DONE -ne 1 ]]; then
    if [[ $PREV_SAVED -eq 1 ]]; then
      restore_prev
      echo "安装未完成，已还原旧版本的程序与服务单元。" >&2
    fi
    # 备份前为了一致性停掉了服务（可能在还没替换任何文件时就失败）：把它拉回来
    if [[ $STOPPED -eq 1 ]]; then systemctl start aero-mid >/dev/null 2>&1 || true; fi
  fi
  rm -rf "$TMP"
  return $rc
}
trap cleanup EXIT

BASE="https://github.com/${REPO}/releases/download/v${VERSION}"
echo "[1/4] 下载 AERO 中台 v${VERSION}（${ARCH}）并校验..."
for f in "mid_linux_${ARCH}" aero-midctl SHA256SUMS; do
  curl -fsSL --retry 3 --connect-timeout 10 -m 300 -o "$TMP/$f" "$BASE/$f" || die "下载 $f 失败"
done
( cd "$TMP"
  for f in "mid_linux_${ARCH}" aero-midctl; do
    line=$(awk -v n="$f" '$2==n || $2=="*"n' SHA256SUMS)
    [[ -n "$line" ]] || die "SHA256SUMS 中没有 $f"
    echo "$line" | sha256sum -c --quiet - || die "$f 校验失败"
  done )
chmod 0755 "$TMP/mid_linux_${ARCH}"
GOT=$("$TMP/mid_linux_${ARCH}" -version | awk '{print $NF}')
[[ "$GOT" == "$VERSION" ]] || die "程序版本 $GOT 与 $VERSION 不一致"

echo "[2/4] 准备用户与目录..."
UPGRADE=0
[[ -f "$BIN" && -f "$ETC/mid.env" ]] && UPGRADE=1
# 旧版部署的特征：旧数据目录里有库，或存在不是本脚本写的服务单元（不含 EnvironmentFile=…/mid.env）。
# 本脚本自己写了单元但在写 mid.env 前失败的重跑不算旧版部署。
legacy_unit=0
if [[ -f "$UNITDIR/aero-mid.service" ]] && ! grep -q "^EnvironmentFile=$ETC/mid.env" "$UNITDIR/aero-mid.service"; then legacy_unit=1; fi
if [[ $UPGRADE -eq 0 ]] && { compgen -G "$LEGACY_DATA/*.db" >/dev/null || [[ $legacy_unit -eq 1 ]]; }; then
  # 旧版部署：中台以 root 运行、数据在 /opt/aero/data。直接当全新安装会覆盖旧服务单元，
  # 重启后新服务在空的 $DATA 里新建数据库和密钥，表现为“数据丢失”。
  die "检测到旧版中台部署（$LEGACY_DATA 或已有 aero-mid.service，但没有 $ETC/mid.env）。
  请先手工迁移，不要直接安装：
    1) systemctl stop aero-mid
    2) 备份旧数据：cp -a $LEGACY_DATA /root/aero-mid-legacy-backup-\$(date +%Y%m%d)
    3) 本脚本安装后，把 *.db 与 hmac.key、admin.key、cred.key 复制到 $DATA，chown $SVC_USER:$SVC_USER，*.key 改 0600
    4) aero-midctl setup --domain <域名>
  详见 docs/deploy-mid.md「从旧版部署迁移」。"
fi
systemctl is-active --quiet aero-mid 2>/dev/null && WAS_ACTIVE=1
if ! id "$SVC_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin "$SVC_USER" || die "创建用户 $SVC_USER 失败"
fi
install -d -m 0750 -o root -g "$SVC_USER" "$ETC"
install -d -m 0750 -o root -g "$SVC_USER" "$ETC/tls"
install -d -m 0700 -o "$SVC_USER" -g "$SVC_USER" "$DATA"
install -d -m 0700 -o "$SVC_USER" -g "$SVC_USER" "$BACKUPS"

if [[ $UPGRADE -eq 1 ]]; then
  echo "[3/4] 升级前备份数据库..."
  if [[ $WAS_ACTIVE -eq 1 ]]; then systemctl stop aero-mid; STOPPED=1; fi
  if compgen -G "$DATA/*.db" >/dev/null; then
    if ! BK=$(runuser -u "$SVC_USER" -- "$TMP/mid_linux_${ARCH}" backup -data "$DATA" -out "$BACKUPS" -keep 14); then
      die "备份失败，已放弃升级（旧版本未改动）"
    fi
    echo "已备份到 $BK"
  else
    echo "数据目录里没有数据库，跳过备份。"
  fi
else
  echo "[3/4] 全新安装，无需备份。"
fi

echo "[4/4] 安装程序与服务单元..."
for f in "$BIN" "$CLI" "${UNITS[@]/#/$UNITDIR/}"; do
  if [[ -f "$f" ]]; then cp -p "$f" "$f.prev"; PREV_SAVED=1; fi
done
install -m 0755 "$TMP/mid_linux_${ARCH}" "$BIN.new" || die "安装 $BIN 失败"
mv -f "$BIN.new" "$BIN" || die "替换 $BIN 失败"
install -m 0755 "$TMP/aero-midctl" "$CLI" || die "安装 $CLI 失败"

cat > "$UNITDIR/aero-mid.service" <<'UNIT'
[Unit]
Description=AERO Midplatform (aero-mid)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=aero-mid
Group=aero-mid
# 域名、证书、端口等由 aero-midctl setup 写入 mid.env（MID_PORT、MID_ARGS、可选 SSH_CRED_KEY）
EnvironmentFile=/etc/aero-mid/mid.env
ExecStart=/usr/local/bin/aero-mid -host ${MID_HOST} -port ${MID_PORT} -data /var/lib/aero-mid $MID_ARGS
Restart=always
RestartSec=5
TimeoutStopSec=45
LimitNOFILE=65535
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/aero-mid
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
UNIT

# 每日备份：以 root 运行 aero-midctl backup（内部降权跑 aero-mid backup；配置了异地目标时再推送）
cat > "$UNITDIR/aero-mid-backup.service" <<'UNIT'
[Unit]
Description=AERO Midplatform database backup

[Service]
Type=oneshot
ExecStart=/usr/local/bin/aero-midctl backup
UNIT
cat > "$UNITDIR/aero-mid-backup.timer" <<'UNIT'
[Unit]
Description=Daily AERO Midplatform database backup

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
UNIT
# 证书同步：acme.sh 续期后把新证书复制给 aero-mid 用户读（中台读文件自动热加载）
cat > "$UNITDIR/aero-mid-certsync.service" <<'UNIT'
[Unit]
Description=Sync TLS certificate for AERO Midplatform

[Service]
Type=oneshot
ExecStart=/usr/local/bin/aero-midctl cert-sync
UNIT
cat > "$UNITDIR/aero-mid-certsync.timer" <<'UNIT'
[Unit]
Description=Daily TLS certificate sync for AERO Midplatform

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload

if [[ $UPGRADE -eq 1 ]]; then
  systemctl enable --now aero-mid-backup.timer aero-mid-certsync.timer >/dev/null 2>&1 || true
  # 升级：启动新版本并确认它稳定运行（15 秒内持续 active），否则还原旧版本
  ok=0
  if [[ $WAS_ACTIVE -eq 0 ]]; then
    # 升级前服务没在运行：保持停止，只换文件（需要时 aero-midctl start）
    INSTALL_DONE=1
    drop_prev
    echo "已升级到 v${VERSION}（服务当前未运行，保持停止；需要时执行: aero-midctl start）。"
    exit 0
  fi
  # 稳定 = 15 秒内连续 5 次检查都通过：服务 active，且（已配置域名时）本机 HTTPS /health 自检通过。
  mdomain=$(sed -n 's/^MID_DOMAIN=//p' "$ETC/mid.env" | tail -1)
  mport=$(sed -n 's/^MID_PORT=//p' "$ETC/mid.env" | tail -1)
  healthy() {
    systemctl is-active --quiet aero-mid || return 1
    [[ -z "$mdomain" ]] && return 0
    curl -fsS --connect-timeout 3 -m 5 --resolve "$mdomain:${mport:-443}:127.0.0.1" "https://$mdomain:${mport:-443}/health" >/dev/null 2>&1
  }
  if systemctl restart aero-mid 2>/dev/null; then
    for _ in $(seq 1 15); do
      sleep 1
      healthy && ok=$((ok + 1)) || ok=0
      [[ $ok -ge 5 ]] && break
    done
  fi
  if [[ $ok -lt 5 ]]; then
    restore_prev
    INSTALL_DONE=1
    systemctl restart aero-mid >/dev/null 2>&1 || true   # 尽力用还原后的旧版本拉起
    echo "新版本 v${VERSION} 没有稳定运行，已还原旧版本的程序与服务单元并重启。请查看: journalctl -u aero-mid -n 40" >&2
    echo "数据库迁移不会回滚；如需回到升级前的数据：aero-midctl restore（备份在 $BACKUPS）。" >&2
    exit 1
  fi
  INSTALL_DONE=1
  drop_prev
  echo "已升级到 v${VERSION} 并稳定运行。"
else
  INSTALL_DONE=1
  drop_prev
  [[ -f "$ETC/mid.env" ]] || cat > "$ETC/mid.env" <<ENV
# aero-midctl setup 会改写 MID_PORT 与 MID_ARGS，其余行保持原样。
MID_HOST=0.0.0.0
MID_PORT=443
MID_ARGS=
# 取消注释并填入 32 位以上随机串，可固定结算账户/SSH 凭据的主密钥（不写则自动生成 ${DATA}/cred.key）。
# 正式环境建议设置，并把它和数据库备份分开保管：备份泄漏不应连带密钥。
#SSH_CRED_KEY=
ENV
  chown root:root "$ETC/mid.env"; chmod 0600 "$ETC/mid.env"   # systemd 以 root 读取 EnvironmentFile，服务用户不需要读它
  systemctl enable aero-mid-backup.timer aero-mid-certsync.timer >/dev/null 2>&1 || true
  echo "已安装 AERO 中台 v${VERSION}。服务尚未启动。"
  echo "下一步：aero-midctl setup --domain <中台域名>（需要该域名的有效证书；同机有 aero-edge 时自动改用 8443，仅用于测试）。"
  echo "命令一览：aero-midctl help"
fi
