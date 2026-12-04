#!/usr/bin/env bash
# AERO Edge 安装/升级（只安装服务端本身，ADR-0016）
#
# 只做三件事：下载同一版本的发布物并按 SHA256SUMS 校验；安装 aero-edge、运维命令 aero 与卸载脚本；
# 写入 systemd 服务单元。不写 edge 配置、不安装其他软件、不改防火墙与内核参数。
# 证书、WARP、端口、管理密钥、控制台管理员账号在安装后由 `aero setup` 在本机完成，检查通过后再启动服务。
# 升级时：旧版本没有控制台管理员账号，则用新版本创建一个并只显示一次（ADR-0021）；
# 新版本检查不通过（或安装中途失败）会还原旧的 aero-edge、aero、卸载脚本与服务单元，避免服务重启后跑起一个配置不兼容的新程序。
#
# 用法：bash edge-install.sh            # 安装本脚本对应版本
#       AERO_VERSION=1.4.1 bash edge-install.sh
set -euo pipefail

REPO="jackybig999/aero"
VERSION="1.0.1"
VERSION="${AERO_VERSION:-$VERSION}"
BIN=/usr/local/bin/aero-edge
CLI=/usr/local/bin/aero
LIBDIR=/usr/local/lib/aero
UNIT=/etc/systemd/system/aero-edge.service
CONFIG=/etc/aero/edge.json

die() { echo "错误: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "需要 root 权限"
command -v systemctl >/dev/null || die "需要 systemd"
command -v curl >/dev/null || die "需要 curl"
command -v sha256sum >/dev/null || die "需要 sha256sum"
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "不支持的架构 $(uname -m)" ;;
esac

TMP=$(mktemp -d)
PREV_SAVED=0   # 1=已保存旧文件（*.prev）；INSTALL_DONE=1=安装成功，不再回滚
INSTALL_DONE=0
restore_prev() {
  [[ $PREV_SAVED -eq 1 ]] || return 0
  local f
  local f restored=0
  for f in "$BIN" "$CLI" "$LIBDIR/edge-uninstall.sh" "$UNIT"; do
    if [[ -f "$f.prev" ]]; then mv -f "$f.prev" "$f"; restored=1; fi
  done
  [[ $restored -eq 1 ]] && systemctl daemon-reload >/dev/null 2>&1
  return 0
}
cleanup() {
  local rc=$?
  if [[ $INSTALL_DONE -ne 1 && $PREV_SAVED -eq 1 ]]; then
    restore_prev && echo "安装未完成，已还原旧版本的 aero-edge、aero、卸载脚本与服务单元。" >&2
  fi
  rm -rf "$TMP"
  return $rc
}
trap cleanup EXIT
BASE="https://github.com/${REPO}/releases/download/v${VERSION}"
echo "[1/3] 下载 AERO Edge v${VERSION}（${ARCH}）并校验..."
for f in "edge_linux_${ARCH}" aero edge-uninstall.sh SHA256SUMS; do
  curl -fsSL --retry 3 -o "$TMP/$f" "$BASE/$f" || die "下载 $f 失败"
done
( cd "$TMP"
  for f in "edge_linux_${ARCH}" aero edge-uninstall.sh; do
    line=$(awk -v n="$f" '$2==n || $2=="*"n' SHA256SUMS)
    [[ -n "$line" ]] || die "SHA256SUMS 中没有 $f"
    echo "$line" | sha256sum -c --quiet - || die "$f 校验失败"
  done )
chmod 0755 "$TMP/edge_linux_${ARCH}"
GOT=$("$TMP/edge_linux_${ARCH}" -version | awk '{print $2}')
[[ "$GOT" == "$VERSION" ]] || die "程序版本 $GOT 与 $VERSION 不一致"

echo "[2/3] 安装程序..."
# UPGRADE=1：已安装且已有配置（含服务暂时停止或在自动重启中的节点）→ 升级路径：检查、失败回滚、补管理员账号；
# ACTIVE=1：服务正在运行才在检查通过后重启；停止的服务保持停止。
UPGRADE=0
ACTIVE=0
systemctl is-active --quiet aero-edge 2>/dev/null && ACTIVE=1
[[ -f "$BIN" && -f "$CONFIG" ]] && UPGRADE=1
install -d -m 0755 "$LIBDIR"
if [[ -f "$BIN" ]]; then   # 先保存旧文件，失败时还原
  for f in "$BIN" "$CLI" "$LIBDIR/edge-uninstall.sh" "$UNIT"; do
    [[ -f "$f" ]] && cp -p "$f" "$f.prev"
  done
  PREV_SAVED=1
fi
install -m 0755 "$TMP/edge_linux_${ARCH}" "$BIN.new" && mv -f "$BIN.new" "$BIN"
install -m 0755 "$TMP/aero" "$CLI"
install -m 0755 "$TMP/edge-uninstall.sh" "$LIBDIR/edge-uninstall.sh"
install -d -m 0700 /etc/aero

echo "[3/3] 写入 systemd 服务单元..."
cat > "$UNIT" <<'UNIT'
[Unit]
Description=AERO Edge Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/aero-edge -config /etc/aero/edge.json
# 退出（含崩溃）后还原宿主：删除 edge 自己的转发规则、还原 ip_forward（ADR-0012）
ExecStopPost=/usr/local/bin/aero-edge cleanup-host -config /etc/aero/edge.json
Restart=always
RestartSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload

if [[ $UPGRADE -eq 1 ]]; then
  if "$BIN" check -config "$CONFIG"; then
    # 检查通过后：旧版本没有控制台管理员账号则创建一个并只显示一次（已有账号不动）。
    if ! "$BIN" admin show -config "$CONFIG" >/dev/null 2>&1; then
      if admin_out=$("$BIN" admin init -config "$CONFIG" 2>&1); then
        echo "已创建控制台管理员账号（只显示这一次，请保存；忘记密码用 aero admin passwd 重置）："
        echo "$admin_out" | sed -e 's/^ADMIN_USERNAME=/  用户名: /' -e 's/^ADMIN_PASSWORD=/  密码:   /'
      else
        echo "警告：创建控制台管理员账号失败：$admin_out" >&2
        echo "      请稍后执行 aero admin init。" >&2
      fi
    fi
    if [[ $ACTIVE -eq 1 ]]; then
      if ! systemctl restart aero-edge; then
        restore_prev
        INSTALL_DONE=1
        systemctl restart aero-edge >/dev/null 2>&1 || true   # 尽力用还原后的旧版本重新拉起
        echo "重启服务失败，已还原旧版本的 aero-edge、aero、卸载脚本与服务单元。请查看: journalctl -u aero-edge -n 30" >&2
        exit 1
      fi
      INSTALL_DONE=1
      rm -f "$BIN.prev" "$CLI.prev" "$LIBDIR/edge-uninstall.sh.prev" "$UNIT.prev"
      echo "已升级到 v${VERSION} 并重启服务。"
    else
      INSTALL_DONE=1
      rm -f "$BIN.prev" "$CLI.prev" "$LIBDIR/edge-uninstall.sh.prev" "$UNIT.prev"
      echo "已升级到 v${VERSION}（服务当前未运行，保持停止；需要时执行: aero start）。"
    fi
    echo "提示：往返长、有随机丢包的链路上网页/下载/AI 很慢时，执行 aero cc lossy 开启对随机丢包不敏感的拥塞控制；aero cc cubic 回退。"
  else
    restore_prev
    INSTALL_DONE=1
    echo "新版本 v${VERSION} 的检查未通过，已还原旧版本的 aero-edge、aero、卸载脚本与服务单元；服务保持运行旧进程。" >&2
    echo "请把上面 FAIL 项发给维护者，或修复配置后重新执行本脚本。" >&2
    exit 1
  fi
else
  INSTALL_DONE=1
  rm -f "$BIN.prev" "$CLI.prev" "$LIBDIR/edge-uninstall.sh.prev" "$UNIT.prev"
  echo "已安装 AERO Edge v${VERSION}。服务尚未启动。"
  echo "下一步：输入 aero 打开功能菜单，选 1「配置向导」（域名、证书、可选 WARP、端口、管理密钥、控制台管理员账号），检查通过后自动启动服务。"
  echo "也可直接运行 aero setup；aero help 查看全部命令。"
fi
