#!/usr/bin/env bash
# 中台安装/运维脚本的隔离测试：路径改写到临时目录 + 假 curl/systemctl/useradd/runuser，不碰宿主。
# 覆盖：全新安装、校验失败、升级（备份、替换）、备份失败放弃升级、升级后不稳定回滚、setup、backup、restore、keys。
# 需要 root（被测脚本检查 EUID）与 python3（造种子数据库）；条件不满足时跳过并返回 0。
set -u
cd "$(dirname "$0")/.."
[[ $EUID -eq 0 ]] || { echo "test-mid-scripts: 需要 root，跳过"; exit 0; }
command -v python3 >/dev/null || { echo "test-mid-scripts: 需要 python3，跳过"; exit 0; }

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
R=$T/root FIX=$T/fix FB=$T/fakebin
fails=0
fail() { echo "  FAIL: $*"; fails=$((fails + 1)); }
check() { local msg="$1"; shift; if "$@" >/dev/null 2>&1; then echo "  ok: $msg"; else fail "$msg"; fi; }

# 固定件：真实的 aero-mid（要用它的 backup 子命令）、真实脚本
mkdir -p "$FIX" "$FB"
VER=$(tr -d ' \r\n' < VERSION)
go build -o "$FIX/mid_linux_amd64" ./cmd/sub || { echo "构建 aero-mid 失败"; exit 1; }
cp deploy/aero-midctl "$FIX/aero-midctl"
rewrite() { # 把脚本里的系统路径改写到 $R 下
  sed -e "s#/usr/local/bin#$R/bin#g" -e "s#/etc/systemd/system#$R/unit#g" -e "s#/etc/aero-mid#$R/etc#g" \
      -e "s#/var/lib/aero-mid#$R/var#g" -e "s#/var/backups/aero-mid#$R/bk#g" -e "s#/opt/aero/data#$R/opt/data#g" "$1"
}
rewrite deploy/aero-midctl > "$FIX/aero-midctl"
rewrite deploy/mid-install.sh > "$FIX/mid-install.sh"
cp "$FIX/mid-install.sh" "$T/inst.sh"
( cd "$FIX" && sha256sum mid_linux_amd64 aero-midctl mid-install.sh > SHA256SUMS )

python3 -I - "$T/seed.db" <<'EOF'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("CREATE TABLE t(v TEXT)"); c.execute("INSERT INTO t VALUES ('seed')"); c.commit(); c.close()
EOF

cat > "$FB/curl" <<EOF
#!/usr/bin/env bash
out=""; url=""
while [[ \$# -gt 0 ]]; do case "\$1" in -o) out="\$2"; shift 2 ;; --resolve|-m|--retry|--connect-timeout) shift 2 ;; -*) shift ;; *) url="\$1"; shift ;; esac; done
[[ -z "\$out" ]] && exit \${FAKE_HEALTH_RC:-0}
[[ -f "$FIX/\$(basename "\$url")" ]] || exit 22
cp "$FIX/\$(basename "\$url")" "\$out"
EOF
cat > "$FB/systemctl" <<EOF
#!/usr/bin/env bash
echo "systemctl \$*" >> $T/sysctl.log
case "\$1" in
  is-active) if [[ -n "\${FAKE_UNSTABLE:-}" && -f $T/restarted ]]; then echo failed; exit 3; fi
             if [[ -f $T/active ]]; then echo active; exit 0; fi
             echo \${FAKE_STATE:-inactive}; exit 3 ;;
  start|restart) touch $T/restarted $T/active ;;
  stop) rm -f $T/active ;;
  *) exit 0 ;;
esac
EOF
printf '#!/usr/bin/env bash\nexit 0\n' > "$FB/useradd"
printf '#!/usr/bin/env bash\nexit 0\n' > "$FB/chown"
cat > "$FB/id" <<'EOF'
#!/usr/bin/env bash
[[ "$1" == aero-mid ]] && exit 0
exec /usr/bin/id "$@"
EOF
cat > "$FB/runuser" <<'EOF'
#!/usr/bin/env bash
# 模拟降权：目标程序所在的每一级目录都必须对“其他用户”可进入（o+x），否则像真实的 runuser 一样失败
shift 3   # runuser -u 用户 --
d=$(dirname "$(readlink -f "$1")")
while [[ "$d" != / && "$d" != "$FAKE_TOP" ]]; do   # 只检查测试根目录以下的各级（根目录本身是 mktemp 的 0700）
  perm=$(stat -c %a "$d")
  [[ $((perm % 10 & 1)) -eq 1 ]] || { echo "runuser: $1: Permission denied（$d 权限 $perm）" >&2; exit 126; }
  d=$(dirname "$d")
done
exec "$@"
EOF
printf '#!/usr/bin/env bash\nexit 0\n' > "$FB/sleep"
cat > "$FB/install" <<'EOF'
#!/usr/bin/env bash
# 去掉 -o/-g（假用户不存在）后交给真正的 install
args=(); while [[ $# -gt 0 ]]; do case "$1" in -o|-g) shift 2 ;; *) args+=("$1"); shift ;; esac; done
exec /usr/bin/install "${args[@]}"
EOF
cat > "$FB/ss" <<'EOF'
#!/usr/bin/env bash
[[ -n "${FAKE_443_BUSY:-}" ]] && echo "LISTEN 0 4096 0.0.0.0:443 0.0.0.0:*"
exit 0
EOF
chmod +x "$FB"/*

new_root() { rm -rf "$R" "$T/sysctl.log" "$T/active" "$T/restarted"; mkdir -p "$R"/{bin,unit,etc,var,bk,opt}; }
make_db() { cp "$T/seed.db" "$1/aero.db"; }
mkdir -p "$T/tmp"; chmod 0755 "$T/tmp"
export PATH="$FB:$PATH" AERO_VERSION="$VER" TMPDIR="$T/tmp" FAKE_TOP="$T"
run_install() { bash "$T/inst.sh" > "$T/out.log" 2>&1; echo $?; }

echo "== 场景 1：全新安装"
new_root
rc=$(run_install)
check "退出码 0" test "$rc" = 0
check "程序已安装" test -x "$R/bin/aero-mid"
check "运维命令已安装" test -x "$R/bin/aero-midctl"
check "服务单元以专用用户运行" grep -q '^User=aero-mid' "$R/unit/aero-mid.service"
check "单元有隔离选项" grep -q '^NoNewPrivileges=true' "$R/unit/aero-mid.service"
check "备份定时器已写入" test -f "$R/unit/aero-mid-backup.timer"
check "mid.env 已生成且不含明文密钥" bash -c "grep -q '^MID_PORT=443' '$R/etc/mid.env' && ! grep -Eq '^SSH_CRED_KEY=.' '$R/etc/mid.env'"
check "mid.env 权限 600（服务用户无需读它）" test "$(stat -c %a "$R/etc/mid.env")" = 600
check "全新安装不启动服务" test ! -f "$T/active"
check "没有遗留 .prev 文件" bash -c "! ls '$R'/bin/*.prev '$R'/unit/*.prev"

echo "== 场景 2：校验失败拒绝安装"
new_root
cp "$FIX/SHA256SUMS" "$T/SHA256SUMS.bak"
sed -i 's/^[0-9a-f]\{64\}/0000000000000000000000000000000000000000000000000000000000000000/' "$FIX/SHA256SUMS"
rc=$(run_install)
check "退出码非 0" test "$rc" != 0
check "没有安装程序" test ! -e "$R/bin/aero-mid"
cp "$T/SHA256SUMS.bak" "$FIX/SHA256SUMS"

echo "== 场景 3：升级（有数据库，服务运行中）"
new_root; run_install >/dev/null
make_db "$R/var"; touch "$T/active"; rm -f "$T/restarted"
echo OLDBIN > "$R/bin/aero-mid"; chmod +x "$R/bin/aero-mid"
rc=$(run_install)
check "退出码 0" test "$rc" = 0
check "升级前已备份" bash -c "ls '$R'/bk/*/aero.db"
check "备份副本是有效 SQLite" bash -c "head -c 15 \$(ls '$R'/bk/*/aero.db | head -1) | grep -q 'SQLite format 3'"
check "程序已换成新版本" bash -c "'$R/bin/aero-mid' -version | grep -q '$VER'"
check "升级后服务在运行" test -f "$T/active"
check "没有遗留 .prev 文件" bash -c "! ls '$R'/bin/*.prev '$R'/unit/*.prev"

echo "== 场景 4：备份失败 → 放弃升级，旧程序不动，服务被拉回"
new_root; run_install >/dev/null
echo "not a database, just text to break the backup" > "$R/var/aero.db"
touch "$T/active"; rm -f "$T/restarted"
echo OLDBIN > "$R/bin/aero-mid"; chmod +x "$R/bin/aero-mid"
rc=$(run_install)
check "退出码非 0" test "$rc" != 0
check "旧程序保持不变" grep -q OLDBIN "$R/bin/aero-mid"
check "服务被重新启动" test -f "$T/active"
check "没有半成品备份目录" bash -c "[ -z \"\$(ls -A '$R'/bk)\" ]"

echo "== 场景 5：升级后新版本不稳定 → 还原旧程序"
new_root; run_install >/dev/null
make_db "$R/var"; touch "$T/active"; rm -f "$T/restarted"
echo OLDBIN > "$R/bin/aero-mid"; chmod +x "$R/bin/aero-mid"; echo OLDUNIT > "$R/unit/aero-mid.service"
export FAKE_UNSTABLE=1
rc=$(run_install)
unset FAKE_UNSTABLE
check "退出码非 0" test "$rc" != 0
check "旧程序已还原" grep -q OLDBIN "$R/bin/aero-mid"
check "旧服务单元已还原" grep -q OLDUNIT "$R/unit/aero-mid.service"
check "升级前的备份仍在" bash -c "ls '$R'/bk/*/aero.db"

echo "== 场景 5b：新版本 active 但 HTTPS 自检不过 → 还原"
new_root; run_install >/dev/null
echo "MID_DOMAIN=mid.example.com" >> "$R/etc/mid.env"
make_db "$R/var"; touch "$T/active"; rm -f "$T/restarted"
echo OLDBIN > "$R/bin/aero-mid"; chmod +x "$R/bin/aero-mid"
export FAKE_HEALTH_RC=1
rc=$(run_install)
unset FAKE_HEALTH_RC
check "退出码非 0" test "$rc" != 0
check "旧程序已还原" grep -q OLDBIN "$R/bin/aero-mid"

echo "== 场景 7：旧版部署（/opt/aero/data 有数据库）拒绝当全新安装"
new_root
mkdir -p "$R/opt/data"; cp "$T/seed.db" "$R/opt/data/aero.db"
rc=$(run_install)
check "退出码非 0" test "$rc" != 0
check "没有覆盖服务单元" test ! -e "$R/unit/aero-mid.service"
check "提示了迁移" grep -q "旧版中台部署" "$T/out.log"

echo "== 场景 6：aero-midctl setup / backup / restore / keys"
new_root; run_install >/dev/null
CTL="bash $R/bin/aero-midctl"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$T/k.pem" -out "$T/c.pem" -days 2 -subj "/CN=mid.example.com" 2>/dev/null
FAKE_443_BUSY=1 $CTL setup --domain mid.example.com --cert "$T/c.pem" --key "$T/k.pem" > "$T/setup.log" 2>&1
check "443 被占用时自动选 8443" grep -q '^MID_PORT=8443' "$R/etc/mid.env"
check "FEED_URL 带端口" grep -q 'feed-url https://mid.example.com:8443/v1/edge/feed' "$R/etc/mid.env"
check "证书已安装给服务用户" test -f "$R/etc/tls/fullchain.pem"
$CTL setup --domain mid.example.com --port 443 --cert "$T/c.pem" --key "$T/k.pem" > "$T/setup2.log" 2>&1
check "指定 443 时 FEED_URL 不带端口" grep -q 'feed-url https://mid.example.com/v1/edge/feed' "$R/etc/mid.env"
$CTL setup --domain 'bad domain' --cert "$T/c.pem" --key "$T/k.pem" > /dev/null 2>&1
check "非法域名被拒绝" test $? -ne 0
echo "SSH_CRED_KEY=keepme-0123456789" >> "$R/etc/mid.env"
$CTL setup --domain mid.example.com --port 443 --cert "$T/c.pem" --key "$T/k.pem" > /dev/null 2>&1
check "setup 保留已有的 SSH_CRED_KEY 且 mid.env 仍是 600" bash -c "grep -q '^SSH_CRED_KEY=keepme-0123456789' '$R/etc/mid.env' && test \"\$(stat -c %a '$R/etc/mid.env')\" = 600"
printf 'LASTLINE=nonewline' >> "$R/etc/mid.env"   # 末尾没有换行
$CTL setup --domain mid.example.com --port 443 --cert "$T/c.pem" --key "$T/k.pem" > /dev/null 2>&1
check "mid.env 末尾无换行时新键不粘连" bash -c "grep -qx 'LASTLINE=nonewline' '$R/etc/mid.env' && grep -q '^MID_DOMAIN=mid.example.com' '$R/etc/mid.env'"
AERO_MID_HEALTH_TRIES=1 FAKE_HEALTH_RC=1 $CTL setup --domain mid.example.com --port 443 --cert "$T/c.pem" --key "$T/k.pem" > /dev/null 2>&1
check "HTTPS 自检失败时 setup 返回非 0" test $? -ne 0
make_db "$R/var"; echo hmackey > "$R/var/hmac.key"
$CTL backup > "$T/bk.log" 2>&1
check "手动备份成功" bash -c "ls '$R'/bk/*/aero.db"
check "备份不含密钥" bash -c "! ls '$R'/bk/*/hmac.key"
echo 'mutated' > "$R/var/aero.db"
STAMP=$(ls -1 "$R/bk" | head -1)
AERO_YES=1 $CTL restore "$STAMP" > "$T/restore.log" 2>&1
check "恢复后数据库是有效 SQLite" bash -c "head -c 15 '$R/var/aero.db' | grep -q 'SQLite format 3'"
check "恢复后内容是备份时的数据（seed）" bash -c "python3 -I -c \"import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute('select v from t').fetchone()[0])\" '$R/var/aero.db' | grep -qx seed"
check "恢复前的数据被保留" bash -c "grep -rq mutated '$R'/var/pre-restore-*/"
# 备份文件损坏：必须在动任何东西之前拒绝，当前数据原样保留
mkdir -p "$R/bk/20990101T000000Z"; echo "garbage garbage garbage garbage" > "$R/bk/20990101T000000Z/aero.db"
cp "$R/var/aero.db" "$T/before.db"
AERO_YES=1 $CTL restore 20990101T000000Z > /dev/null 2>&1
check "损坏的备份被拒绝且当前数据不变" cmp -s "$T/before.db" "$R/var/aero.db"
# 崩溃循环（is-active 报 activating）时也必须先 stop，恢复后要重新拉起
rm -f "$T/active" "$T/sysctl.log"
STAMP2=$(ls -1 "$R/bk" | grep -E '^2026' | head -1)
FAKE_STATE=activating AERO_YES=1 $CTL restore "$STAMP2" > /dev/null 2>&1
check "崩溃循环时恢复也先停服务" grep -q '^systemctl stop aero-mid' "$T/sysctl.log"
check "崩溃循环的服务恢复后被拉起" test -f "$T/active"
$CTL restore /nonexistent > /dev/null 2>&1
check "恢复不存在的备份被拒绝" test $? -ne 0
$CTL keys "$T/keys.tgz" > /dev/null 2>&1
check "keys 导出成功且权限 600" bash -c "test \"\$(stat -c %a '$T/keys.tgz')\" = 600 && tar tzf '$T/keys.tgz' | grep -q hmac.key"
$CTL keys "$T/keys.tgz" > /dev/null 2>&1
check "keys 不覆盖已有文件" test $? -ne 0

echo
if [[ $fails -eq 0 ]]; then echo "test-mid-scripts: 全部通过"; else echo "test-mid-scripts: $fails 项失败"; exit 1; fi
