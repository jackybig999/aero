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
rewrite deploy/aero | sed "s#^ACME_HOME=/root/.acme.sh#ACME_HOME=$T/acme#" > "$T/aero"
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
  start|restart) touch $T/restarted $T/active
    # 模拟新版本启动时改写节点清单
    if [[ -n "\${FAKE_UNSTABLE:-}" && -f $R/var/aero_endpoints.json ]] && ! grep -q OLDBIN $R/bin/aero-mid; then echo '{"v":"new"}' > $R/var/aero_endpoints.json; fi ;;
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
[[ -n "${FAKE_80_BUSY:-}" ]] && echo "LISTEN 0 4096 0.0.0.0:80 0.0.0.0:*"
exit 0
EOF
cat > "$FB/aero-edge-fake" <<EOF
#!/usr/bin/env bash
case "\$*" in
  *-version*) echo "aero-edge $VER" ;;
  *"get domain"*) [[ -n "\${FAKE_NO_DOMAIN:-}" ]] || echo node.example.com ;;
esac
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
echo '{"v":"old"}' > "$R/var/aero_endpoints.json"
export FAKE_UNSTABLE=1
rc=$(run_install)
unset FAKE_UNSTABLE
check "退出码非 0" test "$rc" != 0
check "旧程序已还原" grep -q OLDBIN "$R/bin/aero-mid"
check "旧服务单元已还原" grep -q OLDUNIT "$R/unit/aero-mid.service"
check "升级前的备份仍在" bash -c "ls '$R'/bk/*/aero.db"
check "节点清单放回升级前的版本" grep -q old "$R/var/aero_endpoints.json"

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

# telegram：格式不对不写；测试消息发不出去不保存（真实 aero-mid 访问不到假 token）；off 清空
printf 'bad\n1\n' | $CTL telegram > "$T/tg.log" 2>&1
check "telegram 拒绝格式不对的 token" bash -c "! grep -q '^AERO_TG_BOT_TOKEN=' '$R/etc/mid.env'"
printf '#!/usr/bin/env bash\n[[ "$1" == alert-test && -n "$AERO_TG_BOT_TOKEN" && -n "$AERO_TG_CHAT_ID" ]]\n' > "$T/alert-ok"
chmod +x "$T/alert-ok"; cp "$R/bin/aero-mid" "$T/aero-mid.real"; cp "$T/alert-ok" "$R/bin/aero-mid"
printf '123456:abcdefghijklmnopqrstuvwxyz\n-100\n' | $CTL telegram > "$T/tg.log" 2>&1
check "telegram 测试消息成功后写入 mid.env" bash -c "grep -q '^AERO_TG_CHAT_ID=-100$' '$R/etc/mid.env' && grep -q '^AERO_TG_BOT_TOKEN=123456:' '$R/etc/mid.env'"
check "telegram 不回显 token" bash -c "! grep -q abcdefghij '$T/tg.log'"
$CTL telegram off > /dev/null 2>&1
check "telegram off 清空配置" grep -q '^AERO_TG_BOT_TOKEN=$' "$R/etc/mid.env"
cp "$T/aero-mid.real" "$R/bin/aero-mid"
make_db "$R/var"; echo credkey > "$R/var/cred.key"; echo paykey > "$R/var/pay.key"; echo signkey > "$R/var/token-signing.key"
echo '{"v":"seed"}' > "$R/var/vps.json"; echo '{"v":"seed"}' > "$R/var/aero_endpoints.json"
$CTL backup > "$T/bk.log" 2>&1
check "手动备份成功" bash -c "ls '$R'/bk/*/aero.db"
check "备份不含密钥" bash -c "! ls '$R'/bk/*/*.key"
check "备份含 VPS 与节点清单（权限 600）" bash -c "test \"\$(stat -c %a '$R'/bk/*/vps.json)\" = 600 && test -f '$R'/bk/*/aero_endpoints.json"
echo 'mutated' > "$R/var/aero.db"; echo '{"v":"current"}' > "$R/var/vps.json"; rm "$R/var/aero_endpoints.json"
STAMP=$(ls -1 "$R/bk" | head -1)
AERO_YES=1 $CTL restore "$STAMP" > "$T/restore.log" 2>&1
check "恢复后数据库是有效 SQLite" bash -c "head -c 15 '$R/var/aero.db' | grep -q 'SQLite format 3'"
check "恢复后内容是备份时的数据（seed）" bash -c "python3 -I -c \"import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute('select v from t').fetchone()[0])\" '$R/var/aero.db' | grep -qx seed"
check "现有清单不被覆盖、缺失的清单从备份补回" bash -c "grep -q current '$R/var/vps.json' && grep -q seed '$R/var/aero_endpoints.json'"
check "补回清单时提示重装节点" grep -q '逐台重新安装' "$T/restore.log"
check "恢复前的数据被保留" bash -c "grep -rq mutated '$R'/var/pre-restore-*/"
# 备份文件损坏：必须在动任何东西之前拒绝，当前数据原样保留
mkdir -p "$R/bk/20990101T000000Z"; echo "garbage garbage garbage garbage" > "$R/bk/20990101T000000Z/aero.db"
cp "$R/var/aero.db" "$T/before.db"
AERO_YES=1 $CTL restore 20990101T000000Z > /dev/null 2>&1
check "损坏的备份被拒绝且当前数据不变" cmp -s "$T/before.db" "$R/var/aero.db"
# 要补回的 JSON 损坏：同样整体拒绝
mkdir -p "$R/bk/20990102T000000Z"; cp "$R"/bk/"$STAMP"/aero.db "$R/bk/20990102T000000Z/"; echo '{broken' > "$R/bk/20990102T000000Z/vps.json"
rm "$R/var/vps.json"; cp "$R/var/aero.db" "$T/before.db"
AERO_YES=1 $CTL restore 20990102T000000Z > /dev/null 2>&1
check "损坏的 JSON 被拒绝且什么都不动" bash -c "test ! -e '$R/var/vps.json' && cmp -s '$T/before.db' '$R/var/aero.db'"
# 旧备份没有 JSON：只恢复库
mkdir -p "$R/bk/20990103T000000Z"; cp "$R"/bk/"$STAMP"/aero.db "$R/bk/20990103T000000Z/"
AERO_YES=1 $CTL restore 20990103T000000Z > "$T/restore-old.log" 2>&1
check "只有数据库的旧备份可恢复" bash -c "grep -q '已恢复' '$T/restore-old.log' && grep -q seed '$R/var/aero_endpoints.json'"
# 崩溃循环（is-active 报 activating）时也必须先 stop，恢复后要重新拉起
rm -f "$T/active" "$T/sysctl.log"
STAMP2=$(ls -1 "$R/bk" | grep -E '^2026' | head -1)
FAKE_STATE=activating AERO_YES=1 $CTL restore "$STAMP2" > /dev/null 2>&1
check "崩溃循环时恢复也先停服务" grep -q '^systemctl stop aero-mid' "$T/sysctl.log"
check "崩溃循环的服务恢复后被拉起" test -f "$T/active"
$CTL restore /nonexistent > /dev/null 2>&1
check "恢复不存在的备份被拒绝" test $? -ne 0
$CTL keys "$T/keys.tgz" > /dev/null 2>&1
check "keys 导出成功且权限 600" bash -c "test \"\$(stat -c %a '$T/keys.tgz')\" = 600 && tar tzf '$T/keys.tgz' | grep -cE '^(cred|pay|token-signing)\\.key$' | grep -qx 3"
$CTL keys "$T/keys.tgz" > /dev/null 2>&1
check "keys 不覆盖已有文件" test $? -ne 0

echo "== 场景 8：mid-install.sh 带参数一条命令装好并启动"
new_root
bash "$T/inst.sh" --email a@b.co > "$T/out.log" 2>&1
check "只给 --email 没有 --domain 被拒绝" test $? -ne 0
bash "$T/inst.sh" --bogus > "$T/out.log" 2>&1
check "未知参数被拒绝" test $? -ne 0
bash "$T/inst.sh" --domain > "$T/out.log" 2>&1
check "缺参数的 --domain 被拒绝" test $? -ne 0
new_root
bash "$T/inst.sh" --domain mid.example.com --cert "$T/c.pem" --key "$T/k.pem" > "$T/out.log" 2>&1
check "安装并 setup 成功（退出码 0）" test $? -eq 0
check "已写入域名与 FEED_URL" grep -q 'feed-url https://mid.example.com/v1/edge/feed' "$R/etc/mid.env"
check "服务已启动" test -f "$T/active"
check "输出了管理员密码提示" grep -q '管理员' "$T/out.log"
check "记下了证书源文件" grep -q "^MID_CERT_SRC=$T/c.pem" "$R/etc/mid.env"
# setup 失败：程序已装好但退出码非 0，并提示重跑命令
new_root
FAKE_HEALTH_RC=1 AERO_MID_HEALTH_TRIES=1 bash "$T/inst.sh" --domain mid.example.com --cert "$T/c.pem" --key "$T/k.pem" > "$T/out.log" 2>&1
check "setup 失败时退出码非 0" test $? -ne 0
check "失败时程序仍保留" test -x "$R/bin/aero-mid"
check "失败时提示重跑命令" grep -q 'aero-midctl setup --domain mid.example.com' "$T/out.log"

echo "== 场景 8b：升级时服务没在运行，带 --domain 不能静默当成功"
new_root; run_install >/dev/null
rm -f "$T/active"
bash "$T/inst.sh" --domain mid.example.com --cert "$T/c.pem" --key "$T/k.pem" > "$T/out.log" 2>&1
check "升级且服务未运行时带 --domain 返回非 0" test $? -ne 0
check "程序已升级、没有启动服务" test ! -f "$T/active"

echo "== 场景 9：证书发现、签发与续期同步"
new_root; run_install >/dev/null
CTL="bash $R/bin/aero-midctl"
mkdir -p "$T/acme" "$T/certbot/live/mid.example.com"
export ACME_HOME="$T/acme" CERTBOT_LIVE="$T/certbot/live"
$CTL setup --domain mid.example.com > "$T/s.log" 2>&1
check "没有证书且没给 --email：拒绝并提示 --email" bash -c "grep -q -- '--email' '$T/s.log'"
cp "$T/c.pem" "$T/certbot/live/mid.example.com/fullchain.pem"; cp "$T/k.pem" "$T/certbot/live/mid.example.com/privkey.pem"
$CTL setup --domain mid.example.com --port 443 > "$T/s.log" 2>&1
check "自动发现 certbot 证书" cmp -s "$T/c.pem" "$R/etc/tls/fullchain.pem"
check "自动发现的证书不记源路径" bash -c "grep -q '^MID_CERT_SRC=$' '$R/etc/mid.env'"
rm -rf "$T/certbot/live/mid.example.com"   # 之后只有记下的源路径能提供证书，测试才有区分力
# 自己指定的证书文件：续期（文件内容变化）后每日同步要能跟上
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$T/k2.pem" -out "$T/c2.pem" -days 3 -subj "/CN=mid.example.com" 2>/dev/null
cp "$T/c2.pem" "$T/own-c.pem"; cp "$T/k2.pem" "$T/own-k.pem"
$CTL setup --domain mid.example.com --port 443 --cert "$T/own-c.pem" --key "$T/own-k.pem" > /dev/null 2>&1
rm -rf "$T/acme/mid.example.com_ecc" "$T/certbot/live/mid.example.com"
$CTL setup --domain mid.example.com --port 443 > "$T/s.log" 2>&1; rc=$?
check "域名没变、没再给 --cert 时 setup 成功" test $rc -eq 0
check "并沿用记下的证书源" grep -q "^MID_CERT_SRC=$T/own-c.pem" "$R/etc/mid.env"
$CTL setup --domain mid.example.com --cert "$T/own-c.pem" > /dev/null 2>&1
check "只给 --cert 不给 --key 被拒绝" test $? -ne 0
cp "$T/c.pem" "$T/own-c.pem"; cp "$T/k.pem" "$T/own-k.pem"   # 模拟续期：源文件内容变了
$CTL cert-sync > "$T/s.log" 2>&1
check "指定的证书文件续期后 cert-sync 同步" cmp -s "$T/c.pem" "$R/etc/tls/fullchain.pem"
# certbot 风格：live/ 里是指向 archive/ 的符号链接，续期后链接换目标；记下的必须是链接本身而不是解析后的 archive 文件
mkdir -p "$T/lt/archive" "$T/lt/live"
cp "$T/c.pem" "$T/lt/archive/fullchain1.pem"; cp "$T/k.pem" "$T/lt/archive/privkey1.pem"
ln -s ../archive/fullchain1.pem "$T/lt/live/fullchain.pem"; ln -s ../archive/privkey1.pem "$T/lt/live/privkey.pem"
$CTL setup --domain mid.example.com --port 443 --cert "$T/lt/live/fullchain.pem" --key "$T/lt/live/privkey.pem" > /dev/null 2>&1
check "记下的是 live 链接路径而不是解析后的 archive 文件" grep -q "^MID_CERT_SRC=$T/lt/live/fullchain.pem\$" "$R/etc/mid.env"
cp "$T/c2.pem" "$T/lt/archive/fullchain2.pem"; cp "$T/k2.pem" "$T/lt/archive/privkey2.pem"
ln -sf ../archive/fullchain2.pem "$T/lt/live/fullchain.pem"; ln -sf ../archive/privkey2.pem "$T/lt/live/privkey.pem"
$CTL cert-sync > /dev/null 2>&1
check "certbot 续期（链接换目标）后 cert-sync 取到新证书" cmp -s "$T/c2.pem" "$R/etc/tls/fullchain.pem"
# 用 --email 签发（假 acme.sh）；80 被占用时拒绝
rm -rf "$T/acme"; mkdir -p "$T/acme"
cat > "$T/acme/acme.sh" <<EOF
#!/usr/bin/env bash
d=""; while [[ \$# -gt 0 ]]; do [[ "\$1" == -d ]] && d="\$2"; shift; done
mkdir -p "$T/acme/\${d}_ecc"; cp "$T/c.pem" "$T/acme/\${d}_ecc/fullchain.cer"; cp "$T/k.pem" "$T/acme/\${d}_ecc/\$d.key"
EOF
chmod +x "$T/acme/acme.sh"
mkdir -p "$T/socatbin"; printf '#!/usr/bin/env bash\nexit 0\n' > "$T/socatbin/socat"; chmod +x "$T/socatbin/socat"
AERO_MID_SOCAT=socat-not-installed $CTL setup --domain new.example.com --port 443 --email a@b.co > "$T/s.log" 2>&1; rc=$?
check "缺 socat 时 setup 失败" test $rc -ne 0
check "并提示安装 socat" grep -q 'apt install socat' "$T/s.log"
check "且没有签发" test ! -e "$T/acme/new.example.com_ecc"
export PATH="$T/socatbin:$PATH"
FAKE_80_BUSY=1 $CTL setup --domain new.example.com --port 443 --email a@b.co > "$T/s.log" 2>&1
check "80 端口被占用时不签发" test $? -ne 0
check "80 被占用时没有调用 acme.sh 产生证书" test ! -e "$T/acme/new.example.com_ecc"
$CTL setup --domain new.example.com --port 443 --email 'bad email' > "$T/s.log" 2>&1
check "邮箱无效被拒绝" test $? -ne 0
$CTL setup --domain new.example.com --port 443 --email a@b.co > "$T/s.log" 2>&1
check "换域名后旧的证书源被清空" grep -q '^MID_CERT_SRC=$' "$R/etc/mid.env"
check "--email 记进 mid.env（中台给节点签发证书用）" grep -qx 'AERO_ACME_EMAIL=a@b.co' "$R/etc/mid.env"
$CTL setup --domain new.example.com --port 443 > /dev/null 2>&1
check "重跑 setup 不带 --email 时保留邮箱" grep -qx 'AERO_ACME_EMAIL=a@b.co' "$R/etc/mid.env"
$CTL setup --domain new.example.com --port 443 --email "a'b@b.co" > "$T/s.log" 2>&1
check "带引号的邮箱被拒绝，原邮箱不变" bash -c "grep -q '邮箱无效' '$T/s.log' && grep -qx 'AERO_ACME_EMAIL=a@b.co' '$R/etc/mid.env'"
check "给 --email 时签发并启动（换域名重跑 setup）" bash -c "grep -q '^MID_DOMAIN=new.example.com' '$R/etc/mid.env' && grep -q 'feed-url https://new.example.com/v1/edge/feed' '$R/etc/mid.env'"
unset ACME_HOME CERTBOT_LIVE

echo "== 场景 10：aero mid install（同机，复用节点域名与证书）"
new_root
cp "$FB/aero-edge-fake" "$R/bin/aero-edge"
mkdir -p "$T/acme/node.example.com_ecc"
cp "$T/c.pem" "$T/acme/node.example.com_ecc/fullchain.cer"; cp "$T/k.pem" "$T/acme/node.example.com_ecc/node.example.com.key"
export ACME_HOME="$T/acme" CERTBOT_LIVE="$T/none"
AERO="bash $T/aero"
FAKE_NO_DOMAIN=1 AERO_YES=1 $AERO mid install > "$T/m.log" 2>&1
check "节点没设域名时拒绝" test $? -ne 0
check "拒绝时没有安装中台" test ! -e "$R/bin/aero-mid"
cp "$FIX/SHA256SUMS" "$T/SHA256SUMS.bak"
sed -i 's/^[0-9a-f]\{64\}  mid-install.sh/0000000000000000000000000000000000000000000000000000000000000000  mid-install.sh/' "$FIX/SHA256SUMS"
FAKE_443_BUSY=1 AERO_YES=1 $AERO mid install > "$T/m.log" 2>&1
check "mid-install.sh 校验失败时拒绝" test $? -ne 0
check "校验失败时没有安装中台" test ! -e "$R/bin/aero-mid"
cp "$T/SHA256SUMS.bak" "$FIX/SHA256SUMS"
FAKE_443_BUSY=1 AERO_YES=1 $AERO mid install > "$T/m.log" 2>&1
check "安装成功" test $? -eq 0
check "复用节点域名" grep -q '^MID_DOMAIN=node.example.com' "$R/etc/mid.env"
check "443 被节点占用时用 8443" grep -q '^MID_PORT=8443' "$R/etc/mid.env"
check "复用节点的证书" cmp -s "$T/c.pem" "$R/etc/tls/fullchain.pem"
check "输出了仅测试提示" grep -q '仅测试' "$T/m.log"
AERO_YES=1 $AERO mid install > "$T/m.log" 2>&1
check "已安装时拒绝重复安装" test $? -ne 0
$AERO mid status > "$T/m.log" 2>&1
check "aero mid status 转交给 aero-midctl" grep -q 'node.example.com' "$T/m.log"
unset ACME_HOME CERTBOT_LIVE

echo
if [[ $fails -eq 0 ]]; then echo "test-mid-scripts: 全部通过"; else echo "test-mid-scripts: $fails 项失败"; exit 1; fi
