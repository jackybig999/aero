#!/usr/bin/env bash
# 上游对齐检查（L0 §1.8、§7.6）：关键部件（tools/upstream.txt）有新版超过 7 天且没有登记暂缓即失败；
# 同时核对 CI 的 Go 版本、fork 的删除条件，并跑 govulncheck。需要联网。
# 每轮迭代开始时和发版前在本机运行，发现的项当轮处理；不接 CI，不拦发版。
# 用法: bash tools/check-upstream.sh [--no-vuln]
set -euo pipefail
cd "$(dirname "$0")/.."

GOVULNCHECK_VERSION=v1.11.0
GRACE=$((7 * 86400))
now=$(date +%s)
today=$(date -u +%F)
list=tools/upstream.txt
fail=0
bad() { echo "FAIL  $*"; fail=1; }

# released <模块@版本> → 发布时间戳；查不到时返回非零（不能当成“刚发布”放过）
released() {
  local t
  t=$(go list -m -f '{{.Time.Format "2006-01-02T15:04:05Z07:00"}}' "$1") && [ -n "$t" ] && date -d "$t" +%s
}
stamp_go() { released "golang.org/toolchain@v0.0.1-$1.linux-amd64"; }
stamp_mod() { released "$name@$1"; }
stamp_web() { echo 0; } # 发布页不带日期：有新版就要立即给结论

# newer <版本> <候选...> → 比它新的第一个版本
newer() {
  local cur=$1; shift
  printf '%s\n' "$cur" "$@" | sort -Vu | awk -v c="$cur" 'found {print; exit} $0==c {found=1}'
}

# judge <名> <当前版本> <取发布时间的函数> <全部候选版本...>
# 从“第一个没给过结论的版本”起算 7 天：上游连续发版不会让期限一直后移。
# defer 只覆盖登记时已评估到的版本，之后再出新版重新起算。
judge() {
  local name=$1 cur=$2 stamp=$3; shift 3
  local line seen="" until="" reason="" base=$cur next at
  line=$(awk -v n="$name" '$1=="defer" && $2==n' "$list")
  if [ -n "$line" ]; then
    read -r _ _ seen until reason <<<"$line"
    if ! [[ $until =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ && -n $reason ]]; then
      bad "$name 的 defer 格式应为: defer 名 已评估到的版本 YYYY-MM-DD 原因"; return
    fi
    if [ -n "$(newer "$cur" "$seen")" ]; then # 已经升到评估版本之后，这条登记作废
      if [[ $today > $until ]]; then bad "$name 暂缓已于 $until 到期（$reason）"; return; fi
      base=$seen
    else
      seen=""
    fi
  fi
  next=$(newer "$base" "$@")
  if [ -z "$next" ]; then
    if [ -n "$seen" ]; then echo "defer $name $cur → $seen，暂缓到 $until（$reason）"; else echo "ok    $name $cur"; fi
    return
  fi
  at=$($stamp "$next") || { bad "$name 查不到 $next 的发布时间"; return; }
  if [ $((now - at)) -le $GRACE ]; then
    echo "new   $name $cur → $next，发布不满 7 天"
  else
    bad "$name $cur → $next：超过 7 天没有结论（升级，或在 $list 登记 defer）"
  fi
}

check_go() {
  local cur raw versions f v
  cur=$(awk '$1=="toolchain" {print $2}' go.mod)
  [ -n "$cur" ] || { bad "go.mod 缺少 toolchain 行（固定补丁号，§1.2）"; return; }
  raw=$(go list -m -versions golang.org/toolchain@latest) || { bad "查询 Go 版本失败"; return; }
  versions=$(tr ' ' '\n' <<<"$raw" | sed -nE 's/^v0\.0\.1-(go1\.[0-9]+(\.[0-9]+)?)\.linux-amd64$/\1/p')
  grep -qxF "$cur" <<<"$versions" || { bad "官方版本列表里没有 $cur"; return; }
  judge go "$cur" stamp_go $versions
  # CI 安装的 Go 必须与 toolchain 行一致
  for f in $(git ls-files .github/workflows); do
    for v in $(sed -nE "s/^ *go-version: *'?([^' #]+)'?.*/\1/p" "$f"); do
      [ "go$v" = "$cur" ] || bad "$f 的 go-version 是 $v，应为 ${cur#go}"
    done
  done
}

check_mod() {
  local name=$1 cur raw versions
  cur=$(go list -mod=readonly -m -f '{{.Version}}' "$name") || { bad "$name 不在 go.mod 里"; return; }
  raw=$(go list -m -versions "$name@latest") || { bad "$name 查询版本失败"; return; }
  versions=$(cut -s -d' ' -f2- <<<"$raw" | tr ' ' '\n' | grep -v -- - || true)
  [ -n "$versions" ] || { bad "$name 没有查到任何版本"; return; }
  judge "$name" "$cur" stamp_mod $versions
}

check_web() {
  local name=$1 url=$2 re=$3 file=$4 cur latest page
  cur=$(grep -oE "$re" "$file" | sort -V | tail -1 | grep -oE '[0-9][0-9.]*[0-9]' || true)
  page=$(curl -fsSL --retry 3 --max-time 30 "$url") || { bad "$name 发布页取不到"; return; }
  latest=$(grep -oE "$re" <<<"$page" | sort -V | tail -1 | grep -oE '[0-9][0-9.]*[0-9]' || true)
  [ -n "$cur" ] && [ -n "$latest" ] || { bad "$name 取不到版本号（当前=$cur 发布页=$latest）"; return; }
  judge "$name" "$cur" stamp_web "$latest"
}

checked=0
while read -r kind a b c d; do
  case $kind in
    go) check_go ;;
    mod) check_mod "$a" ;;
    web) check_web "$a" "$b" "$c" "$d" ;;
    defer) continue ;;
    *) bad "$list 里有不认识的类型: $kind" ;;
  esac
  checked=$((checked + 1))
done < <(grep -Ev '^\s*(#|$)' "$list")
[ $checked -gt 0 ] || bad "$list 缺失或没有任何部件"

for d in third_party/*/; do
  grep -q '删除条件' "$d/FORK.md" || bad "${d}FORK.md 没有写删除条件（L0 §1.8）"
done

if [ "${1:-}" != --no-vuln ]; then
  go install "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION"
  vuln="$(go env GOPATH)/bin/govulncheck"
  for os in linux windows darwin; do
    echo "== govulncheck $os"
    GOOS=$os "$vuln" ./... || bad "govulncheck $os"
  done
  # replace 到本地目录的 fork 没有版本号，上面的扫描查不到它们：按所基于的上游版本单独查
  forks=$(go list -m -f '{{if .Replace}}{{.Path}}@{{.Version}}{{end}}' all)
  for m in $forks; do
    echo "== govulncheck $m（fork 的上游版本）"
    if ! out=$("$vuln" -mode=query -format json "$m") || ! grep -q '"scan_mode": "query"' <<<"$out"; then
      bad "govulncheck 查询 $m 失败"
    elif grep -q '"osv":' <<<"$out"; then
      bad "$m 有已知漏洞: $(grep -oE 'GO-[0-9]{4}-[0-9]+' <<<"$out" | sort -u | tr '\n' ' ')"
    fi
  done
fi

[ $fail -eq 0 ] && echo "上游对齐检查 PASS" || echo "上游对齐检查 FAIL"
exit $fail
