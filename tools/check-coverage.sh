#!/usr/bin/env bash
# 核心业务包覆盖率门禁（L0 §13.1）：每个包 ≥70%，且不比 tools/coverage-baseline.txt 的基线低 2 个百分点以上。
# 基线行第三列写 ratchet 的包还不是核心业务包：只要求不下降，不要求 70%。
# 用法：
#   bash tools/check-coverage.sh <go test -cover 的输出文件>          检查（文本或 -json 输出均可）
#   bash tools/check-coverage.sh update <go test -cover 的输出文件>   只抬高基线（下降不写入，须人工改文件）
# 输出文件须包含基线里每个包的“coverage: N% of statements”；没有这一行（未带 -cover）或该包测试失败
# （文本输出的 "FAIL\t<pkg>"、-json 输出的包级 "Action":"fail"；-json 下失败包仍会报覆盖率）都按失败处理。
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
baseline=tools/coverage-baseline.txt
min=70
maxdrop=2

mode=check
if [ "${1:-}" = "update" ]; then mode=update; shift; fi
log=${1:?用法: bash tools/check-coverage.sh [update] <go test -cover 输出文件>}
[ -f "$log" ] || { echo "check-coverage: 找不到 $log"; exit 1; }
mod=$(go list -m)

# 从输出里取某包最后一次报告的覆盖率。文本输出形如 "ok  \t<mod>/<pkg>\t1.2s\tcoverage: 79.1% of statements"；
# -json 输出里同一行在 "Output" 字段，且该事件带 "Package":"<mod>/<pkg>"。包名两侧要求分隔符，避免前缀误配。
coverage_of() {
  local full
  full=$(printf '%s/%s' "$mod" "$1" | sed 's/[.]/\\./g')
  grep -E "(\"Package\":\"$full\"|[[:space:]]$full([[:space:]]|\\\\t)).*coverage: [0-9.]+% of statements" "$log" \
    | grep -oE 'coverage: [0-9.]+%' | tail -1 | grep -oE '[0-9.]+' || true
}

fail=0
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
while IFS= read -r line; do
  case "$line" in ''|'#'*) echo "$line" >> "$tmp"; continue ;; esac
  read -r pkg base flag <<< "$line"
  if [ -n "$flag" ] && [ "$flag" != ratchet ]; then echo "check-coverage: $pkg 第三列只能是 ratchet：$flag"; fail=1; fi
  case "$flag:$pkg" in ratchet:internal/edge|ratchet:internal/client|ratchet:internal/egress) echo "check-coverage: $pkg 是核心业务包，不许标 ratchet"; fail=1 ;; esac
  cur=$(coverage_of "$pkg")
  full=$(printf '%s/%s' "$mod" "$pkg" | sed 's/[.]/\\./g')
  if grep -qE "(\"Action\":\"fail\",\"Package\":\"$full\",\"Elapsed\"|^FAIL[[:space:]]+$full([[:space:]]|$))" "$log"; then
    echo "check-coverage: $pkg 测试失败"
    fail=1; echo "$line" >> "$tmp"; continue
  fi
  if [ -z "$cur" ]; then
    echo "check-coverage: $pkg 没有覆盖率数据（测试失败，或 go test 没带 -cover）"
    fail=1; echo "$line" >> "$tmp"; continue
  fi
  if [ "$mode" = update ]; then
    if awk -v c="$cur" -v b="$base" 'BEGIN{exit !(c > b)}'; then
      echo "$pkg $cur${flag:+ $flag}" >> "$tmp"; echo "check-coverage: $pkg 基线 $base → $cur"
    else
      echo "$line" >> "$tmp"; echo "check-coverage: $pkg 本次 $cur 不高于基线 $base，基线不变（要降基线请人工改 $baseline 并说明原因）"
    fi
    continue
  fi
  if [ "$flag" != ratchet ] && awk -v c="$cur" -v m="$min" 'BEGIN{exit !(c < m)}'; then
    echo "check-coverage: $pkg 覆盖率 $cur% 低于 $min%（L0 §13.1）"; fail=1
  elif awk -v c="$cur" -v b="$base" -v d="$maxdrop" 'BEGIN{exit !(c < b - d)}'; then
    echo "check-coverage: $pkg 覆盖率 $cur% 比基线 $base% 下降超过 $maxdrop 个百分点（L0 §13.1）"; fail=1
  else
    echo "check-coverage: $pkg $cur%（基线 $base%）"
  fi
done < "$baseline"

[ "$fail" = 0 ] || exit 1
if [ "$mode" = update ]; then cp "$tmp" "$baseline"; fi
