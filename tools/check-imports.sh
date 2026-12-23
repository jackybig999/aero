#!/usr/bin/env bash
# 组件隔离门禁（PROJECT_RULES“目录布局”，ADR-0009）：
#   internal/<A> 不得 import internal/<B>；
#   cmd/<X> 只能 import 所属组件的 internal 包；例外：cmd/sub 是中台装配点，
#   可同时 import sub、pay、ops 三个组件（ADR-0035）；
#   tests/ 不得 import 任何 internal 包（黑盒测试）。
# 对 linux、windows、darwin 三个 GOOS 分别检查，覆盖带构建标签的文件。
# 额外参数原样传给 go list（例如 -overlay）。
set -euo pipefail
cd "$(dirname "$0")/.."
mod=$(go list -m)

# cmd 名 -> 允许 import 的组件（空格分隔）
components_of_cmd() {
  case "$1" in
    sub) echo "sub pay ops" ;;
    *) echo "$1" ;;
  esac
}

fail=0
for goos in linux windows darwin; do
  while read -r pkg imports; do
    rel=${pkg#"$mod"/}
    case "$rel" in
      internal/*) allowed=${rel#internal/}; allowed=${allowed%%/*} ;;
      cmd/*) name=${rel#cmd/}; allowed=$(components_of_cmd "${name%%/*}") ;;
      tests/*) allowed="" ;;
      *) continue ;;
    esac
    for imp in $imports; do
      case "$imp" in
        "$mod"/internal/*) ;;
        *) continue ;;
      esac
      target=${imp#"$mod"/internal/}; target=${target%%/*}
      if [[ " $allowed " != *" $target "* ]]; then
        echo "IMPORT_VIOLATION GOOS=$goos: $rel -> internal/$target"
        fail=1
      fi
    done
  done < <(GOOS=$goos go list "$@" -e -f '{{.ImportPath}} {{join .Imports " "}} {{join .TestImports " "}} {{join .XTestImports " "}}' ./...)
done

if [[ $fail -ne 0 ]]; then
  echo "组件隔离检查失败：组件之间只能通过 api/ 契约通信。" >&2
  exit 1
fi
echo "组件隔离检查通过（linux/windows/darwin）。"
