#!/usr/bin/env bash
# 各界面用到的 CSS 变量 var(--x) 必须在共享基座 ui/aero-ui.css 或本目录自己的文件里有定义（防止换主题后样式悄悄失效）。
# 用法：bash tools/check-ui-vars.sh [目录...]    不带参数检查全部五个界面目录
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
dirs=("$@")
[[ ${#dirs[@]} -gt 0 ]] || dirs=(cmd/desk/ui cmd/client/ui internal/edge/web cmd/sub/web/admin/dist cmd/sub/web/user/dist)
rc=0
for d in "${dirs[@]}"; do
  defs=$(cat ui/aero-ui.css; grep -rhIE -- '--[a-zA-Z0-9_-]+ *:' "$d" --include=*.css --include=*.html --include=*.js 2>/dev/null || true)
  used=$(grep -rhIoE 'var\(--[a-zA-Z0-9_-]+' "$d" --include=*.css --include=*.html --include=*.js --exclude=aero-ui.css 2>/dev/null | sed 's/var(//' | sort -u || true)
  missing=""
  for v in $used; do
    grep -qE -- "$v *:" <<<"$defs" || missing+=" $v"
  done
  if [[ -n "$missing" ]]; then echo "UI_VAR_UNDEFINED: $d 用到但未定义的变量:$missing"; rc=1; fi
done
exit $rc
