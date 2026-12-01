#!/usr/bin/env bash
# 各组件界面不得再使用旧版蓝色主题的字面颜色（统一用 ui/aero-ui.css 的变量）。
# 用法：bash tools/check-ui-colors.sh [目录...]    不带参数检查全部五个界面目录
# 只拦旧调色板（#3b82f6 一类与对应 rgba）；其他字面颜色只统计并提示，不拦（个别图表/品牌色可有理由保留）。
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
dirs=("$@")
[[ ${#dirs[@]} -gt 0 ]] || dirs=(cmd/desk/ui cmd/client/ui internal/edge/web cmd/sub/web/admin/dist cmd/sub/web/user/dist)
legacy='#3b82f6|#2563eb|#0c111c|#141b2d|#1a233a|#202c46|#2a3548|#090e18|#50617b|#8b9bb4|#eef2ff|#22c55e|#f59e0b|#ef4444|#10b981|#070b14|#fbbf24|#9ca3af|#f3f4f6|rgba\( *59, *130, *246|rgba\( *34, *197, *94|rgba\( *245, *158, *11|rgba\( *239, *68, *68|rgba\( *16, *185, *129'
rc=0
for d in "${dirs[@]}"; do
  hits=$(grep -rnIiE "$legacy" "$d" --include=*.css --include=*.html --include=*.js --exclude=aero-ui.css --exclude=jsqr.js --exclude=*.min.js 2>/dev/null || true)
  if [[ -n "$hits" ]]; then
    echo "UI_LEGACY_COLOR: $d 仍有 $(wc -l <<<"$hits") 处旧调色板字面颜色（示例）："
    head -5 <<<"$hits" | cut -c1-160
    rc=1
  fi
  other=$(grep -rnIiEo '#[0-9a-f]{3,8}\b|rgba?\([^)]*\)' "$d" --include=*.css --include=*.html --include=*.js --exclude=aero-ui.css --exclude=jsqr.js --exclude=*.min.js 2>/dev/null | wc -l || true)
  echo "[ui-colors] $d: 其他字面颜色 $other 处（提示，不拦）"
done
exit $rc
