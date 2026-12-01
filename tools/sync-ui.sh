#!/usr/bin/env bash
# 把共享 UI 基座 ui/aero-ui.css 同步到各组件的内嵌目录（唯一源在 ui/，副本不得手改）。
# 用法：bash tools/sync-ui.sh        同步
#       bash tools/sync-ui.sh check  只核对，不一致返回非零（门禁 tools/gate.sh 调用）
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
src=ui/aero-ui.css
targets=(
  cmd/desk/ui/aero-ui.css
  cmd/client/ui/aero-ui.css
  internal/edge/web/aero-ui.css
  cmd/sub/web/admin/dist/aero-ui.css
  cmd/sub/web/user/dist/aero-ui.css
)
[[ -f "$src" ]] || { echo "找不到 $src"; exit 2; }
rc=0
for t in "${targets[@]}"; do
  if [[ "${1:-}" == check ]]; then
    cmp -s "$src" "$t" || { echo "UI_SYNC_MISMATCH: $t 与 $src 不一致（运行 bash tools/sync-ui.sh）"; rc=1; }
  else
    install -m 0644 "$src" "$t"
  fi
done
exit $rc
