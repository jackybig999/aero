#!/usr/bin/env bash
# 为一张任务卡建立隔离的 git worktree（调度运行）。
# 用法：bash tools/team-wt.sh <ID> [基线 commit，默认 HEAD]
# 做的事：①git worktree add（分支 team/<ID>）；②把仅存本机的规则文件软链进去（它们被 .gitignore 忽略，worktree 里默认没有）；
#         ③让 worktree 的 tmp/team 指向主仓的 tmp/team（任务卡与报告在同一处）。
set -euo pipefail
id="${1:?用法: team-wt.sh <ID> [base]}"
main=$(cd "$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")" && pwd)
base="${2:-$(git -C "$main" rev-parse HEAD)}"
wt="$(dirname "$main")/aios-wt/$id"
[ -e "$wt" ] && { echo "已存在: $wt"; exit 1; }
git -C "$main" worktree add -b "team/$id" "$wt" "$base" >/dev/null
for f in AGENTS.md CLAUDE.md GEMINI.md PROJECT_RULES.md GLOBAL_ENGINEERING_RULES.md engineering-profile.yaml WAIVERS.md; do
  [ -e "$main/$f" ] && ln -s "$main/$f" "$wt/$f"
done
mkdir -p "$wt/tmp" "$main/tmp/team/$id"
ln -s "$main/tmp/team" "$wt/tmp/team"
bash "$main/tools/team-guard.sh" "$id" >/dev/null
echo "worktree: $wt（分支 team/$id，基线 $(git -C "$main" rev-parse --short "$base")）"
echo "任务卡:   $main/tmp/team/$id/card.md"
echo "验收:     cd $wt && bash tools/check-scope.sh $id && bash tools/gate.sh"
