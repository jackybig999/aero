#!/usr/bin/env bash
# 登记“执行者不得改”的东西的指纹（调度运行）：规则文件内容 + 各任务卡的 ALLOW 行。
# worktree 里的规则文件与 tmp/team 是软链回主仓的，被 .gitignore 忽略，git diff 看不到执行者对它们的改动；
# check-scope.sh 用这里的快照核对（BASELINE #14：不改规则文件、不放宽自己的白名单）。
# 用法：bash tools/team-guard.sh <worktree 名，如 Q6>      建 worktree 时 team-wt.sh 自动调用；
#       新写或改过任务卡（ALLOW 行）之后再运行一次刷新快照。
set -euo pipefail
name="${1:?用法: team-guard.sh <worktree 名>}"
main=$(cd "$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")" && pwd)
out="$main/tmp/team/.guard-$name.sha256"
mkdir -p "$main/tmp/team"
: > "$out"
for f in AGENTS.md CLAUDE.md GEMINI.md PROJECT_RULES.md GLOBAL_ENGINEERING_RULES.md engineering-profile.yaml WAIVERS.md; do
  [ -e "$main/$f" ] && printf "rule:%s %s\n" "$f" "$(sha256sum < "$main/$f" | cut -d" " -f1)" >> "$out"
done
for c in "$main"/tmp/team/*/card.md; do
  [ -f "$c" ] || continue
  id=$(basename "$(dirname "$c")")
  printf "allow:%s %s\n" "$id" "$(grep -m1 "^ALLOW:" "$c" | sha256sum | cut -d" " -f1)" >> "$out"
done
echo "已登记 $(wc -l < "$out") 条指纹: $out"
