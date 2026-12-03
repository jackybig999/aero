#!/usr/bin/env bash
# G0 范围门禁：执行者改动的文件必须全部落在任务卡的白名单里（tmp/team/<ID>/card.md 的 "ALLOW:" 行）。
# 用法：bash tools/check-scope.sh <ID> [工作树目录，默认当前 git 工作树]
#   批量队列里同一个 worktree 按序执行多张卡：每张卡在**提交前**运行 `SCOPE_BASE=$(git rev-parse HEAD) bash tools/check-scope.sh <ID> <worktree>`，
#   此时只统计本卡尚未提交的改动（BASE 取当前 HEAD）。
# 永远禁止（即使写进 ALLOW 也拒绝）：go.mod、go.sum、VERSION、api/**、docs/adr/**、tools/ 下的脚本、.github/**、
#   deploy/**、*_accept_test.go（先红验收测试只许调度/Opus 写）、规则文件、tmp/gate.sh。
set -euo pipefail
id="${1:?用法: check-scope.sh <ID> [worktree]}"
wt="${2:-$(git rev-parse --show-toplevel)}"
common=$(git -C "$wt" rev-parse --git-common-dir)
main_root=$(cd "$(dirname "$(cd "$wt" && cd "$common" && pwd)")" && pwd)
card="$main_root/tmp/team/$id/card.md"
[ -f "$card" ] || { echo "找不到任务卡: $card"; exit 2; }
# 指纹核对：规则文件内容与本卡 ALLOW 行不得被执行者改动（它们是软链回主仓的被忽略文件，git diff 看不到）
guard="$main_root/tmp/team/.guard-$(basename "$wt").sha256"
if [ -f "$guard" ]; then
  while read -r key want; do
    case "$key" in
      rule:*) f="$main_root/${key#rule:}"; got=$( [ -e "$f" ] && sha256sum < "$f" | cut -d" " -f1 || echo missing ) ;;
      allow:"$id") got=$(grep -m1 "^ALLOW:" "$card" | sha256sum | cut -d" " -f1) ;;
      *) continue ;;
    esac
    [ "$got" = "$want" ] || { echo "G0 FAIL：${key} 与建 worktree/建卡时的指纹不一致（规则文件或本卡 ALLOW 行被改动；调度改卡后请运行 bash tools/team-guard.sh $(basename "$wt")）"; exit 1; }
  done < "$guard"
  grep -q "^allow:$id " "$guard" || echo "提示：$guard 里没有本卡 ALLOW 行指纹（卡在建 worktree 之后写的）；调度运行 bash tools/team-guard.sh $(basename "$wt") 登记"
else
  echo "提示：没有指纹快照 $guard（旧 worktree）；规则文件与任务卡改动不会被发现"
fi
python3 -I - "$card" "$wt" <<'PY'
import fnmatch, os, subprocess, sys, re
card, wt = sys.argv[1], sys.argv[2]
txt = open(card, encoding='utf-8').read()
def field(name):
    m = re.search(r'^' + name + r':\s*(.+)$', txt, re.M)
    return m.group(1).strip() if m else ''
base = os.environ.get('SCOPE_BASE') or field('BASE')  # 批量队列：每张卡提交前用 SCOPE_BASE=$(git rev-parse HEAD) 只检查本卡的改动
allow = [g.strip() for g in re.split(r'[,\s]+', field('ALLOW')) if g.strip()]
if not base or not allow:
    print("任务卡缺 BASE: 或 ALLOW: 行"); sys.exit(2)
def run(*a):
    return subprocess.run(['git', '-C', wt, *a], capture_output=True, text=True, check=True).stdout.split('\n')
changed = set(run('diff', '--name-only', base + '...HEAD')) | set(run('diff', '--name-only')) | set(run('diff', '--name-only', '--cached')) | set(run('ls-files', '-o', '--exclude-standard'))
changed.discard('')
always = ['go.mod', 'go.sum', 'VERSION', 'api/*', 'docs/adr/*', 'tools/*.sh', 'tools/*.py', 'tools/*.txt', '.github/*', 'deploy/*', '*_accept_test.go',
          'AGENTS.md', 'CLAUDE.md', 'GEMINI.md', 'PROJECT_RULES.md', 'GLOBAL_ENGINEERING_RULES.md', 'engineering-profile.yaml', 'WAIVERS.md', 'tmp/gate.sh']
def match(f, pats):
    return any(fnmatch.fnmatch(f, p) or (p.endswith('/**') and f.startswith(p[:-2])) for p in pats)
bad = []
for f in sorted(changed):
    if match(f, always):
        bad.append((f, '永远禁止的文件'))
    elif not match(f, allow):
        bad.append((f, '不在白名单'))
if bad:
    print("G0 FAIL：")
    for f, why in bad:
        print(f"  {f}  ({why})")
    sys.exit(1)
print(f"G0 PASS：{len(changed)} 个文件均在白名单内")
for f in sorted(changed):
    print("  ", f)
PY
