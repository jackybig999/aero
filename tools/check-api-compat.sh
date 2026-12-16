#!/usr/bin/env bash
# API 契约兼容性门禁（L0 §4.6）：api/ 下的 OpenAPI 文件与“最近一次发布标签”时的版本比较，出现破坏性变更（oasdiff
# breaking，--fail-on ERR）就失败。追加可选字段属于兼容变更，不会失败；删除/改名字段、收紧取值等才会。
# 基准默认取离 HEAD 最近的发布标签（git describe 按提交图距离选，不按版本号排序；排除 2026-11 打的异常标签 v1.8.*），
# 可用 AERO_API_BASE 指定任意 git 引用。有意做破坏性变更（L0 §4.6：破坏性变更 MUST 升主版本）时：先升主版本并打新的主版本标签，
# 或临时用 AERO_API_BASE 指向新主版本的起点，并在 ADR 里记录。
# 依赖 oasdiff（Apache-2.0，只是 CI/开发机上的检查工具，不编入任何产物，不属于 go.mod 依赖）：
#   go install github.com/oasdiff/oasdiff@v1.45.0      # 钉死版本；go 会经校验和库验证模块内容
# 没装 oasdiff 时：本机运行只提示并跳过；CI 设 AERO_REQUIRE_OASDIFF=1，未装即失败。
set -euo pipefail
cd "$(dirname "$0")/.."

o="${OASDIFF:-oasdiff}"
if ! command -v "$o" >/dev/null 2>&1; then
  if [[ "${AERO_REQUIRE_OASDIFF:-}" == 1 ]]; then
    echo "check-api-compat: 需要 oasdiff 但未安装（go install github.com/oasdiff/oasdiff@v1.45.0）" >&2
    exit 1
  fi
  echo "check-api-compat: 未安装 oasdiff，已跳过（CI 强制执行；安装：go install github.com/oasdiff/oasdiff@v1.45.0）"
  exit 0
fi

base="${AERO_API_BASE:-$(git describe --tags --abbrev=0 --match 'v[0-9]*' --exclude 'v1.8.*' HEAD 2>/dev/null || true)}"
require="${AERO_REQUIRE_OASDIFF:-}"
if [[ -z "$base" ]]; then
  [[ "$require" == 1 ]] && { echo "check-api-compat: 找不到发布标签作为基准（CI 须拉取全部历史与标签：fetch-depth: 0）" >&2; exit 1; }
  echo "check-api-compat: 没有发布标签可比较，已跳过"
  exit 0
fi
if ! git rev-parse --verify --quiet "$base^{commit}" >/dev/null; then
  echo "check-api-compat: 基准 $base 不是有效的 git 引用" >&2
  [[ "$require" == 1 ]] && exit 1
  echo "check-api-compat: 已跳过"
  exit 0
fi

fail=0 checked=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
for f in api/*.yaml; do
  grep -q '^openapi:' "$f" || continue # errors.yaml 等不是 OpenAPI 文件
  if ! git show "$base:$f" >"$tmp/base.yaml" 2>/dev/null; then
    echo "check-api-compat: $f 在 $base 不存在（新增文件），不比较"
    continue
  fi
  checked=$((checked + 1))
  if ! out="$("$o" breaking "$tmp/base.yaml" "$f" --fail-on ERR 2>&1)"; then
    echo "check-api-compat: $f 相对 $base 有破坏性变更（L0 §4.6：破坏性变更 MUST 升主版本）："
    echo "$out"
    fail=1
  fi
done
if (( checked == 0 )) && [[ "$require" == 1 ]]; then
  echo "check-api-compat: 相对 $base 一个 OpenAPI 文件都没有比较（基准里没有 api/*.yaml？），CI 模式不放行" >&2
  exit 1
fi
(( fail )) || echo "check-api-compat: $checked 个 OpenAPI 文件相对 $base 没有破坏性变更"
exit "$fail"
