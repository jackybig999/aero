#!/usr/bin/env bash
# 提交前门禁（可在任意 git worktree 里运行）：任一步失败即非零退出，全部通过输出 GATE PASS。
# 与 CI（.github/workflows/ci.yml）对齐：gofmt、组件隔离、版本一致、依赖许可证、两个 fork 的 vet 与测试、
# 四平台 vet、全量 go test -race、核心包覆盖率。注意：根目录由 git 决定（不再写死路径），所以在 worktree 里跑的是 worktree 的代码。
# 离线：默认 GOPROXY=off；新依赖需先由调度联网预拉（见 tmp/team-protocol.md）。
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
export GOPROXY="${GOPROXY:-off}"
# 不留垃圾：测试与 go build 的临时文件都放进本次独占的目录，退出时（含失败、中断）整个删掉。
run_tmp=$(mktemp -d /tmp/aero-gate.XXXXXX)
trap 'rm -rf "$run_tmp"' EXIT
export TMPDIR="$run_tmp" GOTMPDIR="$run_tmp"
# 编译缓存有几个 GB：环境把它指到 /tmp（内存盘）时改用磁盘上的默认位置。
case "$(go env GOCACHE)" in /tmp/*) export GOCACHE="$HOME/.cache/go-build" ;; esac
mkdir -p tmp
echo "[gate] root=$root head=$(git rev-parse --short HEAD)"

fmt=$(gofmt -l cmd internal tools 2>/dev/null || true)
if [ -n "$fmt" ]; then echo "gofmt: $fmt"; exit 1; fi
bash tools/check-imports.sh >/dev/null || { echo "check-imports.sh FAILED"; bash tools/check-imports.sh | tail -5; exit 1; }
bash tools/check-version.sh >/dev/null || { echo "check-version.sh FAILED"; bash tools/check-version.sh | tail -5; exit 1; }
# 禁止降级（ADR-0028 决定 5）：数据面只能是 HTTP/3；先自测脚本本身，再检查仓库
bash tools/test-check-no-downgrade.sh > tmp/gate-no-downgrade-test.log 2>&1 || { tail -20 tmp/gate-no-downgrade-test.log; echo "test-check-no-downgrade.sh FAILED"; exit 1; }
bash tools/check-no-downgrade.sh >/dev/null || { echo "check-no-downgrade.sh FAILED"; bash tools/check-no-downgrade.sh | tail -8; exit 1; }
bash tools/check-licenses.sh >/dev/null || { echo "check-licenses.sh FAILED"; bash tools/check-licenses.sh | tail -5; exit 1; }
# API 契约兼容性（L0 §4.6，oasdiff）：没装 oasdiff 时跳过并提示（CI 强制执行）
bash tools/check-api-compat.sh > tmp/gate-api-compat.log 2>&1 || { echo "check-api-compat.sh FAILED"; tail -20 tmp/gate-api-compat.log; exit 1; }
grep -q "未安装 oasdiff" tmp/gate-api-compat.log && echo "[gate] oasdiff 未安装：API 契约兼容性检查已跳过（CI 会强制执行）"
bash tools/sync-ui.sh check || exit 1
bash tools/check-ui-colors.sh >/dev/null || { bash tools/check-ui-colors.sh | head -12; exit 1; }
bash tools/check-ui-vars.sh || exit 1
bash -n tools/probe-check.sh || { echo "bash -n tools/probe-check.sh FAILED"; exit 1; }
bash tools/test-probe-check.sh > tmp/gate-probe-check.log 2>&1 || { tail -20 tmp/gate-probe-check.log; echo "test-probe-check.sh FAILED"; exit 1; }
grep "跳过" tmp/gate-probe-check.log && echo "[gate] 注意：巡检脚本自测被跳过（缺 openssl 或 python3）"

# 两个 fork 有独立的 go.mod，主模块的 ./... 不包含它们（CI 同款）
# 测试输出写进日志，失败时打印失败行与末尾，不再被 >/dev/null 吞掉原因。
rm -f tmp/gate-fork-connectip.log tmp/gate-fork-quic.log # 防止 vet 先失败时读到上一次的旧日志
(cd third_party/connect-ip-go && go vet ./... && go test -count=1 -race -shuffle=on ./... > "$root/tmp/gate-fork-connectip.log" 2>&1) \
  || { echo "third_party/connect-ip-go: vet/test FAILED (tmp/gate-fork-connectip.log)"; grep -E '^(--- FAIL|FAIL|panic)' tmp/gate-fork-connectip.log | head -20 || true; tail -20 tmp/gate-fork-connectip.log; exit 1; }
(cd third_party/quic-go && go vet ./... && go test -count=1 -race -shuffle=on ./internal/congestion/... ./internal/ackhandler/... > "$root/tmp/gate-fork-quic.log" 2>&1 \
  && go test -count=1 -race -shuffle=on -run 'SendQueue|AeroAppLimited|AeroStatelessReset|TransportStatelessReset|^TestConfig' . >> "$root/tmp/gate-fork-quic.log" 2>&1) \
  || { echo "third_party/quic-go: vet/test FAILED (tmp/gate-fork-quic.log)"; grep -E '^(--- FAIL|FAIL|panic)' tmp/gate-fork-quic.log | head -20 || true; tail -20 tmp/gate-fork-quic.log; exit 1; }

for t in linux/amd64 windows/amd64 darwin/arm64 android/arm64; do
  GOOS=${t%/*} GOARCH=${t#*/} go vet ./... || { echo "go vet $t FAILED"; exit 1; }
done
go test -count=1 -race -shuffle=on -cover ./... > tmp/gate-test.log 2>&1 || {
  echo "tests FAILED (tmp/gate-test.log)"; grep -E '^(--- FAIL|FAIL|panic)' tmp/gate-test.log | head -20; exit 1; }
# 核心业务包覆盖率（L0 §13.1）：≥70% 且不比 tools/coverage-baseline.txt 下降超过 2 个百分点
bash tools/check-coverage.sh tmp/gate-test.log || exit 1
echo "GATE PASS"
