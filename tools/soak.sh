#!/usr/bin/env bash
# 长跑（阶段 1 第 7 步）：在隔离命名空间里跑两套拓扑（链式出站、入口→出口），看内存与断连。不改宿主网络。
# 用法：
#   bash tools/soak.sh start [时长=24h] [周期=10m]   # 编译后脱离终端运行，打印输出目录
#   bash tools/soak.sh status [目录]                 # 进程是否在跑 + 两套拓扑的汇总
#   bash tools/soak.sh stop   [目录]                 # 停掉整组进程（汇总保留到上一次生成的内容）
# 目录缺省为最近一次。输出在 tmp/soak-run/<时间>/（磁盘；含节点测试密钥，结果看完即可整个删掉）。
# 注意：进程能活多久取决于启动它的环境——在 Claude Code 会话里启动，会话退出它就没了；请在自己的终端里启动。
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
base=$root/tmp/soak-run

last_run() { ls -1d "$base"/2*/ 2>/dev/null | tail -1 || true; }
alive() { # 进程组里还有非僵尸进程（有的环境 1 号进程不回收僵尸，kill -0 会误判仍在运行）
  [ -f "$1/pid" ] && ps -e -o pgid=,stat= | awk -v g="$(cat "$1/pid")" '$1 == g && $2 !~ /^Z/ { f = 1 } END { exit !f }'
}

case ${1:-} in
start)
  dur=${2:-24h} cycle=${3:-10m}
  cur=$(last_run)
  if [ -n "$cur" ] && alive "$cur"; then echo "已有长跑在运行: $cur（先 stop）"; exit 1; fi
  export PATH=$PATH:/usr/local/go/bin GOPROXY=${GOPROXY:-off}
  case "$(go env GOCACHE)" in /tmp/*) export GOCACHE="$HOME/.cache/go-build" ;; esac
  run=$base/$(date +%Y%m%d-%H%M%S)
  mkdir -p "$run/bin" "$run/tmpdir"
  cd "$root"
  export TMPDIR="$run/tmpdir" GOTMPDIR="$run/tmpdir"
  go build -o "$run/bin/edge" ./cmd/edge
  go build -o "$run/bin/client" ./cmd/client
  go test -c -o "$run/bin/e2e.test" ./tests/e2e
  git -C "$root" log -1 --format='%h %s' >"$run/version"
  git -C "$root" status --porcelain >>"$run/version"
  # 清掉宿主的代理环境变量：被测进程只在隔离网络里通信
  env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
    AERO_SOAK_DURATION="$dur" AERO_SOAK_CYCLE="$cycle" AERO_SOAK_DIR="$run" AERO_E2E_BIN="$run/bin" \
    setsid nohup "$run/bin/e2e.test" -test.run='^TestSoak$' -test.v -test.timeout=0 >"$run/soak.log" 2>&1 </dev/null &
  echo $! >"$run/pid"
  echo "已启动: $run"
  echo "查看: bash tools/soak.sh status"
  echo "停止: bash tools/soak.sh stop"
  ;;
status)
  run=${2:-$(last_run)}
  [ -n "$run" ] || { echo "没有长跑记录"; exit 1; }
  echo "目录: $run"
  if alive "$run"; then echo "状态: 运行中"; else echo "状态: 已结束"; tail -5 "$run/soak.log"; fi
  for m in gateway hop; do
    echo "---------------- $m ----------------"
    cat "$run/$m/summary.txt" 2>/dev/null || { echo "（还没有汇总：启动约 30 秒后生成）"; tail -3 "$run/$m/orchestrator.log" 2>/dev/null; }
    if grep -qE '^(--- FAIL|FAIL|panic:)' "$run/$m/orchestrator.log" 2>/dev/null; then
      echo "!! $m 已异常结束或不通过，见 $run/$m/orchestrator.log"
    elif ! alive "$run" && ! grep -q '^--- PASS' "$run/$m/orchestrator.log" 2>/dev/null; then
      echo "!! $m 中途被终止，结果无效（上面的汇总停在终止前）"
    elif alive "$run" && [ -f "$run/$m/summary.txt" ] && ! grep -q '^--- PASS' "$run/$m/orchestrator.log" \
      && [ $(($(date +%s) - $(stat -c %Y "$run/$m/summary.txt"))) -gt 600 ]; then
      echo "!! $m 的汇总超过 10 分钟没更新（可能卡住，或本机刚从休眠恢复）"
    fi
  done
  ;;
stop)
  run=${2:-$(last_run)}
  if [ -n "$run" ] && alive "$run"; then
    kill -TERM -- "-$(cat "$run/pid")"
    sleep 2
    if alive "$run"; then kill -KILL -- "-$(cat "$run/pid")" 2>/dev/null || true; fi
    echo "已停止: $run"
  else
    echo "没有在运行的长跑"
  fi
  ;;
*)
  sed -n '2,9p' "$0"; exit 2 ;;
esac
