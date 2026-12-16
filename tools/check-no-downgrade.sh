#!/usr/bin/env bash
# 禁止降级门禁（ADR-0028 决定 5；PROJECT_RULES“数据面不降级为 TCP”、ADR-0017 决定 8、api/dataplane.md §1）：
# 数据面（客户端 ↔ 节点）只能是 HTTP/3（QUIC，ALPN h3）。本脚本静态检查两件事：
#   1. 出现 h2 / http/1.1 / http2 的 Go 文件必须在下面的白名单里（订阅、直连与游戏名单下载、伪装站与控制台，都不是数据面）；
#      新文件出现这些写法就失败——要么证明它不是数据面并加进白名单（写明理由），要么改掉。
#   2. 客户端不得 tls.Dial（直接 TLS over TCP 连节点）；ALPN 列表只能是 h3（白名单文件除外）。
# 用法：check-no-downgrade.sh [仓库根目录]（缺省为脚本所在仓库；测试用第二种）。
set -euo pipefail
root=${1:-"$(cd "$(dirname "$0")/.." && pwd)"}
cd "$root"

# 白名单：文件 → 理由。路径相对仓库根。
allow_h2=(
  "internal/client/sub.go"      # 订阅拉取（HTTPS，经物理网卡），不是数据面
  "internal/client/geodata.go"  # 直连名单与游戏名单下载（C8/C15），不是数据面
  "internal/edge/serve.go"      # 节点 TCP 端口：伪装站与控制台，对 CONNECT 返回 405，不承载数据
)

fail=0
is_allowed() { local f=$1 a; for a in "${allow_h2[@]}"; do [[ $f == "$a" ]] && return 0; done; return 1; }

# 1. h2 / http/1.1 / http2 只能出现在白名单文件里（不含测试文件）。
while IFS= read -r hit; do
  [[ -z $hit ]] && continue
  f=${hit%%:*}
  if ! is_allowed "$f"; then
    echo "DOWNGRADE_VIOLATION: $hit"
    echo "  数据面只能是 HTTP/3；若这不是数据面，请加入 tools/check-no-downgrade.sh 的白名单并写明理由。"
    fail=1
  fi
done < <(grep -rnE '"h2"|"http/1\.1"|x/net/http2|ForceAttemptHTTP2: *true' --include=*.go --exclude='*_test.go' internal cmd 2>/dev/null || true)

# 2a. 客户端不得 tls.Dial（直接 TLS over TCP）。
while IFS= read -r hit; do
  [[ -z $hit ]] && continue
  echo "DOWNGRADE_VIOLATION: $hit"
  echo "  客户端不得用 tls.Dial 直接建立 TLS over TCP。"
  fail=1
done < <(grep -rnE 'tls\.Dial(WithDialer)?\(' --include=*.go --exclude='*_test.go' internal/client cmd/client 2>/dev/null || true)

# 2b. 客户端数据面的 ALPN 列表只能是 h3：NextProtos 出现在非白名单文件里时，其值必须只含 "h3"。
while IFS= read -r hit; do
  [[ -z $hit ]] && continue
  f=${hit%%:*}
  is_allowed "$f" && continue
  if [[ $hit =~ NextProtos ]] && ! [[ $hit =~ NextProtos:[[:space:]]*\[\]string\{\"h3\"\} ]]; then
    echo "DOWNGRADE_VIOLATION: $hit"
    echo "  数据面的 ALPN 只能是 h3。"
    fail=1
  fi
done < <(grep -rnE 'NextProtos' --include=*.go --exclude='*_test.go' internal/client cmd/client 2>/dev/null || true)

# 3. 数据面主入口必须仍然声明 h3（防止有人把 NextProtos 整行删掉后落到默认值）。
if ! grep -qE 'NextProtos:[[:space:]]*\[\]string\{"h3"\}' internal/client/quic.go 2>/dev/null; then
  echo "DOWNGRADE_VIOLATION: internal/client/quic.go 没有 NextProtos: []string{\"h3\"}"
  fail=1
fi

if [[ $fail -ne 0 ]]; then
  echo "禁止降级检查失败（ADR-0028 决定 5）。" >&2
  exit 1
fi
echo "禁止降级检查通过（数据面只用 HTTP/3）。"
