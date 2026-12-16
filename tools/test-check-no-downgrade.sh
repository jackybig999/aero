#!/usr/bin/env bash
# check-no-downgrade.sh 的自测：在临时目录造“干净”与各种违规的仓库，确认脚本能分辨；再确认真实仓库通过。
set -uo pipefail
cd "$(dirname "$0")/.."
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fails=0

mk() { # 造一个干净的最小仓库到 $1
  mkdir -p "$1/internal/client" "$1/internal/edge" "$1/cmd/client"
  printf 'package client\nvar _ = Config{NextProtos: []string{"h3"}}\n' > "$1/internal/client/quic.go"
  printf 'package client\nvar a = []string{"h2", "http/1.1"}\n' > "$1/internal/client/geodata.go"
}
run() { # <名字> <期望退出码> <仓库>
  local out rc
  out=$(bash tools/check-no-downgrade.sh "$3" 2>&1); rc=$?
  if [[ $rc -ne $2 ]]; then echo "FAIL $1：退出码 $rc，期望 $2"; echo "$out" | sed 's/^/    /'; fails=1; else echo "ok   $1"; fi
}

mk "$T/clean";                         run "干净仓库通过" 0 "$T/clean"
mk "$T/h2";   printf 'package client\nvar x = "h2"\n' > "$T/h2/internal/client/session.go";        run "非白名单文件出现 h2" 1 "$T/h2"
mk "$T/h11";  printf 'package edge\nvar x = "http/1.1"\n' > "$T/h11/internal/edge/quic.go";        run "非白名单文件出现 http/1.1" 1 "$T/h11"
mk "$T/http2"; printf 'package client\nimport _ "golang.org/x/net/http2"\n' > "$T/http2/internal/client/engine.go"; run "引入 x/net/http2" 1 "$T/http2"
mk "$T/tlsd"; printf 'package client\nfunc f() { tls.Dial("tcp", "x", nil) }\n' > "$T/tlsd/internal/client/engine.go"; run "客户端 tls.Dial" 1 "$T/tlsd"
mk "$T/alpn"; printf 'package client\nvar c = Config{NextProtos: []string{"h3", "foo"}}\n' > "$T/alpn/internal/client/engine.go"; run "ALPN 混入其他值" 1 "$T/alpn"
mk "$T/noh3"; printf 'package client\nvar c = Config{}\n' > "$T/noh3/internal/client/quic.go";        run "quic.go 没有声明 h3" 1 "$T/noh3"
mk "$T/test"; printf 'package client\nvar x = "h2"\n' > "$T/test/internal/client/x_test.go";         run "测试文件里的 h2 不计" 0 "$T/test"
run "真实仓库通过" 0 "$(pwd)"
exit $fails
