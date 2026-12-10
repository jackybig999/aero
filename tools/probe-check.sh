#!/usr/bin/env bash
# 抗探测黑盒巡检：像陌生的主动探测者那样访问节点，确认响应里没有产品标识、没有 Go 默认错误页。
# 用法：bash tools/probe-check.sh <域名> [端口，默认 443]
# 环境变量：PROBE_INSECURE=1 跳过证书校验（仅自测用）；PROBE_NO_H3=1 不测 HTTP/3。
# 退出码：0 全部通过；1 有失败项；2 用法错误。只做 GET/POST/CONNECT 探测，不带有效 token。
# 注意：HTTP/3 段会发一次 `Bearer garbage`，服务端会把它计为认证失败（5 次/分钟封 15 分钟）；
# 巡检的来源 IP 若反复运行本脚本，可能把自己封掉，别在一分钟内连跑多次。
set -uo pipefail

host="${1:-}"; port="${2:-443}"
[[ -n "$host" ]] || { echo "用法: $0 <域名> [端口]" >&2; exit 2; }
command -v curl >/dev/null || { echo "需要 curl" >&2; exit 2; }

base=(curl -sS --max-time 15 --noproxy '*')
[[ "${PROBE_INSECURE:-}" == 1 ]] && base+=(-k)
url="https://${host}:${port}"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

fail=0
pass() { echo "  通过  $1"; }
bad()  { echo "  失败  $1"; fail=1; }

# probe <名称> <协议参数> <curl 其余参数...>：响应头与正文写入 $tmp/<名称>.{h,b}，状态码写入 $tmp/<名称>.code
probe() {
  local name="$1" proto="$2"; shift 2
  local code
  local rc=0
  code=$("${base[@]}" "$proto" -o "$tmp/$name.b" -D "$tmp/$name.h" -w '%{http_code}' "$@" 2>"$tmp/$name.err") || rc=$?
  [[ $rc -ne 0 ]] && { code="000"; echo "curl 退出码 $rc: $(head -c 100 "$tmp/$name.err")" > "$tmp/$name.err"; }
  echo "$code" > "$tmp/$name.code"
}

# 产品标识与 Go 默认页：忽略大小写；"404 page not found" 是 Go net/http 默认 404 正文。
leaks() {
  # 纯文本的 Go 默认错误正文（http.Error / http.NotFound 的产物）
  grep -qE '^(method not allowed|too many requests|internal error)$' "$tmp/$1.b" 2>/dev/null && echo "含 Go 默认纯文本错误"
  grep -qiE '(^|[^a-z])aero([^a-z]|$)|proxy-status|ech ready' "$tmp/$1.h" "$tmp/$1.b" 2>/dev/null && echo "含产品标识/Proxy-Status"
  grep -q '404 page not found' "$tmp/$1.b" 2>/dev/null && echo "含 Go 默认 404 页"
  return 0
}

# check <名称> <说明> <允许的状态码正则>
check() {
  local name="$1" what="$2" want="$3" code issues
  code=$(cat "$tmp/$name.code")
  if [[ "$code" == 000 ]]; then bad "$what：连接失败（$(head -c 160 "$tmp/$name.err")）"; return; fi
  issues=$(leaks "$name")
  if [[ -n "$issues" ]]; then bad "$what：HTTP $code，$(echo "$issues" | paste -sd'；')"
  elif [[ ! "$code" =~ $want ]]; then bad "$what：状态码 $code 不在预期 $want"
  else pass "$what：HTTP $code"; fi
}

# 本系统源码公开，独有路径都是已知的：扫描器直接逐个请求就能认出节点。未鉴权时这些路径的响应
# （状态码、Content-Type、正文）必须与随机路径完全一致。清单与 internal/edge/unauth_paths_test.go 保持一致
# （/sub/ 是有意保留的例外，状态码为 404/405，上面单独检查）。
known_paths=(
  /api/v1/geodata/direct /api/v1/geodata/direct/ /geodata/direct-list
  /v1/usage /v1/status
  /admin /admin/status /admin/subs /admin/v1/status /health /healthz /readyz
  /console /console/api/status /console/api/login
)
# header_of <名称> <头名>：取响应头的值（忽略大小写，去掉回车与首尾空白；多次出现取最后一次）
header_of() { grep -i "^$2:" "$tmp/$1.h" 2>/dev/null | tail -1 | cut -d: -f2- | tr -d '\r' | sed 's/^ *//; s/ *$//'; }
# same_shape <参照名称> <名称> <说明>：状态码、Content-Type、正文都与参照一致才算通过
same_shape() {
  local ref="$1" name="$2" what="$3" rc code
  code=$(cat "$tmp/$name.code")
  if [[ "$code" == 000 ]]; then bad "$what：连接失败（$(head -c 160 "$tmp/$name.err")）"; return; fi
  if [[ "$code" != "$(cat "$tmp/$ref.code")" ]]; then bad "$what：与随机路径不同形（状态码 $code，随机路径 $(cat "$tmp/$ref.code")）"
  elif [[ "$(header_of "$name" content-type)" != "$(header_of "$ref" content-type)" ]]; then bad "$what：与随机路径不同形（Content-Type 不同）"
  elif ! cmp -s "$tmp/$name.b" "$tmp/$ref.b"; then bad "$what：与随机路径不同形（正文不同）"
  else pass "$what：与随机路径同形"; fi
}
# probe_known <前缀> <协议参数> <参照名称>：对清单里的每条路径发 GET（H3 与 TCP 各一遍），逐条比较
probe_known() {
  local pre="$1" proto="$2" ref="$3" i=0 p
  for p in "${known_paths[@]}"; do
    i=$((i+1))
    # /healthz 与 /readyz 只对本机开放：目标是回环地址时探测来源也是本机，会看到 "ok"，不是泄漏
    if [[ "$p" == /healthz || "$p" == /readyz ]] && [[ "$host" == localhost || "$host" == 127.* || "$host" == ::1 ]]; then
      echo "  跳过  GET $p：目标是本机，该接口对本机开放"; continue
    fi
    probe "${pre}_known$i" "$proto" "$url$p"
    same_shape "$ref" "${pre}_known$i" "GET $p"
  done
}

echo "探测 ${host}:${port}"
echo "[TCP/HTTP2]"
probe tcp_root --http2 "$url/"
check tcp_root "GET /" '^200$'
probe tcp_nopath --http2 "$url/no-such-path-$RANDOM"
check tcp_nopath "GET 不存在的路径" '^(200|404)$'
probe tcp_sub --http2 "$url/sub/x$RANDOM"
check tcp_sub "GET /sub/ 未命中" '^(200|404)$'
probe tcp_subpost --http2 -X POST --data-binary 'x' "$url/sub/x$RANDOM"
check tcp_subpost "POST /sub/（方法不允许）" '^(200|404|405)$'
probe tcp_doh --http2 -X POST --data-binary 'x' -H 'Content-Type: application/dns-message' "$url/dns-query"
check tcp_doh "POST /dns-query（TCP 不代理）" '^(404|405)$'
probe tcp_connect --http2 -X CONNECT "$url/"
check tcp_connect "CONNECT（TCP 不代理）" '^(400|404|405)$'
echo "  已知独有路径（应与随机路径同形）"
probe_known tcp --http2 tcp_nopath

if [[ "${PROBE_NO_H3:-}" == 1 ]] || ! curl -V | grep -q HTTP3; then
  echo "[HTTP/3] 跳过（本机 curl 不支持 HTTP/3，或设置了 PROBE_NO_H3）"
else
  echo "[HTTP/3]"
  probe h3_root --http3-only "$url/"
  check h3_root "GET /" '^200$'
  probe h3_sub --http3-only "$url/sub/x$RANDOM"
  check h3_sub "GET /sub/ 未命中" '^(200|404)$'
  probe h3_doh --http3-only -X POST --data-binary 'x' -H 'Content-Type: application/dns-message' "$url/dns-query"
  check h3_doh "无鉴权 POST /dns-query" '^(401|404|405)$'
  probe h3_bad --http3-only -X POST --data-binary 'x' -H 'Authorization: Bearer garbage' "$url/dns-query"
  check h3_bad "乱写 token 的 POST /dns-query" '^(401|404|405)$'
  echo "  已知独有路径（应与随机路径同形）"
  probe h3_nopath --http3-only "$url/no-such-path-$RANDOM"
  probe_known h3 --http3-only h3_nopath
fi

echo
echo "未覆盖（黑盒测不到，需另行确认）：ECH 外层 ClientHello、aero cc、客户端 WFP；有效 token 才能访问的内容（如直连名单）。"
if [[ $fail -eq 0 ]]; then echo "结果：全部通过"; else echo "结果：有失败项"; fi
exit $fail
