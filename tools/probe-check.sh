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
fi

echo
echo "未覆盖（黑盒测不到，需另行确认）：ECH 外层 ClientHello、aero cc、客户端 WFP/直连名单。"
if [[ $fail -eq 0 ]]; then echo "结果：全部通过"; else echo "结果：有失败项"; fi
exit $fail
