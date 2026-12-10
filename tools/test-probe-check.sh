#!/usr/bin/env bash
# probe-check.sh 的自测：用本机 HTTPS 假服务器模拟“干净”与“泄漏”两种节点，确认脚本能分辨（不依赖 edge 二进制）。
set -uo pipefail
cd "$(dirname "$0")/.."
command -v openssl >/dev/null && command -v python3 >/dev/null || { echo "跳过：需要 openssl 与 python3"; exit 0; }
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$T"' EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$T/k.pem" -out "$T/c.pem" \
  -days 2 -subj /CN=localhost >/dev/null 2>&1 || { echo "生成证书失败"; exit 1; }

cat > "$T/srv.py" <<'PY'
import http.server, ssl, sys
mode, port, cert, key = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body=b"<html><body>CloudEdge CDN</body></html>", extra=()):
        self.send_response(code)
        for k, v in extra: self.send_header(k, v)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if mode == "aerospace": return self._send(200, b"<html>aerospace parts</html>")
        if mode == "leak-body": return self._send(200, b"<html>AERO Edge</html>")
        if mode == "go404" and self.path != "/": return self._send(404, b"404 page not found\n")
        if mode == "geodata-open" and self.path.startswith("/api/v1/geodata/direct"):
            self.send_response(200); self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", "10"); self.end_headers(); self.wfile.write(b"baidu.com\n"); return
        if mode == "status-differs" and self.path == "/v1/status": return self._send(401, b"<html>CloudEdge CDN</html>")
        self._send(200)
    def do_POST(self):
        extra = [("Proxy-Status", "aero; error=x")] if mode == "leak-header" else []
        self._send(405, extra=extra)
    do_CONNECT = do_POST
s = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(cert, key)
s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()
PY

pick_port() { python3 -I -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
fails=0
# 用例：<模式> <期望退出码> [输出里必须出现的原因]；期望失败时还要求输出里没有“连接失败”（否则只是服务器没起来）
run_case() {
  local mode="$1" want="$2" reason="${3:-}" port; port=$(pick_port)
  python3 -I "$T/srv.py" "$mode" "$port" "$T/c.pem" "$T/k.pem" &
  local pid=$! i
  for i in $(seq 1 50); do (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 0.1; done
  PROBE_INSECURE=1 PROBE_NO_H3=1 bash tools/probe-check.sh localhost "$port" > "$T/out.$mode" 2>&1
  local got=$?
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
  if [[ $got -ne $want ]]; then echo "FAIL $mode: 退出码 $got，期望 $want"; sed 's/^/    /' "$T/out.$mode"; fails=1
  elif [[ -n "$reason" ]] && { ! grep -q "$reason" "$T/out.$mode" || grep -q '连接失败' "$T/out.$mode"; }; then
    echo "FAIL $mode: 退出码对但原因不对（应含“$reason”且无“连接失败”）"; sed 's/^/    /' "$T/out.$mode"; fails=1
  else echo "ok   $mode (exit $got)"; fi
}
run_case clean 0
run_case leak-body 1 '含产品标识'
run_case leak-header 1 '含产品标识'
run_case go404 1 '含 Go 默认 404 页'
run_case aerospace 0
run_case geodata-open 1 '与随机路径不同形'
run_case status-differs 1 '与随机路径不同形'

# 连不上必须算失败，不能当通过
PROBE_INSECURE=1 PROBE_NO_H3=1 bash tools/probe-check.sh localhost 1 >/dev/null 2>&1
[[ $? -eq 1 ]] && echo "ok   unreachable (exit 1)" || { echo "FAIL unreachable：连不上却没有报失败"; fails=1; }
bash tools/probe-check.sh >/dev/null 2>&1; [[ $? -eq 2 ]] && echo "ok   usage (exit 2)" || { echo "FAIL usage"; fails=1; }

[[ $fails -eq 0 ]] && echo "test-probe-check: PASS" || { echo "test-probe-check: FAIL"; exit 1; }
