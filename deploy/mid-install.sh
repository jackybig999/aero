#!/bin/bash
# AERO Midplatform (aero-mid) Linux VPS 一键部署脚本
#
# C4 账户状态拉取（ADR-0022，节点长轮询中台以执行到期/超额/停用）的部署前提：
#   - 中台必须有域名与有效证书（Let's Encrypt 等公共 CA）。节点按域名严格校验证书，不接受自签名、
#     不提供跳过校验的开关。可由 Cloudflare 或反向代理（nginx/caddy）终止 TLS 后转发到本机 ${PORT}。
#   - 反向代理须原样转发 GET /v1/edge/feed 与 Authorization 头；长轮询最长 25 秒，代理读超时须 ≥ 40 秒。
#   - 安装时传入 FEED_URL=https://<中台域名>/v1/edge/feed；之后经中台纳管（安装）的节点会自动写入
#     feed_url 与每节点独立的 feed_key，并自动开启 usage_api。未设置 FEED_URL 时节点不开启 C4
#     （只执行 token 自带到期与 /admin/subs，流量配额不在节点执行）。
#   - 已安装的节点：在中台重新执行“安装/升级”，或在节点上手工执行 aero-edge config set feed_url <url> 与 aero-edge config set feed_key -（标准输入）。
set -e

PORT=${PORT:-18080}
FEED_URL=${FEED_URL:-}
BIN="/usr/local/bin/aero-mid"
DATA_DIR="/opt/aero/data"
CONFIG_DIR="/opt/aero/config"

echo "=== AERO Midplatform Control Plane (aero-mid) Installer ==="

mkdir -p "$DATA_DIR" "$CONFIG_DIR" /var/log

# Copy binary if present in current directory
if [ -f "./aero-mid" ]; then
    cp -f ./aero-mid "$BIN"
    chmod +x "$BIN"
elif [ -f "./subvps" ]; then
    cp -f ./subvps "$BIN"
    chmod +x "$BIN"
elif [ -f "../aero-mid" ]; then
    cp -f ../aero-mid "$BIN"
    chmod +x "$BIN"
else
    echo ">> Building aero-mid from source..."
    if [ -d "./cmd/sub" ]; then
        go build -o "$BIN" ./cmd/sub
    elif [ -d "./cmd/mid" ]; then
        go build -o "$BIN" ./cmd/mid
    fi
    chmod +x "$BIN"
fi

# Copy SNI matrix if present
if [ -f "./deploy/sni_matrix.json" ]; then
    cp -f ./deploy/sni_matrix.json "$DATA_DIR/sni_matrix.json"
elif [ -f "./sni_matrix.json" ]; then
    cp -f ./sni_matrix.json "$DATA_DIR/sni_matrix.json"
fi

# Copy web UI assets if present
if [ -d "./cmd/sub/web" ]; then
    mkdir -p /opt/aero/web
    cp -rf ./cmd/sub/web/* /opt/aero/web/
elif [ -d "./cmd/mid/web" ]; then
    mkdir -p /opt/aero/web
    cp -rf ./cmd/mid/web/* /opt/aero/web/
elif [ -d "./web" ]; then
    mkdir -p /opt/aero/web
    cp -rf ./web/* /opt/aero/web/
fi

# Setup systemd service
cat > /etc/systemd/system/aero-mid.service << EOF
[Unit]
Description=AERO Midplatform Control Plane Service
After=network.target

[Service]
Type=simple
Restart=always
RestartSec=5
WorkingDirectory=/opt/aero
Environment="PORT=${PORT}"
Environment="DATA_DIR=${DATA_DIR}"
ExecStart=${BIN} -port ${PORT} -data ${DATA_DIR}${FEED_URL:+ -feed-url ${FEED_URL}}
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable aero-mid
systemctl restart aero-mid

echo ">> aero-mid service started successfully on port ${PORT}"
if [ -z "$FEED_URL" ]; then
    echo ">> 提示：未设置 FEED_URL，节点不会拉取账户状态（流量配额与停用不会在节点执行）。见本脚本开头说明。"
fi
systemctl status aero-mid --no-pager
