// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"crypto/sha256"
	"encoding/xml"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"text/template"
)

// appleProfileSuffix 接在订阅链接后面得到苹果描述文件：https://{节点}/sub/{订阅码}.mobileconfig。
// iOS 17 / macOS 14 起系统自带 MASQUE 中继（com.apple.relay.managed），装上即用，不需要 App：
// TCP 走标准 CONNECT，UDP 走 connect-udp（RFC 9298），凭据放 Authorization 头。
const appleProfileSuffix = ".mobileconfig"

// appleExcludedMax 限制写进描述文件的直连域名条数。
const appleExcludedMax = 2000

// AppleRelay 是生成描述文件要用的节点事实。
type AppleRelay struct {
	Host   string        // 节点域名（证书覆盖它）
	Port   int           // 数据面 UDP 主端口
	Direct func() []byte // 直连名单原文；域名行写进排除项，按 IP 的行系统中继表达不了
}

var appleProfileTmpl = template.Must(template.New("profile").Funcs(template.FuncMap{"x": xmlText}).Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>PayloadContent</key><array><dict>
<key>PayloadType</key><string>com.apple.relay.managed</string>
<key>PayloadIdentifier</key><string>{{x .ID}}.relay</string>
<key>PayloadUUID</key><string>{{.RelayUUID}}</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadDisplayName</key><string>AERO</string>
<key>Relays</key><array><dict>
<key>HTTP3RelayURL</key><string>{{x .URL}}</string>
<key>AdditionalHTTPHeaderFields</key><dict><key>Authorization</key><string>Bearer {{x .Token}}</string></dict>
</dict></array>
<key>ExcludedDomains</key><array>{{range .Excluded}}
<string>{{x .}}</string>{{end}}
</array>
</dict></array>
<key>PayloadDisplayName</key><string>AERO ({{x .Host}})</string>
<key>PayloadIdentifier</key><string>{{x .ID}}</string>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadUUID</key><string>{{.UUID}}</string>
<key>PayloadVersion</key><integer>1</integer>
</dict></plist>
`))

func xmlText(s string) (string, error) {
	var b bytes.Buffer
	err := xml.EscapeText(&b, []byte(s))
	return b.String(), err
}

// stableUUID 由内容派生 UUID：同一节点、同一凭据重复下载得到同一份描述文件。
func stableUUID(seed string) string {
	h := sha256.Sum256([]byte(seed))
	h[6] = h[6]&0x0f | 0x40
	h[8] = h[8]&0x3f | 0x80
	return fmt.Sprintf("%X-%X-%X-%X-%X", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

// appleExcluded 取直连名单里的域名行（跳过注释、IP 与网段），节点自己的域名排在最前。
func appleExcluded(host string, list []byte) []string {
	out := []string{host}
	seen := map[string]bool{host: true}
	for _, line := range strings.Split(string(list), "\n") {
		d := strings.ToLower(strings.TrimSpace(line))
		if d == "" || strings.HasPrefix(d, "#") || strings.ContainsAny(d, "/: \t") || net.ParseIP(d) != nil || seen[d] {
			continue
		}
		seen[d] = true
		if out = append(out, d); len(out) >= appleExcludedMax {
			break
		}
	}
	return out
}

// render 生成描述文件。同一节点的标识固定：重置订阅链接后重新安装会覆盖旧的那份。
func (a *AppleRelay) render(token string) ([]byte, error) {
	var list []byte
	if a.Direct != nil {
		list = a.Direct()
	}
	sum := sha256.Sum256([]byte(a.Host))
	id := fmt.Sprintf("app.aero.%x", sum[:6])
	var b bytes.Buffer
	err := appleProfileTmpl.Execute(&b, map[string]any{
		"ID": id, "Host": a.Host, "Token": token,
		"URL":       "https://" + net.JoinHostPort(a.Host, strconv.Itoa(a.Port)) + "/.well-known/masque/udp/{target_host}/{target_port}/",
		"UUID":      stableUUID(id + "|" + token),
		"RelayUUID": stableUUID(id + ".relay|" + token),
		"Excluded":  appleExcluded(a.Host, list),
	})
	return b.Bytes(), err
}

// serveAppleProfile 回描述文件；节点没有域名或账户没有凭据时与未命中一样回伪装页。
func (h *SubHandler) serveAppleProfile(w http.ResponseWriter, r *http.Request, token string) {
	if h.Apple == nil || h.Apple.Host == "" || h.Apple.Port <= 0 || token == "" {
		h.notFound(w)
		return
	}
	body, err := h.Apple.render(token)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	w.Header().Set("Content-Disposition", `attachment; filename="aero.mobileconfig"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
