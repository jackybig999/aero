// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseProxyStringFormats(t *testing.T) {
	cases := []struct {
		in         string
		host, user string
		pass       string
		port       int
		proto      string
	}{
		{"1.2.3.4:8080:u:p", "1.2.3.4", "u", "p", 8080, "http"},
		{"u:p:1.2.3.4:8080", "1.2.3.4", "u", "p", 8080, "http"},
		{"u:p@1.2.3.4:8080", "1.2.3.4", "u", "p", 8080, "http"},
		{"socks5://u:p@1.2.3.4:1080", "1.2.3.4", "u", "p", 1080, "socks5"},
		{"socks5://user-country-us-session-9:p%40ss@gw.example.com:7000", "gw.example.com", "user-country-us-session-9", "p@ss", 7000, "socks5"},
		{"1.2.3.4:8080", "1.2.3.4", "", "", 8080, "http"},
	}
	for _, c := range cases {
		got, err := ParseProxyString(c.in)
		if err != nil {
			t.Errorf("%q: %v", c.in, err)
			continue
		}
		if got.Host != c.host || got.Port != c.port || got.Username != c.user || got.Password != c.pass || got.Protocol != c.proto {
			t.Errorf("%q => %+v", c.in, got)
		}
	}
	if _, err := ParseProxyString("a:b:c:d"); err == nil {
		t.Error("四段都不是端口应报错")
	}
}

// 本地假探测站 + 带认证的 HTTP 代理：验证购买代理（住宅 IP）测速链路与认证失败识别。
func TestTestOutboundThroughAuthHTTPProxy(t *testing.T) {
	old := outboundProbeURLs
	outboundProbeURLs = []string{"http://probe.invalid/json"}
	defer func() { outboundProbeURLs = old }()

	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("user-us:pa:ss"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != want {
			w.Header().Set("Proxy-Authenticate", `Basic realm="x"`)
			w.WriteHeader(407)
			return
		}
		_, _ = io.WriteString(w, `{"status":"success","query":"203.0.113.9","country":"United States","countryCode":"US","city":"Austin","isp":"Comcast","timezone":"America/Chicago"}`)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	good := &ProxyConfig{Enabled: true, Protocol: "http", Host: u.Hostname(), Port: port, Username: "user-us", Password: "pa:ss"}
	info, _ := TestOutbound(ctx, good, 3*time.Second)
	if info.Status != "ok" || info.OutboundIP != "203.0.113.9" || info.CountryCode != "US" || info.Timezone != "America/Chicago" {
		t.Fatalf("正确账密应成功: %+v", info)
	}
	bad := *good
	bad.Password = "wrong"
	info, _ = TestOutbound(ctx, &bad, 3*time.Second)
	if info.Status != "auth_error" {
		t.Fatalf("错误账密应为 auth_error: %+v", info)
	}
}

// 最小 SOCKS5 服务（用户名/密码认证，转发到目标）：覆盖住宅 IP 常见的 socks5 协议。
func startTestSocks5(t *testing.T, user, pass string) (port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				b := make([]byte, 262)
				if _, err := io.ReadFull(c, b[:2]); err != nil {
					return
				}
				if _, err := io.ReadFull(c, b[:int(b[1])]); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 2}) // 选用户名/密码认证
				if _, err := io.ReadFull(c, b[:2]); err != nil {
					return
				}
				ul := int(b[1])
				if _, err := io.ReadFull(c, b[:ul+1]); err != nil {
					return
				}
				u := string(b[:ul])
				pl := int(b[ul])
				if _, err := io.ReadFull(c, b[:pl]); err != nil {
					return
				}
				if u != user || string(b[:pl]) != pass {
					_, _ = c.Write([]byte{1, 1})
					return
				}
				_, _ = c.Write([]byte{1, 0})
				if _, err := io.ReadFull(c, b[:4]); err != nil {
					return
				}
				var host string
				switch b[3] {
				case 1:
					io.ReadFull(c, b[:4])
					host = net.IP(b[:4]).String()
				case 3:
					io.ReadFull(c, b[:1])
					n := int(b[0])
					io.ReadFull(c, b[:n])
					host = string(b[:n])
				default:
					return
				}
				io.ReadFull(c, b[:2])
				// 测试里目标固定转到本地假探测站
				_ = host
				up, err := net.Dial("tcp", testSocksTarget)
				if err != nil {
					_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				_ = c.SetDeadline(time.Time{})
				go io.Copy(up, c)
				io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

var testSocksTarget string

func TestTestOutboundThroughAuthSocks5(t *testing.T) {
	old := outboundProbeURLs
	outboundProbeURLs = []string{"http://probe.invalid/json"}
	defer func() { outboundProbeURLs = old }()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"status":"success","query":"198.51.100.7","country":"Japan","countryCode":"JP","city":"Tokyo","isp":"NTT","timezone":"Asia/Tokyo"}`)
	}))
	defer site.Close()
	testSocksTarget = strings.TrimPrefix(site.URL, "http://")
	port := startTestSocks5(t, "u1", "p1")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	info, _ := TestOutbound(ctx, &ProxyConfig{Enabled: true, Protocol: "socks5", Host: "127.0.0.1", Port: port, Username: "u1", Password: "p1"}, 3*time.Second)
	if info.Status != "ok" || info.OutboundIP != "198.51.100.7" || info.CountryCode != "JP" {
		t.Fatalf("socks5 正确账密应成功: %+v", info)
	}
	info, _ = TestOutbound(ctx, &ProxyConfig{Enabled: true, Protocol: "socks5", Host: "127.0.0.1", Port: port, Username: "u1", Password: "bad"}, 3*time.Second)
	if info.Status != "auth_error" {
		t.Fatalf("socks5 错误账密应为 auth_error: %+v", info)
	}
}

func TestScanLocalProxyPortsFindsAero(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 3)
			if _, err := io.ReadFull(c, buf); err == nil {
				_, _ = c.Write([]byte{5, 0})
			}
			c.Close()
		}
	}()
	old := MixedProxyAddr
	MixedProxyAddr = func() string { return ln.Addr().String() }
	defer func() { MixedProxyAddr = old }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ports := ScanLocalProxyPorts(ctx)
	if len(ports) == 0 || !ports[0].Aero || ports[0].Kind != "socks5" {
		t.Fatalf("应发现 Aero 端口且排第一: %+v", ports)
	}
	res := CheckSystemNetwork(ctx, &NoopSysProxyDetector{})
	if !strings.Contains(res["message"].(string), "Aero 常驻端口") {
		t.Fatalf("汇总信息应提到 Aero 常驻端口: %v", res["message"])
	}
}

func TestCheckAeroProxyNotListening(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close() // 关掉，确保没人监听
	old := MixedProxyAddr
	MixedProxyAddr = func() string { return addr }
	defer func() { MixedProxyAddr = old }()
	res := CheckAeroProxy(context.Background())
	if res["status"] != "warning" || !strings.Contains(res["message"].(string), "未监听") {
		t.Fatalf("未监听应给 warning: %+v", res)
	}
}

// 串联出站：浏览器 → 中继 → “Aero”(HTTP CONNECT) → 购买代理(HTTP，需认证) → 目标。
func TestBrowserEgressChainViaAero(t *testing.T) {
	// 目标站
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "chained-ok") }))
	defer site.Close()
	siteAddr := strings.TrimPrefix(site.URL, "http://")

	// 购买代理：CONNECT + Basic 认证
	var viaPurchased, viaAero int
	var mu sync.Mutex
	connectServer := func(counter *int, needAuth string, dialTo string) net.Listener {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					br := bufio.NewReader(c)
					req, err := http.ReadRequest(br)
					if err != nil || req.Method != "CONNECT" {
						return
					}
					if needAuth != "" && req.Header.Get("Proxy-Authorization") != needAuth {
						_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
						return
					}
					target := req.Host
					if dialTo != "" {
						target = dialTo
					}
					up, err := net.Dial("tcp", target)
					if err != nil {
						_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
						return
					}
					defer up.Close()
					mu.Lock()
					*counter++
					mu.Unlock()
					_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
					go io.Copy(up, br)
					io.Copy(c, up)
				}(c)
			}
		}()
		return ln
	}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("u:p"))
	purchased := connectServer(&viaPurchased, auth, "")
	defer purchased.Close()
	// “Aero”：把 CONNECT 到购买代理地址的请求原样转到真实的购买代理
	aero := connectServer(&viaAero, "", "")
	defer aero.Close()

	pp := purchased.Addr().(*net.TCPAddr).Port
	ports := NewBrowserPorts(func() string { return aero.Addr().String() }, nil)
	h, err := ports.OpenEgress(BrowserEgress{Mode: BrowserEgressCustom, Protocol: "http", Host: "127.0.0.1", Port: pp, Username: "u", Password: "p", Chain: BrowserChainAero})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	host, port, ok := h.LocalProxy()
	if !ok {
		t.Fatal("应有本地中继")
	}
	// 以 SOCKS5 客户端身份经中继访问目标站
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Write([]byte{5, 1, 0})
	b := make([]byte, 2)
	_, _ = io.ReadFull(c, b)
	sh, sp, _ := net.SplitHostPort(siteAddr)
	spn, _ := strconv.Atoi(sp)
	req := append([]byte{5, 1, 0, 1}, net.ParseIP(sh).To4()...)
	req = append(req, byte(spn>>8), byte(spn))
	_, _ = c.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0 {
		t.Fatalf("SOCKS 连接失败: %v %v", rep, err)
	}
	_, _ = io.WriteString(c, "GET / HTTP/1.0\r\n\r\n")
	body, _ := io.ReadAll(c)
	if !strings.Contains(string(body), "chained-ok") {
		t.Fatalf("经串联链路应拿到目标内容: %q", body)
	}
	mu.Lock()
	defer mu.Unlock()
	if viaAero == 0 || viaPurchased == 0 {
		t.Fatalf("两跳都应被经过: aero=%d purchased=%d", viaAero, viaPurchased)
	}
}

func TestBrowserEgressChainFailsClosedWhenAeroDown(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	ports := NewBrowserPorts(func() string { return addr }, nil)
	if h, err := ports.OpenEgress(BrowserEgress{Mode: BrowserEgressCustom, Protocol: "http", Host: "127.0.0.1", Port: 9, Chain: BrowserChainAero}); err == nil {
		h.Close()
		t.Fatal("Aero 不可用时必须拒绝，而不是改直连购买代理")
	}
}

type fakeSysDetector struct{ cfg *ProxyConfig }

func (f fakeSysDetector) Detect() (*ProxyConfig, error) { return f.cfg, nil }

// 系统出站：检测到静态系统代理就明确使用（经本地中继）；没检测到则不传代理参数。
func TestOpenProfileEgressSystemUsesDetectedProxy(t *testing.T) {
	old := egressLinkCheck
	egressLinkCheck = func(context.Context, *BrowserEgressHandle) error { return nil } // 离线：不真正去公网检查
	defer func() { egressLinkCheck = old }()
	s := &AppService{SysProxyDetector: fakeSysDetector{&ProxyConfig{Enabled: true, Protocol: "http", Host: "127.0.0.1", Port: 7890}}}
	h, local, _, err := s.openProfileEgress(&FingerprintConfig{ProxyMode: BrowserEgressSystem}, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if local == nil || local.Protocol != "socks5" {
		t.Fatalf("检测到系统代理时应经本地中继: %+v", local)
	}

	s2 := &AppService{SysProxyDetector: fakeSysDetector{&ProxyConfig{}}}
	h2, local2, flags, err := s2.openProfileEgress(&FingerprintConfig{ProxyMode: BrowserEgressSystem}, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	if local2 != nil || len(flags) != 0 {
		t.Fatalf("没检测到系统代理时不应传代理参数: %+v %v", local2, flags)
	}
}
