// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type echHTTPServer struct {
	srv   *httptest.Server
	pool  *x509.CertPool
	mu    sync.Mutex
	names []string
	echOK []bool // 每个请求在服务端看到的 ECHAccepted

	body     string // 响应正文；空表示默认的名单文本
	redirect string // 非空时所有请求都重定向到它
}

func (s *echHTTPServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.names...)
}

func (s *echHTTPServer) accepted() []bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]bool(nil), s.echOK...)
}

func (s *echHTTPServer) hostPort() string { return s.srv.Listener.Addr().String() }

// startECHHTTPServer 起一个带 ECH 的 TLS 服务（TCP，h2/http1.1）；cert 覆盖 names。keys 为空表示不支持 ECH。
func startECHHTTPServer(t *testing.T, keys []tls.EncryptedClientHelloKey, names ...string) *echHTTPServer {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	s := &echHTTPServer{pool: pool}
	s.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.echOK = append(s.echOK, r.TLS != nil && r.TLS.ECHAccepted)
		s.mu.Unlock()
		s.mu.Lock()
		body, redirect := s.body, s.redirect
		s.mu.Unlock()
		if redirect != "" && r.URL.Path == "/sub/x" { // 只重定向入口路径，目标路径正常响应
			http.Redirect(w, r, redirect, http.StatusFound)
			return
		}
		if body != "" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("baidu.com\n"))
	}))
	s.srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}, EncryptedClientHelloKeys: keys,
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			s.mu.Lock()
			s.names = append(s.names, h.ServerName)
			s.mu.Unlock()
			return &cert, nil
		},
	}
	s.srv.StartTLS()
	t.Cleanup(s.srv.Close)
	return s
}

func echHTTPTestSetup(t *testing.T, s *echHTTPServer, list []byte) geoSource {
	t.Helper()
	resetECHOverrides(t)
	geoRootCAsForTest.Store(s.pool)
	t.Cleanup(func() { geoRootCAsForTest.Store(nil); setKnownECHConfigs(nil) })
	src := geoSource{
		url:        "https://" + echRetryInner + ":" + portOf(s.hostPort()) + geoDataAPIPath,
		serverName: echRetryInner,
		nodeHost:   echRetryInner,
		dialAddr:   s.hostPort(),
	}
	if list != nil { // geoSources 按节点地址把订阅里的配置放进来源；这里直接构造
		src.ech, src.echKey = list, echOverrideKey(echRetryInner+":443")
	}
	return src
}

func portOf(hostPort string) string {
	_, p, _ := net.SplitHostPort(hostPort)
	return p
}

func fetchGeoForTest(t *testing.T, src geoSource) ([]byte, error) {
	t.Helper()
	eng := NewEngine()
	defer eng.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	body, _, _, err := eng.fetchGeoSource(ctx, src, "")
	return body, err
}

// 订阅里有该节点的 ECH 配置：名单请求走 ECH（服务端看到 ECHAccepted=true），内层名不以明文出现在网络上。
func TestECHHTTP_GeoFetchUsesKnownConfig(t *testing.T) {
	cur, curList := newECHRetryKey(t, 7)
	s := startECHHTTPServer(t, []tls.EncryptedClientHelloKey{cur}, echRetryInner, echRetryPublic)
	src := echHTTPTestSetup(t, s, curList)
	body, err := fetchGeoForTest(t, src)
	if err != nil || !strings.Contains(string(body), "baidu.com") {
		t.Fatalf("带 ECH 的名单请求失败: %v", err)
	}
	if got := s.seen(); len(got) != 1 || got[0] != echRetryInner {
		t.Fatalf("应只握手一次，得到 %v", got)
	}
	if acc := s.accepted(); len(acc) != 1 || !acc[0] {
		t.Fatalf("请求应经 ECH 到达（ECHAccepted=true），得到 %v", acc)
	}
}

// 配置过期：握手以外层名完成并被拒，客户端用 retry 配置重试一次；第二次直接用记住的新配置。
func TestECHHTTP_GeoFetchRetriesStaleConfigOnce(t *testing.T) {
	cur, _ := newECHRetryKey(t, 7)
	_, stale := newECHRetryKey(t, 9)
	s := startECHHTTPServer(t, []tls.EncryptedClientHelloKey{cur}, echRetryInner, echRetryPublic)
	src := echHTTPTestSetup(t, s, stale)
	if _, err := fetchGeoForTest(t, src); err != nil {
		t.Fatalf("过期配置应通过 retry 取到名单: %v", err)
	}
	if got := s.seen(); len(got) != 2 || got[0] != echRetryPublic || got[1] != echRetryInner {
		t.Fatalf("第一次握手只看到外层名（被拒），第二次看到内层名（被接受），得到 %v", got)
	}
	if acc := s.accepted(); len(acc) != 1 || !acc[0] {
		t.Fatalf("只有重试后的那一个请求到达处理器，且应经 ECH，得到 %v", acc)
	}
	// 第二次：直接用记住的新配置，一次请求就经 ECH 到达（不再先被拒一次）。
	// 不用握手次数断言：defaultTLSConfig 带会话缓存，恢复的会话不会再调用服务端的 GetCertificate。
	before := len(s.accepted())
	rejectedBefore := len(s.seen())
	if _, err := fetchGeoForTest(t, src); err != nil {
		t.Fatalf("第二次取名单失败: %v", err)
	}
	acc := s.accepted()
	if len(acc) != before+1 || !acc[len(acc)-1] {
		t.Fatalf("第二次应有一个经 ECH 到达的请求，得到 %v", acc)
	}
	for _, n := range s.seen()[rejectedBefore:] {
		if n == echRetryPublic {
			t.Fatal("记住新配置后不应再被拒（不应再出现外层名握手）")
		}
	}
}

// 服务端不支持 ECH：失败，绝不回退明文——服务端从头到尾看不到内层名。
func TestECHHTTP_GeoFetchFailsClosedWithoutRetryConfig(t *testing.T) {
	_, stale := newECHRetryKey(t, 9)
	s := startECHHTTPServer(t, nil, echRetryInner, echRetryPublic)
	src := echHTTPTestSetup(t, s, stale)
	_, err := fetchGeoForTest(t, src)
	var rej *tls.ECHRejectionError
	if err == nil || !errors.As(err, &rej) {
		t.Fatalf("应返回 ECHRejectionError，得到 %v", err)
	}
	for _, n := range s.seen() {
		if n == echRetryInner {
			t.Fatalf("内层名以明文 SNI 出现: %v", s.seen())
		}
	}
	if len(s.seen()) != 1 {
		t.Fatalf("没有 retry 配置时不应重试，握手 %d 次", len(s.seen()))
	}
}

// retry 配置的外层名与订阅原配置不同：拒绝，不重试。
func TestECHHTTP_GeoFetchRejectsRetryWithDifferentPublicName(t *testing.T) {
	evil, _ := newECHRetryKeyFor(t, 7, "evil-public.example.test")
	_, stale := newECHRetryKey(t, 9)
	s := startECHHTTPServer(t, []tls.EncryptedClientHelloKey{evil}, echRetryInner, echRetryPublic)
	src := echHTTPTestSetup(t, s, stale)
	if _, err := fetchGeoForTest(t, src); err == nil {
		t.Fatal("外层名不同的 retry 配置应被拒绝")
	}
	if got := s.seen(); len(got) != 1 || got[0] != echRetryPublic {
		t.Fatalf("不应重试，得到 %v", got)
	}
}

// 没有登记 ECH 配置的节点：行为不变（明文 SNI 为节点名，名单照常取到）。
func TestECHHTTP_GeoFetchWithoutConfigIsUnchanged(t *testing.T) {
	s := startECHHTTPServer(t, nil, echRetryInner)
	src := echHTTPTestSetup(t, s, nil)
	if _, err := fetchGeoForTest(t, src); err != nil {
		t.Fatalf("没有 ECH 配置时应照常取名单: %v", err)
	}
	if got := s.seen(); len(got) != 1 || got[0] != echRetryInner {
		t.Fatalf("得到 %v", got)
	}
	if acc := s.accepted(); len(acc) != 1 || acc[0] {
		t.Fatalf("没有 ECH 配置时是普通握手（ECHAccepted=false），得到 %v", acc)
	}
}

// 订阅应用时登记各节点的 ECH 配置；新订阅没有该节点的配置时登记被清掉。
func TestECHHTTP_KnownConfigsFollowAppliedSubscription(t *testing.T) {
	t.Cleanup(func() { setKnownECHConfigs(nil) })
	eng := NewEngine()
	defer eng.Close()
	a := newTestApplied("203.0.113.1:443")
	a.ECHConfigs = map[string][]byte{"203.0.113.1:443": {1, 2, 3}}
	if err := eng.Apply(a); err != nil {
		t.Fatal(err)
	}
	if got := knownECHFor("203.0.113.1"); string(got) != string([]byte{1, 2, 3}) {
		t.Fatalf("应登记节点的 ECH 配置，得到 %v", got)
	}
	b := newTestApplied("203.0.113.1:443")
	if err := eng.Apply(b); err != nil {
		t.Fatal(err)
	}
	if got := knownECHFor("203.0.113.1"); got != nil {
		t.Fatalf("新订阅没有该节点的配置时应清掉，得到 %v", got)
	}
}

// Host 与 Address 的主机部分不同（Address 是 IP、Host 是域名）：配置按 Address 取，名单请求仍带 ECH，
// 不会因为按主机名查不到而以明文 SNI 发出节点名。
func TestECHHTTP_GeoSourcesPickECHByAddressNotHost(t *testing.T) {
	eng := NewEngine()
	defer eng.Close()
	cfgList := []byte{9, 9, 9}
	eng.mu.Lock()
	eng.appliedSub = &Applied{
		Servers:    []ServerConfig{{Address: "203.0.113.9:443", Host: echRetryInner, SNI: echRetryInner, Token: "t"}},
		ECHConfigs: map[string][]byte{"203.0.113.9:443": cfgList},
	}
	eng.mu.Unlock()
	got := eng.geoSources()
	if len(got) != 1 || string(got[0].ech) != string(cfgList) || got[0].echKey != "203.0.113.9" {
		t.Fatalf("应按 Address 取到 ECH 配置并用与 Dial 相同的键，得到 %+v", got)
	}
	// 没有配置的节点：来源不带 ECH，行为不变
	eng.mu.Lock()
	eng.appliedSub = &Applied{Servers: []ServerConfig{{Address: "203.0.113.9:443", Host: echRetryInner, SNI: echRetryInner}}}
	eng.mu.Unlock()
	if got := eng.geoSources(); len(got) != 1 || len(got[0].ech) != 0 {
		t.Fatalf("没有配置时不应带 ECH，得到 %+v", got)
	}
}

// 第二次仍被拒（服务端给的 retry 配置本身不可用）：只重试一次，失败返回，不记映射，内层名不明文。
func TestECHHTTP_GeoFetchSecondRejectionFails(t *testing.T) {
	good, _ := newECHRetryKey(t, 7)
	other, _ := newECHRetryKey(t, 7)
	broken := tls.EncryptedClientHelloKey{Config: good.Config, PrivateKey: other.PrivateKey, SendAsRetry: true}
	_, stale := newECHRetryKey(t, 9)
	s := startECHHTTPServer(t, []tls.EncryptedClientHelloKey{broken}, echRetryInner, echRetryPublic)
	src := echHTTPTestSetup(t, s, stale)
	_, err := fetchGeoForTest(t, src)
	var rej *tls.ECHRejectionError
	if err == nil || !errors.As(err, &rej) {
		t.Fatalf("第二次被拒应返回 ECHRejectionError，得到 %v", err)
	}
	for _, n := range s.seen() {
		if n == echRetryInner {
			t.Fatalf("内层名以明文出现: %v", s.seen())
		}
	}
	if len(s.seen()) != 2 {
		t.Fatalf("应恰好握手两次，得到 %v", s.seen())
	}
	if echOverrides.len() != 0 {
		t.Fatal("失败时不应记住映射")
	}
}

// ---- 订阅刷新（fetchSingleSubURL）----

// subECHSetup 让订阅拉取指向 s：URL 主机是节点名，解析到回环；registered 非空时登记为该主机的 ECH 配置。
func subECHSetup(t *testing.T, s *echHTTPServer, registered []byte) string {
	t.Helper()
	resetECHOverrides(t)
	SetPhysicalDialerHook(nil)
	subRootCAsForTest.Store(s.pool)
	subAllowLoopbackForTest.Store(true)
	t.Cleanup(func() { subRootCAsForTest.Store(nil); subAllowLoopbackForTest.Store(false); setKnownECHConfigs(nil) })
	setSubLookup(t, func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	})
	if registered != nil {
		setKnownECHConfigs(map[string][]byte{echRetryInner + ":443": registered})
	} else {
		setKnownECHConfigs(nil)
	}
	s.mu.Lock()
	s.body = subJSONFor(echRetryInner+":443", "tok")
	s.mu.Unlock()
	return "https://" + echRetryInner + ":" + portOf(s.hostPort()) + "/sub/x"
}

func fetchSubForTest(target string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_, _, err := fetchSingleSubURL(ctx, target, SubFetchOptions{})
	return err
}

// 订阅 URL 的主机在登记表里有 ECH 配置：订阅刷新走 ECH（服务端看到 ECHAccepted=true）。
func TestECHHTTP_SubFetchUsesKnownConfig(t *testing.T) {
	cur, curList := newECHRetryKey(t, 7)
	s := startECHHTTPServer(t, []tls.EncryptedClientHelloKey{cur}, echRetryInner, echRetryPublic)
	target := subECHSetup(t, s, curList)
	if err := fetchSubForTest(target); err != nil {
		t.Fatalf("带 ECH 的订阅拉取失败: %v", err)
	}
	if acc := s.accepted(); len(acc) != 1 || !acc[0] {
		t.Fatalf("订阅请求应经 ECH 到达，得到 %v", acc)
	}
}

// 配置过期：先被拒，用 retry 配置重试成功；服务端第一次握手只看到外层名。
func TestECHHTTP_SubFetchRetriesStaleConfigOnce(t *testing.T) {
	cur, _ := newECHRetryKey(t, 7)
	_, stale := newECHRetryKey(t, 9)
	s := startECHHTTPServer(t, []tls.EncryptedClientHelloKey{cur}, echRetryInner, echRetryPublic)
	target := subECHSetup(t, s, stale)
	if err := fetchSubForTest(target); err != nil {
		t.Fatalf("过期配置应通过 retry 取到订阅: %v", err)
	}
	if got := s.seen(); len(got) < 1 || got[0] != echRetryPublic {
		t.Fatalf("第一次握手只应看到外层名，得到 %v", got)
	}
	if acc := s.accepted(); len(acc) != 1 || !acc[0] {
		t.Fatalf("只有重试后的请求到达处理器，且应经 ECH，得到 %v", acc)
	}
}

// 服务端不支持 ECH：失败，绝不回退明文——服务端看不到内层名。
func TestECHHTTP_SubFetchFailsClosedWithoutRetryConfig(t *testing.T) {
	_, stale := newECHRetryKey(t, 9)
	s := startECHHTTPServer(t, nil, echRetryInner, echRetryPublic)
	target := subECHSetup(t, s, stale)
	err := fetchSubForTest(target)
	var rej *tls.ECHRejectionError
	if err == nil || !errors.As(err, &rej) {
		t.Fatalf("应返回 ECHRejectionError，得到 %v", err)
	}
	for _, n := range s.seen() {
		if n == echRetryInner {
			t.Fatalf("内层名以明文 SNI 出现: %v", s.seen())
		}
	}
}

// 没有登记配置的主机：行为不变（普通握手、订阅照常取到）。
func TestECHHTTP_SubFetchWithoutConfigIsUnchanged(t *testing.T) {
	s := startECHHTTPServer(t, nil, echRetryInner)
	target := subECHSetup(t, s, nil)
	if err := fetchSubForTest(target); err != nil {
		t.Fatalf("没有 ECH 配置时应照常取订阅: %v", err)
	}
	if acc := s.accepted(); len(acc) != 1 || acc[0] {
		t.Fatalf("应是普通握手，得到 %v", acc)
	}
}

// 带 ECH 的请求只允许同主机重定向：ECH 配置属于这一个节点，换到别的主机会被拒或把节点名发给无关服务器。
func TestECHHTTP_SubFetchWithECHRefusesCrossHostRedirect(t *testing.T) {
	cur, curList := newECHRetryKey(t, 7)
	s := startECHHTTPServer(t, []tls.EncryptedClientHelloKey{cur}, echRetryInner, echRetryPublic, "other.example.test")
	target := subECHSetup(t, s, curList)
	s.mu.Lock()
	s.redirect = "https://other.example.test:" + portOf(s.hostPort()) + "/sub/x"
	s.mu.Unlock()
	err := fetchSubForTest(target)
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("带 ECH 的订阅请求跨主机重定向应被拒绝，得到 %v", err)
	}
}

// 带 ECH 时同主机的重定向照常跟随，并且仍经 ECH（重定向后的请求复用同一个带 ECH 的 Transport）。
func TestECHHTTP_SubFetchWithECHFollowsSameHostRedirect(t *testing.T) {
	cur, curList := newECHRetryKey(t, 7)
	s := startECHHTTPServer(t, []tls.EncryptedClientHelloKey{cur}, echRetryInner, echRetryPublic)
	target := subECHSetup(t, s, curList)
	s.mu.Lock()
	s.redirect = "/sub/y"
	s.mu.Unlock()
	if err := fetchSubForTest(target); err != nil {
		t.Fatalf("同主机重定向应照常跟随: %v", err)
	}
	for i, acc := range s.accepted() {
		if !acc {
			t.Fatalf("第 %d 个请求没有经 ECH 到达", i)
		}
	}
}

// 订阅 URL 在中台域名（与节点无关）：登记表里没有它的配置，不带 ECH，行为不变；别的节点的配置不会被误用。
func TestECHHTTP_SubFetchForMidPlatformHostDoesNotUseNodeConfig(t *testing.T) {
	_, nodeList := newECHRetryKey(t, 7)
	const midHost = "mid.example.test"
	s := startECHHTTPServer(t, nil, midHost)
	resetECHOverrides(t)
	SetPhysicalDialerHook(nil)
	subRootCAsForTest.Store(s.pool)
	subAllowLoopbackForTest.Store(true)
	t.Cleanup(func() { subRootCAsForTest.Store(nil); subAllowLoopbackForTest.Store(false); setKnownECHConfigs(nil) })
	setSubLookup(t, func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	})
	setKnownECHConfigs(map[string][]byte{echRetryInner + ":443": nodeList}) // 只有节点的配置
	s.mu.Lock()
	s.body = subJSONFor(echRetryInner+":443", "tok")
	s.mu.Unlock()
	if err := fetchSubForTest("https://" + midHost + ":" + portOf(s.hostPort()) + "/sub/x"); err != nil {
		t.Fatalf("中台域名的订阅应照常取到: %v", err)
	}
	if acc := s.accepted(); len(acc) != 1 || acc[0] {
		t.Fatalf("中台域名不应带 ECH（普通握手），得到 %v", acc)
	}
}
