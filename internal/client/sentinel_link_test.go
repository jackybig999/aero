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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// blackholeConn 打开 drop 后丢掉发出的全部数据报；下行照常（上行单向丢包，节点的保活和重传仍会到达）。
type blackholeConn struct {
	net.PacketConn
	drop *atomic.Bool
}

func (c blackholeConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.drop.Load() {
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, addr)
}

// 真实 HTTP/3 会话：正常时哨兵在会话上做往返、一次都不拨号；上行被丢后往返失败，改为独立探活。
func TestSentinelPingsSessionInsteadOfDialing(t *testing.T) {
	srv := startH3PingServer(t)
	var drop atomic.Bool
	cfg := DefaultTransportConfig(srv.addr.String(), "127.0.0.1")
	cfg.TLSConfig = defaultTLSConfig(echRetryInner)
	cfg.TLSConfig.RootCAs, cfg.TLSConfig.VerifyPeerCertificate = srv.pool, nil
	cfg.RemoteUDPAddr = srv.addr
	cfg.PacketConnFactory = func(context.Context, string) (net.PacketConn, error) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		return blackholeConn{PacketConn: pc, drop: &drop}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cl, err := Dial(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := NewSession(cl, "tok", srv.addr.String(), echRetryInner)
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine()
	eng.sessionMgr.SetSession(sess)
	t.Cleanup(eng.sessionMgr.Reset)
	eng.activeAddr, eng.activeSNI = srv.addr.String(), echRetryInner

	s := newNodeSentinel(eng)
	var dials atomic.Int32
	s.dialFn = func(context.Context, *TransportConfig) (*Client, error) {
		dials.Add(1)
		return nil, errors.New("unreachable")
	}
	s.lastRTT.Store(-1)
	for i := 0; i < 3; i++ {
		if !s.isCurrentNodeHealthy(ctx) {
			t.Fatalf("check %d: connected session judged unhealthy", i)
		}
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("healthy session: want no probe dial, got %d", n)
	}
	if got := srv.methods(); got != "HEAD HEAD HEAD " {
		t.Fatalf("ping requests = %q", got)
	}
	if s.LastRTT() < 0 { // Windows 时钟粒度粗，回环往返可能量出 0，只要求被刷新过
		t.Fatal("ping must refresh lastRTT")
	}

	if _, known, _ := eng.pingSession(ctx, "192.0.2.1:443"); known {
		t.Fatal("session to another host must not count for this node")
	}
	host, _, _ := net.SplitHostPort(srv.addr.String())
	if _, known, err := eng.pingSession(ctx, net.JoinHostPort(host, "8443")); !known || err != nil {
		t.Fatalf("port hop on the same host must still use the session: known=%v err=%v", known, err)
	}

	drop.Store(true)
	if s.isCurrentNodeHealthy(ctx) || dials.Load() != 1 {
		t.Fatalf("lost uplink must be probed and fail: dials=%d", dials.Load())
	}

	eng.sessionMgr.Reset()
	if _, known, _ := eng.pingSession(ctx, srv.addr.String()); known {
		t.Fatal("closed session must not be used")
	}
}

type h3PingServer struct {
	addr *net.UDPAddr
	pool *x509.CertPool
	mu   sync.Mutex
	seen string
}

func (s *h3PingServer) methods() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen
}

func startH3PingServer(t *testing.T) *h3PingServer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{echRetryInner},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	srv := &h3PingServer{pool: x509.NewCertPool()}
	srv.pool.AddCert(leaf)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h3 := &http3.Server{
		TLSConfig:       http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}),
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			srv.mu.Lock()
			srv.seen += r.Method + " "
			srv.mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = h3.Serve(pc) }()
	t.Cleanup(func() { _ = h3.Close(); _ = pc.Close() })
	srv.addr = pc.LocalAddr().(*net.UDPAddr)
	return srv
}

// 探活失败后缩短复查间隔；退避期间仍按退避档。
func TestSentinelSuspectInterval(t *testing.T) {
	s := newNodeSentinel(NewEngine())
	base := 10 * time.Second
	for _, c := range []struct {
		failures int
		want     time.Duration
	}{{0, base}, {1, sentinelSuspectInterval}, {2, sentinelSuspectInterval}, {3, base}} {
		s.failureCount = c.failures
		if got := s.nextInterval(base); got != c.want {
			t.Fatalf("failures=%d: interval %v, want %v", c.failures, got, c.want)
		}
	}
	s.failureCount = 1
	if got := s.nextInterval(time.Millisecond); got != time.Millisecond {
		t.Fatalf("suspect interval must not exceed base, got %v", got)
	}
	s.failureCount, s.backoffIdx = 3, 1
	if got := s.nextInterval(base); got != backoffDurations[1] {
		t.Fatalf("backoff interval: got %v", got)
	}
}

// echCapturePool 记下网络切换预热交给会话池的配置。
type echCapturePool struct{ got chan []byte }

func (p echCapturePool) Get(_ context.Context, cfg *TransportConfig) (*Client, error) {
	p.got <- cfg.ECHConfigList
	return nil, errors.New("stop")
}
func (echCapturePool) Remove(string) {}
func (echCapturePool) Reset()        {}

// 订阅里带 ECH 的节点：探活、故障切换候选、网络切换预热的拨号都必须带上它，否则节点名明文进 SNI。
func TestProbeDialsCarryECH(t *testing.T) {
	ech1, ech2 := []byte("ech-node-1"), []byte("ech-node-2")
	SetActiveEdge("192.0.2.1:443", "tok1", "node1.example.com", net.ParseIP("192.0.2.1").To4(), ech1)
	t.Cleanup(func() { SetActiveEdge("", "", "", nil) })

	eng := NewEngine()
	eng.activeAddr, eng.activeSNI = "192.0.2.1:443", "node1.example.com"
	eng.appliedSub = &Applied{
		Servers: []ServerConfig{
			{Address: "192.0.2.1:443", IP: "192.0.2.1", SNI: "node1.example.com"},
			{Address: "192.0.2.2:443", IP: "192.0.2.2", SNI: "node2.example.com"},
		},
		ECHConfigs: map[string][]byte{"192.0.2.1:443": ech1, "192.0.2.2:8443": ech2}, // 第二个按主机名匹配
	}
	s := newNodeSentinel(eng)
	var got []byte
	s.dialFn = func(_ context.Context, cfg *TransportConfig) (*Client, error) {
		got = cfg.ECHConfigList
		return nil, errors.New("stop")
	}

	s.isCurrentNodeHealthy(context.Background())
	if string(got) != string(ech1) {
		t.Fatalf("health probe ECH = %q", got)
	}
	got = nil
	s.failover(context.Background())
	if string(got) != string(ech2) {
		t.Fatalf("failover probe ECH = %q", got)
	}

	// 切换到备用端口后，新地址也要能按完整地址查到 ECH（启动、测速、直连名单按完整地址查）
	s.dialFn = func(context.Context, *TransportConfig) (*Client, error) { return &Client{actualPort: 2083}, nil }
	if !s.failover(context.Background()) {
		t.Fatal("failover to node 2 on an alternate port failed")
	}
	eng.mu.RLock()
	hopped := string(eng.appliedSub.ECHConfigs["192.0.2.2:2083"])
	eng.mu.RUnlock()
	if hopped != string(ech2) {
		t.Fatalf("ECH for the hopped address = %q", hopped)
	}
	eng.mu.Lock()
	eng.activeAddr, eng.activeSNI = "192.0.2.1:443", "node1.example.com"
	eng.mu.Unlock()
	SetActiveEdge("192.0.2.1:443", "tok1", "node1.example.com", net.ParseIP("192.0.2.1").To4(), ech1)

	pool := echCapturePool{got: make(chan []byte, 1)}
	eng.sessionPool = pool
	eng.onNetworkChange("192.0.2.254", "eth-test")
	select {
	case c := <-pool.got:
		if string(c) != string(ech1) {
			t.Fatalf("network change prewarm ECH = %q", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("prewarm did not dial")
	}
}

// 往返等待期间节点被切走：随后的探活仍用原节点的 ECH 与 IP，不能拼上新节点的值。
func TestProbeKeepsSnapshotWhenNodeSwitchesDuringPing(t *testing.T) {
	ech := []byte("ech-node-1")
	SetActiveEdge("192.0.2.1:443", "tok1", "node1.example.com", net.ParseIP("192.0.2.1").To4(), ech)
	t.Cleanup(func() { SetActiveEdge("", "", "", nil) })
	eng := NewEngine()
	eng.activeAddr, eng.activeSNI = "192.0.2.1:443", "node1.example.com"
	eng.appliedSub = &Applied{
		IPs:        map[string]string{"192.0.2.1:443": "192.0.2.1", "192.0.2.2:443": "192.0.2.2"},
		ECHConfigs: map[string][]byte{"192.0.2.1:443": ech},
	}
	s := newNodeSentinel(eng)
	s.pingFn = func(context.Context, string) (time.Duration, bool, error) {
		eng.mu.Lock()
		eng.activeAddr, eng.activeSNI = "192.0.2.2:443", "node2.example.com"
		eng.mu.Unlock()
		SetActiveEdge("192.0.2.2:443", "tok2", "node2.example.com", net.ParseIP("192.0.2.2").To4())
		return 0, true, errors.New("timeout")
	}
	var got TransportConfig
	s.dialFn = func(_ context.Context, cfg *TransportConfig) (*Client, error) {
		got = *cfg
		return nil, errors.New("stop")
	}
	s.isCurrentNodeHealthy(context.Background())
	if got.Address != "192.0.2.1:443" || string(got.ECHConfigList) != string(ech) ||
		got.RemoteUDPAddr == nil || got.RemoteUDPAddr.IP.String() != "192.0.2.1" {
		t.Fatalf("probe mixed two nodes: addr=%s ech=%q remote=%v", got.Address, got.ECHConfigList, got.RemoteUDPAddr)
	}
}

// 跳过备用端口、订阅又刷新后（ECH 只按原端口登记），重新启动的首次拨号仍要带 ECH。
func TestStartAfterPortHopCarriesECH(t *testing.T) {
	eng := NewEngine()
	eng.SetMode("sysproxy")
	eng.SetListenAddr("127.0.0.1:0")
	if err := eng.Apply(&Applied{
		Servers:    []ServerConfig{{Name: "N1", Address: "127.0.0.1:443", Token: "tok", SNI: "n1.example.com"}},
		Tokens:     map[string]string{"127.0.0.1:443": "tok"},
		SNIs:       map[string]string{"127.0.0.1:443": "n1.example.com"},
		ECHConfigs: map[string][]byte{"127.0.0.1:443": []byte("ech-node-1")},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close(); SetActiveEdge("", "", "", nil) })
	eng.mu.Lock()
	eng.activeAddr = "127.0.0.1:2083"
	eng.mu.Unlock()

	var mu sync.Mutex
	var seen []string
	SetQUICDialHook(func(_ context.Context, _ net.PacketConn, _ net.Addr, tc *tls.Config, _ *quic.Config) (*quic.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, string(tc.EncryptedClientHelloConfigList))
		return nil, errors.New("stop")
	})
	t.Cleanup(func() { SetQUICDialHook(nil) })
	_ = eng.Start() // 拨号桩报错，启动失败是预期的
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 {
		t.Fatal("start did not dial")
	}
	for i, ech := range seen {
		if ech != "ech-node-1" {
			t.Fatalf("dial %d went out with ECH %q", i, ech)
		}
	}
}
