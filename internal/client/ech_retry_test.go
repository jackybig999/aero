// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/cryptobyte"
)

const (
	echRetryInner  = "node-secret.example.test"
	echRetryPublic = "public-site.example.test"
)

func newECHRetryKey(t *testing.T, id uint8) (tls.EncryptedClientHelloKey, []byte) {
	t.Helper()
	return newECHRetryKeyFor(t, id, echRetryPublic)
}

func newECHRetryKeyFor(t *testing.T, id uint8, publicName string) (tls.EncryptedClientHelloKey, []byte) {
	t.Helper()
	raw, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := hpke.NewDHKEMPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	pb, _ := priv.Bytes()
	b := cryptobyte.NewBuilder(nil)
	b.AddUint16(0xfe0d)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(id)
		b.AddUint16(0x0020)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(priv.PublicKey().Bytes()) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(1); b.AddUint16(1) })
		b.AddUint8(64)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(publicName)) })
		b.AddUint16(0)
	})
	cfg := b.BytesOrPanic()
	l := cryptobyte.NewBuilder(nil)
	l.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(cfg) })
	return tls.EncryptedClientHelloKey{Config: cfg, PrivateKey: pb, SendAsRetry: true}, l.BytesOrPanic()
}

type echRetryServer struct {
	leaf  []byte // 节点证书 DER
	addr  *net.UDPAddr
	pool  *x509.CertPool
	mu    sync.Mutex
	names []string // 每次握手服务端看到的 SNI（ECH 被接受时是内层名，否则是外层名）
}

func (s *echRetryServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.names...)
}

func startECHRetryServer(t *testing.T, keys []tls.EncryptedClientHelloKey) *echRetryServer {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{echRetryInner, echRetryPublic},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	srv := &echRetryServer{pool: pool, leaf: der}
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}, EncryptedClientHelloKeys: keys,
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			srv.mu.Lock()
			srv.names = append(srv.names, h.ServerName)
			srv.mu.Unlock()
			return &cert, nil
		},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() { <-c.Context().Done() }()
		}
	}()
	srv.addr = ln.Addr().(*net.UDPAddr)
	return srv
}

func (s *echRetryServer) dial(t *testing.T, list []byte) (*Client, *TransportConfig, error) {
	t.Helper()
	cfg := DefaultTransportConfig(s.addr.String(), "127.0.0.1")
	cfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}, ServerName: echRetryInner, RootCAs: s.pool}
	cfg.ECHConfigList = list
	cfg.RemoteUDPAddr = s.addr
	cfg.ConnectTimeout = 3 * time.Second
	cfg.PacketConnFactory = func(ctx context.Context, network string) (net.PacketConn, error) {
		return net.ListenPacket("udp4", "127.0.0.1:0")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cl, err := Dial(ctx, cfg)
	return cl, cfg, err
}

func resetECHOverrides(t *testing.T) {
	t.Helper()
	echOverrides.reset()
	t.Cleanup(echOverrides.reset)
}

// 订阅里的 ECH 配置过期：服务端用外层名证书完成握手并给出 retry 配置，客户端用它重试一次，连上；
// 之后同一节点直接用记住的新配置（一次握手），订阅刷新出不同配置时丢弃记住的值。
func TestECHRetry_StaleConfigRetriesOnceThenRemembered(t *testing.T) {
	resetECHOverrides(t)
	cur, curList := newECHRetryKey(t, 7)
	_, staleList := newECHRetryKey(t, 9)
	srv := startECHRetryServer(t, []tls.EncryptedClientHelloKey{cur})

	cl, cfg, err := srv.dial(t, staleList)
	if err != nil {
		t.Fatalf("过期配置应通过 retry 连上: %v", err)
	}
	if !cl.conn.ConnectionState().TLS.ECHAccepted {
		t.Fatal("重试后 ECH 应被接受")
	}
	_ = cl.Close()
	if names := srv.seen(); len(names) != 2 || names[0] != echRetryPublic || names[1] != echRetryInner {
		t.Fatalf("第一次握手应看到外层名（被拒），第二次看到内层名（被接受），得到 %v", names)
	}
	if !bytes.Equal(cfg.ECHConfigList, staleList) {
		t.Fatal("Dial 返回后 cfg.ECHConfigList 应还原为订阅里的配置（重连复用 cfg 时由记住的映射决定用哪份）")
	}

	// 同一节点再拨：订阅里仍是旧配置，直接用记住的新配置，只握手一次
	before := len(srv.seen())
	cl2, _, err := srv.dial(t, staleList)
	if err != nil {
		t.Fatalf("第二次拨号失败: %v", err)
	}
	_ = cl2.Close()
	if got := srv.seen()[before:]; len(got) != 1 || got[0] != echRetryInner {
		t.Fatalf("记住新配置后应只握手一次且直接被接受，得到 %v", got)
	}

	// 订阅刷新成了别的（这里就是当前）配置：记住的旧映射失效并被丢弃
	before = len(srv.seen())
	cl3, _, err := srv.dial(t, curList)
	if err != nil {
		t.Fatalf("用当前配置拨号失败: %v", err)
	}
	_ = cl3.Close()
	if got := srv.seen()[before:]; len(got) != 1 || got[0] != echRetryInner {
		t.Fatalf("得到 %v", got)
	}
	if n := echOverrides.len(); n != 0 {
		t.Fatalf("订阅配置变化后应丢弃记住的映射，剩 %d 条", n)
	}
}

// 服务端不支持 ECH（没有 retry 配置）：Dial 失败，绝不回退明文 SNI——服务端从头到尾只看到外层名。
func TestECHRetry_NoRetryConfigFailsClosedWithoutPlaintextSNI(t *testing.T) {
	resetECHOverrides(t)
	_, staleList := newECHRetryKey(t, 9)
	srv := startECHRetryServer(t, nil)

	_, _, err := srv.dial(t, staleList)
	var rej *tls.ECHRejectionError
	if err == nil || !errors.As(err, &rej) {
		t.Fatalf("应返回 ECHRejectionError，得到 %v", err)
	}
	if len(rej.RetryConfigList) != 0 {
		t.Fatal("测试前提：服务端不应给出 retry 配置")
	}
	for _, n := range srv.seen() {
		if n == echRetryInner {
			t.Fatalf("内层名以明文 SNI 出现在握手里（回退明文）: %v", srv.seen())
		}
	}
	if len(srv.seen()) != 1 {
		t.Fatalf("没有 retry 配置时不应再重试，握手 %d 次", len(srv.seen()))
	}
}

// 没有 ECH 配置的节点：行为完全不变（不走 retry 逻辑，也不记任何东西）。
func TestECHRetry_NoECHConfigIsUnchanged(t *testing.T) {
	resetECHOverrides(t)
	srv := startECHRetryServer(t, nil)
	cl, _, err := srv.dial(t, nil)
	if err != nil {
		t.Fatalf("不带 ECH 的拨号失败: %v", err)
	}
	_ = cl.Close()
	if got := srv.seen(); len(got) != 1 || got[0] != echRetryInner {
		t.Fatalf("得到 %v", got)
	}
	if echOverrides.len() != 0 {
		t.Fatal("不应记录任何映射")
	}
}

// 服务端回的 retry 配置与客户端手里的相同（服务端异常）：不重试，直接失败，避免死循环。
func TestECHRetry_SameConfigIsNotRetried(t *testing.T) {
	resetECHOverrides(t)
	e := &echOverrideTable{}
	if _, ok := e.lookup("h", []byte{1}); ok {
		t.Fatal("空表不应命中")
	}
	if shouldRetryECH([]byte{1, 2}, []byte{1, 2}) {
		t.Fatal("retry 配置与当前配置相同时不应重试")
	}
	if shouldRetryECH([]byte{1, 2}, nil) {
		t.Fatal("没有 retry 配置时不应重试")
	}
	if !shouldRetryECH([]byte{1, 2}, []byte{3, 4}) {
		t.Fatal("retry 配置不同且非空时应重试一次")
	}
}

// 第二次仍被拒（服务端给的 retry 配置本身不可用）：只重试一次，失败返回，cfg 还原，不记映射，内层名不明文。
func TestECHRetry_SecondRejectionFailsAndRestoresConfig(t *testing.T) {
	resetECHOverrides(t)
	good, _ := newECHRetryKey(t, 7)
	other, _ := newECHRetryKey(t, 7)
	broken := tls.EncryptedClientHelloKey{Config: good.Config, PrivateKey: other.PrivateKey, SendAsRetry: true} // 配置与私钥不配对：永远解不开
	_, staleList := newECHRetryKey(t, 9)
	srv := startECHRetryServer(t, []tls.EncryptedClientHelloKey{broken})

	_, cfg, err := srv.dial(t, staleList)
	var rej *tls.ECHRejectionError
	if err == nil || !errors.As(err, &rej) {
		t.Fatalf("第二次被拒应返回 ECHRejectionError，得到 %v", err)
	}
	if got := srv.seen(); len(got) != 2 || got[0] != echRetryPublic || got[1] != echRetryPublic {
		t.Fatalf("应恰好握手两次且都只看到外层名，得到 %v", got)
	}
	if !bytes.Equal(cfg.ECHConfigList, staleList) {
		t.Fatal("失败后 cfg.ECHConfigList 应还原")
	}
	if echOverrides.len() != 0 {
		t.Fatal("失败时不应记住映射")
	}
}

// retry 配置的外层名与订阅原配置不同：拒绝重试（防止路径上持有任意有效外层名证书的人注入配置），也不回退明文。
func TestECHRetry_RejectsRetryConfigWithDifferentPublicName(t *testing.T) {
	resetECHOverrides(t)
	evil, _ := newECHRetryKeyFor(t, 7, "evil-public.example.test")
	_, staleList := newECHRetryKey(t, 9)
	srv := startECHRetryServer(t, []tls.EncryptedClientHelloKey{evil})

	_, _, err := srv.dial(t, staleList)
	var rej *tls.ECHRejectionError
	if err == nil || !errors.As(err, &rej) {
		t.Fatalf("应返回 ECHRejectionError，得到 %v", err)
	}
	if len(rej.RetryConfigList) == 0 {
		t.Fatal("测试前提：服务端应给出 retry 配置")
	}
	if got := srv.seen(); len(got) != 1 || got[0] != echRetryPublic {
		t.Fatalf("不应重试：应只握手一次且只看到外层名，得到 %v", got)
	}
	if echOverrides.len() != 0 {
		t.Fatal("不应记住映射")
	}
}

// retry 列表里混有不同外层名的配置：只保留外层名相同的，重新组成列表。
func TestECHRetry_AcceptableRetryFiltersByPublicName(t *testing.T) {
	_, same := newECHRetryKey(t, 1)
	_, evil := newECHRetryKeyFor(t, 2, "evil-public.example.test")
	_, same2 := newECHRetryKey(t, 3)
	cur, ok := splitECHConfigList(same)
	if !ok || len(cur) != 1 {
		t.Fatal("拆分当前配置失败")
	}
	a, _ := splitECHConfigList(same2)
	b, _ := splitECHConfigList(evil)
	mix := cryptobyte.NewBuilder(nil)
	mix.AddUint16LengthPrefixed(func(bb *cryptobyte.Builder) { bb.AddBytes(b[0]); bb.AddBytes(a[0]) })
	got := acceptableRetryECH(same, mix.BytesOrPanic())
	if got == nil {
		t.Fatal("混合列表里有外层名相同的配置，应保留")
	}
	parts, _ := splitECHConfigList(got)
	if len(parts) != 1 || !bytes.Equal(parts[0], a[0]) {
		t.Fatalf("应只保留外层名相同的那一份，得到 %d 份", len(parts))
	}
	only := cryptobyte.NewBuilder(nil)
	only.AddUint16LengthPrefixed(func(bb *cryptobyte.Builder) { bb.AddBytes(b[0]) })
	if acceptableRetryECH(same, only.BytesOrPanic()) != nil {
		t.Fatal("全是不同外层名时应返回 nil")
	}
	if acceptableRetryECH(same, []byte{0xff}) != nil || acceptableRetryECH([]byte{0xff}, same) != nil {
		t.Fatal("格式不对时应返回 nil")
	}
}

// 走真实的 defaultTLSConfig 与 SPKI 钉扎：被拒阶段 Go 不调 VerifyPeerCertificate（只验外层名证书），retry 成功后节点证书仍受钉扎约束；
// 钉扎不匹配时 Dial 失败。
func TestECHRetry_PinsStillEnforcedAfterRetry(t *testing.T) {
	resetECHOverrides(t)
	cur, _ := newECHRetryKey(t, 7)
	_, staleList := newECHRetryKey(t, 9)
	srv := startECHRetryServer(t, []tls.EncryptedClientHelloKey{cur})

	leaf, err := x509.ParseCertificate(srv.leaf)
	if err != nil {
		t.Fatal(err)
	}
	dial := func(pin string) error {
		cfg := DefaultTransportConfig(srv.addr.String(), "127.0.0.1")
		tc := defaultTLSConfig(echRetryInner, echRetryInner)
		tc.RootCAs = srv.pool
		configureSPKIPinning(tc, []string{pin})
		cfg.TLSConfig = tc
		cfg.ECHConfigList = staleList
		cfg.RemoteUDPAddr = srv.addr
		cfg.ConnectTimeout = 3 * time.Second
		cfg.PacketConnFactory = func(ctx context.Context, network string) (net.PacketConn, error) {
			return net.ListenPacket("udp4", "127.0.0.1:0")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		cl, err := Dial(ctx, cfg)
		if err == nil {
			_ = cl.Close()
		}
		return err
	}
	if err := dial(CertSPKI(leaf)); err != nil {
		t.Fatalf("钉扎正确时 retry 应成功: %v", err)
	}
	echOverrides.reset()
	err = dial("not-the-right-pin")
	if err == nil || !strings.Contains(err.Error(), "SPKI_PIN_MISMATCH") {
		t.Fatalf("钉扎不匹配时 retry 之后应失败（钉扎在 ECH 被接受后生效），得到 %v", err)
	}
}
