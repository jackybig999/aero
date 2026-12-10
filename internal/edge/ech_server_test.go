// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	echSrvInner  = "node-secret.example.test"
	echSrvPublic = "public-site.example.test"
)

// writeCertFiles 生成覆盖 names 的自签证书，写成 PEM 文件，返回文件路径与解析后的证书。
func writeCertFiles(t *testing.T, dir, prefix string, names ...string) (certFile, keyFile string, leaf *x509.Certificate) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	certFile = filepath.Join(dir, prefix+".crt")
	keyFile = filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	leaf, _ = x509.ParseCertificate(der)
	return certFile, keyFile, leaf
}

type echSrvEnv struct {
	srv         *Server
	pool        *x509.CertPool
	innerLeaf   *x509.Certificate
	publicLeaf  *x509.Certificate
	configList  []byte
	dataDir     string
	certDir     string
	baseCfg     ServerConfig
	captureLogs *bytes.Buffer
}

func echSrvConfig(t *testing.T) (ServerConfig, *x509.CertPool, *x509.Certificate, *x509.Certificate, string) {
	t.Helper()
	certDir := t.TempDir()
	innerCert, innerKey, innerLeaf := writeCertFiles(t, certDir, "inner", echSrvInner)
	pubCert, pubKey, pubLeaf := writeCertFiles(t, certDir, "public", echSrvPublic)
	pool := x509.NewCertPool()
	pool.AddCert(innerLeaf)
	pool.AddCert(pubLeaf)
	listen, _ := findTestAddr()
	connectIP := false
	return ServerConfig{
		Listen:            listen,
		Domain:            echSrvInner,
		DataDir:           t.TempDir(),
		CertFile:          innerCert,
		KeyFile:           innerKey,
		ConnectIP:         &connectIP,
		AltListenPorts:    []int{0}, // 不绑定备用端口
		ECHEnabled:        true,
		ECHPublicName:     echSrvPublic,
		ECHPublicCertFile: pubCert,
		ECHPublicKeyFile:  pubKey,
	}, pool, innerLeaf, pubLeaf, certDir
}

// isolateECHCertDirs 让外层名证书的自动查找只看一个空目录，测试结果不依赖宿主机上的 acme.sh/certbot。
func isolateECHCertDirs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	orig := echSystemCertDirs
	echSystemCertDirs = func() []string { return []string{dir} }
	t.Cleanup(func() { echSystemCertDirs = orig })
	return dir
}

func startECHServer(t *testing.T) *echSrvEnv {
	t.Helper()
	isolateECHCertDirs(t)
	cfg, pool, innerLeaf, pubLeaf, certDir := echSrvConfig(t)
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	var logBuf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(orig) })
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(srv.Close)
	if srv.ech == nil {
		t.Fatal("ech_enabled 时应已加载密钥")
	}
	list, err := base64.StdEncoding.DecodeString(srv.ech.keys.ConfigListBase64())
	if err != nil {
		t.Fatal(err)
	}
	return &echSrvEnv{srv: srv, pool: pool, innerLeaf: innerLeaf, publicLeaf: pubLeaf, configList: list, dataDir: cfg.DataDir, certDir: certDir, baseCfg: cfg, captureLogs: &logBuf}
}

func (e *echSrvEnv) dialQUIC(t *testing.T, serverName string, list []byte) (*quic.Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return quic.DialAddr(ctx, e.srv.quicListener.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}, ServerName: serverName, RootCAs: e.pool,
		EncryptedClientHelloConfigList: list,
	}, DefaultQUICConfig())
}

func (e *echSrvEnv) dialTCP(t *testing.T, serverName string, list []byte) (*tls.Conn, error) {
	t.Helper()
	d := &net.Dialer{Timeout: 5 * time.Second}
	return tls.DialWithDialer(d, "tcp", e.srv.tcpListener.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}, ServerName: serverName, RootCAs: e.pool,
		EncryptedClientHelloConfigList: list,
	})
}

func certHas(c *x509.Certificate, name string) bool { return c != nil && c.VerifyHostname(name) == nil }

// ECH 开启后：带有效配置的客户端（QUIC 与 TCP 都一样）握手成功，ECH 被接受，拿到的是节点（内层名）的证书。
func TestECHServer_AcceptsValidConfigOnQUICAndTCP(t *testing.T) {
	e := startECHServer(t)

	qc, err := e.dialQUIC(t, echSrvInner, e.configList)
	if err != nil {
		t.Fatalf("QUIC 握手失败: %v", err)
	}
	defer qc.CloseWithError(0, "")
	st := qc.ConnectionState().TLS
	if !st.ECHAccepted {
		t.Fatal("QUIC：ECH 应被接受")
	}
	if len(st.PeerCertificates) == 0 || !certHas(st.PeerCertificates[0], echSrvInner) {
		t.Fatal("QUIC：ECH 被接受时应出示节点（内层名）的证书")
	}

	tc, err := e.dialTCP(t, echSrvInner, e.configList)
	if err != nil {
		t.Fatalf("TCP 握手失败: %v", err)
	}
	defer tc.Close()
	if ts := tc.ConnectionState(); !ts.ECHAccepted || !certHas(ts.PeerCertificates[0], echSrvInner) {
		t.Fatalf("TCP：ECH 应被接受并出示节点证书，ECHAccepted=%v", ts.ECHAccepted)
	}
	if !strings.Contains(e.captureLogs.String(), "ECH enabled") {
		t.Fatalf("启动日志应含 ECH enabled:\n%s", e.captureLogs.String())
	}
}

// 不带 ECH、SNI 就是外层名的探测者（QUIC 与 TCP）：握手成功，看到外层名自己的证书，不是节点证书。
func TestECHServer_OuterNameProbeSeesPublicCertificate(t *testing.T) {
	e := startECHServer(t)

	qc, err := e.dialQUIC(t, echSrvPublic, nil)
	if err != nil {
		t.Fatalf("以外层名为 SNI 的 QUIC 握手失败: %v", err)
	}
	defer qc.CloseWithError(0, "")
	st := qc.ConnectionState().TLS
	if st.ECHAccepted || !certHas(st.PeerCertificates[0], echSrvPublic) || certHas(st.PeerCertificates[0], echSrvInner) {
		t.Fatal("QUIC：外层名应出示外层名证书，且证书里不能出现节点名")
	}
	tc, err := e.dialTCP(t, echSrvPublic, nil)
	if err != nil {
		t.Fatalf("以外层名为 SNI 的 TCP 握手失败: %v", err)
	}
	defer tc.Close()
	if c := tc.ConnectionState().PeerCertificates[0]; !certHas(c, echSrvPublic) || certHas(c, echSrvInner) {
		t.Fatal("TCP：外层名应出示外层名证书，且证书里不能出现节点名")
	}
	// 节点名不带 ECH（旧客户端、探测）仍得到节点证书，行为与未开 ECH 时一致
	qn, err := e.dialQUIC(t, echSrvInner, nil)
	if err != nil {
		t.Fatalf("节点名明文 SNI 握手失败: %v", err)
	}
	defer qn.CloseWithError(0, "")
	if !certHas(qn.ConnectionState().TLS.PeerCertificates[0], echSrvInner) {
		t.Fatal("节点名明文 SNI 应出示节点证书")
	}
}

// 扫描器用 IP 直连（SNI 为空）或随便填一个名字：节点证书的 SAN 里有节点名，不能发给任意来访者，只出示外层名证书。
func TestECHServer_EmptyOrRandomSNIGetsPublicCertificate(t *testing.T) {
	e := startECHServer(t)
	for name, sni := range map[string]string{"随机名": "random-scanner-guess.example.org", "同域随机子域": "x." + echSrvInner} {
		conn, err := e.dialTCPInsecure(sni)
		if err != nil {
			t.Fatalf("%s：握手失败: %v", name, err)
		}
		c := conn.ConnectionState().PeerCertificates[0]
		conn.Close()
		if !certHas(c, echSrvPublic) || certHas(c, echSrvInner) {
			t.Fatalf("%s（SNI=%q）：应出示外层名证书且不含节点名", name, sni)
		}
	}
	conn, err := e.dialTCPInsecure("") // 不发 SNI
	if err != nil {
		t.Fatalf("空 SNI 握手失败: %v", err)
	}
	defer conn.Close()
	if c := conn.ConnectionState().PeerCertificates[0]; !certHas(c, echSrvPublic) || certHas(c, echSrvInner) {
		t.Fatal("空 SNI 应出示外层名证书且不含节点名")
	}
}

func (e *echSrvEnv) dialTCPInsecure(serverName string) (*tls.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	return tls.DialWithDialer(d, "tcp", e.srv.tcpListener.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}, ServerName: serverName, InsecureSkipVerify: true,
	})
}

// 外层名证书续期换文件后，reloadCert 一并重载它；外层名证书过期本身就是指纹。
func TestECHServer_ReloadCertReloadsPublicCertificate(t *testing.T) {
	e := startECHServer(t)
	before := e.srv.ech.publicCert.CurrentCert().Certificate[0]
	// 用新证书覆盖外层名证书文件（模拟 acme.sh 续期）
	pubCert, pubKey := e.srv.ech.publicCert.Files()
	dir := filepath.Dir(pubCert)
	newCert, newKey, _ := writeCertFiles(t, dir, "renewed", echSrvPublic)
	for from, to := range map[string]string{newCert: pubCert, newKey: pubKey} {
		raw, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(to, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.srv.reloadCert(); err != nil {
		t.Fatalf("reloadCert: %v", err)
	}
	if bytes.Equal(before, e.srv.ech.publicCert.CurrentCert().Certificate[0]) {
		t.Fatal("reloadCert 应一并重载外层名证书")
	}
}

// 外层名证书续期时换成不合格的新证书（明文列出节点名、不覆盖外层名）：重载报错并保留旧证书。
func TestECHServer_ReloadRejectsUnusablePublicCertificate(t *testing.T) {
	e := startECHServer(t)
	before := e.srv.ech.publicCert.CurrentCert().Certificate[0]
	pubCert, pubKey := e.srv.ech.publicCert.Files()
	dir := filepath.Dir(pubCert)
	for name, names := range map[string][]string{
		"明文列出节点名": {echSrvPublic, echSrvInner},
		"不覆盖外层名":  {"unrelated.example.test"},
	} {
		c, k, _ := writeCertFiles(t, dir, "bad", names...)
		for from, to := range map[string]string{c: pubCert, k: pubKey} {
			raw, _ := os.ReadFile(from)
			if err := os.WriteFile(to, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := e.srv.reloadCert(); err == nil {
			t.Fatalf("%s：重载应报错", name)
		}
		if !bytes.Equal(before, e.srv.ech.publicCert.CurrentCert().Certificate[0]) {
			t.Fatalf("%s：不合格的新证书不应上线，应保留旧证书", name)
		}
	}
}

// 客户端持有过期/不匹配的配置：服务端用外层名证书完成握手（客户端按外层名校验），并返回 retry 配置；
// 用 retry 配置重试成功。这条路径要求外层名证书真的有效，所以必须走 QUIC 真实握手。
func TestECHServer_StaleConfigGetsRetryConfigAndRetrySucceeds(t *testing.T) {
	e := startECHServer(t)
	other, err := LoadOrCreateECHKeys(t.TempDir(), echSrvPublic, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	stale, _ := base64.StdEncoding.DecodeString(other.ConfigListBase64())

	_, err = e.dialQUIC(t, echSrvInner, stale)
	var rej *tls.ECHRejectionError
	if !errors.As(err, &rej) {
		t.Fatalf("期望 ECHRejectionError，得到 %T: %v", err, err)
	}
	if !bytes.Equal(rej.RetryConfigList, e.configList) {
		t.Fatal("retry 配置应等于服务端当前下发的配置")
	}
	qc, err := e.dialQUIC(t, echSrvInner, rej.RetryConfigList)
	if err != nil {
		t.Fatalf("用 retry 配置重试失败: %v", err)
	}
	defer qc.CloseWithError(0, "")
	if !qc.ConnectionState().TLS.ECHAccepted {
		t.Fatal("重试后 ECH 应被接受")
	}
}

// ech_enabled 默认关：没有密钥文件、日志写明 disabled，行为与以前一致。
func TestECHServer_DisabledByDefault(t *testing.T) {
	cfg, pool, _, _, _ := echSrvConfig(t)
	cfg.ECHEnabled, cfg.ECHPublicName, cfg.ECHPublicCertFile, cfg.ECHPublicKeyFile = false, "", "", ""
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(orig)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if srv.ech != nil {
		t.Fatal("未开启时不应加载密钥")
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, echKeysFileName)); err == nil {
		t.Fatal("未开启时不应生成密钥文件")
	}
	if !strings.Contains(logBuf.String(), "ECH disabled") {
		t.Fatalf("日志应含 ECH disabled:\n%s", logBuf.String())
	}
	_ = pool
}

// 配置不完整时启动失败（半残运行本身就是指纹），错误信息要说明怎么办。
func TestECHServer_RejectsBadConfig(t *testing.T) {
	cases := map[string]struct {
		mutate func(*ServerConfig)
		want   string
	}{
		"缺外层名":     {func(c *ServerConfig) { c.ECHPublicName = "" }, "ech_public_name"},
		"外层名非法":    {func(c *ServerConfig) { c.ECHPublicName = "203.0.113.7" }, "ech public name"},
		"外层名等于节点名": {func(c *ServerConfig) { c.ECHPublicName = echSrvInner }, "must differ"},
		"找不到外层名的证书": {func(c *ServerConfig) {
			c.ECHPublicCertFile, c.ECHPublicKeyFile = "", ""
			c.ECHPublicName = "no-such-public.example.test"
		}, "no-such-public.example.test"},
		"外层名证书不覆盖外层名": {func(c *ServerConfig) {
			c.ECHPublicName = "another-public.example.test"
		}, "another-public.example.test"},
		"外层名证书明文列出节点名": {func(c *ServerConfig) {
			dir := filepath.Dir(c.ECHPublicCertFile)
			c.ECHPublicCertFile, c.ECHPublicKeyFile, _ = writeCertFilesForTest(dir, "both", echSrvPublic, echSrvInner)
		}, "lists the node domain"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			isolateECHCertDirs(t)
			cfg, _, _, _, certDir := echSrvConfig(t)
			tc.mutate(&cfg)
			srv, err := NewServer(cfg)
			if err == nil {
				srv.Close()
				t.Fatal("应启动失败")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("错误信息应含 %q: %v", tc.want, err)
			}
			// 失败时不留下密钥文件，且实例锁已释放（同一数据目录能用正确配置再启动）
			if _, serr := os.Stat(filepath.Join(cfg.DataDir, echKeysFileName)); serr == nil {
				t.Fatal("配置不可用时不应生成 ech_keys.json")
			}
			good, _, _, _, _ := echSrvConfig(t)
			good.DataDir = cfg.DataDir
			good.Listen = cfg.Listen
			_ = certDir
			again, aerr := NewServer(good)
			if aerr != nil {
				t.Fatalf("失败后同一数据目录应能再次启动（实例锁应已释放）: %v", aerr)
			}
			again.Close()
		})
	}
}

// writeCertFilesForTest 与 writeCertFiles 相同，但不依赖 *testing.T（在 mutate 回调里使用），出错直接 panic。
func writeCertFilesForTest(dir, prefix string, names ...string) (certFile, keyFile string, leaf *x509.Certificate) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		panic(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(k)
	certFile = filepath.Join(dir, prefix+".crt")
	keyFile = filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		panic(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		panic(err)
	}
	leaf, _ = x509.ParseCertificate(der)
	return certFile, keyFile, leaf
}
