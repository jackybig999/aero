// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeTestCert 写一对自签证书与私钥，返回证书序列号（用来区分新旧）。
func writeTestCert(t *testing.T, certFile, keyFile string, serial int64) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "mid.test"},
		DNSNames:     []string{"mid.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func serialOf(t *testing.T, r *CertReloader) int64 {
	t.Helper()
	c, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	x, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return x.SerialNumber.Int64()
}

func TestCertReloader_ReloadsAfterRenewal(t *testing.T) {
	dir := t.TempDir()
	cf, kf := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	writeTestCert(t, cf, kf, 1)
	r, err := NewCertReloader(cf, kf)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	r.now = func() time.Time { return clock }
	if got := serialOf(t, r); got != 1 {
		t.Fatalf("初始序列号 = %d", got)
	}

	// 续期：写新证书并把修改时间推后
	writeTestCert(t, cf, kf, 2)
	future := time.Now().Add(time.Minute)
	_ = os.Chtimes(cf, future, future)
	_ = os.Chtimes(kf, future, future)

	if got := serialOf(t, r); got != 1 {
		t.Errorf("间隔内不应重新检查：序列号 = %d", got)
	}
	clock = clock.Add(certRecheckInterval + time.Second)
	if got := serialOf(t, r); got != 2 {
		t.Errorf("续期后应加载新证书：序列号 = %d", got)
	}
}

func TestCertReloader_KeepsOldCertWhenRenewalIsBroken(t *testing.T) {
	dir := t.TempDir()
	cf, kf := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	writeTestCert(t, cf, kf, 7)
	r, err := NewCertReloader(cf, kf)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	r.now = func() time.Time { return clock }

	// 续期写到一半：证书文件被截断
	if err := os.WriteFile(cf, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Minute)
	_ = os.Chtimes(cf, future, future)
	clock = clock.Add(certRecheckInterval + time.Second)
	if got := serialOf(t, r); got != 7 {
		t.Errorf("坏文件不应顶掉旧证书：序列号 = %d", got)
	}
}

func TestNewCertReloader_RejectsBadInput(t *testing.T) {
	if _, err := NewCertReloader("", ""); err == nil {
		t.Error("空路径应报错")
	}
	dir := t.TempDir()
	if _, err := NewCertReloader(filepath.Join(dir, "no.pem"), filepath.Join(dir, "no.key")); err == nil {
		t.Error("文件不存在应报错")
	}
}

// 用 cp -p 换证书时修改时间可能比旧的还早：只要变了就要重载（旧实现用 After 会漏掉）。
func TestCertReloader_ReloadsWhenModTimeMovesBackwards(t *testing.T) {
	dir := t.TempDir()
	cf, kf := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	writeTestCert(t, cf, kf, 1)
	r, err := NewCertReloader(cf, kf)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	r.now = func() time.Time { return clock }
	writeTestCert(t, cf, kf, 2)
	past := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(cf, past, past)
	_ = os.Chtimes(kf, past, past)
	clock = clock.Add(certRecheckInterval + time.Second)
	if got := serialOf(t, r); got != 2 {
		t.Errorf("修改时间变早的新证书也应加载：序列号 = %d", got)
	}
}
