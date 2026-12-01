// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestServerStartQUICFailureNoLeak(t *testing.T) {
	tmpLn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := tmpLn.LocalAddr().String()
	_ = tmpLn.Close()

	dir := t.TempDir()
	certPEM, keyPEM := generateTestCertPEMForEdge(t, "edge.test", "Aero Test")
	cf, kf := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(cf, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kf, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{
		Listen: addr, Domain: "edge.test", Token: "tok_q22_test_12345678901234567890",
		CertFile: cf, KeyFile: kf, DataDir: dir, AllowSelfSignedCertForTest: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	srv.quicServer.tokenEnforceInterval = 10 * time.Millisecond

	udpOcc, err := net.ListenPacket("udp", srv.cfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	defer udpOcc.Close()
	if err := srv.Start(); err == nil {
		t.Fatal("expected Start() to fail when QUIC UDP port is occupied")
	}
	if ln2, lerr := net.Listen("tcp", srv.cfg.Listen); lerr != nil {
		t.Fatalf("tcpListener leaked after StartQUIC failure: %v", lerr)
	} else {
		_ = ln2.Close()
	}
	enforcerNotStarted := false
	srv.quicServer.tokenEnforceOnce.Do(func() { enforcerNotStarted = true })
	if !enforcerNotStarted {
		t.Fatal("startTokenEnforcer ran and leaked before StartQUIC succeeded")
	}
}
