// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// startSilentServer 起一个接受 HTTP/3 请求但永不回应的节点（宣告支持扩展 CONNECT 与数据报），
// 返回连到它的 Session，用来验证拨号受 ctx 控制。
func startSilentServer(t *testing.T) *Session {
	t.Helper()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	srv := &http3.Server{
		EnableDatagrams: true,
		TLSConfig:       &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)}, NextProtos: []string{"h3"}},
		Handler:         http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }),
	}
	go func() { _ = srv.Serve(udp) }()
	t.Cleanup(func() { _ = srv.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	qc, err := quic.DialAddr(ctx, udp.LocalAddr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = qc.CloseWithError(0, "") })
	h3c := (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc)
	return &Session{
		masqueConn:    masque.NewClientConn(h3c),
		connectIPConn: connectip.NewClientConn(h3c),
		token:         "tok", addr: "node.test:443", sni: "node.test",
	}
}

// 节点不回应时，DialMASQUE / DialIPClass 必须在 ctx 到期后及时返回（此前要等约 4 秒，
// 使重连的 8 秒时限、aiDialTimeout、SOCKS UDP 主循环的超时全部失效）。
func TestDialHonorsContextDeadline(t *testing.T) {
	s := startSilentServer(t)
	cases := map[string]func(ctx context.Context) error{
		"DialMASQUE": func(ctx context.Context) error {
			_, err := s.DialMASQUE(ctx, "example.com:53")
			return err
		},
		"DialIP": func(ctx context.Context) error {
			_, _, err := s.DialIP(ctx)
			return err
		},
		"DialIPClass(ai)": func(ctx context.Context) error {
			_, _, err := s.DialIPClass(ctx, classNameAI)
			return err
		},
	}
	for name, dial := range cases {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			start := time.Now()
			err := dial(ctx)
			if err == nil {
				t.Fatal("silent node must not produce a connection")
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected DeadlineExceeded, got %v", err)
			}
			if d := time.Since(start); d > 1500*time.Millisecond {
				t.Fatalf("dial took %v after a 200ms ctx", d)
			}
		})
	}
}

// Drain 必须放弃在途拨号（与 Reset 相同）：切节点时旧节点的拨号结果不得装成 currentSession。
func TestDrainAbandonsInflightDial(t *testing.T) {
	mgr := NewSessionManager()
	var dials atomic.Int32
	var oldCloses atomic.Int32
	release := make(chan struct{})
	mgr.SetDialHook(func(ctx context.Context) (*Session, error) {
		if dials.Add(1) == 1 {
			<-release
			return getSessionTestSession(&oldCloses), nil
		}
		return getSessionTestSession(nil), nil
	})

	errCh := make(chan error, 1)
	go func() {
		_, err := mgr.GetSession(context.Background())
		errCh <- err
	}()
	waitGetSessionCond(t, "dial started", func() bool { return dials.Load() == 1 })

	mgr.Drain(time.Second)
	select {
	case err := <-errCh:
		if !errors.Is(err, errSessionDialAbandoned) {
			t.Fatalf("expected errSessionDialAbandoned, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter not released by Drain")
	}

	fresh, err := mgr.GetSession(context.Background())
	if err != nil || fresh == nil {
		t.Fatalf("GetSession after Drain: %v %v", fresh, err)
	}
	close(release) // 旧拨号现在才返回：必须被关闭，且不得装回
	waitGetSessionCond(t, "stale session closed", func() bool { return oldCloses.Load() == 1 })
	if got, _ := mgr.GetSession(context.Background()); got != fresh {
		t.Fatal("stale dial result replaced the current session after Drain")
	}
}
