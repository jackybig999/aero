// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
package client

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func startH3ConnectSession(t *testing.T, handler http.HandlerFunc) *Session {
	t.Helper()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	srv := &http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)}, NextProtos: []string{"h3"}},
		Handler:   handler,
	}
	go func() { _ = srv.Serve(udp) }()
	t.Cleanup(func() { _ = srv.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	qc, err := quic.DialAddr(ctx, udp.LocalAddr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = qc.CloseWithError(0, "") })
	h3Conn := (&http3.Transport{}).NewClientConn(qc)
	return &Session{h3Conn: h3Conn, token: "tok", addr: "node.test:443", sni: "node.test"}
}

// (a) 服务端收到 CONNECT 后不回应，DialTCP 在 ctx 超时内返回 context.DeadlineExceeded 且流被取消。
func TestDialTCPReadResponseTimeoutCancelsStream(t *testing.T) {
	srvDone := make(chan struct{}, 1)
	sess := startH3ConnectSession(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			select {
			case srvDone <- struct{}{}:
			default:
			}
		case <-time.After(5 * time.Second):
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	if _, err := sess.DialTCP(ctx, "example.com:443"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("DialTCP err = %v, want context.DeadlineExceeded", err)
	}
	select {
	case <-srvDone:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not observe stream cancel after DialTCP timeout")
	}
}

// (b) 拨号成功后取消拨号 ctx，连接仍可读写（AfterFunc 必须被 stop 掉）。
func TestDialTCPCancelDialCtxDoesNotKillStream(t *testing.T) {
	sess := startH3ConnectSession(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		w.(http.Flusher).Flush()
		str := w.(http3.HTTPStreamer).HTTPStream()
		defer str.Close()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(str, buf); err == nil {
			_, _ = str.Write(buf)
		}
		<-r.Context().Done()
	})
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 3*time.Second)
	conn, err := sess.DialTCP(dialCtx, "example.com:443")
	if err != nil {
		dialCancel()
		t.Fatalf("DialTCP: %v", err)
	}
	defer conn.Close()
	dialCancel()

	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("Write after dialCtx cancel: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
		t.Fatalf("Read after dialCtx cancel: got=%q err=%v", got, err)
	}
}

// (c) 应用 Close 后服务端写方向很快收到取消错误，而不是持续写到流窗口满。
func TestH3StreamConnCloseCancelsReadOnServerWrite(t *testing.T) {
	writeErrCh := make(chan error, 1)
	sess := startH3ConnectSession(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		w.(http.Flusher).Flush()
		str := w.(http3.HTTPStreamer).HTTPStream()
		defer str.Close()
		chunk := make([]byte, 4096)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := str.Write(chunk); err != nil {
				writeErrCh <- err
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		writeErrCh <- nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := sess.DialTCP(ctx, "example.com:443")
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-writeErrCh:
		if err == nil {
			t.Fatal("server Write did not error after client h3StreamConn.Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server Write error after Close")
	}
}
