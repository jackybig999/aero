// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
package client

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go/http3"
)

// Write 阻塞在流控上时 Close 必须打断它，且不与它并发关闭流。
func TestH3StreamConnCloseInterruptsBlockedWrite(t *testing.T) {
	sess := startH3ConnectSession(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		str := w.(http3.HTTPStreamer).HTTPStream()
		defer str.Close()
		<-r.Context().Done() // 不读：让客户端的写撞上流控
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := sess.DialTCP(ctx, "example.com:443")
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	werr := make(chan error, 1)
	go func() {
		_, err := conn.Write(make([]byte, 32<<20))
		werr <- err
	}()
	select {
	case err := <-werr:
		t.Fatalf("Write returned before Close: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-werr:
		if err == nil {
			t.Fatal("interrupted Write returned nil error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not interrupt the blocked Write")
	}
}

// CONNECT-TCP：Write 卡在流控、Read 阻塞等数据时 Close 不能卡住，两者都要返回（-race 下检查读缓冲不被并发读）。
func TestConnectTCPCloseWithBlockedReadAndWrite(t *testing.T) {
	sess := startH3ConnectSession(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		str := w.(http3.HTTPStreamer).HTTPStream()
		defer str.Close()
		<-r.Context().Done() // 不读也不写
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	str, err := sess.h3Conn.OpenRequestStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "//example.com:443", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := str.SendRequestHeader(req); err != nil {
		t.Fatal(err)
	}
	conn := newConnectTCPConn(sess, str, "example.com:443")
	werr, rerr := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := conn.Write(make([]byte, 32<<20))
		werr <- err
	}()
	go func() {
		_, err := conn.Read(make([]byte, 16))
		rerr <- err
	}()
	select {
	case err := <-werr:
		t.Fatalf("Write returned before Close: %v", err)
	case err := <-rerr:
		t.Fatalf("Read returned before Close: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	closed := make(chan struct{})
	go func() { _ = conn.Close(); close(closed) }()
	for name, ch := range map[string]<-chan error{"Write": werr, "Read": rerr} {
		select {
		case err := <-ch:
			if err == nil {
				t.Fatalf("interrupted %s returned nil error", name)
			}
		case <-time.After(closeDrain + 2*time.Second):
			t.Fatalf("Close did not interrupt the blocked %s", name)
		}
	}
	<-closed
}

// 节点只分配地址、没下发路由时 DialIP 不交出连接（connect-ip 会丢掉路由之前发出的包）。
func TestDialIPRequiresRouteAdvertisement(t *testing.T) {
	cs := &classServer{noRoutes: true, transportFor: func(string) (string, connectip.DataMode) { return "datagram", connectip.DataModeDatagram }}
	sess := startClassServer(t, cs)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, _, err := sess.DialIP(ctx)
	if err == nil {
		_ = conn.Close()
		t.Fatal("DialIP succeeded without route advertisement")
	}
	if !strings.Contains(err.Error(), "route advertisement") {
		t.Fatalf("err = %v", err)
	}
}
