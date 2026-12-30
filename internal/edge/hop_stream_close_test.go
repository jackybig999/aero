// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
package edge

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// 链式中继里 Write 阻塞在流控上时，另一个协程的 Close 必须打断它，且不与它并发关闭流。
func TestQuicStreamConnCloseInterruptsBlockedWrite(t *testing.T) {
	cert, _ := echTestCert(t)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	srv := &http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			str := w.(http3.HTTPStreamer).HTTPStream()
			defer str.Close()
			<-r.Context().Done() // 不读
		}),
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
	str, err := (&http3.Transport{}).NewClientConn(qc).OpenRequestStream(ctx)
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
	if _, err := str.ReadResponse(); err != nil {
		t.Fatal(err)
	}
	c := &quicStreamConn{stream: str, qConn: qc, shared: true}

	werr := make(chan error, 1)
	go func() {
		_, err := c.Write(make([]byte, 32<<20))
		werr <- err
	}()
	select {
	case err := <-werr:
		t.Fatalf("Write returned before Close: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := c.Close(); err != nil { // 中继会从两处 Close
		t.Fatalf("second Close: %v", err)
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
