// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"
)

// TestRelayTraffic_TCP_PassthroughHTTPWithDomesticIPv6Candidate 验证 TCP 原样透传，不改写 SDP 并破坏 Content-Length
func TestRelayTraffic_TCP_PassthroughHTTPWithDomesticIPv6Candidate(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	recvCh := make(chan []byte, 1)
	go func() {
		var b []byte
		if srv, aerr := ln.Accept(); aerr == nil {
			_ = srv.SetReadDeadline(time.Now().Add(5 * time.Second))
			b, _ = io.ReadAll(srv)
			_ = srv.Close()
		}
		recvCh <- b
	}()
	remote, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("dial: %v", err)
	}
	clientA, clientB := net.Pipe()
	t.Cleanup(func() { _ = ln.Close(); _ = remote.Close(); _ = clientB.Close() })
	done := make(chan struct{})
	go func() { defer close(done); relayTraffic(clientB, remote) }()
	body := "v=0\r\nc=IN IP6 240e:398:1234::1\r\na=candidate:1 1 UDP 2130706431 240e:398:1234::1 54321 typ host\r\n"
	rawReq := "POST /sdp HTTP/1.1\r\nHost: example.com\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	go func() { defer clientA.Close(); _, _ = clientA.Write([]byte(rawReq)) }()
	got := <-recvCh
	if !bytes.Equal(got, []byte(rawReq)) {
		t.Fatalf("TCP 载荷未原样透传: got %d 字节, want %d 字节", len(got), len(rawReq))
	} else if req, rerr := http.ReadRequest(bufio.NewReader(bytes.NewReader(got))); rerr != nil {
		t.Fatalf("http.ReadRequest: %v", rerr)
	} else if gotBody, berr := io.ReadAll(req.Body); berr != nil || string(gotBody) != body {
		t.Fatalf("HTTP Body 被截断或篡改: err=%v, got=%q", berr, string(gotBody))
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("relayTraffic 超时未退出")
	}
}

func TestDNS_EdgeHost_AAAA_InstantEmptyResponse(t *testing.T) {
	split := NewSplitEngine()
	dnsHandler := NewDNSHandler(split)
	dnsHandler.SetEdge("us.myconsun.de5.net", net.ParseIP("198.51.100.1"))

	// A query returns A response with 198.51.100.1
	reqA := buildDNSQuery("us.myconsun.de5.net", 0x0001)
	respA := dnsHandler.HandleQuery(reqA, net.ParseIP("10.88.0.2"), 53)
	if respA == nil {
		t.Fatalf("expected non-nil A response for edgeHost")
	}

	// AAAA query (0x001C) must immediately return an empty NOERROR response (not nil!) to prevent 10s timeouts
	reqAAAA := buildDNSQuery("us.myconsun.de5.net", 0x001C)
	respAAAA := dnsHandler.HandleQuery(reqAAAA, net.ParseIP("10.88.0.2"), 53)
	if respAAAA == nil {
		t.Fatalf("expected non-nil empty response for edgeHost AAAA query to prevent 10s timeout, got nil")
	}
	ancount := binary.BigEndian.Uint16(respAAAA[6:8])
	if ancount != 0 {
		t.Fatalf("expected 0 answers for edgeHost AAAA response, got %d", ancount)
	}
	rcode := respAAAA[3] & 0x0F
	if rcode != 0 {
		t.Fatalf("expected NOERROR (0) rcode, got %d", rcode)
	}
}

func TestBDPStackBuffers(t *testing.T) {
	mockDev := newMockTunDevice()
	defer mockDev.Close()

	stackEng := NewStackEngineWithConn(mockDev, newMockIPPacketConn(), nil)
	if err := stackEng.Start(); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	defer stackEng.Stop()

	if stackEng == nil {
		t.Fatalf("expected stackEng to be initialized")
	}
}
