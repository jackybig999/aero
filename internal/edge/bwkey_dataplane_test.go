// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

// 真实 QUIC 数据面端到端：开启带宽共享（bw_total_mbps）的节点上，TCP CONNECT 与 connect-udp 实际使用的限速桶键——
// 本地用户的多个连接共用同一个 uid 桶（不是各自一份 tok: 桶），节点主人的引导 token 用 adm: 桶（只计量、不限速）。

func bucketKeys(l *BandwidthLimiter) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	keys := make([]string, 0, len(l.buckets))
	for k := range l.buckets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

type bwTestNode struct {
	srv    *Server
	tcp    net.Listener
	udp    *net.UDPConn
	host   string
	tcpTgt string
	udpTgt string
}

func startBWTestNode(t *testing.T) *bwTestNode {
	t.Helper()
	n := &bwTestNode{}
	var err error
	if n.tcp, err = net.Listen("tcp", "127.0.0.1:0"); err != nil { // 直接监听 :0，没有“先找空闲端口再监听”的抢占竞态
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.tcp.Close() })
	go func() {
		for {
			c, err := n.tcp.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	if n.udp, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.udp.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			k, from, err := n.udp.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = n.udp.WriteTo(buf[:k], from)
		}
	}()
	edgeAddr, host := findTestAddr()
	n.host = host
	n.srv, err = NewServer(ServerConfig{
		Listen: edgeAddr, Domain: host, DataDir: t.TempDir(), Token: "owner_bootstrap_token",
		AllowSelfSignedCertForTest: true, BWTotalMbps: 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.srv.Close)
	n.tcpTgt, n.udpTgt = n.tcp.Addr().String(), n.udp.LocalAddr().String()
	return n
}

// addLocalUser 在节点上登记一个控制台本地用户（订阅 + 校验器 token），与 syncUserTokensFromSubs 的结果一致。
func (n *bwTestNode) addLocalUser(t *testing.T, slug, token string) {
	t.Helper()
	now := time.Now()
	if err := n.srv.subStore.UpsertUserSub(UserSub{Username: slug, Slug: slug, Token: token, ExpireAt: now.Add(time.Hour).Unix(), CreatedAt: now.Unix()}); err != nil {
		t.Fatal(err)
	}
	n.srv.quicServer.validator.AddToken(token, "user:"+slug, time.Hour)
}

func (n *bwTestNode) dial(t *testing.T) (*quic.Conn, *http3.ClientConn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	qc, err := quic.DialAddr(ctx, n.srv.quicListener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, DefaultQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = qc.CloseWithError(0, "done") })
	return qc, (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc)
}

// tcpEcho 用 token 在一条新 QUIC 连接上做一次 TCP CONNECT 并来回一次数据。
func (n *bwTestNode) tcpEcho(t *testing.T, token string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, h3 := n.dial(t)
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "//"+n.tcpTgt, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Proto = "HTTP/1.1"
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Aero-Timestamp", strconv.FormatInt(time.Now().UnixMilli(), 10))
	req.Header.Set("Aero-Nonce", hex.EncodeToString(make([]byte, 32)))
	rs, err := h3.OpenRequestStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	if err := rs.SendRequestHeader(req); err != nil {
		t.Fatal(err)
	}
	resp, err := rs.ReadResponse()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT with %q: %v %v", token, resp, err)
	}
	msg := []byte("bw key dataplane tcp")
	if _, err := rs.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(rs, buf); err != nil || !bytes.Equal(buf, msg) {
		t.Fatalf("echo: %v %q", err, buf)
	}
}

// udpEcho 用 token 做一次 connect-udp 并来回一个数据报。
func (n *bwTestNode) udpEcho(t *testing.T, token string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, h3 := n.dial(t)
	tmpl := uritemplate.MustNew("https://" + n.host + "/.well-known/masque/udp/{target_host}/{target_port}/")
	req, err := masque.NewRequest(ctx, tmpl, n.udpTgt)
	if err != nil {
		t.Fatal(err)
	}
	req.Header().Set("Authorization", "Bearer "+token)
	req.Header().Set("Aero-Timestamp", strconv.FormatInt(time.Now().UnixMilli(), 10))
	req.Header().Set("Aero-Nonce", hex.EncodeToString(make([]byte, 32)))
	mc, resp, err := masque.NewClientConn(h3).Dial(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("connect-udp with %q: %v %v", token, resp, err)
	}
	defer mc.Close()
	ra, _ := net.ResolveUDPAddr("udp", n.udpTgt)
	msg := []byte("bw key dataplane udp")
	if _, err := mc.WriteTo(msg, ra); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = mc.SetReadDeadline(time.Now().Add(3 * time.Second))
	k, _, err := mc.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:k], msg) {
		t.Fatalf("udp echo: %v %q", err, buf[:k])
	}
}

func TestDataPlaneBandwidthKeysTCPAndUDP(t *testing.T) {
	n := startBWTestNode(t)
	n.addLocalUser(t, "alice", "alice-token-0001")
	lim := n.srv.quicServer.bandwidthLimiter

	// 本地用户：两条 TCP + 两条 UDP 的 QUIC 连接 → 只有一个 uid 桶（以前每条各一份 token 桶）
	n.tcpEcho(t, "alice-token-0001")
	n.tcpEcho(t, "alice-token-0001")
	n.udpEcho(t, "alice-token-0001")
	n.udpEcho(t, "alice-token-0001")
	var uidKeys []string
	for _, k := range bucketKeys(lim) {
		if strings.HasPrefix(k, "uid:edge_") {
			uidKeys = append(uidKeys, k)
		}
		if strings.HasPrefix(k, "tok:") || strings.Contains(k, "alice-token") {
			t.Fatalf("本地用户不应有按 token 的桶：%v", bucketKeys(lim))
		}
	}
	if len(uidKeys) != 1 {
		t.Fatalf("本地用户的所有连接应共用一个 uid 桶，got %v", bucketKeys(lim))
	}

	// 节点主人的引导 token：adm:owner: 桶，只计量不限速
	n.tcpEcho(t, "owner_bootstrap_token")
	n.udpEcho(t, "owner_bootstrap_token")
	found := false
	for _, k := range bucketKeys(lim) {
		found = found || k == "adm:owner:owner_bootstrap_token"
	}
	if !found {
		t.Fatalf("引导 token 应使用 adm:owner: 桶，got %v", bucketKeys(lim))
	}
}
