// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// 回归（2.2.2）：目标“回完响应立刻关闭”时，响应不能丢。
// 原先中继在收尾阶段取消了自己的读，客户端→目标方向的读协程把这个自己造成的读错误当成故障，
// 约 1% 的概率抢在取消协程检查前置位 failed，随后用 CancelWrite 重置响应流，已发出但对端还没读走的数据被丢弃
// （客户端看到连接成功却一个字节都没收到）。真机上表现为“没收到任何数据”的连接和网页转圈。
func TestConnectTCPResponseNotLostWhenTargetClosesImmediately(t *testing.T) {
	runCloseRace(t, "tok-close-race", 0)
}

// 同一竞态的上传方向：目标回完响应并关闭写方向（如提前回 413 后优雅关闭），而客户端还在继续上传——
// 中继收尾时关掉目标连接，正在写目标的上传协程会得到“连接已被自己关闭”的错误，同样不能当成故障去重置响应流。
// 目标用 RST 关闭（带着未读数据 close）时响应丢失是 TCP 自身的行为，不在本测试范围。
func TestConnectTCPResponseNotLostWhileClientUploads(t *testing.T) {
	runCloseRace(t, "tok-close-race-up", 64)
}

// runCloseRace 起一个“收到请求就回复并立刻关闭”的目标，并发做 1500 次 CONNECT-TCP；
// uploadChunks > 0 时客户端在请求之后继续上传这么多块（每块 4KiB），直到流出错或发完。
func runCloseRace(t *testing.T, token string, uploadChunks int) {
	t.Helper()
	n := startBWTestNode(t)
	n.addLocalUser(t, "u1", token)

	const reply = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { // 读到请求就回复并立刻关闭（Connection: close 的服务器）
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 256)
				if _, err := c.Read(buf); err == nil {
					_, _ = c.Write([]byte(reply))
				}
				if uploadChunks > 0 { // 优雅关闭：只关写方向（FIN），把客户端还在传的数据读完丢掉，避免未读数据触发 RST（RST 会让对端丢掉未读的响应，是 TCP 本身的行为）
					if tc, ok := c.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
					_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
					_, _ = io.Copy(io.Discard, c)
				}
			}()
		}
	}()

	_, h3 := n.dial(t)
	select {
	case <-h3.ReceivedSettings():
	case <-time.After(5 * time.Second):
		t.Fatal("没有收到服务端 SETTINGS")
	}
	host, port, _ := net.SplitHostPort(ln.Addr().String())

	const total, workers = 1500, 8
	var mu sync.Mutex
	lost, other := 0, 0
	kinds := map[string]int{}
	jobs := make(chan struct{})
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range jobs {
				got, err := connectTCPOnce(h3, n.host, token, host, port, uploadChunks)
				mu.Lock()
				switch {
				case err != nil:
					other++
					kinds[err.Error()]++
				case got != reply:
					lost++
				}
				mu.Unlock()
			}
		}()
	}
	for i := 0; i < total; i++ {
		jobs <- struct{}{}
	}
	close(jobs)
	wg.Wait()
	if lost > 0 || other > 0 {
		t.Fatalf("%d 次连接里：响应内容不对 %d 次，流被重置/出错 %d 次（应为 0）；错误种类 %v", total, lost, other, kinds)
	}
}

// connectTCPOnce 在已有的 H3 连接上开一条 CONNECT-TCP 流：发一个请求，读到流结束，返回收到的全部字节。
func connectTCPOnce(h3 *http3.ClientConn, nodeHost, token, host, port string, uploadChunks int) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	u, _ := url.Parse("https://" + nodeHost + connectTCPPathPrefix + strings.ReplaceAll(host, ":", "%3A") + "/" + port + "/")
	req := (&http.Request{
		Method: http.MethodConnect, Proto: "connect-tcp", Host: nodeHost, URL: u,
		Header: http.Header{"Capsule-Protocol": []string{"?1"}},
	}).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Aero-Timestamp", strconv.FormatInt(time.Now().UnixMilli(), 10))
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	req.Header.Set("Aero-Nonce", hex.EncodeToString(nonce))
	rs, err := h3.OpenRequestStream(ctx)
	if err != nil {
		return "", err
	}
	if err := rs.SendRequestHeader(req); err != nil {
		return "", err
	}
	if _, err := rs.Write(capsule(capsuleTypeData, []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))); err != nil {
		return "", err
	}
	uploaded := make(chan struct{})
	if uploadChunks == 0 {
		close(uploaded)
	}
	if uploadChunks > 0 { // 客户端不等响应，继续上传；流被对端终止后写会出错，到此为止即可
		chunk := capsule(capsuleTypeData, make([]byte, 4096))
		go func() {
			defer close(uploaded)
			for i := 0; i < uploadChunks; i++ {
				if _, err := rs.Write(chunk); err != nil {
					return
				}
			}
		}()
	}
	resp, err := rs.ReadResponse()
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", io.ErrUnexpectedEOF
	}
	_ = rs.SetReadDeadline(time.Now().Add(5 * time.Second))
	cs := newCapsuleTCPStream(rs)
	got, err := io.ReadAll(cs)
	rs.CancelRead(0)
	_ = rs.SetWriteDeadline(time.Now())
	<-uploaded // Close 不能与 Write 并发
	_ = rs.Close()
	return string(got), err
}
