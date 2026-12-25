// AERO fork: 节点重启后，只发心跳的空闲连接也要靠 stateless reset 很快发现。

package quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func aeroTestTLS(t *testing.T) *tls.Config {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	require.NoError(t, err)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}, NextProtos: []string{"t"}}
}

func TestAeroStatelessResetReachesIdleKeepAlive(t *testing.T) {
	var key StatelessResetKey
	_, err := rand.Read(key[:])
	require.NoError(t, err)
	tlsConf := aeroTestTLS(t)

	serve := func(addr *net.UDPAddr) (*net.UDPConn, *Transport) {
		sock, err := net.ListenUDP("udp4", addr)
		require.NoError(t, err)
		tr := &Transport{Conn: sock, StatelessResetKey: &key}
		ln, err := tr.Listen(tlsConf, nil)
		require.NoError(t, err)
		go func() {
			for {
				if _, err := ln.Accept(context.Background()); err != nil {
					return
				}
			}
		}()
		return sock, tr
	}

	sock, tr := serve(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	addr := sock.LocalAddr().(*net.UDPAddr)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// 关掉 MTU 探测：否则大的探测包会代替心跳换回 reset
	conn, err := DialAddr(ctx, addr.String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"t"}},
		&Config{KeepAlivePeriod: time.Second, MaxIdleTimeout: 30 * time.Second, DisablePathMTUDiscovery: true})
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	time.Sleep(500 * time.Millisecond)

	require.NoError(t, sock.Close()) // 先关套接字：关闭通知发不出去，相当于节点被强杀
	_ = tr.Close()
	sock2, tr2 := serve(addr)
	defer sock2.Close()
	defer tr2.Close()

	select {
	case <-conn.Context().Done():
		var reset *StatelessResetError
		require.True(t, errors.As(context.Cause(conn.Context()), &reset), "got %v", context.Cause(conn.Context()))
	case <-time.After(5 * time.Second):
		t.Fatal("只发心跳的连接 5 秒内没有发现节点已重启")
	}
}
