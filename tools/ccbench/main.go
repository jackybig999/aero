package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/aero-protocol/aero/third_party/bbr"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
)

var (
	role    = flag.String("role", "", "server|client")
	proto   = flag.String("proto", "quic", "quic|tcp")
	cc      = flag.String("cc", "bbr", "")
	addr    = flag.String("addr", "10.0.1.2:4433", "")
	dur     = flag.Duration("d", 60*time.Second, "")
	appRate = flag.Int("apprate", 0, "前 30 秒的应用发送速率 KB/s")
	probe   = flag.Bool("probe", true, "大下载进行时每秒发一个 50KB 小请求")
)

func cert() tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotAfter: time.Now().Add(time.Hour), NotBefore: time.Now().Add(-time.Hour)}
	d, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{d}, PrivateKey: k}
}

func bulk(w io.Writer) {
	buf := make([]byte, 32<<10)
	start := time.Now()
	sent := 0
	for {
		if *appRate > 0 && time.Since(start) < 30*time.Second {
			if float64(sent) > float64(*appRate)*1024*time.Since(start).Seconds() {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			n, err := w.Write(buf[:8<<10])
			sent += n
			if err != nil {
				return
			}
			continue
		}
		if _, err := w.Write(buf); err != nil {
			return
		}
	}
}

func server() {
	ctx := context.Background()
	if *proto == "tcp" {
		ln, err := net.Listen("tcp", *addr)
		if err != nil {
			panic(err)
		}
		c, err := ln.Accept()
		if err != nil {
			panic(err)
		}
		bulk(c)
		return
	}
	ln, err := quic.ListenAddr(*addr, &tls.Config{Certificates: []tls.Certificate{cert()}, NextProtos: []string{"t"}}, withCC(&quic.Config{MaxIncomingStreams: 1000}))
	if err != nil {
		panic(err)
	}
	c, err := ln.Accept(ctx)
	if err != nil {
		panic(err)
	}
	for {
		s, err := c.AcceptStream(ctx)
		if err != nil {
			break
		}
		go func() {
			b := make([]byte, 1)
			if _, err := io.ReadFull(s, b); err != nil {
				return
			}
			if b[0] == 'B' {
				bulk(s)
				return
			}
			s.Write(make([]byte, 50<<10))
			s.Close()
		}()
	}
	st := c.ConnectionStats()
	fmt.Printf("loss=%.2f%%\n", float64(st.PacketsLost)*100/float64(max(st.PacketsSent, 1)))
}

func client() {
	ctx := context.Background()
	var rd io.Reader
	var conn *quic.Conn
	if *proto == "tcp" {
		c, err := net.Dial("tcp", *addr)
		if err != nil {
			panic(err)
		}
		rd = c
	} else {
		c, err := quic.DialAddr(ctx, *addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"t"}}, withCC(&quic.Config{
			InitialStreamReceiveWindow: 16 << 20, MaxStreamReceiveWindow: 32 << 20, InitialConnectionReceiveWindow: 32 << 20, MaxConnectionReceiveWindow: 64 << 20}))
		if err != nil {
			panic(err)
		}
		conn = c
		s, err := c.OpenStreamSync(ctx)
		if err != nil {
			panic(err)
		}
		s.Write([]byte("B"))
		rd = s
	}
	var mu sync.Mutex
	var lat []time.Duration
	start := time.Now()
	if conn != nil && *probe {
		go func() {
			time.Sleep(10 * time.Second)
			for time.Since(start) < *dur-3*time.Second {
				go func() {
					t0 := time.Now()
					s, err := conn.OpenStreamSync(ctx)
					if err != nil {
						return
					}
					s.Write([]byte("S"))
					s.SetReadDeadline(time.Now().Add(20 * time.Second))
					io.Copy(io.Discard, s)
					mu.Lock()
					lat = append(lat, time.Since(t0))
					mu.Unlock()
				}()
				time.Sleep(time.Second)
			}
		}()
	}
	b := make([]byte, 64<<10)
	last, n, steady := start, 0, 0
	var series []int
	for time.Since(start) < *dur {
		m, err := rd.Read(b)
		n += m
		if time.Since(start) >= 10*time.Second {
			steady += m
		}
		if time.Since(last) >= 5*time.Second {
			series = append(series, int(float64(n)/1024/time.Since(last).Seconds()))
			last, n = time.Now(), 0
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "read err at %.1fs after %d bytes: %v\n", time.Since(start).Seconds(), steady+n, err)
			break
		}
	}
	mu.Lock()
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	p := func(q float64) int {
		if len(lat) == 0 {
			return -1
		}
		return int(lat[int(q*float64(len(lat)-1))].Milliseconds())
	}
	fmt.Printf("avg=%d p50=%d p95=%d n=%d series=%v\n", int(float64(steady)/1024/(*dur-10*time.Second).Seconds()), p(0.5), p(0.95), len(lat), series)
	mu.Unlock()
	if conn != nil {
		conn.CloseWithError(0, "")
		time.Sleep(time.Second)
	}
}

func main() {
	flag.Parse()
	if *role == "server" {
		server()
	} else {
		client()
	}
}

func withCC(c *quic.Config) *quic.Config {
	if *cc == "bbr" {
		c.NewCongestionController = func(n congestion.ByteCount) congestion.CongestionControl {
			return bbr.NewBbrSender(bbr.DefaultClock{}, n, bbr.ProfileStandard)
		}
	}
	return c
}
