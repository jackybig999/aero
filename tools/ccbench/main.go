package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/aero-protocol/aero/third_party/bbr"
	"github.com/quic-go/quic-go"
)

var (
	role    = flag.String("role", "", "server|client")
	proto   = flag.String("proto", "quic", "quic|tcp|dgram")
	cc      = flag.String("cc", "bbr", "")
	addr    = flag.String("addr", "10.0.1.2:4433", "")
	dur     = flag.Duration("d", 60*time.Second, "")
	appRate = flag.Int("apprate", 0, "前 30 秒的应用发送速率 KB/s")
	chunk   = flag.Int("chunk", 8<<10, "-apprate 阶段每次写入的字节数；小于默认值时忙等，写入间隔可短于 1ms")
	stall   = flag.Duration("stall", 0, "大下载阶段每 100ms 停写这么久（应用供数断续）")
	probe   = flag.Bool("probe", true, "大下载进行时每秒发一个 50KB 小请求")
	flood   = flag.Bool("bulk", true, "dgram：除小包外是否灌大流量")
)

// dgram 场景走 QUIC 数据报（TUN 的主要路径）：首字节分大流量与小包，随后 8 字节是发送时刻。
// 不模拟内层 TCP 对丢包和时延的反应。
const (
	dgramBulk  = 'B'
	dgramProbe = 'G' // 游戏/通话那样的固定间隔小包
	bulkSize   = 1150
	probeSize  = 100
	probeGap   = 20 * time.Millisecond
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
	nextStall := start
	sent := 0
	for {
		if *appRate > 0 && time.Since(start) < 30*time.Second {
			if float64(sent) > float64(*appRate)*1024*time.Since(start).Seconds() {
				if *chunk < 8<<10 {
					runtime.Gosched()
				} else {
					time.Sleep(20 * time.Millisecond)
				}
				continue
			}
			n, err := w.Write(buf[:*chunk])
			sent += n
			if err != nil {
				return
			}
			continue
		}
		if *stall > 0 && !time.Now().Before(nextStall) {
			time.Sleep(*stall)
			nextStall = time.Now().Add(100 * time.Millisecond)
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
	defer printLoss(c)
	if *proto == "dgram" {
		sendDatagrams(c)
		return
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
}

func printLoss(c *quic.Conn) {
	st := c.ConnectionStats()
	fmt.Printf("loss=%.2f%%\n", float64(st.PacketsLost)*100/float64(max(st.PacketsSent, 1)))
}

// sendDatagrams 一直发到连接关闭；发送队列满时 SendDatagram 阻塞，小包和大流量一起排队。
// 小包按计划时刻打时间戳：阻塞期间欠下的照样补发，时延包含等待，最堵的时段不丢样本。
func sendDatagrams(c *quic.Conn) {
	send := func(kind byte, b []byte, at time.Time) error {
		b[0] = kind
		binary.BigEndian.PutUint64(b[1:], uint64(at.UnixNano()))
		err := c.SendDatagram(b)
		if err != nil && c.Context().Err() == nil {
			fmt.Fprintln(os.Stderr, "send datagram:", err)
		}
		return err
	}
	if *flood {
		go func() {
			b := make([]byte, bulkSize)
			for send(dgramBulk, b, time.Now()) == nil {
			}
		}()
	}
	b := make([]byte, probeSize)
	for next := time.Now(); ; next = next.Add(probeGap) {
		time.Sleep(time.Until(next))
		if send(dgramProbe, b, next) != nil {
			return
		}
	}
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
		if *proto == "dgram" {
			receiveDatagrams(c)
			return
		}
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
	report(steady, lat, series)
	mu.Unlock()
	if conn != nil {
		closeConn(conn)
	}
}

// report 打印一行结果；速率只算前 10 秒之后。
func report(steady int, lat []time.Duration, series []int) {
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	p := func(q float64) int {
		if len(lat) == 0 {
			return -1
		}
		return int(lat[int(q*float64(len(lat)-1))].Milliseconds())
	}
	fmt.Printf("avg=%d p50=%d p95=%d p99=%d n=%d series=%v\n", int(float64(steady)/1024/(*dur-10*time.Second).Seconds()), p(0.5), p(0.95), p(0.99), len(lat), series)
}

func closeConn(c *quic.Conn) {
	c.CloseWithError(0, "")
	time.Sleep(time.Second)
}

// receiveDatagrams 的 p50/p95/p99 是小包的单程时延（两端同一台机器，时钟一致），不是请求往返。
func receiveDatagrams(c *quic.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), *dur)
	defer cancel()
	start := time.Now()
	var lat []time.Duration
	last, n, steady := start, 0, 0
	var series []int
	for {
		b, err := c.ReceiveDatagram(ctx)
		if err != nil {
			if ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "read err at %.1fs: %v\n", time.Since(start).Seconds(), err)
			}
			break
		}
		n += len(b)
		if time.Since(start) >= 10*time.Second {
			steady += len(b)
			if len(b) == probeSize && b[0] == dgramProbe {
				lat = append(lat, time.Duration(time.Now().UnixNano()-int64(binary.BigEndian.Uint64(b[1:]))))
			}
		}
		if time.Since(last) >= 5*time.Second {
			series = append(series, int(float64(n)/1024/time.Since(last).Seconds()))
			last, n = time.Now(), 0
		}
	}
	report(steady, lat, series)
	closeConn(c)
}

func main() {
	flag.Parse()
	if *proto != "quic" && *proto != "tcp" && *proto != "dgram" {
		fmt.Fprintln(os.Stderr, "未知 -proto:", *proto)
		os.Exit(2)
	}
	if *role == "server" {
		server()
	} else {
		client()
	}
}

func withCC(c *quic.Config) *quic.Config {
	c.EnableDatagrams = *proto == "dgram"
	if *cc == "bbr" {
		c.NewCongestionController = bbr.New
	}
	return c
}
