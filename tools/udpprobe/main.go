// 诊断用探针（只读，不属于产品，不进发布）：在同一批端口上同时量 UDP 与 TCP 的下行（节点 → 客户端）表现，
// 用来判断“慢”是不是运营商按端口/按协议限速。
//
// 节点上（需先停 aero-edge，因为它占着这些端口；测完再启动）：
//
//	udpprobe -s -ports 443,2083,2087,8443,2053,2096,10443,24443,34443,44443,40123
//
// 客户端上（先断开 Aero，直连测）：
//
//	udpprobe -c 节点IP -ports 443,2083,2053,40123
//
// 每个端口：TCP 下载 5 秒（吞吐、连接耗时），再 UDP 四档速率各 5 秒（丢包、乱序、距离≥3 的乱序）。
// 对比同一端口的 TCP 与 UDP，以及不同端口之间的差别。
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	pktSize = 1200
	kHello  = 1
	kData   = 2
	kEnd    = 3
)

func main() {
	srv := flag.Bool("s", false, "服务端模式")
	cli := flag.String("c", "", "客户端模式：节点 IP 或域名（不带端口）")
	ports := flag.String("ports", "40123", "端口列表，逗号分隔")
	secs := flag.Int("t", 5, "每项秒数")
	flag.Parse()
	var ps []int
	for _, s := range strings.Split(*ports, ",") {
		p, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || p <= 0 || p > 65535 {
			fmt.Fprintln(os.Stderr, "bad port:", s)
			os.Exit(2)
		}
		ps = append(ps, p)
	}
	switch {
	case *srv:
		serve(ps)
	case *cli != "":
		client(*cli, ps, *secs)
	default:
		flag.Usage()
		os.Exit(2)
	}
}

// ---- 服务端 ----

func serve(ports []int) {
	ok := 0
	for _, p := range ports {
		addr := fmt.Sprintf(":%d", p)
		pc, uerr := net.ListenPacket("udp", addr)
		ln, terr := net.Listen("tcp", addr)
		if uerr != nil || terr != nil {
			fmt.Printf("port %d: udp=%v tcp=%v（被占用的端口跳过）\n", p, uerr, terr)
			if pc != nil {
				pc.Close()
			}
			if ln != nil {
				ln.Close()
			}
			continue
		}
		ok++
		fmt.Printf("port %d: listening udp+tcp\n", p)
		go serveUDP(pc, p)
		go serveTCP(ln, p)
	}
	if ok == 0 {
		fmt.Println("没有可用端口")
		os.Exit(1)
	}
	select {}
}

// 报文：[0]=类型 [1]=档位 [2:6]=序号 [6:10]=应发总数（仅 kEnd）；kHello 的 [2:6]=速率 kbit/s，[6:10]=秒数。
func serveUDP(pc net.PacketConn, port int) {
	buf := make([]byte, 2048)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil || n < 10 || buf[0] != kHello {
			continue
		}
		stage, kbps, secs := buf[1], binary.BigEndian.Uint32(buf[2:6]), binary.BigEndian.Uint32(buf[6:10])
		if secs == 0 || secs > 30 || kbps == 0 || kbps > 200000 {
			continue
		}
		fmt.Printf("udp %d stage %d: %d kbit/s %ds -> %v\n", port, stage, kbps, secs, from)
		blast(pc, from, stage, kbps, secs)
	}
}

func blast(pc net.PacketConn, to net.Addr, stage byte, kbps, secs uint32) {
	pkt := make([]byte, pktSize)
	perSec := float64(kbps) * 1000 / 8 / pktSize
	start := time.Now()
	var seq uint32
	for time.Since(start) < time.Duration(secs)*time.Second {
		due := uint32(time.Since(start).Seconds() * perSec)
		for seq < due {
			pkt[0], pkt[1] = kData, stage
			binary.BigEndian.PutUint32(pkt[2:6], seq)
			_, _ = pc.WriteTo(pkt, to)
			seq++
		}
		time.Sleep(time.Millisecond)
	}
	for i := 0; i < 5; i++ { // 结束包发几次，避免它自己丢了
		pkt[0], pkt[1] = kEnd, stage
		binary.BigEndian.PutUint32(pkt[2:6], seq)
		binary.BigEndian.PutUint32(pkt[6:10], seq)
		_, _ = pc.WriteTo(pkt[:16], to)
		time.Sleep(20 * time.Millisecond)
	}
}

// TCP：客户端连上后，服务端尽快写 secs 秒（secs 在首字节里给出），客户端统计收到的字节。
func serveTCP(ln net.Listener, port int) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(40 * time.Second))
			var b [1]byte
			if _, err := io.ReadFull(c, b[:]); err != nil || b[0] == 0 || b[0] > 30 {
				return
			}
			fmt.Printf("tcp %d: %ds -> %v\n", port, b[0], c.RemoteAddr())
			chunk := make([]byte, 64*1024)
			end := time.Now().Add(time.Duration(b[0]) * time.Second)
			for time.Now().Before(end) {
				if _, err := c.Write(chunk); err != nil {
					return
				}
			}
		}()
	}
}

// ---- 客户端 ----

func client(host string, ports []int, secs int) {
	fmt.Printf("%-7s %-5s %-12s %-14s %-8s %-8s %-12s %s\n", "端口", "协议", "速率", "收到/应收", "丢包率", "乱序包", "距离≥3乱序", "备注")
	for _, p := range ports {
		addr := net.JoinHostPort(host, strconv.Itoa(p))
		tcpTest(addr, p, secs)
		for i, kbps := range []uint32{500, 2000, 8000, 20000} {
			udpTest(addr, p, byte(i+1), kbps, secs)
		}
	}
}

func tcpTest(addr string, port, secs int) {
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		fmt.Printf("%-7d %-5s %-12s 连接失败：%v\n", port, "TCP", "-", err)
		return
	}
	defer c.Close()
	conn := time.Since(t0)
	_, _ = c.Write([]byte{byte(secs)})
	start := time.Now()
	_ = c.SetReadDeadline(start.Add(time.Duration(secs+6) * time.Second))
	n, _ := io.Copy(io.Discard, c)
	d := time.Since(start)
	fmt.Printf("%-7d %-5s %-12s %-14s %-8s %-8s %-12s 连接%dms 平均%.0fKB/s\n", port, "TCP", "尽力而为",
		fmt.Sprintf("%dKB", n/1024), "-", "-", "-", conn.Milliseconds(), float64(n)/1024/d.Seconds())
}

func udpTest(addr string, port int, stage byte, kbps uint32, secs int) {
	c, err := net.Dial("udp", addr)
	if err != nil {
		fmt.Printf("%-7d %-5s %v\n", port, "UDP", err)
		return
	}
	defer c.Close()
	hello := make([]byte, 10)
	hello[0], hello[1] = kHello, stage
	binary.BigEndian.PutUint32(hello[2:6], kbps)
	binary.BigEndian.PutUint32(hello[6:10], uint32(secs))
	_, _ = c.Write(hello)

	buf := make([]byte, 2048)
	var got, reorder, far, maxDist, total uint32
	var maxSeq int64 = -1
	deadline := time.Now().Add(time.Duration(secs+8) * time.Second)
	retried := 0
	for time.Now().Before(deadline) {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			if got == 0 && retried < 3 { // 还没收到任何包：重发 hello（首包可能丢了）
				retried++
				_, _ = c.Write(hello)
				continue
			}
			break
		}
		if n < 10 || buf[1] != stage {
			continue
		}
		if buf[0] == kEnd {
			total = binary.BigEndian.Uint32(buf[6:10])
			break
		}
		if buf[0] != kData {
			continue
		}
		seq := int64(binary.BigEndian.Uint32(buf[2:6]))
		got++
		if seq < maxSeq {
			reorder++
			if d := uint32(maxSeq - seq); d >= 3 {
				far++
				if d > maxDist {
					maxDist = d
				}
			} else if d > maxDist {
				maxDist = d
			}
		} else {
			maxSeq = seq
		}
	}
	if total == 0 {
		total = uint32(maxSeq + 1)
	}
	note := ""
	if got == 0 {
		note = "一个包都没收到（端口不通或被丢弃）"
	}
	loss := 0.0
	if total > 0 {
		loss = 100 * float64(int64(total)-int64(got)) / float64(total)
	}
	fmt.Printf("%-7d %-5s %-12s %-14s %-8s %-8d %-12d %s 最大乱序距离%d\n", port, "UDP", fmt.Sprintf("%dkbit/s", kbps),
		fmt.Sprintf("%d/%d", got, total), fmt.Sprintf("%.1f%%", loss), reorder, far, note, maxDist)
	time.Sleep(500 * time.Millisecond)
}
