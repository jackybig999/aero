package edge

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// 空闲的 keep-alive 连接必须被服务端关闭；否则任何人完成一次请求后挂着不动，就能一直占住 fd 与 goroutine。
func TestHTTPServer_ClosesIdleKeepAlive(t *testing.T) {
	srv := newHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }), nil)
	if srv.IdleTimeout <= 0 || srv.ReadTimeout <= 0 {
		t.Fatalf("IdleTimeout=%v ReadTimeout=%v，二者都必须大于 0", srv.IdleTimeout, srv.ReadTimeout)
	}
	srv.IdleTimeout = 300 * time.Millisecond // 缩短以便测试；真实值由上面的断言保证非零

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("第一次请求失败: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body) // 读完正文，之后缓冲区里不应再有数据
	resp.Body.Close()
	// 之后不再发任何请求：服务端应在空闲超时后关闭连接，读到 EOF（而不是等到我们自己的 3 秒期限）
	if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadByte(); err == nil {
		t.Fatal("空闲连接收到了数据，预期被关闭")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("服务端没有在空闲超时后关闭 keep-alive 连接")
	}
}
