package edge

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

// 无 token / 无效 token 的 401 不得带任何 aero 字样；已知 token 的拒绝（过期等）仍带 Proxy-Status，客户端依赖它。
func TestRejectAuthLeavesNoProductMarkers(t *testing.T) {
	q := NewQUICServer(nil, nil, nil, nil, nil)
	for _, details := range []string{"", "token signature invalid", "invalid hop credential"} {
		rec := httptest.NewRecorder()
		q.rejectAuth(rec, "203.0.113.9", details)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("details=%q: 状态码 %d，客户端依赖 401", details, rec.Code)
		}
		for k, vs := range rec.Header() {
			for _, v := range vs {
				if strings.Contains(strings.ToLower(k+v), "aero") {
					t.Fatalf("details=%q: 响应头含 aero：%s: %s", details, k, v)
				}
			}
		}
		if rec.Header().Get("Proxy-Status") != "" {
			t.Fatalf("details=%q: 不应带 Proxy-Status", details)
		}
	}

	rec := httptest.NewRecorder()
	if !rejectKnownToken(rec, ErrTokenExpired) {
		t.Fatal("过期 token 应走已知拒绝")
	}
	if !strings.Contains(rec.Header().Get("Proxy-Status"), "EDGE_AUTH_TOKEN_EXPIRED") {
		t.Fatalf("已知 token 过期必须保留 Proxy-Status，客户端据此刷新订阅：%q", rec.Header().Get("Proxy-Status"))
	}
}

// TCP/443 对 CONNECT 与 POST /dns-query 返回 405 + Allow + 伪装页正文，且不含产品标识。
func TestTCPMethodNotAllowedServesCoverBody(t *testing.T) {
	s := &Server{quicServer: NewQUICServer(nil, nil, nil, nil, nil)}
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodConnect, "8.8.8.8:443", nil),
		httptest.NewRequest(http.MethodPost, "/dns-query", strings.NewReader("x")),
	} {
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s: 状态码 %d", req.Method, req.URL, rec.Code)
		}
		if rec.Header().Get("Allow") == "" {
			t.Fatalf("%s: 405 应带 Allow", req.Method)
		}
		body := rec.Body.String()
		if !strings.Contains(body, defaultCoverName) {
			t.Fatalf("%s: 405 正文应为伪装页", req.Method)
		}
		if strings.Contains(strings.ToLower(body), "aero") {
			t.Fatalf("%s: 正文含产品标识", req.Method)
		}
	}
}

// 订阅限速：同一 IPv6 /64 内换地址不能绕过（与 AuthFailureJail 同一归并规则）。
func TestSubLimiterBucketsIPv6By64(t *testing.T) {
	orig := globalSubIPLimiter
	globalSubIPLimiter = &subIPLimiter{buckets: make(map[string]*rate.Limiter)}
	t.Cleanup(func() { globalSubIPLimiter = orig })

	store, err := newSubStoreT(t, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &SubHandler{Store: store}
	limited := false
	deadline := time.Now().Add(5 * time.Second)
	for i := 0; i < 200 && time.Now().Before(deadline); i++ {
		req := httptest.NewRequest(http.MethodGet, "/sub/nosuchuser000000", nil)
		// 同一 /64，末 64 位每次不同
		req.RemoteAddr = fmt.Sprintf("[2001:db8:1:2::%x]:5000", i+1)
		rec := httptest.NewRecorder()
		h.TryServe(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("同一 /64 内换地址应共用限速桶并最终被限速")
	}
}

// 未命中的 /sub/ 路径：状态码仍是 404（订阅客户端只看状态码），正文是伪装页而不是 Go 默认的 “404 page not found”。
func TestSubNotFoundServesCoverBody(t *testing.T) {
	store, err := newSubStoreT(t, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &SubHandler{Store: store, CoverName: "Example CDN"}
	for _, path := range []string{"/sub/", "/sub/nosuchuser000000", "/sub/a/b", "/sub/.."} {
		rec := httptest.NewRecorder()
		if !h.TryServe(rec, httptest.NewRequest(http.MethodGet, path, nil)) {
			t.Fatalf("%s 应由订阅处理器接管", path)
		}
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s: 状态码 %d，期望 404", path, rec.Code)
		}
		body := rec.Body.String()
		if strings.Contains(body, "404 page not found") {
			t.Fatalf("%s: 仍是 Go 默认 404 文本", path)
		}
		if !strings.Contains(body, "Example CDN") {
			t.Fatalf("%s: 正文应为伪装页（带自定义站点名）", path)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Fatalf("%s: Content-Type %q", path, ct)
		}
	}
}

// 扫描器可触发的另外两种拒绝——POST /sub/x 的 405、同一来源狂打 /sub/ 的 429——也必须是伪装页正文，不是纯文本。
func TestSubScannerRejectionsServeCoverBody(t *testing.T) {
	orig := globalSubIPLimiter
	globalSubIPLimiter = &subIPLimiter{buckets: make(map[string]*rate.Limiter)}
	t.Cleanup(func() { globalSubIPLimiter = orig })

	store, err := newSubStoreT(t, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &SubHandler{Store: store, CoverName: "Example CDN"}
	check := func(label string, rec *httptest.ResponseRecorder, want int) {
		t.Helper()
		if rec.Code != want {
			t.Fatalf("%s: 状态码 %d，期望 %d", label, rec.Code, want)
		}
		b := rec.Body.String()
		if !strings.Contains(b, "Example CDN") || strings.Contains(b, "method not allowed") || strings.Contains(b, "too many requests") {
			t.Fatalf("%s: 正文应为伪装页，实际 %.60q", label, b)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Fatalf("%s: Content-Type %q", label, ct)
		}
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sub/nosuchuser000000", nil)
	req.RemoteAddr = "203.0.113.5:1234"
	h.TryServe(rec, req)
	check("POST /sub/", rec, http.StatusMethodNotAllowed)
	if rec.Header().Get("Allow") == "" {
		t.Fatal("405 应带 Allow 头")
	}

	var last *httptest.ResponseRecorder
	for i := 0; i < 200; i++ {
		last = httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/sub/nosuchuser000000", nil)
		r.RemoteAddr = "203.0.113.6:1234"
		h.TryServe(last, r)
		if last.Code == http.StatusTooManyRequests {
			break
		}
	}
	check("限速 429", last, http.StatusTooManyRequests)
}
