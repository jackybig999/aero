package edge

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadCoverFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if b, err := loadCoverFile(write("ok.html", []byte("<p>mine</p>"))); err != nil || string(b) != "<p>mine</p>" {
		t.Fatalf("got %q, %v", b, err)
	}
	for name, path := range map[string]string{
		"missing":  filepath.Join(dir, "nope.html"),
		"empty":    write("empty.html", nil),
		"too big":  write("big.html", make([]byte, maxCoverFileSize+1)),
		"a folder": dir,
		"a pipe":   mkfifo(t, filepath.Join(dir, "pipe")),
	} {
		if _, err := loadCoverFile(path); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

// 配了自定义页面后，所有回伪装页的地方都用它，内置页面和内置样式表不再出现。
func TestCustomCoverReplacesBuiltinEverywhere(t *testing.T) {
	const mine = "<!doctype html><title>my own site</title>"
	cfg := ServerConfig{coverPage: []byte(mine)}
	q := NewQUICServer(nil, nil, nil, nil, nil)
	q.SetServerConfig(&cfg)
	s := &Server{cfg: cfg, quicServer: q}
	sub := &SubHandler{Cover: cfg.coverPage}

	check := func(name string, serve func(http.ResponseWriter, *http.Request), method, path string) {
		t.Helper()
		rec := httptest.NewRecorder()
		serve(rec, httptest.NewRequest(method, path, nil))
		if body := rec.Body.String(); body != mine {
			t.Errorf("%s %s %s: 正文不是自定义页面（%d %.60q）", name, method, path, rec.Code, body)
		}
	}
	check("h3", q.ServeDefault, http.MethodGet, "/")
	check("h3", q.ServeDefault, http.MethodGet, "/assets/style.css")
	check("tcp", func(w http.ResponseWriter, r *http.Request) { s.serveCover(w, r) }, http.MethodGet, "/x")
	check("tcp", s.ServeHTTP, http.MethodGet, "/assets/style.css")
	check("tcp", s.ServeHTTP, http.MethodConnect, "8.8.8.8:443")
	check("sub", func(w http.ResponseWriter, r *http.Request) { sub.notFound(w) }, http.MethodGet, "/sub/x")

	// 没配时保持内置页面与样式表
	rec := httptest.NewRecorder()
	NewQUICServer(nil, nil, nil, nil, nil).ServeDefault(rec, httptest.NewRequest(http.MethodGet, "/assets/style.css", nil))
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/css") {
		t.Errorf("内置样式表应照常提供，得到 %q", rec.Header().Get("Content-Type"))
	}
}

func TestConfigSetCoverFile(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "edge.json")
	page := filepath.Join(dir, "page.html")
	if err := os.WriteFile(page, []byte("<p>x</p>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"page.html", filepath.Join(dir, "nope.html")} {
		if _, err := ConfigSet(cfg, "cover_file", bad); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
	for _, v := range []string{page, ""} {
		if _, err := ConfigSet(cfg, "cover_file", v); err != nil {
			t.Fatalf("set %q: %v", v, err)
		}
		if got, err := ConfigGet(cfg, "cover_file"); err != nil || got != v {
			t.Fatalf("get after %q: %q %v", v, got, err)
		}
	}
}

// 启动时读入 cover_file；读不出来时节点照常启动、用内置页面。
func TestNewServerLoadsCoverFile(t *testing.T) {
	page := filepath.Join(t.TempDir(), "page.html")
	if err := os.WriteFile(page, []byte("<p>mine</p>"), 0o600); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{page: "<p>mine</p>", page + ".missing": defaultCoverName} {
		srv, err := NewServer(ServerConfig{
			Listen: ":0", Domain: "localhost", DataDir: t.TempDir(), AdminKey: testConsoleKey,
			AllowSelfSignedCertForTest: true, CoverFile: path,
		})
		if err != nil {
			t.Fatalf("%s: NewServer: %v", path, err)
		}
		for _, p := range []string{"/", "/sub/zz-no-such"} {
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
			if !strings.Contains(rec.Body.String(), want) {
				t.Errorf("cover_file=%s GET %s: body %.60q, want %q", path, p, rec.Body.String(), want)
			}
		}
		srv.Close()
	}
}

// 不带凭据的数据面请求：与普通网站一样 405 + 伪装页，不带认证头，也不计失败（多少次都不会变 429）。
// 带了无效 token 的仍是 401，客户端靠它换 token。
func TestNoCredentialLooksLikeMethodNotAllowed(t *testing.T) {
	srv := newGeoAuthServer(t)
	do := func(method, auth string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/dns-query", strings.NewReader("x"))
		req.RemoteAddr = "198.51.100.90:4000"
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		srv.quicServer.ServeDefault(rec, req)
		return rec
	}
	for i := range 20 {
		rec := do(http.MethodPost, "")
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") == "" {
			t.Fatalf("第 %d 次: %d Allow=%q", i, rec.Code, rec.Header().Get("Allow"))
		}
		for _, h := range []string{"WWW-Authenticate", "Proxy-Status", "Retry-After"} {
			if v := rec.Header().Get(h); v != "" {
				t.Fatalf("不应带 %s: %q", h, v)
			}
		}
		if !strings.Contains(rec.Body.String(), defaultCoverName) {
			t.Fatal("正文应为伪装页")
		}
	}
	for _, auth := range []string{"x", "Basic dXNlcjpwYXNz", "Bearer ", "bearer abc"} {
		if rec := do(http.MethodPost, auth); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("WWW-Authenticate") != "" {
			t.Fatalf("Authorization=%q 应按没带 token 处理，得到 %d", auth, rec.Code)
		}
	}
	// 该 IP 因多次乱写 token 被封后，不带 token 的请求看到的仍是 405，不露出 429。
	for range 10 {
		do(http.MethodPost, "Bearer no-such-token")
	}
	if rec := do(http.MethodPost, "Bearer no-such-token"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("前提：该 IP 应已被封，得到 %d", rec.Code)
	}
	if rec := do(http.MethodPost, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("被封 IP 不带 token 应仍是 405，得到 %d", rec.Code)
	}
	srv.quicServer.authJail = nil // 下面单独验证无效 token 的回应
	if rec := do(http.MethodPost, "Bearer no-such-token"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("无效 token 应是 401，得到 %d", rec.Code)
	}
}

// CONNECT 走同一套判定。
func TestNoCredentialConnectIsMethodNotAllowed(t *testing.T) {
	srv := newGeoAuthServer(t)
	req := httptest.NewRequest(http.MethodConnect, "example.org:443", nil)
	rec := httptest.NewRecorder()
	srv.quicServer.ServeDefault(rec, req)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("CONNECT 无凭据: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
}
