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
