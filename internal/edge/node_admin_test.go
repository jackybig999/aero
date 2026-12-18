// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	yaml "gopkg.in/yaml.v3"
)

// 新增响应结构与 api/edge-remote.yaml 一致（字段不多不少）；status.host 的内联 schema 也要覆盖 hostLoad。
func TestNodeAdminSchemasMatchContract(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "api", "edge-remote.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Required   []string                  `yaml:"required"`
				Properties map[string]map[string]any `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	check := func(name string, props map[string]map[string]any, required []string, v any) {
		fields := map[string]bool{}
		rt := reflect.TypeOf(v)
		for i := 0; i < rt.NumField(); i++ {
			n := strings.Split(rt.Field(i).Tag.Get("json"), ",")[0]
			fields[n] = true
			if _, ok := props[n]; !ok {
				t.Errorf("%s.%s not in contract", name, n)
			}
		}
		for p := range props {
			if !fields[p] {
				t.Errorf("%s: contract property %q has no struct field", name, p)
			}
		}
		for _, r := range required {
			if !fields[r] {
				t.Errorf("%s: required %q missing from struct", name, r)
			}
		}
	}
	for schema, v := range map[string]any{"NodeSettings": NodeSettings{}, "GeoDataState": GeoDataState{}, "GameDataView": GameDataView{}} {
		s, ok := doc.Components.Schemas[schema]
		if !ok {
			t.Fatalf("schema %s missing", schema)
		}
		check(schema, s.Properties, s.Required, v)
	}
	rs := doc.Components.Schemas["RemoteStatus"]
	host, _ := rs.Properties["host"]["properties"].(map[string]any)
	hostProps := map[string]map[string]any{}
	for k := range host {
		hostProps[k] = nil
	}
	check("RemoteStatus.host", hostProps, nil, hostLoad{})
	// 本文件的错误码都要登记
	reg, _ := os.ReadFile(filepath.Join("..", "..", "api", "errors.yaml"))
	src, _ := os.ReadFile("node_admin.go")
	for _, code := range []string{"EDGE_UPSTREAM_FAILED", "EDGE_PAYLOAD_TOO_LARGE"} {
		if !strings.Contains(string(src), `"`+code+`"`) || !strings.Contains(string(reg), "\n"+code+":") {
			t.Errorf("error code %s must be used by node_admin.go and registered", code)
		}
	}
}

func decodeInto(t *testing.T, rec *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
}

// GET /admin/v1/node：只读设置，不含密钥；两种凭据都可用；未鉴权回伪装站。
func TestRemoteNodeSettings(t *testing.T) {
	f := newRemoteFixtureCfg(t, t.TempDir(), func(c *ServerConfig) {
		c.FeedURL = "https://center.example.com/api/v1/feed"
		c.FeedKey = "feed-key-very-secret-0123456789abcdef"
		c.HopCredential = "hop-credential-secret-0123456789"
		c.ObfsPassword = "obfs-password-secret-0123456789"
		c.MeteringKey = "metering-key-secret-0123456789"
		c.NextHopAddr = "next.example.com:443"
		c.TokenIssuers = map[string]string{"k-a": "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="}
		c.BWTotalMbps = 300
		c.CongestionControl = "cubic"
	})
	if _, _, err := f.srv.consoleHandler.accounts.Init(); err != nil { // 管理员账号初始化后才有管理员订阅码
		t.Fatal(err)
	}
	rec := f.do(http.MethodGet, "/admin/v1/node", testAdminKey, nil)
	if rec.Code != http.StatusOK || isCover(rec) {
		t.Fatalf("node: %d", rec.Code)
	}
	var ns NodeSettings
	decodeInto(t, rec, &ns)
	if ns.Version != Version || ns.Protocol != Protocol || ns.Role != "single" || ns.CongestionControl != "cubic" || ns.BWTotalMbps != 300 ||
		ns.FeedHost != "center.example.com" || !ns.ConnectIP || !ns.RemoteAdminV1 || ns.ConnectIPRSessions < 1 || ns.MaxConn < 1 {
		t.Fatalf("settings = %+v", ns)
	}
	body := rec.Body.String()
	for _, secret := range []string{testAdminKey, "feed-key-very-secret", "hop-credential-secret", "obfs-password-secret", "metering-key-secret", "QUFBQUFBQUFB", "/api/v1/feed", f.srv.cfg.DataDir} {
		if strings.Contains(body, secret) {
			t.Fatalf("node settings leaked %q: %s", secret, body)
		}
	}
	if ns.AdminSubscriptionURL == "" || !strings.Contains(ns.AdminSubscriptionURL, "/sub/") {
		t.Fatalf("admin subscription url = %q", ns.AdminSubscriptionURL)
	}
	if rec := f.do(http.MethodGet, "/admin/v1/node", "wrong", nil); !isCover(rec) {
		t.Fatal("unauthenticated request must get the cover site")
	}
	if rec := f.do(http.MethodPost, "/admin/v1/node", testAdminKey, nil); !isCover(rec) {
		t.Fatalf("wrong method must get the cover site: %d", rec.Code)
	}
}

func TestRemoteNodeSettingsDefaultsAndSessionToken(t *testing.T) {
	h := newHTTPUsers(t)
	rec := h.req(http.MethodGet, "/admin/v1/node", h.session, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("session token: %d", rec.Code)
	}
	if rec := h.req(http.MethodGet, "/admin/v1/gamedata", h.session, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("session token gamedata: %d", rec.Code)
	}
	if rec := h.req(http.MethodGet, "/admin/v1/geodata", h.session, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("session token geodata: %d", rec.Code)
	}
	var ns NodeSettings
	decodeInto(t, rec, &ns)
	if ns.CongestionControl != "lossy" || ns.Role != "single" || ns.UserDefaultsConfigured || ns.LocalUserCount != 6 {
		t.Fatalf("defaults = %+v", ns)
	}
}

// 游戏名单：读取、替换（立即生效、0600、原子）、无效/超大不动现有文件、同大小替换不被缓存吞掉、恢复内置。
func TestRemoteGameDataLifecycle(t *testing.T) {
	f := newRemoteFixture(t, nil)
	path := filepath.Join(f.srv.cfg.DataDir, gameDataFileName)
	var v GameDataView
	rec := f.do(http.MethodGet, "/admin/v1/gamedata", testAdminKey, nil)
	decodeInto(t, rec, &v)
	if rec.Code != 200 || v.Source != "builtin" || v.Rules == 0 || v.UpdatedAt != 0 || v.Text != nil {
		t.Fatalf("builtin: %d %+v", rec.Code, v)
	}
	builtinETag := v.ETag
	rec = f.do(http.MethodGet, "/admin/v1/gamedata?text=true", testAdminKey, nil)
	decodeInto(t, rec, &v)
	if v.Text == nil || *v.Text != string(defaultGameRules) {
		t.Fatal("text=true must return the built-in text")
	}

	// 替换：2 条有效 + 1 条无效 + 注释
	custom := "# my list\nudp 27000-27100\ntcp 7777\nbogus line here\n"
	rec = f.do(http.MethodPut, "/admin/v1/gamedata", testAdminKey, custom)
	decodeInto(t, rec, &v)
	if rec.Code != 200 || v.Source != "override" || v.Rules != 2 || v.IgnoredLines != 1 || v.ETag == builtinETag || v.UpdatedAt == 0 {
		t.Fatalf("put: %d %+v", rec.Code, v)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("override file: %v %v", fi, err)
	}
	if got, _ := os.ReadFile(path); string(got) != custom {
		t.Fatalf("file content = %q", got)
	}
	if f.srv.gameHandler.ETag() != v.ETag {
		t.Fatal("handler serving a different etag than the one reported")
	}
	// 同样大小的另一份内容立即生效（SetOverride 直接设置生效内容，不依赖“修改时间+大小”的缓存比较；粗粒度时间戳文件系统上这是必要的，本测试在 ns 时间戳上只验证行为）
	custom2 := strings.Replace(custom, "7777", "8888", 1)
	if len(custom2) != len(custom) {
		t.Fatal("setup: same-size replacement expected")
	}
	rec = f.do(http.MethodPut, "/admin/v1/gamedata", testAdminKey, custom2)
	decodeInto(t, rec, &v)
	st, data := f.srv.gameHandler.Status()
	if rec.Code != 200 || string(data) != custom2 || st.ETag != v.ETag {
		t.Fatalf("same-size replacement not effective: %d %q", rec.Code, data)
	}

	// 无效（没有有效规则）、超大：拒绝且不动现有文件与生效内容
	before, _ := os.ReadFile(path)
	for name, c := range map[string]struct {
		body string
		code int
	}{"only comments": {"# nothing\n\n", 400}, "empty": {"", 400}, "garbage": {"hello world\n", 400}, "too large": {strings.Repeat("# x\n", 70000), 413}} {
		rec = f.do(http.MethodPut, "/admin/v1/gamedata", testAdminKey, c.body)
		if rec.Code != c.code || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/problem+json") {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("a rejected PUT changed the override file")
	}
	if _, d := f.srv.gameHandler.Status(); string(d) != string(before) {
		t.Fatal("a rejected PUT changed the effective list")
	}

	// 恢复内置：文件删除、生效内容回到内置；重复删除也是 200
	for i := 0; i < 2; i++ {
		rec = f.do(http.MethodDelete, "/admin/v1/gamedata", testAdminKey, nil)
		decodeInto(t, rec, &v)
		if rec.Code != 200 || v.Source != "builtin" || v.ETag != builtinETag {
			t.Fatalf("delete #%d: %d %+v", i, rec.Code, v)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("override file still there: %v", err)
	}
}

// 管理接口看到的是磁盘最新状态：运维手工改了覆盖文件（不经接口），下一次 GET 立即反映，不等 30 秒节流。
func TestRemoteGameDataSeesManualFileEdit(t *testing.T) {
	f := newRemoteFixture(t, nil)
	path := filepath.Join(f.srv.cfg.DataDir, gameDataFileName)
	if err := os.WriteFile(path, []byte("tcp 1234\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var v GameDataView
	decodeInto(t, f.do(http.MethodGet, "/admin/v1/gamedata", testAdminKey, nil), &v)
	if v.Source != "override" || v.Rules != 1 {
		t.Fatalf("manual edit not seen: %+v", v)
	}
	// 手工写了无效内容：回退内置，状态如实报告 builtin
	if err := os.WriteFile(path, []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	decodeInto(t, f.do(http.MethodGet, "/admin/v1/gamedata", testAdminKey, nil), &v)
	if v.Source != "builtin" {
		t.Fatalf("invalid manual file must fall back to builtin: %+v", v)
	}
}

// 直连名单：状态；立即同步成功（本地假上游）、失败 502（现有数据不变）、过快 429 + Retry-After。
func TestRemoteGeoDataStatusAndUpdate(t *testing.T) {
	f := newRemoteFixture(t, nil)
	var st GeoDataState
	rec := f.do(http.MethodGet, "/admin/v1/geodata", testAdminKey, nil)
	decodeInto(t, rec, &st)
	if rec.Code != 200 {
		t.Fatalf("geodata: %d", rec.Code)
	}
	// 服务器启动时有一个后台首次同步协程在读 geoHandler 的上游设置：换一个独立的处理器来测，避免与它竞争
	old := f.srv.geoHandler
	t.Cleanup(func() { f.srv.cancel(); old.Wait() })
	gh := NewGeoDataHandler(t.TempDir())
	f.srv.geoHandler = gh
	ra := f.srv.remoteAdmin
	now := time.Now()
	ra.now = func() time.Time { return now }

	// 失败：上游拒绝
	bad := httptest.NewServer(http.NotFoundHandler())
	defer bad.Close()
	gh.fetchURL = bad.URL + "/rules.txt"
	gh.httpClient = bad.Client()
	before := f.srv.geoDataState()
	rec = f.do(http.MethodPost, "/admin/v1/geodata/update", testAdminKey, nil)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "EDGE_UPSTREAM_FAILED") {
		t.Fatalf("failing upstream: %d %s", rec.Code, rec.Body.String())
	}
	if f.srv.geoDataState() != before {
		t.Fatal("a failed update changed the current data")
	}
	// 太快：429
	rec = f.do(http.MethodPost, "/admin/v1/geodata/update", testAdminKey, nil)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("too fast: %d", rec.Code)
	}
	// 间隔过后成功
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("example.com\nexample.org\n"))
	}))
	defer good.Close()
	gh.fetchURL = good.URL + "/rules.txt"
	gh.httpClient = good.Client()
	now = now.Add(geodataUpdateInterval + time.Second)
	rec = f.do(http.MethodPost, "/admin/v1/geodata/update", testAdminKey, nil)
	decodeInto(t, rec, &st)
	if rec.Code != 200 || st.RulesCount != 2 || st.LastUpdated == 0 || st.ETag == "" {
		t.Fatalf("update: %d %+v", rec.Code, st)
	}
}

// status.host 追加字段（网速、load5/15、累计流量）出现在响应里。
func TestRemoteStatusHostExtraFields(t *testing.T) {
	f := newRemoteFixture(t, nil)
	rec := f.do(http.MethodGet, "/admin/v1/status", testAdminKey, nil)
	var raw struct {
		Host map[string]any `json:"host"`
	}
	decodeInto(t, rec, &raw)
	for _, k := range []string{"load5", "load15", "net_rx_bps", "net_tx_bps", "net_rx_total", "net_tx_total"} {
		if _, ok := raw.Host[k]; !ok {
			t.Errorf("status.host lacks %s", k)
		}
	}
}

// 大小边界：恰好 256 KiB 接受，多一个字节 413（走校验分支）；非 UTF-8 拒绝（text=true 的 JSON 往返会改掉字节）；
// PUT 后用 text=true 读回，内容与磁盘文件完全一致。
func TestRemoteGameDataBoundariesAndReadback(t *testing.T) {
	f := newRemoteFixture(t, nil)
	path := filepath.Join(f.srv.cfg.DataDir, gameDataFileName)
	pad := func(n int) string { // 一条有效规则 + 注释填充到恰好 n 字节
		head := "udp 27015\n"
		var b strings.Builder
		b.WriteString(head)
		for b.Len() < n {
			b.WriteString("#")
		}
		return b.String()[:n]
	}
	if rec := f.do(http.MethodPut, "/admin/v1/gamedata", testAdminKey, pad(gameDataMaxBytes)); rec.Code != 200 {
		t.Fatalf("exactly the limit must be accepted: %d %s", rec.Code, rec.Body.String())
	}
	if rec := f.do(http.MethodPut, "/admin/v1/gamedata", testAdminKey, pad(gameDataMaxBytes+1)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("one byte over the limit: %d", rec.Code)
	}
	if rec := f.do(http.MethodPut, "/admin/v1/gamedata", testAdminKey, "udp 1234\n# \xff\xfe bad bytes\n"); rec.Code != http.StatusBadRequest {
		t.Fatalf("non-UTF-8 body: %d", rec.Code)
	}
	text := "# 注释：中文也行\nudp 27015\ntcp 7777\n"
	if rec := f.do(http.MethodPut, "/admin/v1/gamedata", testAdminKey, text); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	var v GameDataView
	decodeInto(t, f.do(http.MethodGet, "/admin/v1/gamedata?text=true", testAdminKey, nil), &v)
	disk, _ := os.ReadFile(path)
	if v.Text == nil || *v.Text != text || string(disk) != text {
		t.Fatalf("readback mismatch: api=%v disk=%q", v.Text, disk)
	}
}

// 写失败：目标目录无法创建（父路径是个普通文件，root 也一样）→ 500，现有覆盖文件与生效名单都不变，不留临时文件，响应不泄露路径。
func TestRemoteGameDataWriteFailureKeepsState(t *testing.T) {
	f := newRemoteFixture(t, nil)
	path := filepath.Join(f.srv.cfg.DataDir, gameDataFileName)
	if rec := f.do(http.MethodPut, "/admin/v1/gamedata", testAdminKey, "tcp 4242\n"); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	before, data := f.srv.gameHandler.Status()
	good := f.srv.gameHandler.path
	f.srv.gameHandler.path = filepath.Join(path, "sub", gameDataFileName) // path 是普通文件：MkdirAll 必然 ENOTDIR
	rec := f.do(http.MethodPut, "/admin/v1/gamedata", testAdminKey, "tcp 9999\n")
	f.srv.gameHandler.path = good
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), path) {
		t.Fatalf("write failure: %d %s", rec.Code, rec.Body.String())
	}
	if disk, _ := os.ReadFile(path); string(disk) != "tcp 4242\n" {
		t.Fatalf("existing override file changed: %q", disk)
	}
	if after, d2 := f.srv.gameHandler.Status(); after.ETag != before.ETag || string(d2) != string(data) || after.Source != "override" {
		t.Fatalf("a failed write changed the effective list: %+v -> %+v", before, after)
	}
	entries, _ := os.ReadDir(f.srv.cfg.DataDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

// 并发：PUT/DELETE/GET 与客户端拉取（TryServe）交错，-race 下不报竞态、响应始终是完整的名单（要么旧要么新，不会截断）。
func TestRemoteGameDataConcurrentAccess(t *testing.T) {
	f := newRemoteFixture(t, nil)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				switch (g + i) % 4 {
				case 0:
					f.do(http.MethodPut, "/admin/v1/gamedata", testAdminKey, fmt.Sprintf("udp %d\ntcp %d\n", 20000+i, 30000+i))
				case 1:
					f.do(http.MethodDelete, "/admin/v1/gamedata", testAdminKey, nil)
				case 2:
					f.do(http.MethodGet, "/admin/v1/gamedata?text=true", testAdminKey, nil)
				case 3:
					rec := httptest.NewRecorder()
					f.srv.gameHandler.TryServe(rec, httptest.NewRequest(http.MethodGet, gameDataPath, nil))
					if body := rec.Body.String(); rec.Code != 200 || body == "" || validGameRuleCount([]byte(body)) == 0 {
						t.Errorf("client fetch saw a broken list: %d %q", rec.Code, body)
					}
				}
			}
		}(g)
	}
	wg.Wait()
	var v GameDataView
	decodeInto(t, f.do(http.MethodGet, "/admin/v1/gamedata?text=true", testAdminKey, nil), &v)
	if v.Rules == 0 || v.Text == nil {
		t.Fatalf("final state: %+v", v)
	}
	_, data := f.srv.gameHandler.Status()
	disk, err := os.ReadFile(filepath.Join(f.srv.cfg.DataDir, gameDataFileName))
	if v.Source == "override" && (err != nil || string(disk) != string(data)) {
		t.Fatalf("memory and disk diverged: %q vs %q (%v)", data, disk, err)
	}
	if v.Source == "builtin" && err == nil {
		t.Fatal("builtin state but override file exists")
	}
}

// 会话 token 能用的写接口：PUT/DELETE gamedata、POST geodata/update（只有 usage-api 与 restart 被禁）。
func TestRemoteNodeWritesWithSessionToken(t *testing.T) {
	h := newHTTPUsers(t)
	if rec := h.req(http.MethodPut, "/admin/v1/gamedata", h.session, "udp 5555\n", nil); rec.Code != 200 {
		t.Fatalf("session PUT gamedata: %d %s", rec.Code, rec.Body.String())
	}
	if rec := h.req(http.MethodDelete, "/admin/v1/gamedata", h.session, nil, nil); rec.Code != 200 {
		t.Fatalf("session DELETE gamedata: %d", rec.Code)
	}
	old := h.srv.geoHandler // 启动时的后台首次同步在读它的上游设置：换独立处理器 + 本地假上游，既不碰外网也不竞争
	t.Cleanup(func() { h.srv.cancel(); old.Wait() })
	gh := NewGeoDataHandler(t.TempDir())
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("example.com\n")) }))
	defer up.Close()
	gh.fetchURL, gh.httpClient = up.URL+"/r.txt", up.Client()
	h.srv.geoHandler = gh
	if rec := h.req(http.MethodPost, "/admin/v1/geodata/update", h.session, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("session POST geodata/update: %d %s", rec.Code, rec.Body.String())
	}
}
