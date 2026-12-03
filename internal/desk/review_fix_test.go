// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// 桌面端复审（D1/D2）的回归测试：每条都对应一个已确认的失败场景。

// writeFakeBin 写一个会很快退出的假浏览器（shell 脚本），仅非 Windows 可用。
func writeFakeBin(t *testing.T, dir, body string) string {
	t.Helper()
	p := filepath.Join(dir, "fakebrowser")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// D1-1：启动器子进程退出后必须被回收；否则它成为僵尸，Signal(0) 仍成功，ExitChan 永不关闭、状态永远是运行中。
func TestLaunchFirefoxExitClosesExitChan(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 走按子进程轮询的路径")
	}
	dataDir := t.TempDir()
	bin := writeFakeBin(t, t.TempDir(), "sleep 0.3")
	inst, err := LaunchFirefox(bin, dataDir, 7101, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-inst.ExitChan:
	case <-time.After(5 * time.Second):
		t.Fatal("假 Firefox 已退出，但 ExitChan 一直没有关闭（子进程未被回收）")
	}
	activeFirefoxMu.RLock()
	_, still := activeFirefox[7101]
	activeFirefoxMu.RUnlock()
	if still {
		t.Error("退出后登记表里仍有该实例")
	}
	if IsProfileRunning(7101) {
		t.Error("退出后状态仍是运行中")
	}
}

// D1-2：注入失败路径杀掉浏览器后，必须 Wait 回收并关闭 ExitChan（品牌窗口协程等监听者靠它退出）。
func TestAbortChromeAfterInjectFailClosesExitChan(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("用 sleep 作假进程")
	}
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	inst := &ChromeInstance{ProfileID: 7102, PID: cmd.Process.Pid, Cmd: cmd, ExitChan: make(chan struct{})}
	activeInstancesMu.Lock()
	activeInstances[7102] = inst
	activeInstancesMu.Unlock()

	abortChromeAfterInjectFail(cmd, inst)

	select {
	case <-inst.ExitChan:
	case <-time.After(5 * time.Second):
		t.Fatal("注入失败路径没有关闭 ExitChan")
	}
	activeInstancesMu.RLock()
	_, still := activeInstances[7102]
	activeInstancesMu.RUnlock()
	if still {
		t.Error("登记表里仍有失败的实例")
	}
}

// D1-3：不再无条件加 --no-sandbox；只有 Linux 且 euid==0 才加。
func TestLaunchChromeNoSandboxOnlyForRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell 脚本假浏览器")
	}
	dataDir := t.TempDir()
	argsFile := filepath.Join(t.TempDir(), "args.txt")
	bin := writeFakeBin(t, t.TempDir(), `echo "$@" > `+argsFile+"\nsleep 0.2")
	inst, err := LaunchChrome(bin, dataDir, 7103, nil, nil, "about:blank", nil)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-inst.ExitChan:
	case <-time.After(5 * time.Second):
		t.Fatal("假 Chrome 没有退出")
	}
	b, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	has := strings.Contains(string(b), "--no-sandbox")
	want := runtime.GOOS == "linux" && os.Geteuid() == 0
	if has != want {
		t.Errorf("--no-sandbox 出现=%v，期望=%v（euid=%d）参数: %s", has, want, os.Geteuid(), b)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(dataDir, "profiles", "7103", "userdata"))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Errorf("环境数据目录权限 %o，期望 700", fi.Mode().Perm())
		}
	}
}

// D1：Firefox 的 user.js / prefs.js 与 profile 目录收紧到 0600 / 0700。
func TestLaunchFirefoxProfilePerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 没有 POSIX 权限位")
	}
	dataDir := t.TempDir()
	bin := writeFakeBin(t, t.TempDir(), "sleep 0.2")
	inst, err := LaunchFirefox(bin, dataDir, 7104, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	<-inst.ExitChan
	for name, want := range map[string]os.FileMode{"": 0o700, "user.js": 0o600, "prefs.js": 0o600} {
		fi, err := os.Stat(filepath.Join(inst.ProfileDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%q 权限 %o，期望 %o", name, fi.Mode().Perm(), want)
		}
	}
}

// D1：Safari 退出协程只删自己登记的实例（这里直接验证 FindFreePort 的成功路径，错误路径见返回值约定）。
func TestFindFreePortReturnsUsablePort(t *testing.T) {
	p, err := FindFreePort(9222)
	if err != nil || p <= 0 {
		t.Fatalf("p=%d err=%v", p, err)
	}
}

// D1：删除环境要清掉各 Firefox 内核里的 env-<id>.sys.mjs，且不动别的环境。
func TestRemoveFirefoxInjectModules(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("macOS 内核目录结构不同")
	}
	dataDir := t.TempDir()
	app := filepath.Join(dataDir, "kernels", "firefox_156", "firefox")
	if err := os.MkdirAll(app, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := "firefox"
	if runtime.GOOS == "windows" {
		exe = "firefox.exe"
		_ = os.WriteFile(filepath.Join(app, "xul.dll"), []byte("x"), 0o644)
	}
	if err := os.WriteFile(filepath.Join(app, exe), make([]byte, 200*1024), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{5, 6} {
		if err := BrowserWriteFirefoxInject(app, id, "void 0;"); err != nil {
			t.Fatal(err)
		}
	}
	find := func(id string) []string {
		m, _ := filepath.Glob(filepath.Join(app, "*", "env-"+id+".sys.mjs"))
		return m
	}
	if len(find("5")) != 1 || len(find("6")) != 1 {
		t.Fatalf("准备失败: %v %v", find("5"), find("6"))
	}
	removeFirefoxInjectModules(dataDir, 5)
	if len(find("5")) != 0 {
		t.Error("环境 5 的注入模块应被删除")
	}
	if len(find("6")) != 1 {
		t.Error("其他环境的注入模块不应被动")
	}
}

// D2-1：默认做 TLS 校验：自签名证书的服务器不能被判为 valid。
func TestAPITestRejectsSelfSignedCert(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	vault := NewAPIVault(t.TempDir())
	if err := vault.SaveKey("openai", "sk-secret", srv.URL); err != nil {
		t.Fatal(err)
	}
	status, _, err := NewTester(vault, "").TestProvider("openai")
	if status == "valid" || err == nil {
		t.Fatalf("自签名证书不应通过校验: status=%s err=%v", status, err)
	}
}

type errRoundTripper struct{}

func (errRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused")
}

// D2-2：Gemini 的 Key 只放在头里；错误里不能出现 Key（即使 Base URL 自带 ?key=）。
func TestGeminiKeyNotInURLOrError(t *testing.T) {
	vault := NewAPIVault(t.TempDir())
	var gotQuery, gotHeader string
	tester := NewTester(vault, "")
	tester.SetHTTPClient(&http.Client{Transport: testRoundTripper(func(r *http.Request) (*http.Response, error) {
		gotQuery, gotHeader = r.URL.RawQuery, r.Header.Get("x-goog-api-key")
		return httptest.NewRecorder().Result(), nil
	})})
	if err := vault.SaveKey("gemini", "SECRET-KEY-1", "http://api.matrix.local/v1beta"); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := tester.TestProvider("gemini"); st != "valid" {
		t.Fatalf("status=%s", st)
	}
	if gotQuery != "" || gotHeader != "SECRET-KEY-1" {
		t.Errorf("Key 应只在头里: query=%q header=%q", gotQuery, gotHeader)
	}

	// 请求失败：url.Error 会带出完整 URL，这里要被去掉
	tester.SetHTTPClient(&http.Client{Transport: errRoundTripper{}})
	if err := vault.SaveKey("gemini", "SECRET-KEY-1", "http://api.matrix.local/v1beta?key=SECRET-IN-URL"); err != nil {
		t.Fatal(err)
	}
	_, _, err := tester.TestProvider("gemini")
	if err == nil {
		t.Fatal("期望请求失败")
	}
	for _, leak := range []string{"SECRET-KEY-1", "SECRET-IN-URL", "api.matrix.local"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("返回给前端的错误含 %q: %v", leak, err)
		}
	}
	for _, e := range GlobalLogger.GetLogs() {
		if strings.Contains(e.Message, "SECRET-KEY-1") || strings.Contains(e.Message, "SECRET-IN-URL") {
			t.Errorf("日志含密钥: %s", e.Message)
		}
	}
}

// D2-3：apimatrix.json 权限 0600、原子写（不留临时文件）、写失败要返回错误并回滚内存。
func TestAPIVaultSavePermsAtomicAndErrors(t *testing.T) {
	dir := t.TempDir()
	vault := NewAPIVault(dir)
	if err := vault.SaveKey("openai", "sk-1", ""); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(dir, "apimatrix.json"))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("apimatrix.json 权限 %o，期望 600", fi.Mode().Perm())
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("残留临时文件 %s", e.Name())
		}
	}
	if v2 := NewAPIVault(dir); func() string {
		for _, p := range v2.GetAll() {
			if p.ID == "openai" {
				return p.APIKey
			}
		}
		return ""
	}() != "sk-1" {
		t.Error("重新加载后读不到已保存的 Key")
	}

	// 写失败：把数据文件的“目录”换成一个普通文件
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := NewAPIVault(t.TempDir())
	bad.filePath = filepath.Join(blocker, "apimatrix.json")
	if err := bad.SaveKey("openai", "sk-2", ""); err == nil {
		t.Fatal("写盘失败必须返回错误")
	}
	for _, p := range bad.GetAll() {
		if p.ID == "openai" && p.APIKey != "" {
			t.Error("写盘失败后内存没有回滚")
		}
	}
}

// D2-4：GetAll 返回拷贝；并发读写不得触发 data race（需 -race 才能发现）。
func TestAPIVaultConcurrentNoRace(t *testing.T) {
	vault := NewAPIVault(t.TempDir())
	tester := NewTester(vault, "")
	tester.SetHTTPClient(&http.Client{Transport: testRoundTripper(func(r *http.Request) (*http.Response, error) {
		return httptest.NewRecorder().Result(), nil
	})})
	if err := vault.SaveKey("openai", "k", "http://api.matrix.local/x"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(3)
		go func() { defer wg.Done(); _, _, _ = tester.TestProvider("openai") }()
		go func() { defer wg.Done(); _ = vault.SaveKey("openai", "k2", "") }()
		go func() {
			defer wg.Done()
			for _, p := range vault.GetAll() {
				_ = p.APIKey
				p.Status = "mutated-by-caller" // 改拷贝不能影响内部状态
			}
			vault.UpdateStatus("openai", "valid", 1, "00:00:00")
		}()
	}
	wg.Wait()
	for _, p := range vault.GetAll() {
		if p.Status == "mutated-by-caller" {
			t.Fatal("GetAll 交出了内部对象")
		}
	}
}

// D2-5：客户端失败时返回 200 + {"status":"error"}，429 也要当作错误。
func TestBridgeActionsReportClientFailure(t *testing.T) {
	var mode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "soft-error":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"error","error":"no active node"}`))
		case "429":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("too many requests"))
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
		default:
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		}
	}))
	defer srv.Close()
	b := NewClientBridge(srv.URL)
	calls := map[string]func() error{
		"Connect":    b.Connect,
		"Disconnect": b.Disconnect,
		"SetMode":    func() error { return b.SetMode("tun") },
		"ImportSub":  func() error { return b.ImportSub("https://example.invalid/sub") },
	}
	for _, m := range []string{"soft-error", "429", "500"} {
		mode = m
		for name, f := range calls {
			if err := f(); err == nil {
				t.Errorf("%s 在 %s 时应返回错误", name, m)
			}
		}
	}
	mode = "ok"
	for name, f := range calls {
		if err := f(); err != nil {
			t.Errorf("%s 在成功时不应报错: %v", name, err)
		}
	}
	mode = "soft-error"
	if err := b.Connect(); err == nil || !strings.Contains(err.Error(), "no active node") {
		t.Errorf("应带出客户端给的原因: %v", err)
	}
}

// bridge：不再从当前工作目录查找 aero-client。
func TestFindClientBinaryIgnoresCWD(t *testing.T) {
	t.Setenv("AERO_CLIENT_BIN", "")
	cwd := t.TempDir()
	for _, n := range []string{"aero-client", "aero-client.exe"} {
		if err := os.WriteFile(filepath.Join(cwd, n), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(cwd)
	d := NewClientDaemon(NewClientBridge("http://127.0.0.1:1"))
	if got := d.findClientBinary(); got != "" && strings.HasPrefix(got, cwd) {
		t.Errorf("不应使用当前目录里的 aero-client: %s", got)
	}
}

// fetch：版本号 / 修订号来自外部 JSON，必须卡格式。
func TestKernelVersionFormat(t *testing.T) {
	for _, v := range []string{"158.0.8127.88", "158.0", "150.0.1"} {
		if !kernelVersionRe.MatchString(v) {
			t.Errorf("%q 应合法", v)
		}
	}
	for _, v := range []string{"", "158", "1.2.3.4.5", "158.0'+alert(1)+'", "158.0\"><script>", "a.b", "../1.0"} {
		if kernelVersionRe.MatchString(v) {
			t.Errorf("%q 应被拒绝", v)
		}
	}
	if kernelRevisionRe.MatchString("12a") || !kernelRevisionRe.MatchString("1523") {
		t.Error("修订号格式判断错误")
	}
	before := len(recentFirefoxBuilds(100))
	noteFirefoxBuild("999.0'+alert(1)+'", "1")
	noteFirefoxBuild("999.0", "1;rm")
	if len(recentFirefoxBuilds(100)) != before {
		t.Error("格式不合法的构建不应被登记")
	}
}

// aitools：AI 工具要还原原始的 TMP/TEMP，并去掉我们设置的 AERO_DATA_DIR（否则 data/tmp 下的目录会被“清理存储”清掉）。
func TestBuildProxyEnvRestoresHostTemp(t *testing.T) {
	hostTempEnv.mu.Lock()
	saved := struct {
		c bool
		v map[string]string
	}{hostTempEnv.captured, hostTempEnv.vals}
	hostTempEnv.captured, hostTempEnv.vals = true, map[string]string{"TMP": "/host/tmp", "TEMP": "/host/tmp"}
	hostTempEnv.mu.Unlock()
	defer func() {
		hostTempEnv.mu.Lock()
		hostTempEnv.captured, hostTempEnv.vals = saved.c, saved.v
		hostTempEnv.mu.Unlock()
	}()
	t.Setenv("TMP", "/app/data/tmp")
	t.Setenv("TEMP", "/app/data/tmp")
	t.Setenv("TMPDIR", "/app/data/tmp")
	t.Setenv("AERO_DATA_DIR", "/app/data/client")

	env := NewExecutor(nil, "").BuildProxyEnv()
	got := map[string]string{}
	for _, kv := range env {
		if i := strings.IndexByte(kv, '='); i > 0 {
			got[kv[:i]] = kv[i+1:]
		}
	}
	if got["TMP"] != "/host/tmp" || got["TEMP"] != "/host/tmp" {
		t.Errorf("TMP/TEMP 未还原: %q %q", got["TMP"], got["TEMP"])
	}
	if _, ok := got["TMPDIR"]; ok {
		t.Error("启动时没有 TMPDIR，不应传给 AI 工具")
	}
	if _, ok := got["AERO_DATA_DIR"]; ok {
		t.Error("AERO_DATA_DIR 不应传给 AI 工具")
	}
	if got["HTTP_PROXY"] == "" {
		t.Error("代理环境变量丢失")
	}
}
