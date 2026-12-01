package sub

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// sealWithPassphrase 按旧版算法（sha256(口令) 作 AES-256-GCM 密钥）造一份存量密文。
func sealWithPassphrase(t *testing.T, pass, plain string) string {
	t.Helper()
	g, err := passphraseGCM(pass)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(g.Seal(nonce, nonce, []byte(plain), nil))
}

func TestNewSecretBox_GeneratesAndReusesCredKey(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "")
	dir := t.TempDir()
	box1, err := NewSecretBox(dir)
	if err != nil {
		t.Fatalf("NewSecretBox: %v", err)
	}
	path := filepath.Join(dir, credKeyFile)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("cred.key 未生成: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("cred.key 权限 = %v, want 0600", info.Mode().Perm())
	}
	content, _ := os.ReadFile(path)
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).Match(content) {
		t.Fatalf("cred.key 内容不是 64 位十六进制: %q", content)
	}
	enc, err := box1.Encrypt("s3cret")
	if err != nil {
		t.Fatal(err)
	}
	box2, err := NewSecretBox(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := box2.Decrypt(enc); err != nil || got != "s3cret" {
		t.Fatalf("重开后解密 = %q, %v", got, err)
	}
	other, err := NewSecretBox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Decrypt(enc); err == nil {
		t.Fatal("不同数据目录的密钥不应能解开")
	}
}

func TestNewSecretBox_UnknownKeyFailsLoudly(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "")
	box, err := NewSecretBox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := box.Decrypt(sealWithPassphrase(t, "someone-elses-key", "x")); err == nil {
		t.Fatal("未知密钥的密文必须返回错误")
	}
}

func TestNewSecretBox_InvalidCredKeyIsNotOverwritten(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "")
	dir := t.TempDir()
	path := filepath.Join(dir, credKeyFile)
	for _, bad := range []string{"", "not-hex", "abcd"} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewSecretBox(dir); err == nil {
			t.Fatalf("cred.key=%q 应报错", bad)
		}
		if got, _ := os.ReadFile(path); string(got) != bad {
			t.Fatalf("无效 cred.key 被覆盖: %q -> %q", bad, got)
		}
	}
}

func TestNewSecretBox_EnvKeyIsPrimaryAndWritesNoFile(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "operator-supplied-key")
	dir := t.TempDir()
	box, err := NewSecretBox(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, credKeyFile)); !os.IsNotExist(err) {
		t.Fatalf("设置了 SSH_CRED_KEY 时不应生成 cred.key: %v", err)
	}
	// 环境变量口令经 sha256 派生为 AES-256 密钥。
	if plain, err := box.Decrypt(sealWithPassphrase(t, "operator-supplied-key", "kept")); err != nil || plain != "kept" {
		t.Fatalf("plain=%q err=%v", plain, err)
	}
}

func TestNewSecretBox_EmptyDataDirWithoutEnvFails(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "")
	if _, err := NewSecretBox(""); err == nil {
		t.Fatal("没有数据目录也没有环境变量时必须报错，而不是回落到内置口令")
	}
}

func TestCreateFileExclusive0600_DoesNotOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	if created, err := createFileExclusive0600(path, []byte("first")); err != nil || !created {
		t.Fatalf("首次创建: created=%v err=%v", created, err)
	}
	if created, err := createFileExclusive0600(path, []byte("second")); err != nil || created {
		t.Fatalf("已存在时应返回 created=false: created=%v err=%v", created, err)
	}
	if got, _ := os.ReadFile(path); string(got) != "first" {
		t.Fatalf("文件被覆盖: %q", got)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("临时文件未清理: %v", entries)
	}
}

// 解密失败必须作为错误交给调用方，不能返回空口令让 SSH 用空密码去试。
func TestFileVPSStore_GetCredentialsFailsWhenPasswordUndecryptable(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "")
	dir := t.TempDir()
	box, err := NewSecretBox(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewFileVPSStore(filepath.Join(dir, "vps.json"), box)
	if err != nil {
		t.Fatal(err)
	}
	h, err := st.Create(CreateVPSParams{Name: "a", Role: "edge", IP: "203.0.113.1", SSHPort: 22, SSHUsername: "root", SSHPassword: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := st.GetCredentials(h.ID); err != nil || c.SSHPassword != "pw" {
		t.Fatalf("正常解密: %+v, %v", c, err)
	}
	st.mu.Lock()
	st.passwords[h.ID] = sealWithPassphrase(t, "foreign-key", "pw")
	st.mu.Unlock()
	c, err := st.GetCredentials(h.ID)
	if err == nil {
		t.Fatalf("解不开的口令必须返回错误，得到 %+v", c)
	}
	if !errors.Is(err, errCredentialDecrypt) {
		t.Fatalf("错误应可识别为解密失败: %v", err)
	}
	rec := httptest.NewRecorder()
	writeCredentialsError(rec, err)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("解密失败应为 500，得到 %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	writeCredentialsError(rec, errors.New("not found"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("主机不存在应为 404，得到 %d", rec.Code)
	}
	// 没有口令的主机不受影响。
	h2, err := st.Create(CreateVPSParams{Name: "b", Role: "edge", IP: "203.0.113.2", SSHPort: 22, SSHUsername: "root"})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := st.GetCredentials(h2.ID); err != nil || c.SSHPassword != "" {
		t.Fatalf("无口令主机: %+v, %v", c, err)
	}
}

// 没有 SecretBox 时写入口令必须报错，而不是静默不存。
func TestFileVPSStore_PasswordWriteFailsWithoutBox(t *testing.T) {
	st, err := NewFileVPSStore(filepath.Join(t.TempDir(), "vps.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Create(CreateVPSParams{Name: "a", Role: "edge", IP: "203.0.113.1", SSHPort: 22, SSHUsername: "root", SSHPassword: "pw"}); err == nil {
		t.Fatal("没有 SecretBox 时带口令创建必须报错")
	}
	if hosts, _ := st.List(); len(hosts) != 0 {
		t.Fatalf("创建失败不应留下主机记录: %d", len(hosts))
	}
	h, err := st.Create(CreateVPSParams{Name: "b", Role: "edge", IP: "203.0.113.2", SSHPort: 22, SSHUsername: "root"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdatePassword(h.ID, "pw"); err == nil {
		t.Fatal("没有 SecretBox 时设置口令必须报错")
	}
	if got, _ := st.Get(h.ID); got.HasPassword {
		t.Fatal("设置失败后 HasPassword 不应为 true")
	}

	// 管理接口 PATCH 必须把失败如实返回，而不是 200。
	mux := http.NewServeMux()
	NewVPSHandler(NewVPSService(st, nil, nil)).RegisterRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPatch, "/api/v1/vps/"+strconv.FormatUint(h.ID, 10)+"/", strings.NewReader(`{"ssh_password":"pw"}`)))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("PATCH 口令写入失败应为 500，得到 %d: %s", rec.Code, rec.Body.String())
	}
}

// 管理接口保存支付密钥：没有 SecretBox 时拒绝，且库里不能出现明文。
func TestSaveAccount_RejectsWhenSecretCannotBeEncrypted(t *testing.T) {
	payDB, err := NewAeroPayDB(filepath.Join(t.TempDir(), "aeropay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = payDB.Close() })
	h := &PayWebhookHandler{payDB: payDB, box: nil}
	body := `{"channel":"creem","api_key":"plain-api-key","webhook_secret":"plain-whsec","enabled":true}`
	rec := httptest.NewRecorder()
	h.SaveAccount(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	var apiKey, webhook string
	if err := payDB.db.QueryRow(`SELECT api_key_enc, webhook_secret_enc FROM pay_channel_config WHERE channel='creem'`).Scan(&apiKey, &webhook); err == nil {
		if strings.Contains(apiKey, "plain-api-key") || strings.Contains(webhook, "plain-whsec") {
			t.Fatalf("明文密钥被写入库: %q %q", apiKey, webhook)
		}
	}
}

func TestFileVPSStore_PersistsAndReloads(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "")
	dir := t.TempDir()
	box, err := NewSecretBox(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "vps.json")
	st, err := NewFileVPSStore(path, box)
	if err != nil {
		t.Fatal(err)
	}
	h, err := st.Create(CreateVPSParams{Name: "a", Role: "edge", IP: "203.0.113.9", SSHPort: 22, SSHUsername: "root", SSHPassword: "pw-1"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "pw-1") {
		t.Fatal("口令不应明文落盘")
	}
	st2, err := NewFileVPSStore(path, box)
	if err != nil {
		t.Fatal(err)
	}
	c, err := st2.GetCredentials(h.ID)
	if err != nil || c.SSHPassword != "pw-1" || c.IP != "203.0.113.9" {
		t.Fatalf("重开后: %+v, %v", c, err)
	}
}

// 创建时落盘失败：不能留下只在内存里的主机，错误要归类为服务端存储故障。
func TestFileVPSStore_CreateRollsBackWhenPersistFails(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "")
	dir := t.TempDir()
	box, err := NewSecretBox(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "vps.json")
	st, err := NewFileVPSStore(path, box)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil { // 目标路径被目录占住：rename 必失败（root 下也一样）
		t.Fatal(err)
	}
	_, err = st.Create(CreateVPSParams{Name: "a", Role: "edge", IP: "203.0.113.1", SSHPort: 22, SSHUsername: "root", SSHPassword: "pw"})
	if err == nil || !errors.Is(err, errVPSStorage) {
		t.Fatalf("应返回 errVPSStorage，得到 %v", err)
	}
	if hosts, _ := st.List(); len(hosts) != 0 {
		t.Fatalf("落盘失败后不应保留主机: %d", len(hosts))
	}
}

// save 以前在解锁后读 map：并发的更新与创建在 -race 下必须干净，且最终文件完整可读。
func TestFileVPSStore_ConcurrentWritesAreRaceFree(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "")
	dir := t.TempDir()
	box, err := NewSecretBox(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "vps.json")
	st, err := NewFileVPSStore(path, box)
	if err != nil {
		t.Fatal(err)
	}
	h, err := st.Create(CreateVPSParams{Name: "seed", Role: "edge", IP: "203.0.113.1", SSHPort: 22, SSHUsername: "root", SSHPassword: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(3)
		go func(i int) {
			defer wg.Done()
			_ = st.UpdateDomain(h.ID, "d"+strconv.Itoa(i)+".example.com")
		}(i)
		go func(i int) {
			defer wg.Done()
			_, _ = st.Create(CreateVPSParams{Name: "n" + strconv.Itoa(i), Role: "edge", IP: "203.0.113.2", SSHPort: 22, SSHUsername: "root", SSHPassword: "pw"})
		}(i)
		go func() {
			defer wg.Done()
			_ = st.UpdatePassword(h.ID, "pw2")
		}()
	}
	wg.Wait()
	st2, err := NewFileVPSStore(path, box)
	if err != nil {
		t.Fatalf("并发写后文件应可读: %v", err)
	}
	if hosts, _ := st2.List(); len(hosts) != 9 {
		t.Fatalf("主机数 = %d, want 9", len(hosts))
	}
}

func newPatchTestMux(t *testing.T) (*http.ServeMux, uint64) {
	t.Helper()
	t.Setenv("SSH_CRED_KEY", "")
	dir := t.TempDir()
	box, err := NewSecretBox(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewFileVPSStore(filepath.Join(dir, "vps.json"), box)
	if err != nil {
		t.Fatal(err)
	}
	h, err := st.Create(CreateVPSParams{Name: "a", Role: "edge", IP: "203.0.113.1", SSHPort: 22, SSHUsername: "root", SSHPassword: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	NewVPSHandler(NewVPSService(st, box, nil)).RegisterRoutes(mux)
	return mux, h.ID
}

func patchVPS(mux *http.ServeMux, id uint64, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPatch, "/api/v1/vps/"+strconv.FormatUint(id, 10)+"/", strings.NewReader(body)))
	return rec
}

// PATCH 改域名必须与创建时同一套规则：纯 IP、无点的域名一律 422；不存在的主机 404。
func TestVPSPatch_ValidatesDomainAndClassifiesErrors(t *testing.T) {
	mux, id := newPatchTestMux(t)
	for _, bad := range []string{"203.0.113.9", "localhost", "203.0.113.9:8443"} {
		if rec := patchVPS(mux, id, `{"domain":"`+bad+`"}`); rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("domain=%q: status=%d, want 422; %s", bad, rec.Code, rec.Body.String())
		}
	}
	if rec := patchVPS(mux, id, `{"domain":"node.example.com:8443"}`); rec.Code != http.StatusOK {
		t.Fatalf("合法域名应 200，得到 %d: %s", rec.Code, rec.Body.String())
	}
	if rec := patchVPS(mux, id+99, `{"name":"x"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("不存在的主机应 404，得到 %d: %s", rec.Code, rec.Body.String())
	}
}

// Update 落盘失败不能再被吞成 200。
func TestFileVPSStore_UpdateReportsPersistFailure(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "")
	dir := t.TempDir()
	box, err := NewSecretBox(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "vps.json")
	st, err := NewFileVPSStore(path, box)
	if err != nil {
		t.Fatal(err)
	}
	h, err := st.Create(CreateVPSParams{Name: "a", Role: "edge", IP: "203.0.113.1", SSHPort: 22, SSHUsername: "root", SSHPassword: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil { // 目标被目录占住：rename 必失败
		t.Fatal(err)
	}
	if _, err := st.Update(h.ID, UpdateVPSParams{Name: "b"}); err == nil || !errors.Is(err, errVPSStorage) {
		t.Fatalf("落盘失败应返回 errVPSStorage，得到 %v", err)
	}
}
