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
	t.Setenv("HMAC_SECRET", "")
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

func TestNewSecretBox_LegacyKeysDecryptOnly(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "")
	t.Setenv("HMAC_SECRET", "custom-hmac-secret")
	box, err := NewSecretBox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, pass := range []string{"dev-ssh-cred-key-change-me", "dev-secret-change-me", "custom-hmac-secret"} {
		plain, legacy, err := box.decrypt(sealWithPassphrase(t, pass, "pw-"+pass))
		if err != nil || plain != "pw-"+pass || !legacy {
			t.Fatalf("旧密钥 %q: plain=%q legacy=%v err=%v", pass, plain, legacy, err)
		}
	}
	// 新加密必须用主密钥：不是旧密钥产物。
	enc, err := box.Encrypt("fresh")
	if err != nil {
		t.Fatal(err)
	}
	if _, legacy, err := box.decrypt(enc); err != nil || legacy {
		t.Fatalf("新密文应由主密钥解开: legacy=%v err=%v", legacy, err)
	}
	for _, pass := range []string{"dev-ssh-cred-key-change-me", "dev-secret-change-me", "custom-hmac-secret"} {
		g, _ := passphraseGCM(pass)
		raw, _ := base64.StdEncoding.DecodeString(enc)
		if _, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], nil); err == nil {
			t.Fatalf("新密文不应能用旧口令 %q 解开", pass)
		}
	}
}

func TestNewSecretBox_UnknownKeyFailsLoudly(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "")
	t.Setenv("HMAC_SECRET", "")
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
	t.Setenv("HMAC_SECRET", "")
	dir := t.TempDir()
	box, err := NewSecretBox(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, credKeyFile)); !os.IsNotExist(err) {
		t.Fatalf("设置了 SSH_CRED_KEY 时不应生成 cred.key: %v", err)
	}
	// 与旧版同一派生方式：旧部署里用 SSH_CRED_KEY 加密的数据仍可解。
	plain, legacy, err := box.decrypt(sealWithPassphrase(t, "operator-supplied-key", "kept"))
	if err != nil || plain != "kept" || legacy {
		t.Fatalf("plain=%q legacy=%v err=%v", plain, legacy, err)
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

// 老部署升级：vps.json 里的口令与 IP 都是用旧口令加密的；换新 SecretBox 后读得出，
// 一次保存（IP 重加密为主密钥、口令仍是旧密文）后重开仍读得出。
func TestFileVPSStore_MixedLegacyAndPrimaryCiphertext(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "")
	t.Setenv("HMAC_SECRET", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "vps.json")

	legacyGCM, err := passphraseGCM("dev-secret-change-me")
	if err != nil {
		t.Fatal(err)
	}
	oldStore, err := NewFileVPSStore(path, &SecretBox{gcm: legacyGCM})
	if err != nil {
		t.Fatal(err)
	}
	host, err := oldStore.Create(CreateVPSParams{Name: "n", Role: "edge", IP: "203.0.113.7", SSHPort: 22, SSHUsername: "root", SSHPassword: "old-pass"})
	if err != nil {
		t.Fatal(err)
	}

	newBox, err := NewSecretBox(dir)
	if err != nil {
		t.Fatal(err)
	}
	check := func(stage string) *FileVPSStore {
		t.Helper()
		st, err := NewFileVPSStore(path, newBox)
		if err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
		c, err := st.GetCredentials(host.ID)
		if err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
		if c.SSHPassword != "old-pass" || c.IP != "203.0.113.7" {
			t.Fatalf("%s: 口令=%q IP=%q", stage, c.SSHPassword, c.IP)
		}
		return st
	}
	st := check("升级后首次读取")
	if err := st.UpdateDomain(host.ID, "a.example.com"); err != nil { // 触发 save
		t.Fatal(err)
	}
	check("保存并重开后")
}

// primaryOnly 返回一个只认主密钥的 box，用来证明密文确实已换成主密钥。
func primaryOnly(b *SecretBox) *SecretBox { return &SecretBox{gcm: b.gcm} }

func TestFileVPSStore_RotateLegacySecrets(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "")
	t.Setenv("HMAC_SECRET", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "vps.json")
	legacyGCM, err := passphraseGCM("dev-ssh-cred-key-change-me")
	if err != nil {
		t.Fatal(err)
	}
	oldStore, err := NewFileVPSStore(path, &SecretBox{gcm: legacyGCM})
	if err != nil {
		t.Fatal(err)
	}
	h1, err := oldStore.Create(CreateVPSParams{Name: "a", Role: "edge", IP: "203.0.113.1", SSHPort: 22, SSHUsername: "root", SSHPassword: "pw-one"})
	if err != nil {
		t.Fatal(err)
	}
	h2, err := oldStore.Create(CreateVPSParams{Name: "b", Role: "edge", IP: "203.0.113.2", SSHPort: 22, SSHUsername: "root", SSHPassword: "pw-two"})
	if err != nil {
		t.Fatal(err)
	}
	// h2 的口令换成别人的密钥加密：本机解不开，必须原样保留。
	foreign := sealWithPassphrase(t, "foreign-key", "pw-two")
	oldStore.mu.Lock()
	oldStore.passwords[h2.ID] = foreign
	oldStore.mu.Unlock()
	if err := oldStore.save(); err != nil {
		t.Fatal(err)
	}

	box, err := NewSecretBox(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewFileVPSStore(path, box)
	if err != nil {
		t.Fatal(err)
	}
	rotated, failed, err := st.RotateLegacySecrets()
	if err != nil || rotated != 1 || failed != 1 {
		t.Fatalf("rotated=%d failed=%d err=%v, want 1/1/nil", rotated, failed, err)
	}

	reopened, err := NewFileVPSStore(path, box)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := primaryOnly(box).Decrypt(reopened.passwords[h1.ID]); err != nil || got != "pw-one" {
		t.Fatalf("h1 口令应已是主密钥密文: %q, %v", got, err)
	}
	if reopened.passwords[h2.ID] != foreign {
		t.Fatal("解不开的口令必须原样保留")
	}
	if rotated, failed, err := reopened.RotateLegacySecrets(); err != nil || rotated != 0 || failed != 1 {
		t.Fatalf("第二次应无可轮换项: rotated=%d failed=%d err=%v", rotated, failed, err)
	}
}

func TestGatewayRegistry_RotateLegacySecrets(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "")
	t.Setenv("HMAC_SECRET", "")
	payDB, err := NewAeroPayDB(filepath.Join(t.TempDir(), "aeropay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = payDB.Close() })
	box, err := NewSecretBox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := payDB.SavePayChannelConfig(&PayChannelConfig{
		Channel: "creem", DisplayName: "Creem", Enabled: true, Priority: 1,
		APIKey:        sealWithPassphrase(t, "dev-secret-change-me", "api-key-1"),
		WebhookSecret: sealWithPassphrase(t, "dev-secret-change-me", "whsec-1"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := payDB.SavePayChannelConfig(&PayChannelConfig{
		Channel: "lemonsqueezy", DisplayName: "LS", Enabled: true, Priority: 2,
		APIKey: "plaintext-key", // 历史明文：不是合法密文，保持原样并计入 failed
	}); err != nil {
		t.Fatal(err)
	}
	reg := &GatewayRegistry{gateways: map[string]PaymentGateway{}, box: box, payDB: payDB}
	rotated, failed, err := reg.RotateLegacySecrets()
	if err != nil || rotated != 1 || failed != 1 {
		t.Fatalf("rotated=%d failed=%d err=%v, want 1/1/nil", rotated, failed, err)
	}
	c, err := payDB.GetPayChannelConfig("creem")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := primaryOnly(box).Decrypt(c.APIKey); err != nil || got != "api-key-1" {
		t.Fatalf("api key: %q, %v", got, err)
	}
	if got, err := primaryOnly(box).Decrypt(c.WebhookSecret); err != nil || got != "whsec-1" {
		t.Fatalf("webhook secret: %q, %v", got, err)
	}
	if ls, _ := payDB.GetPayChannelConfig("lemonsqueezy"); ls == nil || ls.APIKey != "plaintext-key" {
		t.Fatalf("明文配置被改动: %+v", ls)
	}
	if rotated, _, err := reg.RotateLegacySecrets(); err != nil || rotated != 0 {
		t.Fatalf("第二次 rotated=%d err=%v, want 0", rotated, err)
	}
}

// 轮换只能改两个密文列：库里 plan_mapping_json 即使格式特殊、updated_at 是旧值，也必须原样不动；
// 同一行一个字段是旧密文、另一个解不开时，只换前者。
func TestGatewayRegistry_RotateLegacySecrets_TouchesOnlySecretColumns(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "")
	t.Setenv("HMAC_SECRET", "")
	payDB, err := NewAeroPayDB(filepath.Join(t.TempDir(), "aeropay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = payDB.Close() })
	box, err := NewSecretBox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const oddMapping = `{"1":1001,"x":"y"}` // 非字符串值：经 UnmarshalPlanMapping 往返会被清空
	const oldTime = "2020-01-02T03:04:05Z"
	foreign := sealWithPassphrase(t, "foreign-key", "whsec")
	legacyKey := sealWithPassphrase(t, "dev-secret-change-me", "api-key-1")
	// 库初始化时可能已预置 creem 行，直接按 channel 改成测试数据。
	if _, err := payDB.db.Exec(`UPDATE pay_channel_config SET api_key_enc=?, webhook_secret_enc=?, store_id='store-9', plan_mapping_json=?, is_test=1, priority=7, enabled=1, updated_at=? WHERE channel='creem'`,
		legacyKey, foreign, oddMapping, oldTime); err != nil {
		t.Fatal(err)
	}
	reg := &GatewayRegistry{gateways: map[string]PaymentGateway{}, box: box, payDB: payDB}
	rotated, failed, err := reg.RotateLegacySecrets()
	if err != nil || rotated != 1 || failed != 1 {
		t.Fatalf("rotated=%d failed=%d err=%v, want 1/1/nil", rotated, failed, err)
	}
	var apiKey, webhook, store, mapping, updated string
	var isTest, priority, enabled int
	if err := payDB.db.QueryRow(`SELECT api_key_enc, webhook_secret_enc, store_id, plan_mapping_json, is_test, priority, enabled, updated_at FROM pay_channel_config WHERE channel='creem'`).
		Scan(&apiKey, &webhook, &store, &mapping, &isTest, &priority, &enabled, &updated); err != nil {
		t.Fatal(err)
	}
	if got, err := primaryOnly(box).Decrypt(apiKey); err != nil || got != "api-key-1" {
		t.Fatalf("api key 应已换为主密钥密文: %q, %v", got, err)
	}
	if webhook != foreign {
		t.Fatal("解不开的 webhook 密文必须原样保留")
	}
	if mapping != oddMapping || updated != oldTime || store != "store-9" || isTest != 1 || priority != 7 || enabled != 1 {
		t.Fatalf("其他列被改动: mapping=%q updated=%q store=%q is_test=%d priority=%d enabled=%d", mapping, updated, store, isTest, priority, enabled)
	}
}

// 解密失败必须作为错误交给调用方，不能返回空口令让 SSH 用空密码去试。
func TestFileVPSStore_GetCredentialsFailsWhenPasswordUndecryptable(t *testing.T) {
	t.Setenv("SSH_CRED_KEY", "")
	t.Setenv("HMAC_SECRET", "")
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
