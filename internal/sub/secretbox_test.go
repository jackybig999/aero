package sub

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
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
