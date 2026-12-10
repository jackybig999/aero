// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

const (
	echTestInner  = "node-secret.example.test"
	echTestPublic = "public-site.example.test"
)

func echTestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{echTestInner, echTestPublic, "other-public.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pool
}

// echHandshake 在内存管道上做一次 TLS 1.3 握手，返回客户端与服务端各自看到的状态。
func echHandshake(t *testing.T, cert tls.Certificate, pool *x509.CertPool, keys []tls.EncryptedClientHelloKey, clientList []byte) (cs, ss tls.ConnectionState, err error) {
	t.Helper()
	cc, sc := net.Pipe()
	defer cc.Close()
	defer sc.Close()
	srv := tls.Server(sc, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, EncryptedClientHelloKeys: keys})
	cli := tls.Client(cc, &tls.Config{MinVersion: tls.VersionTLS13, ServerName: echTestInner, RootCAs: pool, EncryptedClientHelloConfigList: clientList})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.HandshakeContext(ctx) }()
	cerr := cli.HandshakeContext(ctx)
	if cerr != nil {
		cc.Close() // 客户端失败时让服务端那一侧也退出
	}
	serr := <-done
	if cerr != nil {
		return cli.ConnectionState(), srv.ConnectionState(), cerr
	}
	return cli.ConnectionState(), srv.ConnectionState(), serr
}

// 解析 ECHConfigList，返回每个 ECHConfig 的 (config_id, public_name)。
func parseECHConfigList(t *testing.T, list []byte) (ids []uint8, names []string) {
	t.Helper()
	s := cryptobyte.String(list)
	var body cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&body) || !s.Empty() {
		t.Fatalf("ECHConfigList 格式错误")
	}
	for !body.Empty() {
		var version uint16
		var contents cryptobyte.String
		if !body.ReadUint16(&version) || !body.ReadUint16LengthPrefixed(&contents) {
			t.Fatalf("ECHConfig 头格式错误")
		}
		if version != 0xfe0d {
			t.Fatalf("version = %#x，期望 0xfe0d", version)
		}
		var id uint8
		var kem, kdf, aead uint16
		var pub, suites, pubName, exts cryptobyte.String
		var maxLen uint8
		if !contents.ReadUint8(&id) || !contents.ReadUint16(&kem) || !contents.ReadUint16LengthPrefixed(&pub) ||
			!contents.ReadUint16LengthPrefixed(&suites) || !contents.ReadUint8(&maxLen) ||
			!contents.ReadUint8LengthPrefixed(&pubName) || !contents.ReadUint16LengthPrefixed(&exts) || !contents.Empty() {
			t.Fatalf("ECHConfig 内容格式错误")
		}
		if kem != 0x0020 || len(pub) != 32 {
			t.Fatalf("KEM = %#x、公钥 %d 字节，期望 DHKEM(X25519) 与 32 字节", kem, len(pub))
		}
		if !suites.ReadUint16(&kdf) || !suites.ReadUint16(&aead) || kdf != 0x0001 || aead != 0x0001 || !suites.Empty() {
			t.Fatalf("密码套件应只有 HKDF-SHA256 + AES-128-GCM")
		}
		if maxLen == 0 || len(exts) != 0 {
			t.Fatalf("maximum_name_length=%d 扩展=%d", maxLen, len(exts))
		}
		ids = append(ids, id)
		names = append(names, string(pubName))
	}
	return ids, names
}

func TestECHKeys_CreateWritesPrivateFileAndHandshakeWorks(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	k, err := LoadOrCreateECHKeys(dir, echTestPublic, now)
	if err != nil {
		t.Fatalf("LoadOrCreateECHKeys: %v", err)
	}
	if len(k.Keys) != 1 || !k.Keys[0].SendAsRetry {
		t.Fatalf("首次应只有一把密钥且可作 retry: %+v", k.Keys)
	}
	fi, err := os.Stat(filepath.Join(dir, echKeysFileName))
	if err != nil {
		t.Fatalf("密钥文件没有落盘: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("私钥文件权限 = %v，必须是 0600", fi.Mode().Perm())
	}
	list, err := base64.StdEncoding.DecodeString(k.ConfigListBase64())
	if err != nil {
		t.Fatalf("ConfigListBase64 不是标准 Base64: %v", err)
	}
	_, names := parseECHConfigList(t, list)
	if len(names) != 1 || names[0] != echTestPublic {
		t.Fatalf("订阅里的配置只应含当前外层名，得到 %v", names)
	}

	cert, pool := echTestCert(t)
	cs, ss, herr := echHandshake(t, cert, pool, k.Keys, list)
	if herr != nil {
		t.Fatalf("用生成的配置握手失败: %v", herr)
	}
	if !cs.ECHAccepted || !ss.ECHAccepted || ss.ServerName != echTestInner {
		t.Fatalf("ECH 应被接受且服务端看到内层名: client=%v server=%v name=%q", cs.ECHAccepted, ss.ECHAccepted, ss.ServerName)
	}
}

func TestECHKeys_ReloadIsStable(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadOrCreateECHKeys(dir, echTestPublic, time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, echKeysFileName))
	b, err := LoadOrCreateECHKeys(dir, echTestPublic, time.Unix(1_800_000_100, 0))
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, echKeysFileName))
	if !bytes.Equal(before, after) {
		t.Fatal("外层名没变时不应改写密钥文件")
	}
	if a.ConfigListBase64() != b.ConfigListBase64() || len(b.Keys) != 1 || !bytes.Equal(a.Keys[0].PrivateKey, b.Keys[0].PrivateKey) {
		t.Fatal("重启后应加载同一把密钥，否则已下发的订阅全部失效")
	}
}

// 换外层名（换域名的“留口”）：生成新密钥并作为订阅里的唯一配置；旧密钥保留用于解密，但不再作为 retry。
func TestECHKeys_ChangePublicNameKeepsOldKeyForDecryptOnly(t *testing.T) {
	dir := t.TempDir()
	old, err := LoadOrCreateECHKeys(dir, echTestPublic, time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	oldList, _ := base64.StdEncoding.DecodeString(old.ConfigListBase64())

	nk, err := LoadOrCreateECHKeys(dir, "other-public.example.test", time.Unix(1_800_000_200, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(nk.Keys) != 2 {
		t.Fatalf("应有新旧两把密钥，得到 %d", len(nk.Keys))
	}
	retry := 0
	for _, k := range nk.Keys {
		if k.SendAsRetry {
			retry++
		}
	}
	if retry != 1 {
		t.Fatalf("只有新密钥可作 retry，得到 %d 把", retry)
	}
	newList, _ := base64.StdEncoding.DecodeString(nk.ConfigListBase64())
	_, names := parseECHConfigList(t, newList)
	if len(names) != 1 || names[0] != "other-public.example.test" {
		t.Fatalf("订阅里的配置只应含新外层名，得到 %v", names)
	}

	cert, pool := echTestCert(t)
	// 持旧配置的客户端：仍能解密成功（不被打回）
	if cs, _, herr := echHandshake(t, cert, pool, nk.Keys, oldList); herr != nil || !cs.ECHAccepted {
		t.Fatalf("旧订阅应仍可用: err=%v accepted=%v", herr, cs.ECHAccepted)
	}
	// 持新配置的客户端：成功
	if cs, _, herr := echHandshake(t, cert, pool, nk.Keys, newList); herr != nil || !cs.ECHAccepted {
		t.Fatalf("新订阅应可用: err=%v accepted=%v", herr, cs.ECHAccepted)
	}
}

func TestECHKeys_RejectsBadInput(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for name, pn := range map[string]string{
		"空": "", "IP": "203.0.113.7", "带端口": "public.example.test:443", "带路径": "public.example.test/x",
		"带通配符": "*.example.test", "单标签": "localhost", "过长": strings.Repeat("a", 64) + ".example.test",
		"空标签": "a..example.test", "下划线": "bad_name.example.test",
		"末标签全数字": "a.123", "末标签十六进制": "a.0x1f",
	} {
		dir := t.TempDir()
		if _, err := LoadOrCreateECHKeys(dir, pn, now); err == nil {
			t.Errorf("%s（%q）应被拒绝", name, pn)
		}
		if _, err := os.Stat(filepath.Join(dir, echKeysFileName)); err == nil {
			t.Errorf("%s：被拒绝时不应落盘", name)
		}
	}
	// 大小写与末尾点归一化
	dir := t.TempDir()
	k, err := LoadOrCreateECHKeys(dir, "Public-Site.Example.TEST.", now)
	if err != nil {
		t.Fatalf("大小写应被归一化: %v", err)
	}
	list, _ := base64.StdEncoding.DecodeString(k.ConfigListBase64())
	if _, names := parseECHConfigList(t, list); names[0] != "public-site.example.test" {
		t.Fatalf("外层名应为小写且无末尾点: %v", names)
	}
}

// 密钥文件损坏时必须报错，不能悄悄重新生成：重新生成会让所有已下发订阅里的 ECH 配置失效。
func TestECHKeys_CorruptFileIsAnErrorNotRegenerated(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, echKeysFileName)
	// 取一份有效记录作为底板，分别构造“私钥长度错”“config_id 重复”
	base := t.TempDir()
	if _, err := LoadOrCreateECHKeys(base, echTestPublic, time.Unix(1_800_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	baseRaw, _ := os.ReadFile(filepath.Join(base, echKeysFileName))
	var baseFile echKeyFile
	if err := json.Unmarshal(baseRaw, &baseFile); err != nil {
		t.Fatal(err)
	}
	short := baseFile
	short.Keys = []echKeyRecord{baseFile.Keys[0]}
	short.Keys[0].Private = base64.StdEncoding.EncodeToString([]byte("too-short"))
	shortJSON, _ := json.Marshal(short)
	dup := echKeyFile{Keys: []echKeyRecord{baseFile.Keys[0], baseFile.Keys[0]}}
	dupJSON, _ := json.Marshal(dup)
	for name, content := range map[string]string{
		"非 JSON":   "not json",
		"私钥长度错":    `{"keys":[{"id":1,"public_name":"public-site.example.test","config":"AAAA","private":"AAAA","created_at":1}]}`,
		"空密钥列表":    `{"keys":[]}`,
		"配置与私钥不匹配": "",
	} {
		switch name {
		case "私钥长度错":
			content = string(shortJSON)
		case "config_id 重复":
			content = string(dupJSON)
		}
		if name == "配置与私钥不匹配" {
			// 取一份有效文件，把私钥换成另一把
			d2 := t.TempDir()
			a, aerr := LoadOrCreateECHKeys(d2, echTestPublic, time.Unix(1_800_000_000, 0))
			b, berr := LoadOrCreateECHKeys(t.TempDir(), echTestPublic, time.Unix(1_800_000_000, 0))
			if aerr != nil || berr != nil {
				t.Fatalf("准备不匹配用例失败: %v / %v", aerr, berr)
			}
			raw, _ := os.ReadFile(filepath.Join(d2, echKeysFileName))
			var f map[string]any
			_ = json.Unmarshal(raw, &f)
			f["keys"].([]any)[0].(map[string]any)["private"] = base64.StdEncoding.EncodeToString(b.Keys[0].PrivateKey)
			_ = a
			out, _ := json.Marshal(f)
			content = string(out)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadOrCreateECHKeys(dir, echTestPublic, time.Unix(1_800_000_000, 0)); err == nil {
			t.Errorf("%s：应报错", name)
		}
		if got, _ := os.ReadFile(path); string(got) != content {
			t.Errorf("%s：不得改写损坏的文件", name)
		}
	}
}

// 已有文件权限过宽时收紧到 0600。
func TestECHKeys_TightensLoosePermissions(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOrCreateECHKeys(dir, echTestPublic, time.Unix(1_800_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, echKeysFileName)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateECHKeys(dir, echTestPublic, time.Unix(1_800_000_100, 0)); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("权限 = %v，应收紧到 0600", fi.Mode().Perm())
	}
}

// 旧密钥最多保留 echMaxOldKeys 把，避免无限增长。config_id 在现存密钥之间不重复。
func TestECHKeys_PrunesOldKeysAndIDsAreUnique(t *testing.T) {
	dir := t.TempDir()
	var last *ECHKeys
	for i := 0; i < echMaxOldKeys+4; i++ {
		var err error
		last, err = LoadOrCreateECHKeys(dir, "p"+string(rune('a'+i))+".example.test", time.Unix(1_800_000_000+int64(i), 0))
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(last.Keys) != echMaxOldKeys+1 {
		t.Fatalf("应保留当前 + %d 把旧密钥，得到 %d", echMaxOldKeys, len(last.Keys))
	}
	retry := 0
	for i, k := range last.Keys {
		if k.SendAsRetry {
			retry++
			if i != len(last.Keys)-1 {
				t.Fatalf("可作 retry 的应是最后（当前）一把，实际是第 %d 把", i)
			}
		}
	}
	if retry != 1 {
		t.Fatalf("只应有一把可作 retry，得到 %d", retry)
	}
	wantName := "p" + string(rune('a'+echMaxOldKeys+3)) + ".example.test"
	list, _ := base64.StdEncoding.DecodeString(last.ConfigListBase64())
	if _, names := parseECHConfigList(t, list); len(names) != 1 || names[0] != wantName {
		t.Fatalf("订阅里的配置应是最新外层名 %q，得到 %v", wantName, names)
	}
	seen := map[uint8]bool{}
	for _, k := range last.Keys {
		list := cryptobyte.String(k.Config)
		var v uint16
		var c cryptobyte.String
		var id uint8
		list.ReadUint16(&v)
		list.ReadUint16LengthPrefixed(&c)
		c.ReadUint8(&id)
		if seen[id] {
			t.Fatalf("config_id %d 重复", id)
		}
		seen[id] = true
	}
}
