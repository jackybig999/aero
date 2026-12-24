package pay

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func open(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(context.Background(), dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	return s
}

func register(t *testing.T, s *Store, name string) string {
	t.Helper()
	uid, err := s.Register(context.Background(), NewAccount{Username: name, Email: name + "@example.com", Password: "passw0rd-x"})
	if err != nil {
		t.Fatalf("register %s: %v", name, err)
	}
	return uid
}

func TestRegisterAndAuthenticate(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s := open(t, dir)
	uid := register(t, s, "Alice")

	for _, login := range []string{"alice", " ALICE ", "Alice@Example.com"} {
		got, err := s.Authenticate(ctx, login, "passw0rd-x")
		if err != nil || got != uid {
			t.Errorf("login %q: uid=%q err=%v", login, got, err)
		}
	}
	for _, c := range [][2]string{{"alice", "wrong-pass1"}, {"nobody", "passw0rd-x"}, {"", ""}} {
		if _, err := s.Authenticate(ctx, c[0], c[1]); !errors.Is(err, ErrAuth) {
			t.Errorf("login %q: err=%v, want ErrAuth", c[0], err)
		}
	}

	// 停用后不能登录。
	if _, err := s.db.ExecContext(ctx, "UPDATE users SET status='disabled' WHERE uid=?", uid); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, "alice", "passw0rd-x"); !errors.Is(err, ErrAuth) {
		t.Errorf("disabled login: %v", err)
	}
}

func TestRegisterRejects(t *testing.T) {
	ctx := context.Background()
	s := open(t, t.TempDir())
	ok := NewAccount{Username: "bob", Email: "bob@example.com", Phone: "+1 555-000-1111", Password: "passw0rd-x"}
	if _, err := s.Register(ctx, ok); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		edit func(*NewAccount)
		want error
	}{
		{"同名不同大小写", func(a *NewAccount) { a.Username, a.Email, a.Phone = "BOB", "b2@example.com", "" }, ErrConflict},
		{"同邮箱", func(a *NewAccount) { a.Username, a.Email, a.Phone = "bob2", "BOB@example.com", "" }, ErrConflict},
		{"同电话", func(a *NewAccount) { a.Username, a.Email, a.Phone = "bob3", "b3@example.com", "15550001111" }, ErrConflict},
		{"用户名过短", func(a *NewAccount) { a.Username = "ab" }, ErrInvalid},
		{"邮箱为空", func(a *NewAccount) { a.Email = "" }, ErrInvalid},
		{"密码无数字", func(a *NewAccount) { a.Password = "password-only" }, ErrInvalid},
		{"密码过长", func(a *NewAccount) { a.Password = "a1" + strings.Repeat("x", maxPassword) }, ErrInvalid},
	}
	for _, c := range cases {
		a := ok
		c.edit(&a)
		if _, err := s.Register(ctx, a); !errors.Is(err, c.want) {
			t.Errorf("%s: err=%v, want %v", c.name, err, c.want)
		}
	}
}

// 落盘内容里不能出现邮箱、电话、密码明文；重开库后仍能登录，密钥损坏时拒绝打开。
func TestSecretsAtRest(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAccount{Username: "carol", Email: "carol@example.com", Phone: "15550002222", Password: "s3cret-passw0rd"}
	uid, err := s.Register(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	var enc []byte
	if err := s.db.QueryRowContext(ctx, "SELECT email_enc FROM users WHERE uid=?", uid).Scan(&enc); err != nil {
		t.Fatal(err)
	}
	if got, err := s.keys.decrypt(enc, "email:"+uid); err != nil || got != a.Email {
		t.Fatalf("decrypt: %q %v", got, err)
	}
	if _, err := s.keys.decrypt(enc, "email:other"); err == nil {
		t.Error("密文换归属后仍可解密")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "pay.db*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, plain := range []string{a.Email, a.Phone, a.Password} {
			if strings.Contains(string(b), plain) {
				t.Errorf("%s 含明文 %q", filepath.Base(f), plain)
			}
		}
	}

	again := open(t, dir)
	if got, err := again.Authenticate(ctx, a.Email, a.Password); err != nil || got != uid {
		t.Fatalf("重开后登录: %q %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(dir, keyFile), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if bad, err := Open(ctx, dir); err == nil {
		t.Errorf("密钥损坏仍能打开: %v", bad.Close())
	}
}

// 库在而密钥丢了或换了，必须拒绝打开，且不能顺手生成新密钥。
func TestOpenRefusesWrongKey(t *testing.T) {
	ctx := context.Background()
	dir, otherDir := t.TempDir(), t.TempDir()
	for _, d := range []string{dir, otherDir} {
		s, err := Open(ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"pay.db", keyFile} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
			t.Errorf("%s: 权限应为 0600: %v %v", name, info, err)
		}
	}
	mustFail := func(why string) {
		if s, err := Open(ctx, dir); err == nil {
			t.Errorf("%s仍能打开: %v", why, s.Close())
		}
	}
	path := filepath.Join(dir, keyFile)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	mustFail("密钥丢失")
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("不应生成新密钥: %v", err)
	}
	other, err := os.ReadFile(filepath.Join(otherDir, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, other, 0o600); err != nil {
		t.Fatal(err)
	}
	mustFail("换了别的密钥")
}

// 下发组件要的两样：全部账号（含停用），权益里带用户名。
func TestUIDsAndEntitlementUsername(t *testing.T) {
	ctx := context.Background()
	s := open(t, t.TempDir())
	if uids, err := s.UIDs(ctx); err != nil || len(uids) != 0 {
		t.Fatalf("uids=%v err=%v", uids, err)
	}
	uid, err := s.Register(ctx, NewAccount{Username: "Alice", Email: "alice@example.com", Password: "passw0rdx"})
	if err != nil {
		t.Fatal(err)
	}
	if e, err := s.Entitlement(ctx, uid); err != nil || e.Username != "alice" || e.ServiceUntil != 0 {
		t.Fatalf("entitlement=%+v err=%v", e, err)
	}
	if uids, err := s.UIDs(ctx); err != nil || len(uids) != 1 || uids[0] != uid {
		t.Fatalf("uids=%v err=%v", uids, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UIDs(ctx); err == nil {
		t.Fatal("库已关时应报错")
	}
}

// Authenticate 只校验密码返回账号号（线上走 Login，另签会话）。
func (s *Store) Authenticate(ctx context.Context, login, password string) (string, error) {
	uid, _, err := s.authenticate(ctx, login, password)
	return uid, err
}
