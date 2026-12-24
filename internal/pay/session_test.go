package pay

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSessionAndPassword(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	token, a, err := f.v.NewSession(ctx, f.uid)
	f.ok(err)
	if a.Username != "erin" || a.Admin {
		t.Fatalf("account = %+v", a)
	}
	got, err := f.v.Session(ctx, token)
	f.ok(err)
	if got != a {
		t.Fatalf("session = %+v, want %+v", got, a)
	}
	// 改过任何一段都不认。
	parts := strings.Split(token, ".")
	for _, bad := range []string{"", "a.b", parts[0] + ".9999999999." + parts[2], strings.Repeat("0", 32) + "." + parts[1] + "." + parts[2], token + "x"} {
		if _, err := f.v.Session(ctx, bad); !errors.Is(err, ErrAuth) {
			t.Errorf("Session(%q) = %v, want ErrAuth", bad, err)
		}
	}
	if err := f.v.ChangePassword(ctx, f.uid, "wrong-password1", "another-pass1"); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong old password: %v", err)
	}
	if err := f.v.SetPassword(ctx, "admin", f.uid, "short"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("weak password: %v", err)
	}
	f.ok(f.v.SetPassword(ctx, "admin", f.uid, "first-pass-1"))
	if _, err := f.v.Session(ctx, token); !errors.Is(err, ErrAuth) {
		t.Fatalf("token survived password reset: %v", err)
	}
	f.ok(f.v.ChangePassword(ctx, f.uid, "first-pass-1", "second-pass-2"))
	if _, err := f.v.Authenticate(ctx, "erin", "second-pass-2"); err != nil {
		t.Fatal(err)
	}
	token, _, err = f.v.NewSession(ctx, f.uid)
	f.ok(err)
	f.ok(f.v.SetDisabled(ctx, "admin", f.uid, true))
	if _, err := f.v.Session(ctx, token); !errors.Is(err, ErrAuth) {
		t.Fatalf("disabled account: %v", err)
	}
	f.ok(f.v.SetDisabled(ctx, "admin", f.uid, false))
	f.clock = f.clock.Add(SessionTTL)
	if _, err := f.v.Session(ctx, token); !errors.Is(err, ErrAuth) {
		t.Fatalf("expired token: %v", err)
	}
}

func TestEnsureAdmin(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	asked := 0
	password := func() (string, error) { asked++; return "admin-secret-1", nil }
	f.ok(f.v.EnsureAdmin(ctx, "admin", password))
	f.ok(f.v.EnsureAdmin(ctx, "admin", password))
	if asked != 1 {
		t.Fatalf("password asked %d times", asked)
	}
	f.want("SELECT COUNT(*) FROM orders WHERE plan_code='admin'", 1)
	uid, err := f.v.Authenticate(ctx, "admin", "admin-secret-1")
	f.ok(err)
	_, a, err := f.v.NewSession(ctx, uid)
	f.ok(err)
	e, err := f.v.Entitlement(ctx, uid)
	f.ok(err)
	if !a.Admin || e.TrafficLimit != Unlimited || e.MaxDevices != adminMaxDevices || e.PaidUntil <= f.clock.Add(9*365*day).Unix() {
		t.Fatalf("admin = %+v %+v", a, e)
	}
	if err := f.v.SetDisabled(ctx, "admin", uid, true); !errors.Is(err, ErrConflict) {
		t.Fatalf("disable admin: %v", err)
	}
	if err := f.v.CloseAccount(ctx, "admin", uid); !errors.Is(err, ErrConflict) {
		t.Fatalf("close admin: %v", err)
	}
	// 快到期时自动再赠一期。
	f.clock = time.Unix(e.PaidUntil, 0).Add(-30 * day)
	f.ok(f.v.EnsureAdmin(ctx, "admin", password))
	f.want("SELECT COUNT(*) FROM orders WHERE plan_code='admin'", 2)
	// 改名：密码错、不合规、重名都拒；改成后用新名登录，旧会话仍有效。
	token, _, err := f.v.NewSession(ctx, uid)
	f.ok(err)
	for _, c := range []struct {
		password, name string
		want           error
	}{{"wrong-pass-1", "boss", ErrAuth}, {"admin-secret-1", "a b", ErrInvalid}, {"admin-secret-1", "erin", ErrConflict}} {
		if err := f.v.ChangeUsername(ctx, uid, c.password, c.name); !errors.Is(err, c.want) {
			t.Fatalf("rename to %q: %v", c.name, err)
		}
	}
	f.ok(f.v.ChangeUsername(ctx, uid, "admin-secret-1", "Boss"))
	if _, err := f.v.Authenticate(ctx, "admin", "admin-secret-1"); !errors.Is(err, ErrAuth) {
		t.Fatalf("old name: %v", err)
	}
	if a, err := f.v.Session(ctx, token); err != nil || a.Username != "boss" || !a.Admin {
		t.Fatalf("session after rename: %+v %v", a, err)
	}
	// 重启时按管理员标记找到改过名的账号，不能用初始密码另建一个 admin。
	f.ok(f.v.EnsureAdmin(ctx, "admin", password))
	f.want("SELECT COUNT(*) FROM users WHERE admin=1", 1)
	f.want("SELECT COUNT(*) FROM users WHERE username='admin'", 0)
}

// 还没有管理员时，同名普通账号不提升权限。
func TestEnsureAdminRefusesPlainUser(t *testing.T) {
	f := newFixture(t)
	password := func() (string, error) { return "admin-secret-1", nil }
	if err := f.v.EnsureAdmin(context.Background(), "erin", password); !errors.Is(err, ErrConflict) {
		t.Fatalf("existing user: %v", err)
	}
	f.want("SELECT COUNT(*) FROM users WHERE admin=1", 0)
}

func TestManualInstructionsAndAddedChannel(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	for _, bad := range []string{`{"instructions":1}`, `{"other":"x"}`, `not json`} {
		if err := f.v.SaveChannel(ctx, "admin", "manual", []byte(bad), true); !errors.Is(err, ErrInvalid) {
			t.Errorf("config %s: %v", bad, err)
		}
	}
	f.ok(f.v.SaveChannel(ctx, "admin", "manual", []byte(`{"instructions":"转账到示例账户"}`), true))
	o, err := f.v.Buy(ctx, f.uid, "month", "manual", false)
	f.ok(err)
	if !strings.HasPrefix(o.CheckoutURL, "转账到示例账户\n") || !strings.Contains(o.CheckoutURL, o.No) {
		t.Fatalf("instructions = %q", o.CheckoutURL)
	}
	// 改了收款方式，未付订单的说明跟着换。
	f.ok(f.v.SaveChannel(ctx, "admin", "manual", []byte(`{"instructions":"换了账户"}`), true))
	again, err := f.v.Buy(ctx, f.uid, "month", "manual", false)
	f.ok(err)
	if again.No != o.No || !strings.HasPrefix(again.CheckoutURL, "换了账户\n") || !strings.HasSuffix(again.CheckoutURL, o.No) {
		t.Fatalf("instructions after change = %q", again.CheckoutURL)
	}
	// 配置省略 = 沿用。
	f.ok(f.v.SaveChannel(ctx, "admin", "manual", nil, true))
	f.ok(f.v.SaveChannel(ctx, "admin", "manual", []byte(`{"instructions":"转账到示例账户"}`), true))
	// 新增渠道走 AddChannel + SaveChannel，和随程序发布的渠道一样。
	f.v.AddChannel("extra", func([]byte) (Channel, error) { return f.m, nil })
	f.ok(f.v.SaveChannel(ctx, "admin", "extra", []byte("{}"), false))
	list, err := f.v.Channels(ctx)
	f.ok(err)
	want := []ChannelInfo{{Name: "extra", AutoRenew: true}, {Name: "manual", Enabled: true, Instructions: "转账到示例账户"}}
	if len(list) != len(want) || list[0] != want[0] || list[1] != want[1] {
		t.Fatalf("channels = %+v", list)
	}
}

// 版本 1 的库（没有 admin 列）打开时自动迁移。
func TestMigrateFromVersion1(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	uid := register(t, s, "olduser")
	for _, q := range []string{"ALTER TABLE users DROP COLUMN admin", "PRAGMA user_version = 1"} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open(t, dir)
	if _, a, err := s.NewSession(ctx, uid); err != nil || a.Admin {
		t.Fatalf("after migration: %+v %v", a, err)
	}
}
