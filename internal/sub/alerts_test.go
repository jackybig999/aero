// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testBotToken = "123456:abcdefghijklmnopqrstuvwxyz"

// fakeTelegram 是假的 Bot API：记下收到的消息，fail 时回 500。
type fakeTelegram struct {
	texts []string
	fail  bool
}

func newFakeTelegram(t *testing.T) (*fakeTelegram, *Telegram) {
	t.Helper()
	f := &fakeTelegram{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.fail {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"ok":false,"description":"try later"}`)
			return
		}
		if r.URL.Path != "/bot"+testBotToken+"/sendMessage" || r.PostFormValue("chat_id") != "-100" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		f.texts = append(f.texts, r.PostFormValue("text"))
	}))
	t.Cleanup(srv.Close)
	tg, err := NewTelegram(testBotToken, "-100")
	if err != nil {
		t.Fatal(err)
	}
	tg.base = srv.URL
	return f, tg
}

func TestNewTelegramConfig(t *testing.T) {
	if tg, err := NewTelegram("", ""); tg != nil || err != nil {
		t.Fatalf("unconfigured: %v %v", tg, err)
	}
	for _, c := range [][2]string{{testBotToken, ""}, {"", "1"}, {"nope", "1"}, {testBotToken + "/x", "1"}, {testBotToken, "a b"}} {
		if _, err := NewTelegram(c[0], c[1]); err == nil {
			t.Fatalf("accepted %q", c)
		}
	}
}

// 发送失败的错误里不能带 token（它在请求地址里）。
func TestTelegramErrorsHideToken(t *testing.T) {
	_, tg := newFakeTelegram(t)
	tg.base = "http://127.0.0.1:1"
	err := tg.Send(context.Background(), "x")
	if err == nil || strings.Contains(err.Error(), testBotToken) || strings.Contains(err.Error(), "/bot") {
		t.Fatalf("err = %v", err)
	}
}

// 新问题发一次，持续的每天提醒，Once 的不再提醒，恢复发一次；发送失败下一轮补发。
func TestReportDeduplicates(t *testing.T) {
	f, tg := newFakeTelegram(t)
	now := time.Now()
	w := &Watcher{Sender: tg, now: func() time.Time { return now }}
	ctx := context.Background()
	down := alert{Key: "node-down:1", Text: "down", Recovered: "back"}
	once := alert{Key: "payment-event:x", Text: "pay", Once: true}
	expect := func(n int, last string) {
		t.Helper()
		if len(f.texts) != n || (n > 0 && !strings.HasSuffix(f.texts[n-1], last)) {
			t.Fatalf("messages = %q, want %d ending %q", f.texts, n, last)
		}
	}
	f.fail = true
	w.report(ctx, []alert{down, once})
	expect(0, "")
	f.fail = false
	w.report(ctx, []alert{down, once})
	expect(1, "down\npay")
	w.report(ctx, []alert{down, once})
	expect(1, "down\npay")
	now = now.Add(alertRepeat)
	w.report(ctx, []alert{down, once})
	expect(2, "AERO 中台\ndown")
	f.fail = true
	w.report(ctx, []alert{once})
	f.fail = false
	w.report(ctx, []alert{once})
	expect(3, "back")
	w.report(ctx, []alert{once})
	expect(3, "back")
}

func TestWatcherCollects(t *testing.T) {
	a, _, _, _ := moveFixture(t)
	store := NewMemoryVPSStore()
	h, err := store.Create(CreateVPSParams{Name: "tokyo", Domain: "example.com", IP: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateMetrics(h.ID, &HostMetrics{Cert: certMapFromEdge(edgeCertInfo{NotAfter: time.Now().Add(72 * time.Hour).Unix(), DaysLeft: 3})}, true, "", 1); err != nil {
		t.Fatal(err)
	}
	backups := t.TempDir()
	old := time.Now().Add(-backupStale - time.Hour)
	if err := os.Mkdir(filepath.Join(backups, old.UTC().Format(backupStampLayout)), 0o700); err != nil {
		t.Fatal(err)
	}
	payDB, err := NewAeroPayDB(filepath.Join(t.TempDir(), "pay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = payDB.Close() })
	if _, err := payDB.RecordPaymentEvent(&WebhookEvent{Provider: "creem", EventID: "e1", OrderNo: "ORD-2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := payDB.MarkPaymentEventStatus("creem", "e1", paymentEventManualReview); err != nil {
		t.Fatal(err)
	}
	pay := &PayWebhookHandler{}
	pay.noteUnfulfilled("ORD-1", false)
	w := &Watcher{Assigner: a, VPS: store, Pay: pay, PayDB: payDB, BackupDir: backups}

	got := w.collect([]DownNode{{VPSID: h.ID, Since: time.Now()}}, 1, 2)
	var keys []string
	for _, al := range got {
		keys = append(keys, al.Key)
		if strings.Contains(al.Text, "example.com") || strings.Contains(al.Text, "192.0.2.1") {
			t.Errorf("alert leaks the node address: %q", al.Text)
		}
	}
	want := "node-cert:1 node-down:1 most-down stranded unfulfilled:ORD-1 payment-event:creem/e1 backup"
	if strings.Join(keys, " ") != want {
		t.Fatalf("keys = %v, want %s", keys, want)
	}
	pay.clearUnfulfilled("ORD-1")
	if len(pay.Unfulfilled()) != 0 {
		t.Fatal("healed order still listed")
	}
}

func TestLatestBackupIgnoresMissingDir(t *testing.T) {
	if _, exists, err := latestBackup(filepath.Join(t.TempDir(), "none")); exists || err != nil {
		t.Fatalf("missing dir: exists=%v err=%v", exists, err)
	}
}

// 查询失败的那一类保留已发记录，下一轮不重发。
func TestReportKeepsSentWhenSourceUnknown(t *testing.T) {
	f, tg := newFakeTelegram(t)
	w := &Watcher{Sender: tg}
	once := alert{Key: "payment-event:x", Text: "pay", Once: true}
	w.report(context.Background(), []alert{once})
	w.unknown = []string{"payment-event:"}
	w.report(context.Background(), nil)
	w.unknown = nil
	w.report(context.Background(), []alert{once})
	if len(f.texts) != 1 {
		t.Fatalf("messages = %q", f.texts)
	}
}

// 退款的订单不再报“开通失败”；账本里读不到时仍按未开通；两类名额分开。
func TestUnfulfilledDropsSettledOrders(t *testing.T) {
	payDB, err := NewAeroPayDB(filepath.Join(t.TempDir(), "pay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = payDB.Close() })
	order := &Order{OrderNo: "ORD-REFUND", UserID: 1, PlanID: 1, AmountCents: 999, Status: "pending", PayChannel: "creem"}
	if err := payDB.RecordIncome(order); err != nil {
		t.Fatal(err)
	}
	h := &PayWebhookHandler{payDB: payDB, userStore: NewMemoryUserStore()}
	if _, _, err := payDB.CompleteIncome(order.OrderNo, completionRefs{TradeNo: "t1"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	h.noteUnfulfilled(order.OrderNo, false)
	if got := h.Unfulfilled(); len(got) != 1 {
		t.Fatalf("paid order without fulfillment = %v", got)
	}
	if _, err := payDB.RecordRefund(order.OrderNo, "t1", "evt-r", refundAmount{Full: true}); err != nil {
		t.Fatal(err)
	}
	if got := h.Unfulfilled(); len(got) != 0 {
		t.Fatalf("refunded order still listed: %v", got)
	}

	for i := range paymentAlertMax + 1 {
		h.noteUnfulfilled("M-"+strconv.Itoa(i), true)
	}
	h.noteUnfulfilled("ORD-NEW", false) // 账本里没有；人工单占满自己的名额，不挤掉失败单
	if got := len(h.Unfulfilled()); got != paymentAlertMax+1 {
		t.Fatalf("unfulfilled = %d", got)
	}
}
