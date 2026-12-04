// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// 第三轮新增接口的测试（结算账户加密落库、对账每轮上限与游标续跑），以及测试共用的结算账户配置。
package sub

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// configureSettlementTarget 配置一个启用的默认结算账户（结算前必须配置）。
func configureSettlementTarget(t *testing.T, payDB *AeroPayDB) {
	t.Helper()
	box, err := NewSecretBox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := payDB.SaveSettlementTarget(SettlementTarget{Title: "测试对公户", ChannelType: "bank",
		PayeeName: "测试收款人", AccountNo: "9999000011112222", IsDefault: true}, box); err != nil {
		t.Fatal(err)
	}
}

func TestPayFix3_SaveSettlementTarget_EncryptedAndUsed(t *testing.T) {
	e := newS2Env(t)
	if _, err := e.payDB.SaveSettlementTarget(SettlementTarget{Title: "x", ChannelType: "bank", PayeeName: "p", AccountNo: "123"}, nil); err == nil {
		t.Fatal("saving a target without a secret box must be refused (no plaintext account numbers)")
	}
	if _, err := e.payDB.SaveSettlementTarget(SettlementTarget{Title: "x", ChannelType: "bank", PayeeName: "p"}, e.box); err == nil {
		t.Fatal("a target without an account number must be rejected")
	}
	id, err := e.payDB.SaveSettlementTarget(SettlementTarget{Title: "对公户", ChannelType: "bank", PayeeName: "p",
		AccountNo: "6222111122223333", IsDefault: true}, e.box)
	if err != nil {
		t.Fatal(err)
	}
	var enc []byte
	if err := e.payDB.db.QueryRow(`SELECT account_no_enc FROM settlement_target WHERE id = ?`, id).Scan(&enc); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(enc), "6222111122223333") {
		t.Fatal("account number must not be stored in plaintext")
	}
	if plain, err := e.box.Decrypt(string(enc)); err != nil || plain != "6222111122223333" {
		t.Fatalf("stored account number must decrypt with the box: %q %v", plain, err)
	}

	e.configureCreem()
	u, _ := e.user("pf3_target", false)
	e.newOrder("ORD-PF3-TG", u.ID, 1, 999)
	e.webhook(s2PayBody("evt_pf3_tg", "ORD-PF3-TG", 999, "USD"))
	if _, n, err := e.payDB.SettleBatch("pingpong", "acct", ""); err != nil || n != 1 {
		t.Fatalf("settle with a configured target: n=%d err=%v", n, err)
	}
	var targetID int64
	var title string
	if err := e.payDB.db.QueryRow(`SELECT target_id, target_account_title FROM expense WHERE expense_type = 'settlement'`).Scan(&targetID, &title); err != nil {
		t.Fatal(err)
	}
	if targetID != id || title != "对公户" {
		t.Fatalf("settlement must record the configured target, got %d %q", targetID, title)
	}
}

// 每轮检查条数与耗时有上限；超出部分下一轮从游标继续，若干轮内覆盖全部订单。
func TestPayFix3_Reconcile_BoundedPerRunAndResumes(t *testing.T) {
	e := newS2Env(t)
	u, _ := e.user("pf3_recon_cap", false)
	const total = 60
	for i := 0; i < total; i++ {
		e.newOrder(fmt.Sprintf("ORD-PF3-CAP-%03d", i), u.ID, 1, 999)
	}
	if _, err := e.payDB.db.Exec(`UPDATE income SET status = 'completed' WHERE order_no LIKE 'ORD-PF3-CAP-%'`); err != nil {
		t.Fatal(err)
	}
	prevPage, prevMax, prevTimeout := reconcilePageSize, reconcileMaxPerRun, reconcileRunTimeout
	defer func() { reconcilePageSize, reconcileMaxPerRun, reconcileRunTimeout = prevPage, prevMax, prevTimeout }()

	reconcileRunTimeout = -time.Second // 已超时：本轮不处理任何订单
	if n, err := e.wh.ReconcileUnfulfilledOrders(); err != nil || n != 0 {
		t.Fatalf("a timed-out run must stop immediately: n=%d err=%v", n, err)
	}

	reconcilePageSize, reconcileMaxPerRun, reconcileRunTimeout = 7, 25, time.Minute
	sum := 0
	for run := 0; run < 3; run++ {
		n, err := e.wh.ReconcileUnfulfilledOrders()
		if err != nil {
			t.Fatal(err)
		}
		if n > 25 {
			t.Fatalf("run %d reconciled %d orders, cap is 25", run, n)
		}
		sum += n
	}
	if sum != total {
		t.Fatalf("three capped runs must cover all %d orders, reconciled %d", total, sum)
	}
	for i := 0; i < total; i++ {
		ord := fmt.Sprintf("ORD-PF3-CAP-%03d", i)
		if st := e.orderStatus(ord); st != "completed" {
			t.Fatalf("%s left %s", ord, st)
		}
	}
	// 全部完成后再跑一轮：不重复履约
	if n, err := e.wh.ReconcileUnfulfilledOrders(); err != nil || n != 0 {
		t.Fatalf("nothing left to reconcile: n=%d err=%v", n, err)
	}
}
