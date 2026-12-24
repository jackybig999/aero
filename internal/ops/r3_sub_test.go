// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// 第三轮收尾（中台）回归测试：退款吊销可重试、部分退款累计全额、会话权限以库为准、币种、账本错误、
// 随机数错误、RefreshEndpoint 错误挑选、安装端口校验、诊断字段改名。
package ops

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ---- 会话令牌：权限与状态以库中当前值为准 ----

// ---- 随机数读取失败不再被丢弃 ----

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("entropy unavailable") }

// ---- 退款吊销：失败后持久待办 + 有界重试 ----

func takeFail(c *atomic.Int32) bool {
	for {
		v := c.Load()
		if v == 0 {
			return false
		}
		if v < 0 {
			return true
		}
		if c.CompareAndSwap(v, v-1) {
			return true
		}
	}
}

// ---- 部分退款累计达到实付额时按全额处理 ----

// ---- 币种 ----

// ---- 表结构迁移：老库补列 ----

// ---- 账本/订单写入错误不再被丢 ----

// ---- RefreshEndpoint：节点给出的应答错误不被后续端口的“连不上”覆盖 ----

func TestR3_RefreshEndpoint_KeepsResponseErrorOverUnreachable(t *testing.T) {
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"code":"EDGE_INTERNAL","title":"boom"}`))
	})
	registered := ep.Port
	inner := edgeDial
	edgeDial = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
		if _, p, _ := net.SplitHostPort(addr); p != fmt.Sprint(registered) {
			return nil, errors.New("connection refused")
		}
		return inner(ctx, network, addr, timeout)
	}
	ep.VPSID = 31
	eps, _ := NewEndpointStore(filepath.Join(t.TempDir(), "eps.json"), testBox(t))
	_ = eps.Upsert(ep)
	_, err := (&VPSService{eps: eps}).RefreshEndpoint(context.Background(), ep.VPSID)
	if err == nil || !strings.Contains(err.Error(), "http 500") {
		t.Fatalf("want the registered port's HTTP 500 reported, got %v", err)
	}
	if errors.Is(err, errEdgeUnreachable) {
		t.Fatalf("response-level error must win over unreachable: %v", err)
	}

	if got := preferEdgeErr(nil, fmt.Errorf("%w: x", errEdgeUnreachable)); !errors.Is(got, errEdgeUnreachable) {
		t.Fatal("first error must be kept when nothing better exists")
	}
	if got := preferEdgeErr(fmt.Errorf("%w: a", errEdgeUnreachable), errEdgeAPIUnavailable); !errors.Is(got, errEdgeAPIUnavailable) {
		t.Fatal("a later response-level error must replace an unreachable one")
	}
}

// ---- 安装端口校验（1-65535），在取凭据与加锁之前拒绝 ----

func TestR3_Install_RejectsOutOfRangePort(t *testing.T) {
	h := NewAeroHandler(NewVPSService(NewMemoryVPSStore(), nil, nil))
	for _, port := range []int{-1, 65536, 70000} {
		rec := httptest.NewRecorder()
		h.Install(rec, httptest.NewRequest(http.MethodPost, "/api/v1/aero/install/", strings.NewReader(fmt.Sprintf(`{"vps_id":5,"port":%d}`, port))))
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("port %d: want 422, got %d", port, rec.Code)
		}
	}
	if !tryLockVPS(5) {
		t.Fatal("rejected install must not hold the VPS lock")
	}
	unlockVPS(5)
}

// ---- 诊断：旧 secret_set 概念改为“中台是否登记了节点管理密钥” ----

func TestR3_Diagnose_ReportsAdminKeyRegistration(t *testing.T) {
	store := NewMemoryVPSStore()
	h, _ := store.Create(CreateVPSParams{Name: "r3n", IP: "198.51.100.8", Domain: "example.com"})
	eps, _ := NewEndpointStore(filepath.Join(t.TempDir(), "eps.json"), testBox(t))
	svc := NewVPSService(store, nil, eps)
	InvalidateDiagCache(h.ID)
	d, err := svc.Diagnose(context.Background(), h.ID)
	if err != nil {
		t.Fatal(err)
	}
	sub := d["subscription"].(map[string]any)
	if _, old := sub["secret_set"]; old {
		t.Fatal("legacy secret_set field must be gone")
	}
	if sub["admin_key_set"] != false {
		t.Fatalf("no endpoint registered: admin_key_set want false, got %v", sub["admin_key_set"])
	}
}

// ---- 部分退款按 (订单, 事件号) 幂等 ----
