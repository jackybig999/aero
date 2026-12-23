// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

func TestRunUpgradeStopsAtFirstFailure(t *testing.T) {
	targets := []upgradeTarget{{VPSID: 1, Name: "a"}, {VPSID: 2, Name: "b"}, {VPSID: 3, Name: "c"}}
	var tried []uint64
	done := runUpgrade(targets, func(tg upgradeTarget) (uint64, error) {
		tried = append(tried, tg.VPSID)
		if tg.VPSID == 2 {
			return 0, errors.New("check failed")
		}
		return 0, nil
	})
	if done != 1 || len(tried) != 2 {
		t.Fatalf("done=%d tried=%v", done, tried)
	}
}

// 只挑版本与中台不同的节点，版本以节点自报为准。
func TestOutdatedNodesUsesLiveVersion(t *testing.T) {
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"2.0.0"}`))
	})
	store := NewMemoryVPSStore()
	h, err := store.Create(CreateVPSParams{Name: "n1", Domain: "example.com", IP: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	ep.VPSID, ep.Version = h.ID, "2.1.0" // 登记值是上次没装成的新版本
	eps := assignEndpoints(t)
	if err := eps.Upsert(ep); err != nil {
		t.Fatal(err)
	}
	for version, want := range map[string]int{"2.0.0": 0, "2.1.0": 1} {
		s := &VPSService{eps: eps, store: store, version: version}
		got, err := s.outdatedNodes(context.Background())
		if err != nil || len(got) != want {
			t.Fatalf("mid %s: targets=%v err=%v", version, got, err)
		}
	}
	// 查询预算用完：整批作废，不能把没问到的节点当成旧版本
	done, cancel := context.WithCancel(context.Background())
	cancel()
	s := &VPSService{eps: eps, store: store, version: "2.0.0"}
	if got, err := s.outdatedNodes(done); err == nil || len(got) != 0 {
		t.Fatalf("cancelled: targets=%v err=%v", got, err)
	}
}
