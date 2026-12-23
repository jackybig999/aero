// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

// 账户换节点（ADR-0034 批次 4）：节点故障后的自动迁移，与用户自助换节点。

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"
)

const (
	// migrateAfter：节点确认故障这么久之后才迁走账户（短暂重启不折腾用户）。
	migrateAfter = 10 * time.Minute
	// switchEvery 是用户两次自助换节点的最小间隔。
	switchEvery = 10 * time.Minute
)

var (
	errSwitchNotPinned = errors.New("this account is not bound to a single node")
	errSwitchSameNode  = errors.New("already on this node")
)

// switchTooSoon 是限频拒绝，Wait 是还要等多久。
type switchTooSoon struct{ Wait time.Duration }

func (e switchTooSoon) Error() string {
	return fmt.Sprintf("node was changed recently; try again in %d seconds", int(e.Wait.Seconds())+1)
}

// MigrateDown 把故障超过 migrateAfter 的节点上的 auto 账户迁到可用节点；手选节点的账户不动。
// 超过一半节点故障时一个都不迁（多半是中台自己的网络），并从那一刻起重新计时：网络恢复后各节点
// 要晚一两轮才记为恢复，不能趁这个空档迁走。stranded 是没有节点可迁的账户数。
func (a *NodeAssigner) MigrateDown(down []DownNode, total int) (moved, stranded int, err error) {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(down)*2 > total {
		a.mostDownAt = now
		return 0, 0, nil
	}
	bad, due := map[uint64]bool{}, map[uint64]bool{}
	for _, d := range down {
		bad[d.VPSID] = true
		since := d.Since
		if a.mostDownAt.After(since) {
			since = a.mostDownAt
		}
		if now.Sub(since) >= migrateAfter {
			due[d.VPSID] = true
		}
	}
	if len(due) == 0 {
		return 0, 0, nil
	}
	var accounts []*User
	if err := forEachUserPage(a.users, feedScanPageSize, func(users []*User) error {
		for _, u := range users {
			if !u.IsStaff && u.AssignMode == AssignAuto && due[u.NodeID] && entitled(u, now) {
				accounts = append(accounts, u)
			}
		}
		return nil
	}); err != nil {
		return 0, 0, fmt.Errorf("list accounts to migrate: %w", err)
	}
	if len(accounts) == 0 {
		return 0, 0, nil
	}
	hosts, err := a.hosts()
	if err != nil {
		return 0, 0, err
	}
	load, err := a.loadLocked(now)
	if err != nil {
		return 0, 0, err
	}
	for _, u := range accounts {
		id, err := a.pickFrom(load, hosts, now, bad)
		if errors.Is(err, errNoAssignableNode) {
			return moved, len(accounts) - moved, nil
		}
		if err != nil {
			return moved, 0, err
		}
		applied, err := a.users.SetAssignment(u.ID, Assignment{u.AssignMode, u.NodeID}, Assignment{AssignAuto, id})
		if err != nil {
			return moved, 0, fmt.Errorf("migrate user %d: %w", u.ID, err)
		}
		if applied {
			load[id]++
			moved++
			log.Printf("[ASSIGN] user %d: vps %d is down, moved to vps %d", u.ID, u.NodeID, id)
		}
	}
	return moved, 0, nil
}

// SwitchNode 是用户自助换节点：chosen 为 0 时系统另挑一台（之后仍参与自动迁移），否则固定到 chosen。
// 中台探测不到节点在用户那边连不上，靠这个自助。
func (a *NodeAssigner) SwitchNode(userID, chosen uint64) (uint64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	u, err := a.users.GetUser(userID)
	if err != nil {
		return 0, fmt.Errorf("load user %d: %w", userID, err)
	}
	now := a.now()
	if !pinnedToOneNode(u) || !entitled(u, now) {
		return 0, errSwitchNotPinned
	}
	if chosen == u.NodeID && chosen != 0 {
		return 0, errSwitchSameNode
	}
	if last, ok := a.switched[userID]; ok && now.Sub(last) < switchEvery {
		return 0, switchTooSoon{switchEvery - now.Sub(last)}
	}
	hosts, err := a.hosts()
	if err != nil {
		return 0, err
	}
	to := Assignment{AssignManual, chosen}
	if chosen == 0 {
		load, err := a.loadLocked(now)
		if err != nil {
			return 0, err
		}
		id, err := a.pickFrom(load, hosts, now, map[uint64]bool{u.NodeID: true})
		if err != nil {
			return 0, err
		}
		to = Assignment{AssignAuto, id}
	} else if ep, ok := a.eps.Get(chosen); !ok || !a.usable(ep, hosts, now) {
		return 0, errNoAssignableNode
	}
	applied, err := a.users.SetAssignment(userID, Assignment{u.AssignMode, u.NodeID}, to)
	if err != nil {
		return 0, fmt.Errorf("assign node to user %d: %w", userID, err)
	}
	if !applied {
		return 0, fmt.Errorf("assign node to user %d: concurrent update", userID)
	}
	if a.switched == nil {
		a.switched = map[uint64]time.Time{}
	}
	for id, at := range a.switched { // 过期记录顺手清掉，表不会超过限频窗口内换过节点的账户数
		if now.Sub(at) >= switchEvery {
			delete(a.switched, id)
		}
	}
	a.switched[userID] = now
	log.Printf("[ASSIGN] user %d switched from vps %d to vps %d", userID, u.NodeID, to.NodeID)
	return to.NodeID, nil
}

// SwitchMyNode 处理 POST /api/v1/user/node/：只换调用者自己的节点。
func (h *UserHandler) SwitchMyNode(w http.ResponseWriter, r *http.Request) {
	uid, _ := ctxUser(r)
	if uid == 0 {
		writeJSON(w, http.StatusUnauthorized, errResp(1003, "unauthorized"))
		return
	}
	var req struct {
		NodeID uint64 `json:"node_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, errResp(1002, "invalid request body"))
		return
	}
	if h.sb == nil || h.sb.assigner == nil {
		writeJSON(w, http.StatusServiceUnavailable, errResp(1006, "node assignment is not available"))
		return
	}
	id, err := h.sb.assigner.SwitchNode(uid, req.NodeID)
	var soon switchTooSoon
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": map[string]any{"node_id": id}})
	case errors.As(err, &soon):
		w.Header().Set("Retry-After", strconv.Itoa(int(soon.Wait.Seconds())+1))
		writeJSON(w, http.StatusTooManyRequests, errResp(1004, err.Error()))
	case errors.Is(err, errSwitchNotPinned), errors.Is(err, errSwitchSameNode), errors.Is(err, errNoAssignableNode):
		writeJSON(w, http.StatusConflict, errResp(1005, err.Error()))
	default:
		log.Printf("[ASSIGN] switch node for user %d: %v", uid, err)
		writeJSON(w, http.StatusInternalServerError, errResp(1006, "internal error"))
	}
}
