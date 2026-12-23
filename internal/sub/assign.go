// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

// 节点分配（ADR-0034）：一个账户对应一台节点。nodeAllowed 是“账户能否使用某节点”的唯一判定，
// 订阅渲染与 C4 下发都用它；NodeAssigner 是唯一写分配的地方。

import (
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// User.AssignMode 的取值。空串 = 还没有分配（开通后由 NodeAssigner.Ensure 补上），此时不给任何节点。
const (
	AssignAuto   = "auto"   // 系统挑的节点；节点被删除时重挑
	AssignManual = "manual" // 用户下单时选的节点
	AssignAll    = "all"    // 全部节点：管理员与升级前就用全部节点的账户
	assignLegacy = "legacy" // 按 AssignedNodes 名单（空 = 全部）：升级前的账户、管理接口显式给的名单
)

// Assignment 是账户的节点分配。
type Assignment struct {
	Mode   string
	NodeID uint64 // VPS ID；只在 auto/manual 时非 0
}

// errNoAssignableNode：没有可分配的节点（未安装、没配 C4 或都不在线）。
var errNoAssignableNode = errors.New("no assignable node")

const nodeRefPrefix = "vps:"

// listMode 是管理接口显式给名单时的分配方式：空名单就是全部节点。
func listMode(names []string) string {
	if len(names) == 0 {
		return AssignAll
	}
	return assignLegacy
}

// nodeRef 是订单里记录用户所选节点的写法（按 VPS ID，改名换域名都不失配）。
func nodeRef(id uint64) string { return nodeRefPrefix + strconv.FormatUint(id, 10) }

// nodeValueMatches 判断名单里的一项是否指这个节点：vps:<ID>、节点名称或域名。
func nodeValueMatches(v string, ep EndpointInfo) bool {
	v = strings.TrimSpace(v)
	if v == nodeRef(ep.VPSID) {
		return true
	}
	host := strings.TrimSpace(ep.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	name := ep.Name
	if name == "" {
		name = fmt.Sprintf("VPS-%d", ep.VPSID)
	}
	return strings.EqualFold(v, name) || (host != "" && strings.EqualFold(v, host))
}

// pinnedToOneNode：账户只分到一台节点。
func pinnedToOneNode(u *User) bool {
	return !u.IsStaff && (u.AssignMode == AssignAuto || u.AssignMode == AssignManual)
}

// nodeAllowed：账户能否使用该节点。
func nodeAllowed(u *User, ep EndpointInfo) bool {
	switch {
	case u.IsStaff || u.AssignMode == AssignAll:
		return true
	case u.AssignMode == AssignAuto || u.AssignMode == AssignManual:
		return u.NodeID != 0 && ep.VPSID == u.NodeID
	case u.AssignMode != assignLegacy:
		return false
	case len(u.AssignedNodes) == 0:
		return true
	}
	for _, v := range u.AssignedNodes {
		if nodeValueMatches(v, ep) {
			return true
		}
	}
	return false
}

// assignableNode：能把账户分给它的节点——已安装、用域名访问、已配置 C4（中台不推送，没配 C4 的节点收不到账户）。
func assignableNode(ep EndpointInfo) bool {
	return ep.Installed && feedNodeHost(ep.Host) != "" && ep.FeedKeyHash != ""
}

// entitled：账户当前有生效中的套餐。
func entitled(u *User, now time.Time) bool { return u.Status && u.ExpireAt.After(now) }

// NodeAssigner 分配节点。mu 串行化“数账户数 → 写入”，并发开通不会全挤到同一台。
type NodeAssigner struct {
	users UserStore
	eps   *EndpointStore
	vps   VPSStore // nil 时不看在线状态
	now   func() time.Time
	mu    sync.Mutex
	// switched 是用户上次自助换节点的时刻（限频，mu 保护；只在内存）
	switched map[uint64]time.Time
	// mostDownAt 是最近一次“超过一半节点故障”的时刻（mu 保护）
	mostDownAt time.Time
	// pulledAt 返回节点最近一次拉取 C4 的时刻（FeedService.SetAssigner 接入）；nil 时不检查
	pulledAt func(vpsID uint64) time.Time
}

// feedFresh：节点在这段时间内拉取过账户状态才参与自动分配（长轮询每次最长 25 秒）。
const feedFresh = 5 * time.Minute

// NewNodeAssigner 创建分配器；users 应是会通知 C4 重算的 FeedNotifyStore。
func NewNodeAssigner(users UserStore, eps *EndpointStore, vps VPSStore) *NodeAssigner {
	return &NodeAssigner{users: users, eps: eps, vps: vps, now: time.Now}
}

// needsNode：账户要（重新）自动分配。分到的节点已删除，或开通中的账户还没有节点。
func (a *NodeAssigner) needsNode(u *User) bool {
	if u.IsStaff || !entitled(u, a.now()) {
		return false
	}
	switch u.AssignMode {
	case "":
		return true
	case AssignAuto, AssignManual:
		ep, ok := a.eps.Get(u.NodeID)
		return !ok || !ep.Installed // 卸载后登记还在，但节点已经不在了
	}
	return false
}

// Ensure 是唯一的自动分配函数：开通后、订阅渲染与定时对账都经它。返回分配后的账户；
// 不需要分配时原样返回。没有可分配的节点时返回原账户与 errNoAssignableNode。
func (a *NodeAssigner) Ensure(u *User) (*User, error) {
	if a == nil || a.eps == nil || u == nil || !a.needsNode(u) {
		return u, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	cur, err := a.users.GetUser(u.ID)
	if err != nil {
		return u, fmt.Errorf("load user %d: %w", u.ID, err)
	}
	if !a.needsNode(cur) {
		return cur, nil
	}
	id, err := a.pickLocked()
	if err != nil {
		return cur, err
	}
	if _, err := a.users.SetAssignment(cur.ID, Assignment{cur.AssignMode, cur.NodeID}, Assignment{AssignAuto, id}); err != nil {
		return cur, fmt.Errorf("assign node to user %d: %w", cur.ID, err)
	}
	return a.users.GetUser(cur.ID)
}

// hosts 返回按 VPS ID 索引的资产（vps 为 nil 时返回空表）。
func (a *NodeAssigner) hosts() (map[uint64]*VPSHost, error) {
	out := map[uint64]*VPSHost{}
	if a.vps == nil {
		return out, nil
	}
	list, err := a.vps.List()
	if err != nil {
		return nil, fmt.Errorf("list vps: %w", err)
	}
	for _, h := range list {
		out[h.ID] = h
	}
	return out, nil
}

// usable：现在就能接新账户——可分配、在线、且在拉 C4（C13：没在拉的节点视为未配置，中台不推送，分过去连不上）。
func (a *NodeAssigner) usable(ep EndpointInfo, hosts map[uint64]*VPSHost, now time.Time) bool {
	if !assignableNode(ep) {
		return false
	}
	if a.pulledAt != nil && now.Sub(a.pulledAt(ep.VPSID)) > feedFresh {
		return false
	}
	if a.vps == nil {
		return true
	}
	h := hosts[ep.VPSID]
	return h != nil && h.Status == "online"
}

// CanServe 是收款前的检查：付款后账户是否拿得到节点。chosen 是下单时选的节点（0 = 没选）。
func (a *NodeAssigner) CanServe(u *User, chosen uint64) (bool, error) {
	if u.IsStaff {
		return true, nil
	}
	if chosen == 0 && pinnedToOneNode(u) { // 续费沿用现在的节点：临时离线不拦
		if ep, ok := a.eps.Get(u.NodeID); ok && assignableNode(ep) {
			return true, nil
		}
	}
	hosts, err := a.hosts()
	if err != nil {
		return false, err
	}
	now := a.now()
	listed := u.AssignMode == AssignAll || u.AssignMode == assignLegacy
	for _, ep := range a.eps.List() {
		if !a.usable(ep, hosts, now) {
			continue
		}
		if chosen != 0 {
			if ep.VPSID == chosen {
				return true, nil
			}
		} else if !listed || nodeAllowed(u, ep) {
			return true, nil
		}
	}
	return false, nil
}

// loadLocked 数每台节点上生效中的单节点账户。
func (a *NodeAssigner) loadLocked(now time.Time) (map[uint64]int, error) {
	load := map[uint64]int{}
	if err := forEachUserPage(a.users, feedScanPageSize, func(users []*User) error {
		for _, u := range users {
			if pinnedToOneNode(u) && entitled(u, now) {
				load[u.NodeID]++
			}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("count accounts per node: %w", err)
	}
	return load, nil
}

// pickFrom 在可用节点里挑账户最少的；探测失败的排在后面，exclude 里的不选。
func (a *NodeAssigner) pickFrom(load map[uint64]int, hosts map[uint64]*VPSHost, now time.Time, exclude map[uint64]bool) (uint64, error) {
	type candidate struct {
		id       uint64
		probeBad bool
		load     int
	}
	var best *candidate
	for _, ep := range a.eps.List() {
		if exclude[ep.VPSID] || !a.usable(ep, hosts, now) {
			continue
		}
		c := candidate{id: ep.VPSID, load: load[ep.VPSID]}
		if h := hosts[ep.VPSID]; h != nil {
			c.probeBad = h.Metrics != nil && !h.Metrics.ProbeOK
		}
		better := best == nil
		switch {
		case better:
		case c.probeBad != best.probeBad:
			better = !c.probeBad
		case c.load != best.load:
			better = c.load < best.load
		default:
			better = c.id < best.id
		}
		if better {
			best = &c
		}
	}
	if best == nil {
		return 0, errNoAssignableNode
	}
	return best.id, nil
}

// pickLocked 在可用节点里挑账户最少的。
func (a *NodeAssigner) pickLocked() (uint64, error) {
	hosts, err := a.hosts()
	if err != nil {
		return 0, err
	}
	now := a.now()
	load, err := a.loadLocked(now)
	if err != nil {
		return 0, err
	}
	return a.pickFrom(load, hosts, now, nil)
}

// Lookup 把下单请求里的节点（vps:<ID>、名称或域名）解析成可分配节点的 VPS ID。
func (a *NodeAssigner) Lookup(v string) (uint64, bool) {
	if a == nil || a.eps == nil {
		return 0, false
	}
	var found uint64
	n := 0
	for _, ep := range a.eps.List() {
		if assignableNode(ep) && nodeValueMatches(v, ep) {
			found, n = ep.VPSID, n+1
		}
	}
	return found, n == 1
}

// Choose 按用户的选择固定节点。管理员不固定。节点已不可分配时返回 errNoAssignableNode。
func (a *NodeAssigner) Choose(userID, nodeID uint64) error {
	if ep, ok := a.eps.Get(nodeID); !ok || !assignableNode(ep) {
		return errNoAssignableNode
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	// 条件更新失败只可能是管理接口同时改了名单：重读一次
	for attempt := 0; attempt < 3; attempt++ {
		u, err := a.users.GetUser(userID)
		if err != nil {
			return fmt.Errorf("load user %d: %w", userID, err)
		}
		to := Assignment{AssignManual, nodeID}
		if u.IsStaff || (Assignment{u.AssignMode, u.NodeID}) == to {
			return nil
		}
		applied, err := a.users.SetAssignment(userID, Assignment{u.AssignMode, u.NodeID}, to)
		if err != nil {
			return fmt.Errorf("assign node to user %d: %w", userID, err)
		}
		if applied {
			return nil
		}
	}
	return fmt.Errorf("assign node to user %d: concurrent updates", userID)
}

// SetAssigner 让下单与支付开通经分配器处理节点。须在处理请求之前调用。
func (s *VPSService) SetAssigner(a *NodeAssigner) { s.assigner = a }

func (s *VPSService) nodeAssigner() *NodeAssigner {
	if s == nil {
		return nil
	}
	return s.assigner
}

// orderNodes 校验下单请求：至多选一台节点（记成 vps:<ID>），且付款后账户拿得到节点。
// 没选返回空；没接分配器时原样返回。没有可用节点返回 errNoAssignableNode。
func (s *VPSService) orderNodes(u *User, nodeID uint64, names []string) ([]string, error) {
	a := s.nodeAssigner()
	if nodeID != 0 {
		if len(names) > 0 {
			return nil, errors.New("give node_id or assigned_nodes, not both")
		}
		names = []string{nodeRef(nodeID)}
	}
	if a == nil {
		return names, nil
	}
	if len(names) > 1 {
		return nil, errors.New("only one node can be selected")
	}
	var chosen uint64
	if len(names) == 1 {
		id, ok := a.Lookup(names[0])
		if !ok {
			return nil, errors.New("selected node is not available")
		}
		chosen, names = id, []string{nodeRef(id)}
	}
	ok, err := a.CanServe(u, chosen)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errNoAssignableNode
	}
	return names, nil
}

// applyOrderNode 把订单上选的节点固定到账户。没选、或节点在付款前已下线/删除时保持原分配（之后由 Ensure 补）。
// 订单上的节点不可用只记日志：钱已经收了，开通不能因此失败。
func (s *VPSService) applyOrderNode(userID uint64, order *Order) error {
	a := s.nodeAssigner()
	if a == nil || order == nil || len(order.AssignedNodes) != 1 {
		return nil
	}
	id, ok := a.Lookup(order.AssignedNodes[0])
	if ok {
		err := a.Choose(userID, id)
		if !errors.Is(err, errNoAssignableNode) {
			return err
		}
	}
	log.Printf("[ASSIGN] order %s: the selected node is no longer available; assigning automatically", order.OrderNo)
	return nil
}

// MigrateLegacy 把升级前的账户归类，启动时调用一次（可重复调用）：管理员与开通过的“全部节点”账户 → all；
// 从未开通的 → 空（开通时分配）；名单恰好指一台节点 → manual；其余保持按名单执行。AssignedNodes 原样保留。
func (a *NodeAssigner) MigrateLegacy() error {
	var legacy []*User
	if err := forEachUserPage(a.users, feedScanPageSize, func(users []*User) error {
		for _, u := range users {
			if u.AssignMode == assignLegacy {
				legacy = append(legacy, u)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	changed := 0
	for _, u := range legacy {
		if err := a.adoptSubscriptionNodes(u); err != nil {
			return fmt.Errorf("subscription nodes of user %d: %w", u.ID, err)
		}
		to, err := a.classify(u)
		if err != nil {
			return fmt.Errorf("classify user %d: %w", u.ID, err)
		}
		if to.Mode == assignLegacy {
			continue
		}
		applied, err := a.users.SetAssignment(u.ID, Assignment{u.AssignMode, u.NodeID}, to)
		if err != nil {
			return fmt.Errorf("migrate user %d: %w", u.ID, err)
		}
		if applied {
			changed++
		}
	}
	if len(legacy) > 0 {
		log.Printf("[ASSIGN] migrated %d of %d legacy accounts (the rest keep their node list)", changed, len(legacy))
	}
	return nil
}

// adoptSubscriptionNodes：账户没有名单、但每条启用中的订阅都限定了节点时，把并集记到账户上（否则迁移后权限变宽）。
func (a *NodeAssigner) adoptSubscriptionNodes(u *User) error {
	if u.IsStaff || len(u.AssignedNodes) > 0 {
		return nil
	}
	subs, err := a.users.ListSubscriptions(u.ID)
	if err != nil {
		return err
	}
	var union []string
	for _, s := range subs {
		// 停用账户时订阅记录一起停用：这时全部计入，否则重新启用后能用全部节点
		if u.Status && (!s.Status || s.SwitchStatus == "off") {
			continue
		}
		if len(s.AssignedNodes) == 0 {
			return nil // 有一条不限节点：账户本来就能用全部
		}
		for _, n := range s.AssignedNodes {
			if !slices.Contains(union, n) {
				union = append(union, n)
			}
		}
	}
	if len(union) == 0 {
		return nil
	}
	if err := a.users.UpdateUser(u.ID, UpdateUserParams{AssignedNodes: &union}); err != nil {
		return err
	}
	u.AssignedNodes, u.AssignMode, u.NodeID = union, assignLegacy, 0
	return nil
}

func (a *NodeAssigner) classify(u *User) (Assignment, error) {
	switch {
	case u.IsStaff:
		return Assignment{Mode: AssignAll}, nil
	case len(u.AssignedNodes) == 0:
		if u.ExpireAt.Unix() > 0 {
			return Assignment{Mode: AssignAll}, nil
		}
		subs, err := a.users.ListSubscriptions(u.ID)
		if err != nil {
			return Assignment{}, err
		}
		if len(subs) > 0 {
			return Assignment{Mode: AssignAll}, nil
		}
		return Assignment{}, nil
	case len(u.AssignedNodes) == 1:
		var found uint64
		n := 0
		for _, ep := range a.eps.List() {
			if nodeValueMatches(u.AssignedNodes[0], ep) {
				found, n = ep.VPSID, n+1
			}
		}
		if n == 1 {
			return Assignment{AssignManual, found}, nil
		}
	}
	return Assignment{Mode: assignLegacy}, nil
}
