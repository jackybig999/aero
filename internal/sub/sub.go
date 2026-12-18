// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// AERO Native Subscription Builder, Edge Sync & SNI Matrix Subsystem
// Enforces:
// 1. Subscription format: /sub/{slug} (random per subscription; no fixed names)
// 2. 403 Forbidden if user is expired or switch_status is off
// 3. ServerName equals physical node domain, zero non-standard ports in subscription URLs
// 4. OpenAPI sync with Edge nodes via POST /admin/subs
package sub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// ----------------------------------------------------------------------
// SubBuilder
// ----------------------------------------------------------------------

type SubBuilder struct {
	users  UserStore
	eps    *EndpointStore
	vps    VPSStore
	sniMgr *SNIMatrixManager

	issuer       *TokenIssuer    // C3 签发方
	signedTokens bool            // 订阅下发签名 token（-signed-tokens，默认关闭）
	traffic      *UsageCollector // 账户计量周期；本周期用尽时拒发订阅与签名 token（ADR-0022）
}

// SetTrafficLedger 接入账户计量周期（nil 时不检查流量）。
func (sb *SubBuilder) SetTrafficLedger(c *UsageCollector) { sb.traffic = c }

// errQuotaExceeded：本周期流量已用尽（续费或管理员重置流量后恢复）。
var errQuotaExceeded = errors.New("traffic quota exceeded, please renew")

// checkQuota 返回账户本周期是否还能取订阅（staff 不限）；读库失败返回 500，不放行也不误报超额。
func (sb *SubBuilder) checkQuota(userID uint64) (int, error) {
	if sb.traffic == nil || sb.users == nil {
		return 0, nil
	}
	u, err := sb.users.GetUser(userID) // 订阅 slug 路径传入的是虚拟用户，按 ID 取真实账户
	if err != nil {
		return http.StatusInternalServerError, fmt.Errorf("load user: %w", err)
	}
	p, err := sb.traffic.TrafficPeriod(u)
	if err != nil {
		return http.StatusInternalServerError, fmt.Errorf("load traffic: %w", err)
	}
	if !u.IsStaff && p.Exceeded() {
		return http.StatusForbidden, errQuotaExceeded
	}
	return 0, nil
}

// SetTokenIssuer 设置 C3 签发方；enabled 为真时订阅下发签名 token（替代旧的不透明 token）。
func (sb *SubBuilder) SetTokenIssuer(ti *TokenIssuer, enabled bool) {
	sb.issuer, sb.signedTokens = ti, enabled && ti != nil
}

func NewSubBuilder(users UserStore, eps *EndpointStore, vps VPSStore, sniMgr *SNIMatrixManager) *SubBuilder {
	return &SubBuilder{
		users:  users,
		eps:    eps,
		vps:    vps,
		sniMgr: sniMgr,
	}
}

func (sb *SubBuilder) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /sub/{param}", sb.ServeSub)
	mux.HandleFunc("GET /api/v1/user/subscription", sb.ServePrivateSub)
}

func (sb *SubBuilder) ServePrivateSub(w http.ResponseWriter, r *http.Request) {
	uid, ok := r.Context().Value(CtxUserID).(uint64)
	if !ok || uid == 0 {
		writeJSON(w, http.StatusUnauthorized, errResp(1003, "unauthorized: login required"))
		return
	}
	user, err := sb.users.GetUser(uid)
	if err != nil || user == nil {
		writeJSON(w, http.StatusNotFound, errResp(1001, "user not found"))
		return
	}
	if !user.Status {
		writeJSON(w, http.StatusForbidden, errResp(1003, "account disabled"))
		return
	}
	if !user.IsStaff && !user.ExpireAt.IsZero() && time.Now().After(user.ExpireAt) {
		writeJSON(w, http.StatusForbidden, errResp(1003, "subscription expired, please renew"))
		return
	}
	if !user.IsStaff && user.ExpireAt.IsZero() && user.PlanName == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"code": 0,
			"data": map[string]any{
				"slug":         user.SubSlug,
				"switchStatus": "off",
				"servers":      []any{},
				"sub_url":      "",
				"expireAt":     0,
				"limit_bytes":  0,
			},
		})
		return
	}

	isp := r.URL.Query().Get("isp")
	purpose := r.URL.Query().Get("purpose")
	allowDegrade := r.URL.Query().Get("allow_degrade") == "true"
	sb.writeUserSubscription(w, r, user, isp, purpose, allowDegrade)
}

func (sb *SubBuilder) ServeSub(w http.ResponseWriter, r *http.Request) {
	param := r.PathValue("param")
	if param == "" {
		param = strings.TrimPrefix(r.URL.Path, "/sub/")
		param = strings.Trim(param, "/")
	}
	if param == "" {
		http.NotFound(w, r)
		return
	}

	// 管理员与普通用户一样只能通过自身的随机 slug 访问；不存在按用户名或固定名称的入口。
	// 订阅 slug 格式：{username}{随机码}
	if sb.users != nil {
		// 优先从多订阅实体中检索
		if sub, err := sb.users.GetSubscriptionBySlug(param); err == nil && sub != nil {
			if !sub.Status || sub.SwitchStatus == "off" {
				http.Error(w, `{"code": 1003, "message": "subscription disabled"}`, http.StatusForbidden)
				return
			}
			if !sub.ExpireAt.IsZero() && time.Now().After(sub.ExpireAt) {
				http.Error(w, `{"code": 1003, "message": "subscription expired"}`, http.StatusForbidden)
				return
			}
			u, err := sb.users.GetUser(sub.UserID)
			if err != nil || u == nil {
				http.Error(w, `{"code": 1004, "message": "user deleted or not found"}`, http.StatusNotFound)
				return
			}
			if !u.Status {
				http.Error(w, `{"code": 1003, "message": "account disabled"}`, http.StatusForbidden)
				return
			}
			uname := ""
			uuid := sub.UserUUID
			if u != nil {
				uname = u.Username
				if uuid == "" {
					uuid = u.UUID
				}
			}
			virtualUser := &User{
				ID:            sub.UserID,
				UUID:          uuid,
				Username:      uname,
				SubSlug:       sub.SubSlug,
				SubToken:      sub.SubToken,
				SubTicketSeed: sub.SubTicketSeed,
				AssignedNodes: sub.AssignedNodes,
				ExpireAt:      sub.ExpireAt,
				Status:        sub.Status,
				CreatedAt:     sub.CreatedAt,
			}
			isp := r.URL.Query().Get("isp")
			purpose := r.URL.Query().Get("purpose")
			allowDegrade := r.URL.Query().Get("allow_degrade") == "true"
			sb.writeUserSubscription(w, r, virtualUser, isp, purpose, allowDegrade)
			return
		}

		if user, err := sb.users.GetUserBySlug(param); err == nil && user != nil {
			if !user.Status {
				http.Error(w, `{"code": 1003, "message": "account disabled"}`, http.StatusForbidden)
				return
			}
			if !user.IsStaff && !user.ExpireAt.IsZero() && time.Now().After(user.ExpireAt) {
				http.Error(w, `{"code": 1003, "message": "subscription expired"}`, http.StatusForbidden)
				return
			}
			isp := r.URL.Query().Get("isp")
			purpose := r.URL.Query().Get("purpose")
			allowDegrade := r.URL.Query().Get("allow_degrade") == "true"
			sb.writeUserSubscription(w, r, user, isp, purpose, allowDegrade)
			return
		}
	}

	http.NotFound(w, r)
}

func (sb *SubBuilder) BuildSubscriptionDoc(user *User, isp, purpose string, allowDegrade bool) (map[string]any, int, error) {
	if status, err := sb.checkQuota(user.ID); err != nil { // 超额：拒发订阅，签名模式同时拒签
		return nil, status, err
	}
	// C3：同一订阅在所有节点使用同一个签名 token（edge 以 uid 计设备数）
	signedToken := ""
	if sb.signedTokens {
		tok, _, err := sb.issuer.IssueForUser(user)
		if errors.Is(err, errSubscriptionExpired) {
			return nil, http.StatusForbidden, err
		}
		if err != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("issue token: %w", err)
		}
		signedToken = tok
	}
	vpsMap := make(map[uint64]*VPSHost)
	if sb.vps != nil {
		if hosts, err := sb.vps.List(); err == nil {
			for _, h := range hosts {
				vpsMap[h.ID] = h
			}
		}
	}

	type scoredServer struct {
		srv       map[string]any
		loadScore float64
		isTier1   bool
	}

	var candidates []scoredServer

	if sb.eps != nil {
		for _, ep := range sb.eps.List() {
			if !ep.Installed {
				continue
			}
			host := strings.TrimSpace(ep.Host)
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			if host == "" || net.ParseIP(host) != nil {
				continue
			}
			name := ep.Name
			if name == "" {
				name = fmt.Sprintf("VPS-%d", ep.VPSID)
			}

			// 如果用户配置了专属指定节点，且当前节点不在名单中，则跳过
			if len(user.AssignedNodes) > 0 {
				matched := false
				for _, an := range user.AssignedNodes {
					if strings.EqualFold(an, name) || strings.EqualFold(an, host) {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
			}

			port := ep.Port
			if port <= 0 {
				port = 443
			}

			token := signedToken
			if token == "" && user.SubToken != "" {
				token = user.SubToken
			} else if token == "" && user.SubTicketSeed != "" {
				token = DeriveNodeToken(user.SubTicketSeed, host)
			}
			if token == "" {
				continue // 没有凭证的用户不下发节点（旧实现回退为可猜的 "usr_"+用户名）
			}

			loadScore := 50.0
			isTier1 := false
			vps := vpsMap[ep.VPSID]
			if vps == nil && ep.IP != "" {
				for _, hst := range vpsMap {
					if hst.IP == ep.IP {
						vps = hst
						break
					}
				}
			}

			if sb.vps != nil {
				if vps == nil || vps.Status != "online" {
					continue
				}
				if vps.Metrics != nil && !vps.Metrics.ProbeOK {
					loadScore = 90.0 // 边缘服务在线但底层 SSH 探针遇阻（如 SSH 端口安全限制），降权保留，杜绝商用多节点暴毙
				}
			}

			nodeIP := ep.IP
			if nodeIP == "" && vps != nil {
				nodeIP = vps.IP
			}

			ispAffinity := "ANY"
			if vps != nil {
				lowerRemark := strings.ToLower(vps.Remark + " " + vps.Name)
				if strings.Contains(lowerRemark, "cn2") || strings.Contains(lowerRemark, "电信") || strings.Contains(lowerRemark, "ct") {
					ispAffinity = "CT"
				} else if strings.Contains(lowerRemark, "9929") || strings.Contains(lowerRemark, "4837") || strings.Contains(lowerRemark, "联通") || strings.Contains(lowerRemark, "cu") {
					ispAffinity = "CU"
				} else if strings.Contains(lowerRemark, "cmin2") || strings.Contains(lowerRemark, "移动") || strings.Contains(lowerRemark, "cm") {
					ispAffinity = "CM"
				} else {
					ispAffinity = "BGP"
				}
			}

			// 候选备选端口池 (覆盖常见的标准 443 及完整候选端口池)
			altPorts := portsFrom(port)[1:]

			// 方案 A 物理域名锁死: ServerName 始终等于物理节点域名
			srv := map[string]any{
				"name":         name,
				"host":         host,
				"address":      fmt.Sprintf("%s:%d", host, port),
				"ip":           nodeIP,
				"token":        token,
				"sni":          host,
				"serverName":   host,
				"pin_spki":     []string{},
				"line_type":    "direct",
				"isp_affinity": ispAffinity,
				"protocol":     "connect-ip",
				"ech":          ep.ECH(),
				"ech_config":   ep.ECH(),
				"alt_ports":    altPorts,
			}
			if vps != nil {
				srv["purityScore"] = vps.PurityScore
				srv["aiBlocked"] = vps.AIBlocked
				if !vps.AIBlocked && vps.PurityScore >= 90 && !vps.IsWARPEgress {
					isTier1 = true
				}
				if vps.Metrics != nil && vps.Metrics.ProbeOK {
					latScore := float64(vps.Metrics.LatencyMS) / 10.0
					if latScore > 100 {
						latScore = 100
					}
					loadScore = vps.Metrics.CPUPercent*0.4 + vps.Metrics.MemPercent*0.3 + latScore*0.3
				}
			}

			candidates = append(candidates, scoredServer{
				srv:       srv,
				loadScore: loadScore,
				isTier1:   isTier1,
			})
		}
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].loadScore < candidates[j].loadScore
	})

	var allServers []map[string]any
	var tier1Servers []map[string]any
	for _, c := range candidates {
		allServers = append(allServers, c.srv)
		if c.isTier1 {
			tier1Servers = append(tier1Servers, c.srv)
		}
	}

	var servers []map[string]any
	var riskWarning string

	if purpose == "ai" {
		if len(tier1Servers) > 0 {
			servers = tier1Servers
		} else {
			if !allowDegrade {
				return nil, http.StatusServiceUnavailable, fmt.Errorf("TIER1_AI_NODES_EXHAUSTED")
			}
			servers = allServers
			riskWarning = "dirty_ip_degraded"
		}
	} else {
		servers = allServers
	}

	if servers == nil {
		servers = []map[string]any{}
	}

	expireUnix := int64(0)
	if user.IsStaff {
		expireUnix = 0
	} else if !user.ExpireAt.IsZero() {
		expireUnix = user.ExpireAt.Unix()
	} else {
		expireUnix = 0
	}

	// 规则 P9 零非标端口铁律：严格使用标准 443 HTTPS 域名链接，严禁出现非标端口
	subUrl := ""
	slugToUse := user.SubSlug

	if len(servers) > 0 {
		for _, srv := range servers {
			if addr, ok := srv["address"].(string); ok && addr != "" {
				host := addr
				if h, _, err := net.SplitHostPort(addr); err == nil {
					host = h
				}
				if host != "" && net.ParseIP(host) == nil {
					if slugToUse != "" {
						subUrl = fmt.Sprintf("https://%s/sub/%s", host, slugToUse)
						break
					}
				}
			}
		}
	}

	doc := map[string]any{
		"version":          "aero/3.0",
		"userId":           user.Username,
		"slug":             user.SubSlug,
		"sub_url":          subUrl,
		"subUrl":           subUrl,
		"token":            user.SubToken,
		"subTicketSeed":    user.SubTicketSeed,
		"expireAt":         expireUnix,
		"expire_at":        expireUnix,
		"switchStatus":     "on",
		"createdAt":        user.CreatedAt.Unix(),
		"protocolPriority": []string{"connect-ip:443"},
		"servers":          servers,
		"optimization": map[string]any{
			"defaultQoS": "ultra-low-latency",
			"ispMatched": isp,
			"purpose":    purpose,
		},
	}
	if user.IsStaff {
		doc["role"] = "superadmin"
		doc["unrestricted"] = true
	}
	if riskWarning != "" {
		doc["riskWarning"] = riskWarning
	}

	return doc, http.StatusOK, nil
}

func (sb *SubBuilder) writeUserSubscription(w http.ResponseWriter, r *http.Request, user *User, isp, purpose string, allowDegrade bool) {
	doc, status, err := sb.BuildSubscriptionDoc(user, isp, purpose, allowDegrade)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code":  status,
			"error": err.Error(),
		})
		return
	}

	// 动态适配请求方的公网访问域名 (过滤非标端口与纯 IP，自适应反代)
	if r != nil {
		pubHost := r.Header.Get("X-Forwarded-Host")
		if idx := strings.Index(pubHost, ","); idx != -1 {
			pubHost = pubHost[:idx]
		}
		pubHost = strings.TrimSpace(pubHost)
		if pubHost == "" {
			pubHost = r.Host
			if idx := strings.Index(pubHost, ","); idx != -1 {
				pubHost = pubHost[:idx]
			}
			pubHost = strings.TrimSpace(pubHost)
		}
		if h, _, err := net.SplitHostPort(pubHost); err == nil {
			pubHost = h
		}
		if pubHost != "" && net.ParseIP(pubHost) == nil && pubHost != "localhost" && strings.Contains(pubHost, ".") && !strings.Contains(pubHost, ":") && !strings.Contains(pubHost, ",") {
			newSubUrl := fmt.Sprintf("https://%s/sub/%s", pubHost, user.SubSlug)
			doc["sub_url"] = newSubUrl
			doc["subUrl"] = newSubUrl
		}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(doc)
}

// ----------------------------------------------------------------------
// Edge OpenAPI Synchronizer: Sync credentials to Edge via POST /admin/subs
// ----------------------------------------------------------------------

type EdgeUserSubPayload struct {
	Username string `json:"username"`
	Slug     string `json:"slug"`
	Token    string `json:"token"`
	ExpireAt int64  `json:"expire_at"`
}

type EdgeUpsertSubsReq struct {
	Subs []EdgeUserSubPayload `json:"subs"`
}

func (s *VPSService) SyncUsersToEdge(vpsID uint64, users []*User) error {
	if s.eps == nil {
		return fmt.Errorf("no endpoint store")
	}
	ep, ok := s.eps.Get(vpsID)
	if !ok || !ep.Installed || ep.Host == "" {
		return fmt.Errorf("vps %d not installed or has no host", vpsID)
	}

	port := ep.Port
	if port <= 0 {
		port = 443
	}

	var payloads []EdgeUserSubPayload
	for _, u := range users {
		if u == nil || !u.Status || u.SubSlug == "" {
			continue
		}
		exp := int64(0)
		if !u.ExpireAt.IsZero() {
			exp = u.ExpireAt.Unix()
		}
		payloads = append(payloads, EdgeUserSubPayload{
			Username: u.Username,
			Slug:     u.SubSlug,
			Token:    u.SubToken,
			ExpireAt: exp,
		})
	}
	if len(payloads) == 0 {
		return nil
	}

	body, err := json.Marshal(EdgeUpsertSubsReq{Subs: payloads})
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := edgeAuthAcquire(vpsID, port, ep.AdminKey); err != nil {
		return fmt.Errorf("sync subs to vps %d: %w", vpsID, err)
	}
	resp, err := edgeDo(ctx, ep.Host, ep.IP, port, http.MethodPost, "/admin/subs", ep.AdminKey, body, 5*time.Second)
	if err != nil {
		edgeAuthRelease(vpsID, port, ep.AdminKey, edgeAuthNeutral)
		return fmt.Errorf("sync subs to vps %d: %w", vpsID, err)
	}
	_ = resp.Body.Close()
	edgeAuthRelease(vpsID, port, ep.AdminKey, edgeAuthClassify(resp, "/admin/subs"))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("sync subs to vps %d: http %d", vpsID, resp.StatusCode)
	}
	return nil
}

// revokeRetryWait 是撤销的重试退避（第一次立即发送）；revokeRecheckDelay 是“复撤”的延迟；测试可缩短。
var (
	revokeRetryWait    = []time.Duration{0, 2 * time.Second, 10 * time.Second}
	revokeRecheckDelay = 30 * time.Second
)

// errEdgeKeyRejected：节点拒绝了管理密钥（返回伪装站或 401/403）——撤销没有生效，也不该重试。
var errEdgeKeyRejected = errors.New("node rejected the admin key")

type revokeJob struct {
	slugs   []string
	recheck bool // 复撤：删除后的一次补发
}

// EnqueueRevoke 把撤销任务放进队列（不阻塞调用方）。由单个 worker 串行处理：批量删除时不会堆出一堆 goroutine，
// 也不会同时向同一节点发出超过其在途上限（3）的请求。每个任务处理完 revokeRecheckDelay 后再补发一次（复撤）：
// 若同一时刻有一次基于旧用户快照的推送（支付 webhook、手动同步、探测）比撤销晚到节点，被删的用户会被推回去。
func (s *VPSService) EnqueueRevoke(slugs []string) {
	if s == nil || len(slugs) == 0 {
		return
	}
	s.enqueueRevoke(revokeJob{slugs: append([]string(nil), slugs...)})
}

func (s *VPSService) enqueueRevoke(job revokeJob) {
	s.revokeMu.Lock()
	s.revokeQ = append(s.revokeQ, job)
	start := !s.revokeRun
	s.revokeRun = true
	s.revokeMu.Unlock()
	if start {
		go s.revokeWorker()
	}
}

func (s *VPSService) revokeWorker() {
	for {
		s.revokeMu.Lock()
		if len(s.revokeQ) == 0 {
			s.revokeRun = false
			s.revokeMu.Unlock()
			return
		}
		job := s.revokeQ[0]
		s.revokeQ = s.revokeQ[1:]
		s.revokeMu.Unlock()
		s.RemoveUsersFromEdges(job.slugs)
		if !job.recheck {
			slugs := job.slugs
			time.AfterFunc(revokeRecheckDelay, func() { s.enqueueRevoke(revokeJob{slugs: slugs, recheck: true}) })
		}
	}
}

// RemoveUsersFromEdges 通知所有已安装的节点删除这些订阅码对应的用户（经旧 /admin/subs 推送留在节点上的本地副本）。
// 用户在中台被删除/停用/换订阅码时必须调用：中台经 /admin/subs 只会“新增/更新”用户，从不会因为中台删了人而让节点删，
// 不撤销的话节点上的副本（及其 token）会一直有效到订阅到期（真机测试发现：中台删除用户后，用户凭节点上的订阅仍能连）。
// 同步版本（测试与队列 worker 用）：节点暂时不可达或返回 5xx 时按 2 秒、10 秒退避重试；节点拒绝管理密钥（伪装站/401/403）不重试
// 并按“撤销失败”记日志；节点上本来就没有（404）算成功。日志只写节点编号与错误类别，不含订阅码（订阅码等同凭据）。
func (s *VPSService) RemoveUsersFromEdges(slugs []string) {
	if s == nil || s.eps == nil || len(slugs) == 0 {
		return
	}
	for _, ep := range s.eps.List() {
		if !ep.Installed || ep.Host == "" || ep.AdminKey == "" {
			continue
		}
		for _, slug := range slugs {
			if slug == "" {
				continue
			}
			var err error
			for attempt := 0; attempt < len(revokeRetryWait); attempt++ {
				time.Sleep(revokeRetryWait[attempt])
				if err = s.removeUserFromEdge(ep, slug); err == nil || errors.Is(err, errEdgeAuthSuspended) || errors.Is(err, errEdgeKeyRejected) {
					break // 成功；或密钥被拒/被熔断（重试只会加重节点侧封禁风险）
				}
			}
			if err != nil {
				log.Printf("[SYNC] revoke user on vps %d failed: %s", ep.VPSID, safeEdgeErr(err))
				if errors.Is(err, errEdgeAuthSuspended) || errors.Is(err, errEdgeKeyRejected) {
					break // 这个节点的密钥有问题：后面的订阅码也发不出去，不再逐个记同样的日志
				}
			}
		}
	}
}

// safeEdgeErr 返回可以写进日志的错误文字：net/http 的错误（*url.Error）带完整请求地址，里面有 ?slug=<订阅码>，只留操作名与内层错误。
func safeEdgeErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Sprintf("node unreachable (%s: %v)", ue.Op, ue.Err)
	}
	return err.Error()
}

func (s *VPSService) removeUserFromEdge(ep EndpointInfo, slug string) error {
	port := ep.Port
	if port <= 0 {
		port = 443
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if err := edgeAuthAcquire(ep.VPSID, port, ep.AdminKey); err != nil {
		return err
	}
	resp, err := edgeDo(ctx, ep.Host, ep.IP, port, http.MethodDelete, "/admin/subs?slug="+url.QueryEscape(slug), ep.AdminKey, nil, 8*time.Second)
	if err != nil {
		edgeAuthRelease(ep.VPSID, port, ep.AdminKey, edgeAuthNeutral)
		return err
	}
	_ = resp.Body.Close()
	outcome := edgeAuthClassify(resp, "/admin/subs")
	edgeAuthRelease(ep.VPSID, port, ep.AdminKey, outcome)
	switch {
	case outcome == edgeAuthRejected || outcome == edgeAuthRejectedTwice:
		return errEdgeKeyRejected // 伪装站是 200 + text/html：不能当成撤销成功
	case outcome == edgeAuthAccepted || resp.StatusCode == http.StatusNotFound:
		return nil
	}
	return fmt.Errorf("http %d", resp.StatusCode)
}

// forEachUserPage 按页遍历全部用户（每页 pageSize；不再只取前 1000 个）。fn 返回错误时停止。
func forEachUserPage(store UserStore, pageSize int, fn func([]*User) error) error {
	for page := 1; ; page++ {
		users, _, err := store.ListUsers(page, pageSize)
		if err != nil {
			return err
		}
		if len(users) > 0 {
			ptrs := make([]*User, len(users))
			for i := range users {
				ptrs[i] = &users[i]
			}
			if err := fn(ptrs); err != nil {
				return err
			}
		}
		if len(users) < pageSize {
			return nil
		}
	}
}

// userSyncPageSize 是经 /admin/subs 推送时每批的用户数（edge 按条 upsert，分批不改变语义）。
const userSyncPageSize = 500

func (s *VPSService) SyncAllUsersToVPS(vpsID uint64, userStore UserStore) error {
	if userStore == nil {
		return nil
	}
	return forEachUserPage(userStore, userSyncPageSize, func(users []*User) error {
		return s.SyncUsersToEdge(vpsID, users)
	})
}

func (s *VPSService) BroadcastAllUsersToAllEdges(userStore UserStore) {
	if s.eps == nil || userStore == nil {
		return
	}
	for _, ep := range s.eps.List() {
		if ep.Installed && ep.Host != "" {
			if err := s.SyncAllUsersToVPS(ep.VPSID, userStore); err != nil {
				log.Printf("[SYNC] broadcast users to vps %d: %v", ep.VPSID, err)
			}
		}
	}
}

// ----------------------------------------------------------------------
// SNI Matrix Configuration & Manager
// ----------------------------------------------------------------------

const defaultSNIMatrixJSON = `{
  "version": "1.0.0",
  "providers": {
    "china_telecom": {
      "name": "中国电信",
      "default_sni": "edge.microsoft.com",
      "routes": {
        "JP": ["edge.microsoft.com", "gateway.icloud.com", "swdist.apple.com"],
        "HK": ["live.azure.com", "teams.microsoft.com", "edge.microsoft.com"],
        "US": ["edge.microsoft.com", "live.azure.com"],
        "DE": ["edge.microsoft.com", "gateway.icloud.com"],
        "DEFAULT": ["edge.microsoft.com", "gateway.icloud.com"]
      }
    },
    "china_unicom": {
      "name": "中国联通",
      "default_sni": "gateway.icloud.com",
      "routes": {
        "JP": ["gateway.icloud.com", "swdist.apple.com", "edge.microsoft.com"],
        "HK": ["gateway.icloud.com", "edge.microsoft.com"],
        "DE": ["gateway.icloud.com", "edge.microsoft.com"],
        "US": ["gateway.icloud.com", "edge.microsoft.com"],
        "DEFAULT": ["gateway.icloud.com", "edge.microsoft.com"]
      }
    },
    "china_mobile": {
      "name": "中国移动",
      "default_sni": "live.azure.com",
      "routes": {
        "HK": ["live.azure.com", "edge.microsoft.com", "s3.ap-east-1.amazonaws.com"],
        "SG": ["live.azure.com", "edge.microsoft.com"],
        "JP": ["live.azure.com", "swdist.apple.com"],
        "DEFAULT": ["live.azure.com", "edge.microsoft.com"]
      }
    },
    "default": {
      "name": "通用网络",
      "default_sni": "edge.microsoft.com",
      "routes": {
        "DEFAULT": ["edge.microsoft.com", "gateway.icloud.com", "live.azure.com"]
      }
    }
  }
}`

type SNIRouteMap map[string][]string

type SNIProviderConfig struct {
	Name       string      `json:"name"`
	DefaultSNI string      `json:"default_sni"`
	Routes     SNIRouteMap `json:"routes"`
}

type SNIMatrixConfig struct {
	Version   string                       `json:"version"`
	Providers map[string]SNIProviderConfig `json:"providers"`
}

type SNIMatrixManager struct {
	mu     sync.RWMutex
	path   string
	config SNIMatrixConfig
}

func NewSNIMatrixManager(path string) *SNIMatrixManager {
	m := &SNIMatrixManager{path: path}
	_ = json.Unmarshal([]byte(defaultSNIMatrixJSON), &m.config)
	if path != "" {
		_ = m.LoadFile(path)
	}
	return m
}

func (m *SNIMatrixManager) LoadFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var cfg SNIMatrixConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.path = path
	m.config = cfg
	return nil
}

// ECH returns the Encrypted Client Hello configuration if present.
func (ep EndpointInfo) ECH() string {
	return ep.ECHConfig
}
