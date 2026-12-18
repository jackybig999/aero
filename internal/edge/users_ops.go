// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// 用户写业务层（ADR-0031 D3，第 3b-2 块）。控制台与中台调用同一批函数（C13 /admin/v1/users…），只是鉴权不同；本文件没有 HTTP。
// 规则：只有 owner=local 的用户能被改（sub 用户返回 errUserNotOwned，唯一例外是踢下线）；所有写操作由 SubStore.userOpMu 串行化（旧 /admin/subs 推送与删除也取同一把锁），
// 因为它们要在改库之后同步 token 与在线会话；真正的“读-核对-写”原子性在 SubStore 的写锁内（UpdateUserByUID）。

var (
	errUserNotOwned = errors.New("user is owned by the center (sub)")
	// errUserCenterManaged：该本地用户的凭据由中台经旧 /admin/subs 推送维护（UserSub.PushedAt），节点上改中台拥有的字段会被下次推送还原，
	// 换订阅码会让中台的推送被拒（旧 token 已退役）。请在中台操作。
	errUserCenterManaged    = errors.New("user is managed by the center push (use the center to change it)")
	errPreconditionRequired = errors.New("If-Match required")
	errNotExtendable        = fmt.Errorf("%w: user has no expiry to extend", errInvalidUserField)
)

var subCodePattern = regexp.MustCompile(`^[a-z0-9]{6}$`)

// UserCreate 是 C13 的 UserCreate（字段名与契约一致）；指针字段 nil = 取 user-defaults。
type UserCreate struct {
	Username          string   `json:"username"`
	Code              string   `json:"code,omitempty"`
	ExpireAt          *int64   `json:"expire_at,omitempty"`
	TrafficLimitBytes *int64   `json:"traffic_limit_bytes,omitempty"`
	MaxDevices        *int     `json:"max_devices,omitempty"`
	Tier              string   `json:"tier,omitempty"`
	Classes           []string `json:"classes,omitempty"`
	Enabled           *bool    `json:"enabled,omitempty"`
}

// UserPatch 是 C13 的 UserPatch：只列要改的字段（nil = 不改）；Classes 指向空切片 = 清空（不限制）。
type UserPatch struct {
	Username          *string   `json:"username,omitempty"`
	Enabled           *bool     `json:"enabled,omitempty"`
	ExpireAt          *int64    `json:"expire_at,omitempty"`
	TrafficLimitBytes *int64    `json:"traffic_limit_bytes,omitempty"`
	MaxDevices        *int      `json:"max_devices,omitempty"`
	Tier              *string   `json:"tier,omitempty"`
	Classes           *[]string `json:"classes,omitempty"`
}

// UserWithLink 是带订阅链接的 User（只在创建、单个详情、换码里返回；链接含订阅码，按凭据对待，不写日志）。
type UserWithLink struct {
	UserView
	Slug   string `json:"slug,omitempty"`
	SubURL string `json:"sub_url,omitempty"`
	token  string // 只在 createUser 的返回值里填（旧控制台创建响应要带 token）；不进任何 JSON
}

// primaryDomainOf 返回订阅链接用的主域名：配置的域名 > advertise_host > 订阅文档里第一个节点 > localhost。
func primaryDomainOf(cfg ServerConfig, sub *SubStore) string {
	if cfg.Domain != "" {
		return cfg.Domain
	}
	if cfg.AdvertiseHost != "" {
		return cfg.AdvertiseHost
	}
	if sub != nil {
		doc := sub.Document()
		if len(doc.Servers) > 0 {
			if doc.Servers[0].Host != "" {
				return doc.Servers[0].Host
			}
			if doc.Servers[0].SNI != "" {
				return doc.Servers[0].SNI
			}
		}
	}
	return "localhost"
}

func (s *Server) primaryDomain() string { return primaryDomainOf(s.cfg, s.subStore) }

func (s *Server) withLink(v UserView, slug string) UserWithLink {
	out := UserWithLink{UserView: v}
	if v.Owner == ownerLocal && slug != "" {
		out.Slug, out.SubURL = slug, FormatZeroPortSubURL(s.primaryDomain(), slug)
	}
	return out
}

// getUserWithLink 返回单个用户详情；local 含订阅链接。
func (s *Server) getUserWithLink(uid string) (UserWithLink, error) {
	v, slug, err := s.getUser(uid)
	if err != nil {
		return UserWithLink{}, err
	}
	return s.withLink(v, slug), nil
}

// ownerOf 判断 uid 属于谁：本地用户、中台账户，都不是则 errUserNotFound。
func (s *Server) ownerOf(uid string) (string, error) {
	if _, ok := s.subStore.GetUserByUID(uid); ok {
		return ownerLocal, nil
	}
	for _, e := range s.accounts.SubEntries() {
		if e.UID == uid {
			return ownerSub, nil
		}
	}
	return "", errUserNotFound
}

// requireLocal 只允许 owner=local：sub 用户返回 errUserNotOwned，不存在返回 errUserNotFound。
func (s *Server) requireLocal(uid string) error {
	owner, err := s.ownerOf(uid)
	if err != nil {
		return err
	}
	if owner != ownerLocal {
		return errUserNotOwned
	}
	return nil
}

// parseIfMatch 解析 If-Match：空 → errPreconditionRequired；"*" → 任意版本（资源存在即可，返回 0）；强校验值 "<rev>" → rev；
// 弱校验值（W/…）与其他格式按不符处理（errRevMismatch）。
func parseIfMatch(h string) (rev int64, err error) {
	h = strings.TrimSpace(h)
	switch {
	case h == "":
		return 0, errPreconditionRequired
	case h == "*":
		return 0, nil
	case len(h) >= 3 && h[0] == '"' && h[len(h)-1] == '"':
		n, perr := strconv.ParseInt(h[1:len(h)-1], 10, 64)
		if perr != nil || n < 1 {
			return 0, errRevMismatch
		}
		return n, nil
	}
	return 0, errRevMismatch
}

// userLabel 是用户 token 在校验器里的标签。
func userLabel(slug string) string { return "user:" + slug }

// syncAfterUserChange 在用户改动落库后：让 token 的有效期跟上到期时间；并立即执行（停用、到期、限额变化会马上断开在线会话，不等 5 秒 tick）。
func (s *Server) syncAfterUserChange(u UserSub) error {
	var err error
	if u.Token != "" && s.tokenStore != nil {
		err = s.tokenStore.MountUserToken(u.Token, userLabel(u.Slug), u.ExpireAt)
		if errors.Is(err, errTokenClassConflict) {
			// 旧用户的 token 与节点主人 token 同一字符串（列表里标 token_conflict）：主人优先，该用户本来就连不上，没有 token 可挂。
			// 用户行的改动已经落库，不能因此报 500（客户端重试还会收到 412）；日志不输出 token 与 slug。
			log.Printf("[USERS] user token collides with an owner token; not mounted (owner wins)")
			err = nil
		}
	}
	s.quicServer.EnforceNow()
	return err
}

// createUser 创建本地用户：只需 username，其余取 user-defaults；返回带订阅链接的用户。
func (s *Server) createUser(req UserCreate) (UserWithLink, error) {
	defer s.subStore.lockUserOps()()
	if !validUsernameRegex.MatchString(req.Username) {
		return UserWithLink{}, fmt.Errorf("%w: username", errInvalidUserField)
	}
	code := req.Code
	if code == "" {
		c, err := randomHexCode(6)
		if err != nil {
			return UserWithLink{}, err
		}
		code = c
	} else if !subCodePattern.MatchString(code) {
		return UserWithLink{}, fmt.Errorf("%w: code must be 6 chars of a-z0-9", errInvalidUserField)
	}
	def := s.userDefaults()
	now := time.Now()
	expireAt := int64(0)
	switch {
	case req.ExpireAt != nil:
		expireAt = *req.ExpireAt
		if expireAt < 0 || (expireAt > 0 && expireAt <= now.Unix()) {
			return UserWithLink{}, fmt.Errorf("%w: expire_at must be 0 (no expiry) or in the future", errInvalidUserField)
		}
	case def.ExpireDays > 0:
		expireAt = now.Add(time.Duration(def.ExpireDays) * 24 * time.Hour).Unix()
	}
	limit := def.TrafficLimitBytes
	if req.TrafficLimitBytes != nil {
		if limit = *req.TrafficLimitBytes; limit < 0 {
			return UserWithLink{}, fmt.Errorf("%w: traffic_limit_bytes must be >= 0", errInvalidUserField)
		}
	}
	devices := def.MaxDevices
	if req.MaxDevices != nil {
		if devices = *req.MaxDevices; devices < 1 || devices > 64 {
			return UserWithLink{}, fmt.Errorf("%w: max_devices %d out of range 1..64", errInvalidUserField, devices)
		}
	}
	token, err := GenerateToken()
	if err != nil {
		return UserWithLink{}, err
	}
	slug := req.Username + code
	stored, err := s.subStore.CreateUserSub(UserSub{
		Username: req.Username, Slug: slug, Token: token, ExpireAt: expireAt, TrafficLimitBytes: limit, CreatedAt: now.Unix(),
		Disabled: req.Enabled != nil && !*req.Enabled, MaxDevices: devices, Tier: req.Tier, Classes: req.Classes,
	})
	if err != nil {
		return UserWithLink{}, err // 唯一性与字段校验在写锁内；失败时没有登记过 token，不留孤儿
	}
	if err := s.syncAfterUserChange(stored); err != nil {
		_, delErr := s.subStore.DeleteUserByUID(stored.uid()) // token 没挂上：撤销刚创建的用户，不留一个连不上的账号
		return UserWithLink{}, errors.Join(fmt.Errorf("register user token: %w", err), delErr)
	}
	out, err := s.getUserWithLink(stored.uid())
	out.token = stored.Token
	return out, err
}

// updateUser 修改本地用户（PATCH）：ifMatch 是 If-Match 头的原文；改动在同一个写锁内核对 rev 并落库。返回改后的用户（不含订阅链接）。
func (s *Server) updateUser(uid, ifMatch string, p UserPatch) (UserView, error) {
	defer s.subStore.lockUserOps()()
	if err := s.requireLocal(uid); err != nil {
		return UserView{}, err
	}
	if p == (UserPatch{}) {
		return UserView{}, fmt.Errorf("%w: empty patch", errInvalidUserField)
	}
	rev, err := parseIfMatch(ifMatch)
	if err != nil {
		return UserView{}, err
	}
	updated, _, err := s.subStore.UpdateUserByUID(uid, rev, func(u *UserSub) error {
		// 中台拥有的字段：真的改了才拒绝（值与当前相同不算，整表单提交的前端改停用/设备数不该因此失败）；改了会被下次推送静默还原
		if u.PushedAt > 0 && ((p.Username != nil && *p.Username != u.Username) || (p.ExpireAt != nil && *p.ExpireAt != u.ExpireAt) ||
			(p.TrafficLimitBytes != nil && *p.TrafficLimitBytes != u.TrafficLimitBytes)) {
			return errUserCenterManaged
		}
		if p.Username != nil {
			if !validUsernameRegex.MatchString(*p.Username) {
				return fmt.Errorf("%w: username", errInvalidUserField)
			}
			u.Username = *p.Username // 只改显示名，不改 slug 与订阅链接
		}
		if p.Enabled != nil {
			u.Disabled = !*p.Enabled
		}
		if p.ExpireAt != nil {
			if *p.ExpireAt < 0 {
				return fmt.Errorf("%w: expire_at must be >= 0", errInvalidUserField)
			}
			u.ExpireAt = *p.ExpireAt
		}
		if p.TrafficLimitBytes != nil {
			if *p.TrafficLimitBytes < 0 {
				return fmt.Errorf("%w: traffic_limit_bytes must be >= 0", errInvalidUserField)
			}
			u.TrafficLimitBytes = *p.TrafficLimitBytes
		}
		if p.MaxDevices != nil {
			if *p.MaxDevices < 1 || *p.MaxDevices > 64 {
				return fmt.Errorf("%w: max_devices %d out of range 1..64", errInvalidUserField, *p.MaxDevices)
			}
			u.MaxDevices = *p.MaxDevices
		}
		if p.Tier != nil {
			u.Tier = *p.Tier
		}
		if p.Classes != nil {
			u.Classes = append([]string(nil), *p.Classes...)
		}
		return nil
	})
	if err != nil {
		return UserView{}, err
	}
	if err := s.syncAfterUserChange(updated); err != nil {
		return UserView{}, fmt.Errorf("sync user token: %w", err)
	}
	v, _, err := s.getUser(uid)
	return v, err
}

// resetTraffic 重置本地用户流量：周期起点 = 现在（历史计量记录保留，中台按 seq 拉取不受影响）；硬限标记立即撤销。
func (s *Server) resetTraffic(uid string) (UserView, error) {
	defer s.subStore.lockUserOps()()
	return s.resetTrafficLocked(uid)
}

func (s *Server) resetTrafficLocked(uid string) (UserView, error) {
	if err := s.requireLocal(uid); err != nil {
		return UserView{}, err
	}
	updated, _, err := s.subStore.UpdateUserByUID(uid, 0, func(u *UserSub) error {
		u.PeriodStart = time.Now().Unix()
		return nil
	})
	if err != nil {
		return UserView{}, err
	}
	s.accounts.ClearOverQuota(updated.uid())
	if err := s.syncAfterUserChange(updated); err != nil {
		return UserView{}, err
	}
	v, _, err := s.getUser(uid)
	return v, err
}

// kickUser 断开该用户当前全部连接（账户状态不变，用户可立即重连）；local 与 sub 都允许。返回断开的 QUIC 连接数。
func (s *Server) kickUser(uid string) (int, error) {
	defer s.subStore.lockUserOps()()
	if _, err := s.ownerOf(uid); err != nil {
		return 0, err
	}
	return s.quicServer.connTracker.CloseAccount(uid, s.accounts.UIDForToken), nil
}

// deleteUser 删除本地用户：先删库，再撤销 token，再断开在线会话。计量记录保留。
func (s *Server) deleteUser(uid string) error {
	defer s.subStore.lockUserOps()()
	return s.deleteUserLocked(uid)
}

func (s *Server) deleteUserLocked(uid string) error {
	if err := s.requireLocal(uid); err != nil {
		return err
	}
	u, err := s.subStore.DeleteUserByUID(uid)
	if err != nil {
		return err
	}
	if u.Token != "" && s.tokenStore != nil {
		s.tokenStore.RemoveUser(u.Token)
	}
	s.quicServer.connTracker.CloseAccount(u.uid(), s.accounts.UIDForToken)
	s.quicServer.EnforceNow()
	return nil
}

// rotateLink 更换本地用户的订阅码**并同时更换 token**：slug = 当前 username + 新的 6 位码，旧链接立即失效；token 也换成新的随机值，
// 旧 token 立即撤销、在线的旧连接被断开——订阅链接里就带着 token，只换链接不换 token 的话，泄露方手里的 token 仍然有效。
// 代价：该用户的所有设备要重新取订阅（客户端会提示重新导入），这是预期行为。uid、历史计量、到期、限额都不变。
func (s *Server) rotateLink(uid string) (UserWithLink, error) {
	defer s.subStore.lockUserOps()()
	if err := s.requireLocal(uid); err != nil {
		return UserWithLink{}, err
	}
	newToken, err := GenerateToken()
	if err != nil {
		return UserWithLink{}, err
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ { // 新 slug 撞上已有的概率可以忽略，仍重试几次而不是直接失败
		code, err := randomHexCode(6)
		if err != nil {
			return UserWithLink{}, err
		}
		updated, prev, err := s.subStore.UpdateUserByUID(uid, 0, func(u *UserSub) error {
			if u.PushedAt > 0 {
				return errUserCenterManaged // 中台仍会用旧订阅码与旧 token 推送：旧 token 已退役，推送会被拒，且中台发给用户的订阅里是已失效的旧 token
			}
			u.Slug = u.Username + code
			u.Token = newToken
			for i := range u.Servers { // 订阅文档里每个节点条目都带着用户的 token（输出时也会统一覆盖成用户 token），库里一起换成新的
				u.Servers[i].Token = newToken
			}
			return nil
		})
		if errors.Is(err, errUserExists) {
			lastErr = err
			continue
		}
		if err != nil {
			return UserWithLink{}, err
		}
		// 先撤销旧 token，再挂新 token 并执行（EnforceNow 才会断开仍持有旧 token 的连接）
		if prev.Token != "" && prev.Token != updated.Token && s.tokenStore != nil {
			s.tokenStore.RemoveUser(prev.Token)
		}
		if err := s.syncAfterUserChange(updated); err != nil {
			return UserWithLink{}, err
		}
		return s.getUserWithLink(uid)
	}
	return UserWithLink{}, lastErr
}

// BatchResult 是批量操作里单项的结果。
type BatchResult struct {
	UID  string `json:"uid"`
	OK   bool   `json:"ok"`
	Code string `json:"code,omitempty"`
}

var errInvalidBatch = errors.New("invalid batch request")

// batchUsers 批量操作本地用户（enable|disable|extend|reset-traffic|delete）：逐项返回，单项失败不影响其他项。
// extend：在当前到期时间上顺延 days 天（已过期的从现在起算）；不限期（expire_at=0）的用户没有可顺延的到期时间，该项 ok=false。
func (s *Server) batchUsers(op string, uids []string, days int) ([]BatchResult, error) {
	switch op {
	case "enable", "disable", "extend", "reset-traffic", "delete":
	default:
		return nil, fmt.Errorf("%w: op %q", errInvalidBatch, op)
	}
	if len(uids) < 1 || len(uids) > 200 {
		return nil, fmt.Errorf("%w: uids must have 1..200 items", errInvalidBatch)
	}
	if op == "extend" && (days < 1 || days > 3650) {
		return nil, fmt.Errorf("%w: days must be 1..3650 for extend", errInvalidBatch)
	}
	seen := make(map[string]bool, len(uids))
	for _, u := range uids {
		if seen[u] { // 重复项会让 extend 顺延两次、delete 第二次报不存在：直接拒绝，不猜意图
			return nil, fmt.Errorf("%w: duplicate uid", errInvalidBatch)
		}
		seen[u] = true
	}
	defer s.subStore.lockUserOps()()
	out := make([]BatchResult, 0, len(uids))
	for _, uid := range uids {
		var err error
		switch op {
		case "enable", "disable":
			err = s.requireLocal(uid)
			if err == nil {
				var updated UserSub
				if updated, _, err = s.subStore.UpdateUserByUID(uid, 0, func(u *UserSub) error { u.Disabled = op == "disable"; return nil }); err == nil {
					err = s.syncAfterUserChange(updated)
				}
			}
		case "extend":
			err = s.requireLocal(uid)
			if err == nil {
				var updated UserSub
				if updated, _, err = s.subStore.UpdateUserByUID(uid, 0, func(u *UserSub) error {
					if u.PushedAt > 0 {
						return errUserCenterManaged
					}
					if u.ExpireAt == 0 {
						return errNotExtendable
					}
					base := max(u.ExpireAt, time.Now().Unix())
					u.ExpireAt = base + int64(days)*86400
					return nil
				}); err == nil {
					err = s.syncAfterUserChange(updated)
				}
			}
		case "reset-traffic":
			_, err = s.resetTrafficLocked(uid)
		case "delete":
			err = s.deleteUserLocked(uid)
		}
		r := BatchResult{UID: uid, OK: err == nil}
		if err != nil {
			_, r.Code = userErrorStatus(err)
		}
		out = append(out, r)
	}
	return out, nil
}

// setUserDefaults 修改新用户缺省值与提醒阈值：先校验，再原子写入配置文件，成功后才改内存。
func (s *Server) setUserDefaults(d UserDefaults) (UserDefaults, error) {
	if err := d.validate(); err != nil {
		return UserDefaults{}, err
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if err := persistServerConfig(s.cfg.ConfigPath, map[string]any{"user_defaults": d}); err != nil {
		return UserDefaults{}, fmt.Errorf("persist user_defaults: %w", err)
	}
	s.cfg.UserDefaults = &d
	return d, nil
}

// userErrorStatus 把用户业务错误映射为 HTTP 状态与错误码（api/errors.yaml）。
func userErrorStatus(err error) (int, string) {
	switch {
	case errors.Is(err, errUserNotFound):
		return http.StatusNotFound, "EDGE_USER_NOT_FOUND"
	case errors.Is(err, errUserNotOwned):
		return http.StatusForbidden, "EDGE_USER_NOT_OWNED"
	case errors.Is(err, errUserExists):
		return http.StatusConflict, "EDGE_USER_EXISTS"
	case errors.Is(err, errUserCenterManaged):
		return http.StatusConflict, "EDGE_USER_CENTER_MANAGED"
	case errors.Is(err, errRevMismatch):
		return http.StatusPreconditionFailed, "EDGE_PRECONDITION_FAILED"
	case errors.Is(err, errPreconditionRequired):
		return http.StatusPreconditionRequired, "EDGE_PRECONDITION_REQUIRED"
	case errors.Is(err, errInvalidUserField), errors.Is(err, errInvalidUserDefaults), errors.Is(err, errInvalidUserQuery), errors.Is(err, errInvalidBatch):
		return http.StatusBadRequest, "EDGE_BAD_REQUEST"
	}
	return http.StatusInternalServerError, "EDGE_INTERNAL"
}
