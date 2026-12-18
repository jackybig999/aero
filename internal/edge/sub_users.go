// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// 本地用户的写原语（ADR-0031 第 3b-2 块）：所有改动都在 SubStore 写锁内完成“读当前值 → 核对 rev → 应用 → 校验 → 先写库 → 再改内存”，
// 并发的两次修改（含旧 /admin/subs 推送）不会基于过期值互相覆盖。

var (
	// errUserExists 用户名或订阅码已存在（EDGE_USER_EXISTS）。
	errUserExists = errors.New("user already exists")
	// errRevMismatch If-Match 与当前 rev 不符（EDGE_PRECONDITION_FAILED）。
	errRevMismatch = errors.New("revision mismatch")
)

// checkNewUserLocked 创建新用户前的唯一性检查（调用方持 s.mu）：订阅码（slug）不得已存在；用户名在本地用户内唯一（大小写不敏感）。
// 库里没有 UNIQUE(username)：旧版本允许同名用户，迁移不能因历史重名失败，所以只对新建与改名在这里强制。
func (s *SubStore) checkNewUserLocked(sub UserSub) error {
	if _, ok := s.meta.UserSubs[sub.Slug]; ok {
		return fmt.Errorf("%w: slug", errUserExists)
	}
	return s.usernameFreeLocked(sub.Username, "")
}

// usernameFreeLocked 报告 name 是否没有被 exceptUID 以外的本地用户使用。
func (s *SubStore) usernameFreeLocked(name, exceptUID string) error {
	for _, u := range s.meta.UserSubs {
		if u.uid() != exceptUID && strings.EqualFold(u.Username, name) {
			return fmt.Errorf("%w: username", errUserExists)
		}
	}
	return nil
}

// CreateUserSub 创建本地用户：同名用户或同订阅码已存在返回 errUserExists（检查与写入在同一把锁内）。返回落库后的用户（含库里生成的 uid）。
func (s *SubStore) CreateUserSub(sub UserSub) (UserSub, error) {
	stored, err := s.upsertUserSub(sub, upsertCreate)
	if err != nil {
		return UserSub{}, err
	}
	s.usersChanged()
	return stored, nil
}

// findByUIDLocked 按 uid 找本地用户（调用方持 s.mu）。
func (s *SubStore) findByUIDLocked(uid string) (UserSub, bool) {
	for _, u := range s.meta.UserSubs {
		if u.uid() == uid {
			return u, true
		}
	}
	return UserSub{}, false
}

// UpdateUserByUID 修改本地用户：expectRev > 0 时必须等于当前 rev（否则 errRevMismatch，不改任何东西）；mutate 在副本上改；
// 改后校验字段范围，改名要求用户名唯一，换订阅码要求新 slug 未被占用且不与管理员订阅冲突；先写库、再改内存。
// 返回改后与改前的值（调用方据此同步 token 与在线会话）。uid 不存在返回 errUserNotFound。
func (s *SubStore) UpdateUserByUID(uid string, expectRev int64, mutate func(*UserSub) error) (updated, prev UserSub, err error) {
	adminSlug := s.AdminSlug()
	s.mu.Lock()
	prev, ok := s.findByUIDLocked(uid)
	if !ok {
		s.mu.Unlock()
		return UserSub{}, UserSub{}, errUserNotFound
	}
	if expectRev > 0 && prev.Rev != expectRev {
		s.mu.Unlock()
		return UserSub{}, UserSub{}, errRevMismatch
	}
	next := prev
	next.Classes = append([]string(nil), prev.Classes...)
	next.Servers = append([]SubServer(nil), prev.Servers...)
	if err := mutate(&next); err != nil {
		s.mu.Unlock()
		return UserSub{}, UserSub{}, err
	}
	next.UID = prev.UID // 不可变
	if err := validateUserSub(next, time.Now()); err != nil {
		s.mu.Unlock()
		return UserSub{}, UserSub{}, err
	}
	if next.Token != prev.Token && s.ndb.isRetiredToken(next.Token) { // 纵深防御：不能把已退役的 token 改回去（目前没有入口会这样做）
		s.mu.Unlock()
		return UserSub{}, UserSub{}, fmt.Errorf("%w: token has been retired by a link rotation", errInvalidUserField)
	}
	if next.Username != prev.Username {
		if err := s.usernameFreeLocked(next.Username, uid); err != nil {
			s.mu.Unlock()
			return UserSub{}, UserSub{}, err
		}
	}
	if next.Slug != prev.Slug {
		if _, taken := s.meta.UserSubs[next.Slug]; taken {
			s.mu.Unlock()
			return UserSub{}, UserSub{}, fmt.Errorf("%w: slug", errUserExists)
		}
		if next.Slug == adminSlug || (s.meta.AdminSlug != "" && next.Slug == s.meta.AdminSlug) {
			s.mu.Unlock()
			return UserSub{}, UserSub{}, fmt.Errorf("%w: slug conflicts with admin subscription", errUserExists)
		}
	}
	stored, err := s.ndb.updateUserByUID(next) // 先写库：失败则内存副本不变
	if err != nil {
		s.mu.Unlock()
		return UserSub{}, UserSub{}, err
	}
	delete(s.meta.UserSubs, prev.Slug)
	s.meta.UserSubs[stored.Slug] = stored
	s.mu.Unlock()
	s.usersChanged()
	return stored, prev, nil
}

// DeleteUserByUID 删除本地用户并返回被删的值；uid 不存在返回 errUserNotFound。计量记录（usage 表）保留：中台按 seq 增量拉取，历史不能丢。
func (s *SubStore) DeleteUserByUID(uid string) (UserSub, error) {
	s.mu.Lock()
	u, ok := s.findByUIDLocked(uid)
	if !ok {
		s.mu.Unlock()
		return UserSub{}, errUserNotFound
	}
	if err := s.ndb.deleteUser(u.Slug); err != nil { // 先写库
		s.mu.Unlock()
		return UserSub{}, err
	}
	delete(s.meta.UserSubs, u.Slug)
	s.mu.Unlock()
	s.usersChanged()
	return u, nil
}

// GetUserByUID 按 uid 取本地用户（只读副本）。
func (s *SubStore) GetUserByUID(uid string) (UserSub, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.findByUIDLocked(uid)
}

// lockUserOps 取得“用户写操作”互斥锁并返回解锁函数：新接口（创建/修改/重置/换码/删除/批量）与旧 /admin/subs 推送、删除共用这一把锁，
// 否则推送可以在 PATCH 落库之后、挂载 token 之前换掉 token，PATCH 再把已撤销的旧 token 挂回去。锁序：userOpMu → s.mu（见各函数）。
func (s *SubStore) lockUserOps() func() {
	s.userOpMu.Lock()
	return s.userOpMu.Unlock
}
