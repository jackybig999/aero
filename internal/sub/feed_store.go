// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"sync/atomic"
	"time"
)

// FeedNotifyStore 包住 UserStore：每个会改变 C4 下发内容的写操作成功后通知 FeedService 重算该账户
// （停用、到期、删除、订阅增删改、续期、退款）。通知是非阻塞的；漏掉的写路径由每 60 秒的全量对账兜底。
type FeedNotifyStore struct {
	UserStore
	notify atomic.Pointer[func(uint64)]
}

// NewFeedNotifyStore 包装 store；通知函数可稍后经 SetNotifier 设置（FeedService 依赖计量库，创建得更晚）。
func NewFeedNotifyStore(store UserStore) *FeedNotifyStore { return &FeedNotifyStore{UserStore: store} }

// SetNotifier 设置通知函数。
func (s *FeedNotifyStore) SetNotifier(fn func(userID uint64)) { s.notify.Store(&fn) }

func (s *FeedNotifyStore) touch(id uint64) {
	if fn := s.notify.Load(); fn != nil && id != 0 {
		(*fn)(id)
	}
}

// touchSub 通知订阅所属账户（订阅不存在时忽略）。
func (s *FeedNotifyStore) touchSub(subID string) {
	if sub, err := s.UserStore.GetSubscription(subID); err == nil && sub != nil {
		s.touch(sub.UserID)
	}
}

func (s *FeedNotifyStore) CreateUser(u *User) (uint64, error) {
	id, err := s.UserStore.CreateUser(u)
	if err == nil {
		s.touch(id)
	}
	return id, err
}

func (s *FeedNotifyStore) UpdateUser(id uint64, params UpdateUserParams) error {
	err := s.UserStore.UpdateUser(id, params)
	s.touch(id) // 失败也重算一次：部分写入或并发修改都能被纠正
	return err
}

func (s *FeedNotifyStore) DeleteUser(id uint64) error {
	err := s.UserStore.DeleteUser(id)
	s.touch(id)
	return err
}

func (s *FeedNotifyStore) SetStaff(id uint64, isStaff bool) error {
	err := s.UserStore.SetStaff(id, isStaff)
	s.touch(id)
	return err
}

func (s *FeedNotifyStore) SetAssignment(id uint64, from, to Assignment) (bool, error) {
	applied, err := s.UserStore.SetAssignment(id, from, to)
	if applied || err != nil {
		s.touch(id)
	}
	return applied, err
}

func (s *FeedNotifyStore) ExtendExpiry(id uint64, until time.Time) error {
	err := s.UserStore.ExtendExpiry(id, until)
	s.touch(id)
	return err
}

func (s *FeedNotifyStore) SetCredentials(id uint64, slug, token, seed string) error {
	err := s.UserStore.SetCredentials(id, slug, token, seed)
	s.touch(id)
	return err
}

func (s *FeedNotifyStore) Renew(id uint64, planName string, months int32, priceCents int64) (*User, error) {
	u, err := s.UserStore.Renew(id, planName, months, priceCents)
	s.touch(id)
	return u, err
}

func (s *FeedNotifyStore) CreateSubscription(sub *Subscription) error {
	err := s.UserStore.CreateSubscription(sub)
	if sub != nil {
		s.touch(sub.UserID)
	}
	return err
}

func (s *FeedNotifyStore) RenewSubscription(subID string, months int32, priceCents int64, planName string) (*Subscription, error) {
	sub, err := s.UserStore.RenewSubscription(subID, months, priceCents, planName)
	s.touchSub(subID)
	return sub, err
}

func (s *FeedNotifyStore) UpdateSubscription(subID string, status bool, assignedNodes []string) error {
	err := s.UserStore.UpdateSubscription(subID, status, assignedNodes)
	s.touchSub(subID)
	return err
}

func (s *FeedNotifyStore) UpdateSubscriptionSwitch(subID string, switchStatus string) error {
	err := s.UserStore.UpdateSubscriptionSwitch(subID, switchStatus)
	s.touchSub(subID)
	return err
}

func (s *FeedNotifyStore) RevokeSubscriptionForOrder(orderNo, subID string, months int32, now time.Time) (bool, error) {
	applied, err := s.UserStore.RevokeSubscriptionForOrder(orderNo, subID, months, now)
	s.touchSub(subID)
	return applied, err
}

func (s *FeedNotifyStore) DeleteSubscription(subID string) error {
	sub, lookupErr := s.UserStore.GetSubscription(subID) // 删除后就查不到所属账户
	err := s.UserStore.DeleteSubscription(subID)
	if lookupErr == nil && sub != nil {
		s.touch(sub.UserID)
	}
	return err
}
