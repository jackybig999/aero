// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"context"
	"log"
	"time"

	"github.com/aero-protocol/aero/internal/ops"
	"github.com/aero-protocol/aero/internal/pay"
	"github.com/aero-protocol/aero/internal/sub"
)

// maintainEvery 是账务定时任务与下发核对的间隔。
const maintainEvery = time.Minute

// accounts 是装配好的账务与下发；close 停掉定时任务并关库。
type accounts struct {
	service  *pay.Service
	dispatch *sub.Dispatcher
	close    func()
}

// startAccounts 装配账务（pay）与按节点下发（sub）：账务的权益变化即时发布，另定时核对补漏。
func startAccounts(ctx context.Context, dataDir string, issuer *sub.TokenIssuer, nodes func() []sub.DispatchNode) (*accounts, error) {
	store, err := pay.Open(ctx, dataDir)
	if err != nil {
		return nil, err
	}
	closeStore := func() {
		if err := store.Close(); err != nil {
			log.Printf("[PAY] close: %v", err)
		}
	}
	dispatcher, err := sub.OpenDispatcher(ctx, dataDir, issuer, sub.DispatchSource{
		Account: dispatchAccount(store), UIDs: store.UIDs, Nodes: nodes,
	})
	if err != nil {
		closeStore()
		return nil, err
	}
	closeAll := func() {
		if err := dispatcher.Close(); err != nil {
			log.Printf("[DISPATCH] close: %v", err)
		}
		closeStore()
	}
	service, err := pay.NewService(ctx, store, dispatcher.Publish)
	if err != nil {
		closeAll()
		return nil, err
	}

	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(maintainEvery)
		defer t.Stop()
		for {
			if err := service.Maintain(ctx); err != nil && ctx.Err() == nil {
				log.Printf("[PAY] maintain: %v", err)
			}
			if err := dispatcher.Sync(ctx); err != nil && ctx.Err() == nil {
				log.Printf("[DISPATCH] sync: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return &accounts{service: service, dispatch: dispatcher, close: func() {
		cancel()
		<-done
		closeAll()
	}}, nil
}

// dispatchAccount 把账务的权益换成下发需要的账户事实。
func dispatchAccount(store *pay.Store) func(context.Context, string) (sub.DispatchAccount, error) {
	return func(ctx context.Context, uid string) (sub.DispatchAccount, error) {
		e, err := store.Entitlement(ctx, uid)
		if err != nil {
			return sub.DispatchAccount{}, err
		}
		return sub.DispatchAccount{Username: e.Username, Disabled: e.Status != "active", Closed: e.Status == "closed",
			ExpireAt: e.ServiceUntil, PaidUntil: e.PaidUntil, PeriodStart: e.PeriodStart, TrafficLimit: e.TrafficLimit, MaxDevices: e.MaxDevices}, nil
	}
}

// dispatchNodes 把运维的节点登记换成下发的节点清单。
func dispatchNodes(eps *ops.EndpointStore) func() []sub.DispatchNode {
	return func() []sub.DispatchNode {
		var out []sub.DispatchNode
		for _, n := range eps.FeedNodes() {
			out = append(out, sub.DispatchNode(n))
		}
		return out
	}
}
