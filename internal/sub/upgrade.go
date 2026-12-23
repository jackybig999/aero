// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

// 一键逐台升级（ADR-0034 批次 4）：把版本与中台不同的节点依次装成中台版本，任一台失败就停，
// 免得一个坏版本把所有节点都换掉。

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// 版本查询的预算：单节点与整批。整批要在服务端写超时之内。
const (
	versionQueryTimeout = 15 * time.Second
	versionScanTimeout  = 25 * time.Second
)

var (
	errUpgradeRunning = errors.New("已有批量升级在进行")
	upgradeRunning    atomic.Bool
)

type upgradeTarget struct {
	VPSID uint64 `json:"vps_id"`
	Name  string `json:"name"`
}

// outdatedNodes 返回需要升级的已安装节点。版本以节点当场自报为准：登记的版本在升级失败时可能已经
// 写成了新版本。问不到版本的也算上，升级时会给出原因。ctx 到期时整批作废，免得把没问到的节点当成旧版本。
func (s *VPSService) outdatedNodes(ctx context.Context) ([]upgradeTarget, error) {
	hosts, err := s.store.List()
	if err != nil {
		return nil, fmt.Errorf("list vps: %w", err)
	}
	outdated := make([]bool, len(hosts))
	sem := make(chan struct{}, healthWorkers)
	var wg sync.WaitGroup
	for i, h := range hosts {
		ep, ok := s.eps.Get(h.ID)
		if !ok || !ep.Installed {
			continue
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			one, cancel := context.WithTimeout(ctx, versionQueryTimeout)
			defer cancel()
			var st edgeRemoteStatus
			err := s.eps.call(one, &ep, http.MethodGet, "/admin/v1/status", nil, &st)
			outdated[i] = err != nil || st.Version != s.version
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("查询节点版本超时，没有开始升级: %w", err)
	}
	var out []upgradeTarget
	for i, h := range hosts {
		if outdated[i] {
			out = append(out, upgradeTarget{VPSID: h.ID, Name: h.Name})
		}
	}
	return out, nil
}

// runUpgrade 依次升级；install 返回任务号与是否成功。返回升级成功的台数。
func runUpgrade(targets []upgradeTarget, install func(upgradeTarget) (uint64, error)) int {
	for i, t := range targets {
		taskID, err := install(t)
		if err != nil {
			msg := fmt.Sprintf("批量升级在 %s 停止，其余 %d 台未升级: %v", t.Name, len(targets)-i-1, err)
			log.Printf("[UPGRADE] vps %d: %s", t.VPSID, msg)
			globalTaskManager.AppendLog(taskID, msg)
			return i
		}
	}
	log.Printf("[UPGRADE] %d nodes upgraded", len(targets))
	return len(targets)
}

// upgradeNode 在当前协程里跑完一台节点的安装任务（端口沿用登记值）。
func (s *VPSService) upgradeNode(t upgradeTarget) (uint64, error) {
	task, run, err := s.prepareInstall(t.VPSID, 0, t.Name)
	if err != nil {
		return 0, err
	}
	run()
	done, ok := globalTaskManager.Get(task.ID)
	if !ok || done.Status != "success" {
		return task.ID, fmt.Errorf("安装任务 #%d 没有成功", task.ID)
	}
	return task.ID, nil
}

// StartUpgradeAll 在后台逐台升级，返回这次要升级的节点。同时只有一批。
func (s *VPSService) StartUpgradeAll() ([]upgradeTarget, error) {
	if s.eps == nil {
		return nil, errors.New("no endpoint store")
	}
	if !upgradeRunning.CompareAndSwap(false, true) {
		return nil, errUpgradeRunning
	}
	// 不用请求的 ctx：管理员刷新页面不能让查询中途取消
	ctx, cancel := context.WithTimeout(context.Background(), versionScanTimeout)
	defer cancel()
	targets, err := s.outdatedNodes(ctx)
	if err != nil || len(targets) == 0 {
		upgradeRunning.Store(false)
		return targets, err
	}
	go func() { // 一个协程，跑完列表即退出；每一步都有超时
		defer upgradeRunning.Store(false)
		runUpgrade(targets, s.upgradeNode)
	}()
	return targets, nil
}

// UpgradeAll 处理 POST /api/v1/aero/upgrade-all/（仅管理员）。
func (h *AeroHandler) UpgradeAll(w http.ResponseWriter, _ *http.Request) {
	targets, err := h.svc.StartUpgradeAll()
	switch {
	case errors.Is(err, errUpgradeRunning):
		writeJSON(w, http.StatusConflict, errResp(1005, err.Error()))
	case errors.Is(err, context.DeadlineExceeded): // 原因给管理员看：多半是连不上的节点太多
		log.Printf("[UPGRADE] %v", err)
		writeJSON(w, http.StatusGatewayTimeout, errResp(1006, err.Error()))
	case err != nil:
		log.Printf("[UPGRADE] %v", err)
		writeJSON(w, http.StatusInternalServerError, errResp(1006, "internal error"))
	default:
		if targets == nil {
			targets = []upgradeTarget{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": map[string]any{"nodes": targets}})
	}
}
