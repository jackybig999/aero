// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 游戏名单同步（契约 C15，ADR-0028）：与直连名单（C8）同一批来源、同一套鉴权与证书校验，只是路径不同。
// 先校验、再落盘、最后替换内存名单；任何一步失败都不动现有名单。

const gameDataAPIPath = "/api/v1/geodata/game"

var errGameSyncBusy = errors.New("game rules sync already in progress")

// gameSources 由直连名单的来源推出游戏名单的来源（把路径后缀换掉；来源不是标准路径的跳过）。
func gameSources(srcs []geoSource) []geoSource {
	var out []geoSource
	for _, s := range srcs {
		if strings.HasSuffix(s.url, geoDataAPIPath) {
			s.url = strings.TrimSuffix(s.url, geoDataAPIPath) + gameDataAPIPath
			out = append(out, s)
		}
	}
	return out
}

// gameCurrentETag 读上次落盘的 ETag；下发文件不存在时不带。
func (e *Engine) gameCurrentETag() string {
	if _, err := os.Stat(filepath.Join(geoDataDir(), gameRulesFileName)); err != nil {
		return "" // 下发文件不在：不能带 If-None-Match，否则 304 后永远拿不到内容
	}
	b, err := os.ReadFile(filepath.Join(geoDataDir(), gameETagFileName))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// SyncGameRules 从节点同步游戏名单。返回 (是否有更新, 错误)。依次尝试各来源，第一个成功即止。
func (e *Engine) SyncGameRules(ctx context.Context) (bool, error) {
	if !e.gameSyncMu.TryLock() {
		return false, errGameSyncBusy
	}
	defer e.gameSyncMu.Unlock()

	srcs := gameSources(e.geoSources())
	if len(srcs) == 0 {
		return false, errNoGeoSource
	}
	currentETag := e.gameCurrentETag()
	var failures []string
	fail := func(src geoSource, reason string) { // 与直连名单一致：候选端口的失败不记
		if !src.alt {
			failures = append(failures, fmt.Sprintf("%s: %s", src.url, reason))
		}
	}
	for _, src := range expandGeoPorts(srcs) {
		if ctx.Err() != nil {
			failures = append(failures, ctx.Err().Error())
			break
		}
		body, etag, notModified, err := e.fetchGeoSource(ctx, src, currentETag)
		if err != nil {
			fail(src, err.Error())
			continue
		}
		if notModified {
			return false, nil
		}
		if len(body) > gameRulesMaxBytes {
			fail(src, fmt.Sprintf("body exceeds %d bytes limit", gameRulesMaxBytes))
			continue
		}
		// 先校验：没有任何有效规则就拒绝，绝不用空数据冲掉现有名单
		if parseGameRules(body) == nil {
			fail(src, "no valid game rules in response")
			continue
		}
		dir := geoDataDir()
		if err := writeGeoFileAtomic(dir, gameRulesFileName, body, 0o644); err != nil {
			return false, fmt.Errorf("write game rules: %w", err)
		}
		if err := writeGeoFileAtomic(dir, gameETagFileName, []byte(etag), 0o644); err != nil {
			log.Printf("[GAMEDATA] write etag failed (next sync will refetch): %v", err)
		}
		n, rerr := e.reloadGameRules()
		if rerr != nil {
			log.Printf("[GAMEDATA] reload after sync: %v", rerr)
		}
		log.Printf("[GAMEDATA] updated: %d rules (downloaded + local) from %s", n, src.url)
		return true, nil
	}
	return false, fmt.Errorf("game rules sync failed: %s", strings.Join(failures, "; "))
}

// startGameRulesAutoSync 启动游戏名单的后台同步：首次尽快（需订阅里已有节点），之后每 geoSyncInterval；
// 失败按 geoRetryMin 起指数退避到 geoRetryMax。独立于直连名单：互不占用对方的超时与退避。协程随 ctx 退出。
func (e *Engine) startGameRulesAutoSync(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	e.gameLoopDone = done
	go func() {
		defer close(done)
		next := geoFirstDelay
		backoff := geoRetryMin
		for {
			t := time.NewTimer(next)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			sctx, cancel := context.WithTimeout(ctx, geoPerTryLimit*geoMaxSources)
			_, err := e.SyncGameRules(sctx)
			cancel()
			switch {
			case errors.Is(err, errNoGeoSource): // 订阅还没载入：稍后再看
				next = geoNoSourceWait
			case errors.Is(err, errGameSyncBusy):
				next = geoRetryMin
			case err != nil:
				log.Printf("[GAMEDATA] sync failed (retry in %v): %v", backoff, err)
				next = backoff
				if backoff *= 4; backoff > geoRetryMax {
					backoff = geoRetryMax
				}
			default:
				backoff = geoRetryMin
				next = geoSyncInterval
			}
		}
	}()
	return done
}
