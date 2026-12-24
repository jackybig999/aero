// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"golang.org/x/time/rate"

	"github.com/aero-protocol/aero/internal/client"
)

// urlInText 匹配错误文本里的网址。
var urlInText = regexp.MustCompile(`https?://[^\s"']+`)

// withoutURLs 去掉文本里的网址：net/http 的错误带完整订阅地址（路径里含订阅标识），不能回给界面。
func withoutURLs(s string) string { return urlInText.ReplaceAllString(s, "<订阅地址>") }

var (
	connectLimiter = rate.NewLimiter(rate.Every(100*time.Millisecond), 10) // 10 burst, 10 RPS on localhost
	probeLimiter   = rate.NewLimiter(rate.Every(100*time.Millisecond), 10) // 10 burst
)

//go:embed ui/*
var uiEmbed embed.FS

// subReuseMaxAge 是点“连接”时复用已导入订阅的最长间隔；超过则重新拉取。
const subReuseMaxAge = 10 * time.Minute

func main() {
	showVer := flag.Bool("version", false, "print version and exit")
	listenAddr := flag.String("listen", "127.0.0.1:55555", "mixed proxy address (SOCKS5/HTTP CONNECT)")
	apiAddr := flag.String("api", "127.0.0.1:19877", "client control API and UI address")
	subURL := flag.String("sub", "", "subscription URL (https)")
	mode := flag.String("mode", "tun", "operating mode: tun | sysproxy (alias: socks = local proxy only, host untouched)")
	headless := flag.Bool("headless", false, "run in headless mode without GUI window")
	flag.Parse()

	if *showVer {
		fmt.Printf("aero-client %s (protocol=%s)\n", client.ClientVersion, client.Protocol)
		return
	}

	// 日志文件（脱敏）。失败只告警，不影响客户端运行。
	if closeLog, err := setupLogFile(client.GetDataDir(), *headless); err != nil {
		log.Printf("[CLIENT] log file unavailable: %v", err)
	} else {
		defer closeLog()
	}

	// 自监控：记录本进程 CPU，持续偏高时自动抓剖析（见 internal/client/selfmon.go）。
	selfCtx, stopSelf := context.WithCancel(context.Background())
	defer stopSelf()
	client.StartSelfMonitor(selfCtx, client.GetDataDir())

	runMode, err := client.NormalizeMode(*mode)
	if err != nil {
		fatalf("[CLIENT] %v", err)
	}
	*mode = runMode

	// 排查“换了一台机器/一个环境就不行”所需的基本信息：系统版本、是否提权（创建虚拟网卡需要管理员）
	log.Printf("[CLIENT] host: %s, elevated=%v", client.HostDescription(), client.ProcessElevated())
	log.Printf("[CLIENT] initializing AERO client v%s (api=%s, listen=%s, mode=%s)...", client.ClientVersion, *apiAddr, *listenAddr, *mode)

	eng := client.NewEngine()
	eng.SetListenAddr(*listenAddr)
	eng.SetMode(*mode)
	// 被同账号较新设备顶替而熔断时，没有别的事件会刷新托盘图标，这里主动刷新
	eng.SetOnDeviceKicked(func() {
		st := eng.GetState()
		UpdateTrayIcon(st.Mode, st.Connected)
	})

	// 启动 127.0.0.1:55555 进程级常驻混合代理 (SOCKS5/HTTP CONNECT)，不随 VPN 建连断开而变动
	if err := eng.StartResidentMixedProxy(*listenAddr); err != nil {
		log.Printf("[CLIENT] warning: failed to start resident mixed proxy on %s: %v", *listenAddr, err)
	} else {
		log.Printf("[CLIENT] resident mixed proxy listening on %s (permanent daemon)", eng.GetListenAddr())
	}

	// 国内直连规则：先加载上次下载的副本，再在后台从节点自动同步（订阅载入后开始，每 24h 刷新）
	eng.StartGeoDataAutoSync()

	if *subURL != "" {
		if _, err := eng.LoadAndApplySubscription(*subURL); err != nil {
			log.Printf("[CLIENT] initial subscription load failed (see the [SUB] log for the cause)")
		} else {
			log.Printf("[CLIENT] initial subscription loaded")
		}
	}

	uiFS, err := fs.Sub(uiEmbed, "ui")
	if err != nil {
		fatalf("[CLIENT] failed to extract embedded ui: %v", err)
	}

	tokenBytes := make([]byte, 16)
	_, _ = rand.Read(tokenBytes)
	sessionToken := hex.EncodeToString(tokenBytes)

	// 将 sessionToken 写入系统标准临时/运行时目录，权限 0644 允许非 root 套壳 UI 读取鉴权
	tokenDir := filepath.Join(os.TempDir(), "aeroprot")
	_ = os.MkdirAll(tokenDir, 0755)
	// 清理崩溃或被强杀进程遗留的 token 文件（仅删除 PID 已不存在的）
	cleanOrphanTokens(tokenDir, os.Getpid(), isProcessAlive)
	tokenPath := filepath.Join(tokenDir, fmt.Sprintf("session-%d.token", os.Getpid()))
	_ = os.WriteFile(tokenPath, []byte(sessionToken), 0644)
	setOwnTokenPath(tokenPath)

	mux := http.NewServeMux()

	// 1. 探活与健康检查白名单 (Rule P6 & U8: 双路由兼容)
	healthHandler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("OK\n"))
	}
	mux.HandleFunc("/healthz", healthHandler)
	mux.HandleFunc("/health", healthHandler)

	// 2. 状态查询 (SEC-03: 白名单脱敏输出)
	mux.HandleFunc("/api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		st := eng.GetState()
		resp := map[string]any{
			"connected":      st.Connected,
			"starting":       st.Starting,
			"stopping":       st.Stopping,
			"last_error":     st.LastError,
			"error_code":     st.ErrorCode,
			"conflict_vpn":   st.ConflictVPN,
			"mode":           st.Mode,
			"listen":         st.Listen,
			"active_node":    st.ActiveNode,
			"active_sni":     st.ActiveSNI,
			"actual_port":    st.ActualPort,
			"nodes_count":    st.NodesCount,
			"version":        st.Version,
			"node":           st.Node,
			"sni":            st.SNI,
			"isp":            st.ISP,
			"isp_name":       st.ISPName,
			"rtt_ms":         st.RttMs,
			"probe_ok":       st.ProbeOk,
			"probe_ms":       st.ProbeMs,
			"geo_rule_count": st.GeoRuleCount,
			"geo_updated_at": st.GeoUpdatedAt,
			"geo_error":      st.GeoError,

			"resident_listening": st.ResidentListening,
			"resident_fallback":  st.ResidentFallback,
			"degraded":           st.Degraded,
			"degraded_reason":    st.DegradedReason,
		}
		_ = json.NewEncoder(w).Encode(resp)
	})

	// 2b. TUN 虚拟网卡冲撞状态检查 (前置防呆与弹窗指引)
	mux.HandleFunc("/api/v1/tun/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		conflict, vpnName, err := client.DetectThirdPartyTUN()
		errMsg := ""
		if err != nil {
			errMsg = err.Error()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":   "ok",
			"conflict": conflict,
			"vpn":      vpnName,
			"error":    errMsg,
			"mode":     eng.GetMode(),
		})
	})

	// 2c. 链式代理配置 (静态住宅出口净化；GET/POST 绝不回传密码)
	mux.HandleFunc("/api/v1/chain/config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			var req client.ChainProxyUpdateRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, `{"status":"error","error":"invalid json body"}`, http.StatusBadRequest)
				return
			}
			pub, err := eng.UpdateChainProxyConfig(req)
			if err != nil {
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "error", "error": err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "config": pub})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "config": eng.GetChainProxyPublicConfig()})
	})

	// 2b. 读取已保存的订阅地址（界面启动时用；WebView2 的 localStorage 不跨启动保留）
	mux.HandleFunc("/api/v1/subscription", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "sub": client.LoadSavedSubscription()})
	})

	// 3. 订阅导入
	mux.HandleFunc("/api/v1/import", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Sub string `json:"sub"`
			// Reuse 为真时，同一订阅在最近 10 分钟内已成功导入则直接复用，不再走网络（点“连接”时用）。
			Reuse bool `json:"reuse"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Sub == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "error", "error": "empty subscription URL"})
			return
		}
		// 订阅地址保存到数据目录：输入的与已保存的不同就覆盖，下次启动自动读回（日志不写地址，路径里含订阅标识）。
		// 先于拉取保存：网络一时不通时，使用者输入的地址也不会丢。
		if changed, serr := client.SaveSubscriptionURL(req.Sub); serr != nil {
			log.Printf("[CLIENT] subscription URL not saved: %v", serr)
		} else if changed {
			log.Printf("[CLIENT] subscription URL saved to the data directory (changed)")
		}
		if req.Reuse {
			if n, ok := eng.ReuseAppliedSubscription(req.Sub, subReuseMaxAge); ok {
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "nodes": n, "reused": true})
				return
			}
		}
		tImport := time.Now()
		applied, err := eng.LoadAndApplySubscription(req.Sub)
		if err != nil {
			log.Printf("[API] import failed after %v", time.Since(tImport).Round(time.Millisecond))
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "error", "error": withoutURLs(err.Error())})
			return
		}
		log.Printf("[API] import ok in %v (nodes=%d)", time.Since(tImport).Round(time.Millisecond), len(applied.Servers))
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok",
			"nodes":  len(applied.Servers),
		})
	})

	// 4. 切换工作模式 (前置探测防冲撞、严格模式校验、故障原子恢复)
	mux.HandleFunc("/api/v1/mode", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !connectLimiter.Allow() {
			http.Error(w, `{"status":"error","code":"RATE_LIMITED","msg":"too many requests"}`, http.StatusTooManyRequests)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Mode string `json:"mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "error", "error": "invalid json body"})
			return
		}
		targetMode := strings.TrimSpace(req.Mode)
		if targetMode != "sysproxy" && targetMode != "tun" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "error",
				"error":  fmt.Sprintf("unsupported mode: %q (only 'tun' or 'sysproxy' allowed)", targetMode),
				"mode":   eng.GetMode(),
			})
			return
		}

		prevMode := eng.GetMode()
		if targetMode == prevMode {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "mode": targetMode})
			return
		}

		curSt := eng.GetState()
		if (curSt.Connected || curSt.Starting) && targetMode == "tun" {
			conflict, vpnName, err := client.DetectThirdPartyTUN()
			if err != nil {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status": "error",
					"error":  fmt.Sprintf("检测第三方 TUN 失败: %v", err),
					"mode":   prevMode,
				})
				return
			}
			if conflict {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status": "error",
					"code":   "CONFLICT_TUN",
					"vpn":    vpnName,
					"error":  (&client.ErrConflictingTUN{VPNName: vpnName}).Error(),
					"mode":   prevMode,
				})
				return
			}
		}

		needRestart, ticket := eng.PrepareModeSwitch(targetMode)
		if !needRestart {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "mode": targetMode})
			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"status": "switching", "mode": targetMode})
		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					log.Printf("[CLIENT] recover mode switch panic: %v", rec)
					stopAfterPanic(eng)
				}
			}()
			err := eng.Restart(ticket)
			rollbackFailedModeSwitch(eng, prevMode, err)
			st := eng.GetState()
			UpdateTrayIcon(st.Mode, st.Connected)
		}()
	})

	// 5. 启动隧道连接 (非阻塞异步启动，彻底保障 Win32 UI 消息泵 0ms 阻塞)
	mux.HandleFunc("/api/v1/connect", postOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !connectLimiter.Allow() {
			http.Error(w, `{"status":"error","code":"RATE_LIMITED","msg":"too many requests"}`, http.StatusTooManyRequests)
			return
		}
		st := eng.GetState()
		if st.Connected {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":      "ok",
				"active_node": st.ActiveNode,
				"actual_port": st.ActualPort,
			})
			return
		}
		if st.Starting {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "starting",
			})
			return
		}

		ticket := eng.RequestStart()
		log.Printf("[API] connect accepted (ticket=%d)", ticket)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "starting",
		})

		// 异步启动引擎，保证 Win32 UI 消息泵 0ms 阻塞，界面随时可响应拖动与中断
		go func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[CLIENT] recover connect panic: %v", r)
					stopAfterPanic(eng)
				}
			}()

			if eng.IsStopping() {
				log.Printf("[API] connect waits for the previous stop to finish")
				deadline := time.Now().Add(28 * time.Second)
				for eng.IsStopping() {
					if time.Now().After(deadline) {
						eng.ClearStartPending(ticket)
						eng.SetLastError("timeout waiting for previous stop to finish")
						return
					}
					time.Sleep(50 * time.Millisecond)
				}
			}

			if err := eng.StartWith(ticket); err != nil && !errors.Is(err, client.ErrStartAborted) && !errors.Is(err, context.Canceled) && !errors.Is(err, client.ErrEngineClosed) {
				log.Printf("[CLIENT] background connect finished with err: %v", err)
			}
			curSt := eng.GetState()
			UpdateTrayIcon(curSt.Mode, curSt.Connected)
		}()
	}))

	// 5b. 中断/取消正在进行的启动流程
	mux.HandleFunc("/api/v1/cancel", postOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		wasActive := eng.BeginStop()
		if wasActive || eng.IsStopping() {
			go func() {
				defer func() {
					if rec := recover(); rec != nil {
						log.Printf("[CLIENT] recover cancel panic: %v", rec)
					}
				}()
				_ = eng.Stop()
				st := eng.GetState()
				UpdateTrayIcon(st.Mode, st.Connected)
			}()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "state": "stopping"})
	}))

	// 6. 断开隧道连接 (非阻塞异步停止，Win32 UI 消息泵 0ms 阻塞)
	mux.HandleFunc("/api/v1/disconnect", postOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !connectLimiter.Allow() {
			http.Error(w, `{"status":"error","code":"RATE_LIMITED","msg":"too many requests"}`, http.StatusTooManyRequests)
			return
		}
		wasActive := eng.BeginStop()
		if wasActive || eng.IsStopping() {
			go func() {
				defer func() {
					if rec := recover(); rec != nil {
						log.Printf("[CLIENT] recover disconnect panic: %v", rec)
					}
				}()
				_ = eng.Stop()
				st := eng.GetState()
				UpdateTrayIcon(st.Mode, st.Connected)
			}()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "state": "stopping"})
	}))

	// 7. 快速连通性探针 (真实度量，消灭假数据)
	mux.HandleFunc("/api/v1/probe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !probeLimiter.Allow() {
			http.Error(w, `{"status":"error","code":"RATE_LIMITED","msg":"too many requests"}`, http.StatusTooManyRequests)
			return
		}
		st := eng.GetState()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": st.Connected && st.RttMs > 0,
			"ms": st.RttMs,
		})
	})

	// 8. 真实链路延迟二测探针
	mux.HandleFunc("/api/v1/ping", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !probeLimiter.Allow() {
			http.Error(w, `{"status":"error","code":"RATE_LIMITED","msg":"too many requests"}`, http.StatusTooManyRequests)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()

		rtt, err := eng.PingActiveNode(ctx)
		if err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "error", "error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok",
			"rtt_ms": rtt.Milliseconds(),
		})
	})

	// 9. GeoData 规则手动同步端点
	mux.HandleFunc("/api/v1/geodata/sync", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 150*time.Second) // 与单次下载上限匹配（慢链路）
		defer cancel()

		count, updated, err := eng.SyncGeoData(ctx)
		if err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "error", "error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":  "ok",
			"updated": updated,
			"count":   count,                       // 本次生效的下发规则条数
			"total":   eng.GetState().GeoRuleCount, // 引擎内全部直连规则（含内置）
		})
	})

	// 10. 供应商线路节点列表
	mux.HandleFunc("/api/v1/nodes", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		nodes := eng.GetNodes()
		if nodes == nil {
			nodes = []client.NodeInfo{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok",
			"nodes":  nodes,
		})
	})

	// 11. 供应商线路并发测速
	mux.HandleFunc("/api/v1/nodes/probe", postOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !probeLimiter.Allow() {
			http.Error(w, `{"status":"error","code":"RATE_LIMITED","msg":"too many requests"}`, http.StatusTooManyRequests)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		nodes := eng.ProbeAllNodes(ctx)
		if nodes == nil {
			nodes = []client.NodeInfo{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok",
			"nodes":  nodes,
		})
	}))

	// 12. 切换激活节点 (无感热切线)
	mux.HandleFunc("/api/v1/nodes/select", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Address string `json:"address"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Address == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "error", "error": "invalid address"})
			return
		}
		if err := eng.SwitchActiveNode(req.Address); err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "error", "error": err.Error()})
			return
		}
		st := eng.GetState()
		UpdateTrayIcon(st.Mode, st.Connected)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok",
			"active": req.Address,
		})
	})

	// 12b. 实时事件流 (Server-Sent Events) - 供第三方 UI / 高手套壳实时监听状态与吞吐
	mux.HandleFunc("/api/v1/events", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		ctx := r.Context()
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()

		// 立即推流第一帧
		st := eng.GetState()
		data, _ := json.Marshal(map[string]any{
			"type":      "status",
			"timestamp": time.Now().Unix(),
			"state":     st,
		})
		if _, err := fmt.Fprintf(w, "event: status\ndata: %s\n\n", data); err != nil {
			return
		}
		flusher.Flush()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				st := eng.GetState()
				data, _ := json.Marshal(map[string]any{
					"type":      "status",
					"timestamp": time.Now().Unix(),
					"state":     st,
				})
				if _, err := fmt.Fprintf(w, "event: status\ndata: %s\n\n", data); err != nil {
					return
				}
				flusher.Flush()
			}
		}
	})

	// 12b. 诊断：client.log 末尾（只读、已脱敏；界面“诊断”里查看与复制）
	mux.HandleFunc("/api/v1/log", logHandler(client.GetDataDir))

	// 12c. 核心网络安全策略管理接口 (Kill Switch / 本地防泄漏状态)
	mux.HandleFunc("/api/v1/security/policy", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			var req struct {
				KillSwitch *bool `json:"kill_switch"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err == nil && req.KillSwitch != nil {
				eng.SetKillSwitch(*req.KillSwitch)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "ok",
			"kill_switch": eng.KillSwitch(),
		})
	})

	// 13. 嵌入 Web 前端静态资源
	mux.Handle("/", http.FileServer(http.FS(uiFS)))

	// 全部接口的请求体上限 1 MiB（chain/config、import 等会解析 JSON 体），防止超大请求耗尽内存。
	apiHandler := uiNonceMiddleware(csrfProtectMiddleware(sessionToken, http.MaxBytesHandler(mux, apiMaxBodyBytes)))

	apiServer := &http.Server{
		Addr:              *apiAddr,
		Handler:           apiHandler,
		ReadHeaderTimeout: apiReadHeaderTimeout,
		ErrorLog:          client.NewAPIErrorLog(), // 非回环访问者地址脱敏（-api 改成监听局域网时才有意义）
	}

	go func() {
		log.Printf("[CLIENT] Web UI & API ready at http://%s", *apiAddr)
		if err := apiServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fatalf("[CLIENT] API server failed: %v", err)
		}
	}()

	// 托盘退出、信号、系统关机消息都可能调用 shutdown，用 Once 保证只执行一次
	shutdown := newOnceShutdown(func() {
		log.Println("[CLIENT] stopping engine and api server...")
		removeOwnToken()
		_ = eng.Close()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = apiServer.Shutdown(shutdownCtx)
		log.Println("[CLIENT] AERO client shutdown complete.")
	})

	htmlUI := getClientHTMLUI(uiFS)
	if *headless {
		runHeadless(shutdown)
	} else {
		runClientWindow(htmlUI, uiURLFor(*apiAddr), apiHandler, shutdown)
	}
}

const (
	apiMaxBodyBytes      = 1 << 20          // 本机 API 请求体上限
	apiReadHeaderTimeout = 10 * time.Second // 读请求头时限，防慢速连接占住本机 API
)

// postOnly 只放行 POST，其余方法返回 405 且不执行处理器。
// 改变状态的接口（连接、取消、断开、测速）若接受 GET，页面里的一个 <img src> 就能触发，csrfProtectMiddleware 只校验 POST/PUT/DELETE。
func postOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		h(w, r)
	}
}

// csrfProtectMiddleware 防范跨站 CSRF 攻击与未授权控制
func csrfProtectMiddleware(sessionToken string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/health" ||
			(r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/api/")) {
			next.ServeHTTP(w, r)
			return
		}

		// 0. API 只接受以回环地址访问：Host 头不是 127.0.0.1/localhost/[::1] 的请求一律拒绝。
		// DNS rebinding 的页面与攻击者域名同源（Sec-Fetch-Site 不是 cross-site），能直接读 GET 接口（含已保存的订阅地址）；
		// -api 监听在 0.0.0.0 时局域网主机也是同样的情形。校验 Host 同时挡住这两种。
		if strings.HasPrefix(r.URL.Path, "/api/") && !isAllowedLocalHost(r.Host) {
			http.Error(w, `{"status":"error","code":"HOST_NOT_ALLOWED"}`, http.StatusForbidden)
			return
		}

		// 1. 拦截浏览器内核级跨站标记
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs == "cross-site" {
			http.Error(w, `{"status":"error","code":"CSRF_CROSS_SITE_BLOCKED"}`, http.StatusForbidden)
			return
		}

		// 2. 敏感写操作强校验
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete {
			tok := r.Header.Get("X-Aero-Client-Token")
			if tok != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(sessionToken)) == 1 {
				next.ServeHTTP(w, r)
				return
			}

			origin := r.Header.Get("Origin")
			if origin == "" {
				ref := r.Header.Get("Referer")
				if !isAllowedLocalURL(ref) {
					http.Error(w, `{"status":"error","code":"CSRF_ORIGIN_REQUIRED"}`, http.StatusForbidden)
					return
				}
			} else if !isAllowedLocalURL(origin) {
				http.Error(w, `{"status":"error","code":"CSRF_INVALID_ORIGIN"}`, http.StatusForbidden)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

// isAllowedLocalHost 判断 Host 头（可带端口）是否是回环名/地址。
func isAllowedLocalHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isAllowedLocalURL(rawURL string) bool {
	if rawURL == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	h := u.Hostname()
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func getClientHTMLUI(uiFS fs.FS) string {
	indexBytes, err := fs.ReadFile(uiFS, "index.html")
	if err != nil {
		return "<html><body><h3>Failed to load UI</h3></body></html>"
	}
	html := string(indexBytes)

	// 退路页没有来源，相对路径的样式表解析不到：共享基座也要内联，且在 style.css 之前。
	if baseBytes, err := fs.ReadFile(uiFS, "aero-ui.css"); err == nil {
		baseTag := fmt.Sprintf("<style>\n%s\n</style>", string(baseBytes))
		html = strings.Replace(html, `<link rel="stylesheet" href="aero-ui.css" />`, baseTag, 1)
	}
	if cssBytes, err := fs.ReadFile(uiFS, "style.css"); err == nil {
		cssTag := fmt.Sprintf("<style>\n%s\n</style>", string(cssBytes))
		html = strings.Replace(html, `<link rel="stylesheet" href="style.css" />`, cssTag, 1)
	}
	if jsqrBytes, err := fs.ReadFile(uiFS, "jsqr.js"); err == nil {
		tag := fmt.Sprintf("<script>\n%s\n</script>", string(jsqrBytes))
		html = strings.Replace(html, `<script src="jsqr.js"></script>`, tag, 1)
	}
	if i18nBytes, err := fs.ReadFile(uiFS, "i18n.js"); err == nil {
		tag := fmt.Sprintf("<script>\n%s\n</script>", string(i18nBytes))
		html = strings.Replace(html, `<script src="i18n.js"></script>`, tag, 1)
	}
	if appBytes, err := fs.ReadFile(uiFS, "app.js"); err == nil {
		tag := fmt.Sprintf("<script>\n%s\n</script>", string(appBytes))
		html = strings.Replace(html, `<script src="app.js"></script>`, tag, 1)
	}

	return html
}

func runHeadless(shutdown func()) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	shutdown()
}

// stopAfterPanic 在启动类协程 panic 后停止引擎，避免引擎停在 Starting 且 TUN 已建。
// Stop 幂等；其错误只能记录日志（此时已无调用方可上报）。
func stopAfterPanic(eng *client.Engine) {
	if err := eng.Stop(); err != nil {
		log.Printf("[CLIENT] stop engine after panic failed: %v", err)
	}
}

// modeSwitcher 是模式切换回滚用到的引擎能力（便于测试）。
type modeSwitcher interface {
	SetMode(string)
	RequestStart() uint64
	StartWith(uint64) error
}

// rollbackFailedModeSwitch 在模式切换失败后回滚到原模式并重新启动。
// 例外：失败原因是“被同账号较新设备顶替”（熔断）时只恢复模式、不重新启动——RequestStart 会解除熔断并重拨，
// 用户没有点“连接”就去顶替另一台设备，正是熔断要避免的互踢；界面会提示手动重连。
// 被中止、被取消、引擎已关闭不算失败，不回滚。
func rollbackFailedModeSwitch(eng modeSwitcher, prevMode string, err error) {
	if err == nil || errors.Is(err, client.ErrStartAborted) || errors.Is(err, context.Canceled) || errors.Is(err, client.ErrEngineClosed) {
		return
	}
	log.Printf("[CLIENT] mode switch failed: %v, rolling back to %s", err, prevMode)
	eng.SetMode(prevMode)
	if errors.Is(err, client.ErrDeviceKicked) {
		log.Printf("[CLIENT] not restarting after rollback: this device was replaced by a newer device; reconnect manually")
		return
	}
	t2 := eng.RequestStart()
	_ = eng.StartWith(t2)
}
