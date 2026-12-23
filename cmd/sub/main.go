// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// Package main provides the single-binary entrypoint for the AERO Midplatform Control Plane.
package main

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/aero-protocol/aero/internal/sub"
)

//go:embed all:web
var embeddedWebFS embed.FS

const Version = "2.3.0"

// backupDir 是备份定时器写入的目录（deploy/aero-midctl 的 BACKUPS）。
func backupDir() string {
	if d := os.Getenv("AERO_BACKUP_DIR"); d != "" {
		return d
	}
	return "/var/backups/aero-mid"
}

func sendTestAlert() error {
	tg, err := sub.NewTelegram(os.Getenv("AERO_TG_BOT_TOKEN"), os.Getenv("AERO_TG_CHAT_ID"))
	if err != nil {
		return err
	}
	if tg == nil {
		return errors.New("AERO_TG_BOT_TOKEN and AERO_TG_CHAT_ID are not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return tg.Send(ctx, "AERO 中台\n测试告警：Telegram 配置可用")
}

func main() {

	// 子命令 verify：对给定的 SQLite 文件做完整性检查（恢复前确认备份可用）。
	if len(os.Args) > 1 && os.Args[1] == "verify" {
		if err := sub.VerifyDatabases(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("ok")
		return
	}
	// 子命令 backup：在线一致性备份数据库，供 systemd 定时器与升级脚本调用，不启动服务。
	if len(os.Args) > 1 && os.Args[1] == "backup" {
		dest, err := sub.RunBackupCommand(os.Args[2:], time.Now())
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(dest)
		return
	}
	// 子命令 alert-test：按环境里的配置发一条测试告警（aero-midctl telegram 用）。
	if len(os.Args) > 1 && os.Args[1] == "alert-test" {
		if err := sendTestAlert(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("ok")
		return
	}
	cleanupPushed := flag.String("cleanup-pushed", "", "list | apply: show or delete the node-side user copies that earlier versions pushed (apply archives them in -data first), then exit")
	restorePushed := flag.String("restore-pushed", "", "push an archive written by -cleanup-pushed apply back to the nodes, then exit")
	showVer := flag.Bool("version", false, "print version and exit")
	hostFlag := flag.String("host", "0.0.0.0", "middle platform listen host")
	portFlag := flag.String("port", "18080", "middle platform listen port")
	dataDirFlag := flag.String("data", "", "data directory path")
	signedTokens := flag.Bool("signed-tokens", false, "issue C3 signed tokens in subscriptions (nodes need auth_signed_token and this platform's token_issuers key)")
	tlsCertFlag := flag.String("tls-cert", "", "TLS certificate file (PEM, full chain); with -tls-key serves HTTPS directly and reloads on renewal")
	tlsKeyFlag := flag.String("tls-key", "", "TLS private key file (PEM)")
	feedURLFlag := flag.String("feed-url", "", "public https URL of this platform's C4 account feed, e.g. https://mid.example.com/v1/edge/feed (needs a domain and a valid certificate; written to nodes at install)")
	acmeEmailFlag := flag.String("acme-email", "", "Let's Encrypt account email used to issue certificates on nodes during install (or env AERO_ACME_EMAIL)")
	flag.Parse()

	if *showVer {
		fmt.Printf("aero-mid %s\n", Version)
		return
	}

	host := *hostFlag
	if h := os.Getenv("HOST"); h != "" {
		host = h
	}
	port := *portFlag
	if p := os.Getenv("PORT"); p != "" {
		port = p
	}

	dataDir := *dataDirFlag
	if dataDir == "" {
		dataDir = os.Getenv("DATA_DIR")
	}
	if dataDir == "" {
		candidates := []string{"aerosub/data", "data", filepath.Join(filepath.Dir(os.Args[0]), "data")}
		for _, c := range candidates {
			if st, err := os.Stat(c); err == nil && st.IsDir() {
				dataDir = c
				break
			}
		}
		if dataDir == "" {
			dataDir = "aerosub/data"
		}
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		log.Fatalf("failed to init data dir: %v", err)
	}

	if *cleanupPushed != "" || *restorePushed != "" {
		if err := sub.RunPushedCleanup(context.Background(), dataDir, *cleanupPushed, *restorePushed, os.Stdout); err != nil {
			log.Fatalf("pushed-user cleanup: %v", err)
		}
		return
	}

	// Telegram 告警的 token 只从环境读，不走命令行参数（会被 ps 看到）
	telegram, err := sub.NewTelegram(os.Getenv("AERO_TG_BOT_TOKEN"), os.Getenv("AERO_TG_CHAT_ID"))
	if err != nil { // 告警配置错了不能让中台（含收款）起不来
		log.Printf("[ALERT] %v; alerts are disabled", err)
	}

	hmacSecret := os.Getenv("HMAC_SECRET")
	if hmacSecret == "" {
		keyPath := filepath.Join(dataDir, "hmac.key")
		if b, err := os.ReadFile(keyPath); err == nil && len(strings.TrimSpace(string(b))) >= 32 {
			hmacSecret = strings.TrimSpace(string(b))
			log.Printf("[SECURITY] Loaded persistent HMAC secret from %s", keyPath)
		} else {
			raw := make([]byte, 32)
			if _, err := rand.Read(raw); err != nil {
				log.Fatalf("[FATAL] failed to generate CSPRNG HMAC secret: %v", err)
			}
			hmacSecret = hex.EncodeToString(raw)
			if err := os.WriteFile(keyPath, []byte(hmacSecret), 0o600); err != nil {
				log.Fatalf("[FATAL] failed to persist HMAC secret: %v", err)
			}
			log.Printf("[SECURITY] Generated new 256-bit persistent HMAC secret at %s", keyPath)
		}
	}

	adminKey := os.Getenv("AERO_ADMIN_KEY")
	if adminKey == "" {
		adminKeyPath := filepath.Join(dataDir, "admin.key")
		if b, err := os.ReadFile(adminKeyPath); err == nil && len(strings.TrimSpace(string(b))) >= 32 {
			adminKey = strings.TrimSpace(string(b))
			log.Printf("[SECURITY] Loaded persistent AERO admin key from %s", adminKeyPath)
		} else {
			raw := make([]byte, 32)
			if _, err := rand.Read(raw); err != nil {
				log.Fatalf("[FATAL] failed to generate CSPRNG AERO admin key: %v", err)
			}
			adminKey = hex.EncodeToString(raw)
			if err := os.WriteFile(adminKeyPath, []byte(adminKey), 0o600); err != nil {
				log.Fatalf("[FATAL] failed to persist AERO admin key: %v", err)
			}
			log.Printf("[SECURITY] Generated new 256-bit persistent AERO admin key at %s", adminKeyPath)
		}
	}

	// 1. Double-Entry Financial Ledger & Settlement Database (aeropay.db)
	payDBPath := filepath.Join(dataDir, "aeropay.db")
	payDB, err := sub.NewAeroPayDB(payDBPath)
	if err != nil {
		log.Fatalf("failed to open aeropay db: %v", err)
	}
	defer payDB.Close()
	ledgerSvc := sub.NewLedgerService(payDB)

	// 2. Master Platform Database (aero.db)
	aeroDBPath := filepath.Join(dataDir, "aero.db")
	aeroDB, err := sub.NewAeroDB(aeroDBPath, payDB)
	if err != nil {
		log.Fatalf("failed to open aero db: %v", err)
	}
	defer aeroDB.Close()

	// 用户库的写操作经 FeedNotifyStore 通知 C4 下发重算（ADR-0022）
	userDB := sub.NewFeedNotifyStore(aeroDB)
	userSvc := sub.NewUserService(userDB, hmacSecret)
	if err := sub.EnsureAdmin(userSvc, userDB, dataDir); err != nil {
		log.Fatalf("ensure admin account: %v", err)
	}

	// 3. Billing & Node Registry
	billingSvc := sub.NewBillingService(aeroDB)
	nodeSvc := sub.NewNodeService()

	// 4. Payment In & Out
	payInSvc := sub.NewPayInService("", ledgerSvc)
	payInSvc.SetOnOrderSuccess(func(userID uint64, amountCents int64) {
		months := int32(1)
		planName := "月度套餐"
		if amountCents >= 7999 {
			months = 12
			planName = "年度套餐"
		} else if amountCents >= 2499 {
			months = 3
			planName = "季度套餐"
		}
		_, _ = userSvc.RenewUser(userID, planName, months, amountCents)
	})
	payOutSvc := sub.NewPayOutService(ledgerSvc)

	// 5. AERO Endpoints & SNI Matrix & Subscriptions
	// SSH 主机指纹库：首次连接记录、之后严格校验；文件损坏时启动失败，不静默放行
	if err := sub.OpenSSHHostKeyStore(filepath.Join(dataDir, "ssh_known_hosts.json")); err != nil {
		log.Fatalf("ssh host key store: %v", err)
	}
	epPath := filepath.Join(dataDir, "aero_endpoints.json")
	epStore, err := sub.NewEndpointStore(epPath)
	if err != nil {
		log.Fatalf("endpoint store failed: %v", err)
	}
	// C6：每 60 秒拉取已开启 usage_api 的节点计量（只读，edge 不推送）
	usageCollector, err := sub.OpenUsageCollector(filepath.Join(dataDir, "usage.db"), epStore)
	if err != nil {
		log.Fatalf("usage collector: %v", err)
	}
	defer usageCollector.Close()
	usageCollector.SetUserStore(userDB)      // 按账户计量周期汇总（ADR-0022）
	userSvc.SetTrafficLedger(usageCollector) // 流量接口、重置流量、履约开始新周期
	tokenIssuer, err := sub.LoadOrCreateTokenIssuer(dataDir)
	if err != nil {
		log.Fatalf("token signing key: %v", err)
	}
	// C4：节点长轮询拉取账户状态（签名、增量游标；“edge 不调用中台”的唯一例外，ADR-0022）
	feedSvc, err := sub.NewFeedService(usageCollector, userDB, tokenIssuer, epStore)
	if err != nil {
		log.Fatalf("account feed: %v", err)
	}
	userDB.SetNotifier(feedSvc.Notify)
	usageCollector.SetAccountNotifier(feedSvc.Notify)
	// 根上下文：退出排空后取消，后台循环停下，之后 defer 才关数据库
	rootCtx, stopRoot := context.WithCancel(context.Background())
	defer stopRoot()

	// 中台新组件（ADR-0035）：账务与按节点下发。步骤 5 之前没有对外接口，起不来不能连累现有功能。
	closeAccounts, err := startAccounts(rootCtx, dataDir, tokenIssuer, epStore.DispatchNodes)
	if err != nil {
		log.Printf("[PAY] accounts and dispatch are disabled: %v", err)
	} else {
		defer closeAccounts()
	}

	// 6. VPS Asset Management & Probe Engine
	box, err := sub.NewSecretBox(dataDir)
	if err != nil {
		log.Fatalf("secret box init failed: %v", err)
	}
	vpsPath := filepath.Join(dataDir, "vps.json")
	vpsDB, err := sub.NewFileVPSStore(vpsPath, box)
	if err != nil {
		log.Fatalf("vps file store failed: %v", err)
	}
	vpsSvc := sub.NewVPSService(vpsDB, box, epStore)
	vpsSvc.SetNodeService(nodeSvc)
	vpsSvc.SetUserStore(userDB)
	vpsSvc.SetTokenIssuer(tokenIssuer)
	vpsSvc.SetVersion(Version)
	vpsSvc.SetAutoInstall(true) // 添加 VPS 后自动安装（ADR-0034 步骤 3.4）
	acmeEmail := *acmeEmailFlag
	if acmeEmail == "" {
		acmeEmail = os.Getenv("AERO_ACME_EMAIL")
	}
	if err := vpsSvc.SetACMEEmail(acmeEmail); err != nil {
		log.Fatalf("-acme-email: %v", err)
	}
	if err := vpsSvc.SetFeedURL(*feedURLFlag); err != nil {
		log.Fatalf("-feed-url: %v", err)
	}
	// 节点分配（ADR-0034）：先把升级前的账户归类，再让下单、开通、订阅与 C4 下发经它
	assigner := sub.NewNodeAssigner(userDB, epStore, vpsDB)
	if err := assigner.MigrateLegacy(); err != nil {
		log.Fatalf("migrate node assignment: %v", err)
	}
	vpsSvc.SetAssigner(assigner)
	feedSvc.SetAssigner(assigner) // 须在 Run 之前
	go feedSvc.Run(rootCtx)
	go usageCollector.Run(rootCtx)
	log.Printf("[AUTH] C3 token issuer kid=%s (signed tokens in subscriptions: %v)", tokenIssuer.Kid(), *signedTokens)
	vpsSvc.StartPurityTicker(rootCtx, 4*time.Hour)

	sniPath := filepath.Join(dataDir, "sni_matrix.json")
	sniMgr := sub.NewSNIMatrixManager(sniPath)
	subBuilder := sub.NewSubBuilder(userDB, epStore, vpsDB, sniMgr)
	subBuilder.SetTokenIssuer(tokenIssuer, *signedTokens)
	subBuilder.SetTrafficLedger(usageCollector)
	subBuilder.SetAssigner(assigner)

	// 7. Auto-sync All VPS Assets & AERO Endpoints into Node Registry
	existingHosts, _ := vpsDB.List()
	existingNodes, _ := nodeSvc.ListAll()
	nodeVPSMap := make(map[uint64]bool)
	for _, n := range existingNodes {
		if n.VPSID > 0 {
			nodeVPSMap[n.VPSID] = true
		}
	}
	for _, h := range existingHosts {
		ep, ok := epStore.Get(h.ID)
		if !ok || !ep.Installed {
			continue
		}
		if !nodeVPSMap[h.ID] {
			targetHost := strings.TrimSpace(h.Domain)
			if targetHost == "" {
				targetHost = h.IP
			}
			_, _ = nodeSvc.CreateNode(h.Name, h.Role, targetHost, "aero-quic", 443, 500, false, 100, h.ID)
		}
	}

	for _, ep := range epStore.List() {
		var hostFound bool
		for _, h := range existingHosts {
			if h.ID == ep.VPSID {
				hostFound = true
				break
			}
		}
		if !hostFound {
			_ = epStore.Delete(ep.VPSID)
			continue
		}
		if !ep.Installed {
			continue
		}
		host := strings.TrimSpace(ep.Host)
		if host == "" || net.ParseIP(host) != nil {
			continue
		}
		port := int32(ep.Port)
		if port <= 0 {
			port = 443
		}
		name := ep.Name
		if name == "" {
			name = fmt.Sprintf("VPS-%d", ep.VPSID)
		}
		region := ep.Region
		if region == "" || strings.HasPrefix(region, "VPS") || !strings.Contains(region, "AS") {
			region = sub.ResolveIPRegion(ep.IP)
		}
		nodes, _ := nodeSvc.ListAll()
		matched := false
		for _, n := range nodes {
			if n.VPSID == ep.VPSID {
				_ = nodeSvc.Heartbeat(n.ID, ep.Version)
				matched = true
				break
			}
		}
		if !matched {
			_, _ = nodeSvc.CreateNode(name, region, host, "aero-quic", port, 500, false, 100, ep.VPSID)
		}
	}

	// 8. HTTP Routing Mux Assembly
	api := http.NewServeMux()
	healthHandler := func(w http.ResponseWriter, r *http.Request) {
		hosts, _ := vpsDB.List()
		services := []map[string]any{
			{"name": "user-center", "status": "ok"},
			{"name": "billing", "status": "ok"},
			{"name": "vpn-core", "status": "ok"},
			{"name": "node-manager", "status": "ok"},
			{"name": "vps-manager", "status": "ok"},
			{"name": "aero-deploy", "status": "ok"},
			{"name": "payment-ledger", "status": "ok"},
			{"name": "payment-out", "status": "ok"},
			{"name": "scheduler", "status": "ok"},
			{"name": "state-sync-engine", "status": "ok"},
		}
		sub.WriteJSON(w, http.StatusOK, map[string]any{
			"status":    "ok",
			"mode":      "single-port",
			"port":      port,
			"product":   "vpsserver-aero",
			"version":   Version,
			"data_dir":  dataDir,
			"vps_count": len(hosts),
			"services":  services,
			"timestamp": time.Now().Unix(),
		})
	}
	api.Handle("GET /v1/edge/feed", feedSvc)
	api.HandleFunc("GET /health", healthHandler)
	api.HandleFunc("GET /healthz", healthHandler)

	api.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		hosts, _ := vpsDB.List()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "# HELP aero_vps_total Total number of managed VPS instances\n")
		fmt.Fprintf(w, "# TYPE aero_vps_total gauge\n")
		fmt.Fprintf(w, "aero_vps_total %d\n", len(hosts))
		fmt.Fprintf(w, "# HELP aero_up Middle platform service up status\n")
		fmt.Fprintf(w, "# TYPE aero_up gauge\n")
		fmt.Fprintf(w, "aero_up 1\n")
	})

	userHandler := sub.NewUserHandler(userSvc)
	userHandler.SetSubBuilder(subBuilder)
	userHandler.SetRevokeHook(vpsSvc.EnqueueRevoke) // 用户被删除/停用后，让节点删掉旧 /admin/subs 推送留下的副本
	userHandler.RegisterRoutes(api)
	sub.NewBillingHandler(billingSvc).RegisterRoutes(api)
	nodeHandler := sub.NewNodeHandler(nodeSvc, vpsDB)
	nodeHandler.SetVPSService(vpsSvc)
	nodeHandler.SetAeroDB(aeroDB)
	nodeHandler.RegisterRoutes(api)
	subBuilder.RegisterRoutes(api)
	sub.NewVPSHandler(vpsSvc).RegisterRoutes(api)
	aeroHandler := sub.NewAeroHandler(vpsSvc)
	aeroHandler.RegisterRoutes(api)
	gatewayRegistry := sub.NewGatewayRegistry(payDB, box)
	_ = gatewayRegistry.Reload()
	payWebhookHandler := sub.NewPayWebhookHandler(gatewayRegistry, payDB, userDB, billingSvc, userSvc, vpsSvc, box)
	payWebhookHandler.RegisterRoutes(api)
	// 沙盒收银台默认不注册；只有显式 AERO_PAY_MOCK=1 才开启（开启后 complete 仍要求管理员令牌）。
	if os.Getenv("AERO_PAY_MOCK") == "1" {
		log.Printf("[PAY] AERO_PAY_MOCK=1: sandbox checkout routes enabled (admin-only complete); do NOT use in production")
		payWebhookHandler.RegisterMockRoutes(api)
	}

	// Issue #9: Cross-database reconciliation for completed income with unfulfilled orders
	if n, err := payWebhookHandler.ReconcileUnfulfilledOrders(); err != nil {
		log.Printf("[RECONCILE_ALERT] Startup reconciliation error: %v", err)
	} else if n > 0 {
		log.Printf("[RECONCILE] Startup successfully healed %d unfulfilled orders", n)
	}
	// 退款后吊销失败的订单在 aeropay.db 里留有待办：启动时先补做一轮，之后由对账循环定期重试。
	if n, err := payWebhookHandler.ReconcilePendingRevocations(); err != nil {
		log.Printf("[PAY_REFUND_ALERT] Startup revocation retry error: %v", err)
	} else if n > 0 {
		log.Printf("[RECONCILE] Startup completed %d pending revocations", n)
	}
	payWebhookHandler.StartReconciliationLoop(rootCtx, 5*time.Minute)

	// ADR-0034：每分钟探测节点，故障节点上的账户自动迁走，问题发给管理员
	health := sub.NewHealthMonitor(vpsSvc, feedSvc)
	watcher := &sub.Watcher{Health: health, Assigner: assigner, VPS: vpsDB, Pay: payWebhookHandler, PayDB: payDB,
		Sender: telegram, BackupDir: backupDir(), CertFile: *tlsCertFlag}
	go health.Run(rootCtx, watcher.Tick)

	payInHandler := sub.NewPayInHandler(payInSvc)
	payInHandler.SetDeps(userDB, billingSvc, userSvc, vpsSvc)
	payInHandler.SetGateways(gatewayRegistry, payDB)
	payInHandler.RegisterRoutes(api)
	sub.NewPayOutHandler(payOutSvc).RegisterRoutes(api)
	sub.NewLedgerHandler(payDB).RegisterRoutes(api)

	// Static Web SPA Handlers with Embedded FS & Disk Fallback
	webDist := sub.FindWebDist()
	webHandler := sub.NewFSWebHandler(embeddedWebFS, webDist, api)

	gate := &sub.Gate{Verify: userSvc.VerifyToken, Next: webHandler}
	chain := sub.CORSPermissive(sub.Recover(gate))

	fmt.Printf("\n=======================================================\n")
	fmt.Printf("  AERO VPS Middle Platform v%s -> :%s\n", Version, port)
	fmt.Printf("  Data directory: %s\n", dataDir)
	fmt.Printf("  Health:         /health\n")
	fmt.Printf("  User Domain Sub:    https://<domain>/sub/<user_slug>\n")
	fmt.Printf("=======================================================\n\n")

	listenAddr := net.JoinHostPort(host, port)
	server := &http.Server{
		Addr:         listenAddr,
		Handler:      chain,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		ErrorLog:     sub.NewPeerScrubLogger(), // net/http 的 "TLS handshake error from <ip>:<port>" 等会带扫描器/用户的源地址
	}
	server.RegisterOnShutdown(feedSvc.Stop) // 挂起的 C4 长轮询（最长 25 秒）立即返回，免得排空超时
	if (*tlsCertFlag == "") != (*tlsKeyFlag == "") {
		log.Fatal("-tls-cert and -tls-key must be set together")
	}
	useTLS := *tlsCertFlag != ""
	if useTLS {
		reloader, err := sub.NewCertReloader(*tlsCertFlag, *tlsKeyFlag)
		if err != nil {
			log.Fatalf("tls: %v", err)
		}
		server.TLSConfig = reloader.ServerTLSConfig()
		log.Printf("[TLS] serving HTTPS on %s (certificate %s, reloaded on renewal)", listenAddr, *tlsCertFlag)
	}

	// 收到 SIGTERM/SIGINT 先排空再退出：让 SQLite 的 defer Close 真正执行（log.Fatal 会跳过它们）。
	errCh := make(chan error, 1)
	go func() {
		if useTLS {
			errCh <- server.ListenAndServeTLS("", "")
		} else {
			errCh <- server.ListenAndServe()
		}
	}()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	select {
	case err := <-errCh:
		log.Fatalf("server: %v", err)
	case sig := <-sigCh:
		log.Printf("[SHUTDOWN] %v: draining connections", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			log.Printf("[SHUTDOWN] drain incomplete: %v", err)
		}
		stopRoot() // 排空之后再停后台循环；随后 defer 关闭数据库（sql.DB.Close 会等进行中的查询）
	}
}
