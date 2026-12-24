// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// Package main provides the single-binary entrypoint for the AERO Midplatform Control Plane.
package main

import (
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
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

	// SSH 主机指纹库：首次连接记录、之后严格校验；文件损坏时启动失败，不静默放行
	if err := sub.OpenSSHHostKeyStore(filepath.Join(dataDir, "ssh_known_hosts.json")); err != nil {
		log.Fatalf("ssh host key store: %v", err)
	}
	epStore, err := sub.NewEndpointStore(filepath.Join(dataDir, "aero_endpoints.json"))
	if err != nil {
		log.Fatalf("endpoint store failed: %v", err)
	}
	tokenIssuer, err := sub.LoadOrCreateTokenIssuer(dataDir)
	if err != nil {
		log.Fatalf("token signing key: %v", err)
	}
	// 根上下文：退出排空后取消，后台循环停下，之后 defer 才关数据库
	rootCtx, stopRoot := context.WithCancel(context.Background())
	defer stopRoot()

	// 账务与按节点下发（ADR-0035）
	acc, err := startAccounts(rootCtx, dataDir, tokenIssuer, epStore.DispatchNodes)
	if err != nil {
		log.Fatalf("accounts and dispatch: %v", err)
	}
	defer acc.close()
	if err := acc.service.EnsureAdmin(rootCtx, adminUsername, func() (string, error) { return initialAdminPassword(dataDir) }); err != nil {
		log.Fatalf("ensure admin account: %v", err)
	}

	// VPS 资产与节点运维
	box, err := sub.NewSecretBox(dataDir)
	if err != nil {
		log.Fatalf("secret box init failed: %v", err)
	}
	vpsDB, err := sub.NewFileVPSStore(filepath.Join(dataDir, "vps.json"), box)
	if err != nil {
		log.Fatalf("vps file store failed: %v", err)
	}
	vpsSvc := sub.NewVPSService(vpsDB, box, epStore)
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
	vpsSvc.StartPurityTicker(rootCtx, 4*time.Hour)

	// 清掉 VPS 已删除的节点登记；读不到清单时不动
	hosts, err := vpsDB.List()
	if err != nil {
		log.Fatalf("list vps: %v", err)
	}
	for _, ep := range epStore.List() {
		if !slices.ContainsFunc(hosts, func(h *sub.VPSHost) bool { return h.ID == ep.VPSID }) {
			if err := epStore.Delete(ep.VPSID); err != nil {
				log.Printf("[DEPLOY] drop endpoint of removed vps %d: %v", ep.VPSID, err)
			}
		}
	}

	// ADR-0034：每分钟探测节点，问题发给管理员
	health := sub.NewHealthMonitor(vpsSvc, acc.dispatch.PulledAt)
	watcher := &sub.Watcher{Health: health, VPS: vpsDB, Sender: telegram, BackupDir: backupDir(), CertFile: *tlsCertFlag,
		Review: func(ctx context.Context) ([]string, error) {
			orders, err := acc.service.AllOrders(ctx, "review", 0, 0)
			if err != nil {
				return nil, err
			}
			nos := make([]string, len(orders))
			for i, o := range orders {
				nos[i] = o.No
			}
			return nos, nil
		}}
	go health.Run(rootCtx, watcher.Tick)

	// HTTP 路由：账号与下单接口自带鉴权；运维接口要求管理员会话
	api := http.NewServeMux()
	healthHandler := func(w http.ResponseWriter, _ *http.Request) {
		// 匿名可达：只回状态，不给版本、目录与规模
		sub.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
	api.HandleFunc("GET /health", healthHandler)
	api.HandleFunc("GET /healthz", healthHandler)
	api.Handle("GET /v1/edge/feed", acc.dispatch)
	accountRoutes := newAccountAPI(acc.service, acc.dispatch, epStore.DispatchNodes)
	accountRoutes.register(api)
	ops := http.NewServeMux()
	sub.NewVPSHandler(vpsSvc).RegisterRoutes(ops)
	sub.NewAeroHandler(vpsSvc).RegisterRoutes(ops)
	api.Handle("/api/v1/vps/", accountRoutes.adminOnly(ops))
	api.Handle("/api/v1/aero/", accountRoutes.adminOnly(ops))

	// Static Web SPA Handlers with Embedded FS & Disk Fallback
	webDist := sub.FindWebDist()
	webHandler := sub.NewFSWebHandler(embeddedWebFS, webDist, api)

	// CORS 放开：客户端的本地界面跨域调登录与订阅接口；鉴权只认 Authorization 头，没有 Cookie
	chain := sub.CORSPermissive(sub.Recover(webHandler))

	fmt.Printf("\n=======================================================\n")
	fmt.Printf("  AERO VPS Middle Platform v%s -> :%s\n", Version, port)
	fmt.Printf("  Data directory: %s\n", dataDir)
	fmt.Printf("  Health:         /health\n")
	fmt.Printf("=======================================================\n\n")

	listenAddr := net.JoinHostPort(host, port)
	server := &http.Server{
		Addr:         listenAddr,
		Handler:      chain,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		ErrorLog:     sub.NewPeerScrubLogger(), // net/http 的 "TLS handshake error from <ip>:<port>" 等会带扫描器/用户的源地址
	}
	server.RegisterOnShutdown(acc.dispatch.Stop) // 挂起的 C4 长轮询（最长 25 秒）立即返回，免得排空超时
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
