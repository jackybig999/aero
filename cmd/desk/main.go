// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"embed"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/aero-protocol/aero/internal/desk"
)

//go:embed all:ui
var uiFS embed.FS

// getHTMLUI returns the bundled HTML page with inlined CSS and JS for webview
// appDataDir 是应用数据目录，供 getHTMLUI 读取界面偏好。
var appDataDir string

func getHTMLUI() string {
	indexHTML, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		return "<html><body><h3>Failed to load UI assets</h3></body></html>"
	}
	baseCSS, _ := uiFS.ReadFile("ui/aero-ui.css")
	styleCSS, _ := uiFS.ReadFile("ui/style.css")
	bridgeJS, _ := uiFS.ReadFile("ui/bridge.js")
	appJS, _ := uiFS.ReadFile("ui/app.js")

	html := string(indexHTML)
	if appDataDir != "" { // 首屏直接用保存的主题，避免先暗后亮的闪烁
		html = strings.Replace(html, `<html lang="zh-CN" data-theme="dark">`, `<html lang="zh-CN" data-theme="`+desk.LoadUIPrefs(appDataDir).Theme+`">`, 1)
	}

	// SetHtml 加载的页面没有来源，相对路径的样式表解析不到：共享基座与桌面端样式都必须内联，且基座在前。
	baseTag := fmt.Sprintf("<style>\n%s\n</style>", string(baseCSS))
	html = strings.Replace(html, `<link rel="stylesheet" href="aero-ui.css" />`, baseTag, 1)
	cssTag := fmt.Sprintf("<style>\n%s\n</style>", string(styleCSS))
	html = strings.Replace(html, `<link rel="stylesheet" href="style.css" />`, cssTag, 1)

	bridgeTag := fmt.Sprintf("<script>\n%s\n</script>", string(bridgeJS))
	html = strings.Replace(html, `<script src="bridge.js"></script>`, bridgeTag, 1)

	appTag := fmt.Sprintf("<script>\n%s\n</script>", string(appJS))
	html = strings.Replace(html, `<script src="app.js"></script>`, appTag, 1)

	return html
}

func main() {
	if !desktopSupported {
		// 必须早于第 2 步：之后日志改写到 app.log，双击启动会无提示退出
		fmt.Fprintln(os.Stderr, "AERO OS 桌面工作台目前仅支持 Windows（macOS/Linux 尚无可用的界面入口）")
		os.Exit(1)
	}
	if !ensureSingleInstance() {
		return
	}

	// 1. Resolve application and data directory
	exe, err := os.Executable()
	baseDir := "."
	if err == nil {
		baseDir = filepath.Dir(exe)
	}
	dataDir := filepath.Join(baseDir, "data")
	if err := ensureDataDir(dataDir); err != nil {
		log.Printf("[AERO OS] 创建数据目录 %s 失败: %v", dataDir, err)
	}
	appDataDir = dataDir
	desk.CaptureHostTempEnv()         // 先记下原始 TMP/TEMP/AERO_DATA_DIR：启动 AI 工具时要还原，免得它们的临时目录被“清理存储”清掉
	usePortableDirs(dataDir)          // 临时文件与客户端数据都放进应用目录，见 portable.go
	desk.SweepStaleDownloads(dataDir) // 清掉上次被中断的下载留下的暂存目录（此刻不会有下载在进行）

	// 2. Setup persistent file logging
	logFile, err := os.OpenFile(filepath.Join(baseDir, "app.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err == nil {
		defer logFile.Close()
		log.SetOutput(logFile)
	}

	log.Println("=======================================================")
	log.Println("   AERO OS - 跨平台超级桌面工作台启动                  ")
	log.Println("=======================================================")

	// 3. Initialize SQLite embedded database
	dbPath := filepath.Join(dataDir, "app.db")
	appDB, err := desk.InitDB(dbPath)
	if err != nil {
		log.Fatalf("初始化本地数据库失败: %v", err)
	}
	defer desk.CloseDB()

	// Reset stale running profile states
	_, _ = appDB.Exec(`UPDATE profiles SET status = 'stopped' WHERE status = 'running'`)

	// 4. Background sanitize firefox kernels
	go func() {
		if kEntries, err := os.ReadDir(filepath.Join(dataDir, "kernels")); err == nil {
			for _, e := range kEntries {
				if e.IsDir() && strings.HasPrefix(e.Name(), "firefox") {
					desk.SanitizeFirefoxKernel(filepath.Join(dataDir, "kernels", e.Name()))
				}
			}
		}
	}()

	// 5. Initialize Subsystems (Zero host tampering)
	detector := &desk.HostSysProxyDetector{}
	appService := desk.InitAppService(appDB, detector, dataDir, 0)

	netBridge := desk.NewClientBridge(desk.DefaultAPIEndpoint)
	// 本地代理端口以客户端实际监听的为准（默认 55555 可能因系统端口排除段被换成备用端口）
	desk.MixedProxyAddr = netBridge.ListenAddr
	netDaemon := desk.NewClientDaemon(netBridge)
	go func() {
		_ = netDaemon.EnsureRunning()
	}()

	aiStore := desk.NewToolStore(dataDir)
	aiScanner := desk.NewScanner(aiStore)
	aiExecutor := desk.NewExecutor(aiScanner, "127.0.0.1:55555")
	aiExecutor.SetProxyProvider(netBridge.ListenAddr)

	apiVault := desk.NewAPIVault(dataDir)
	apiTester := desk.NewTester(apiVault, "127.0.0.1:55555")
	apiTester.SetProxyProvider(netBridge.ListenAddr)

	// Async VPN check
	desk.BackgroundAsyncVPNCheck(func(vpn *desk.VPNInfo) {
		if vpn != nil && vpn.Detected {
			log.Printf("[NET] 检测到系统活动 VPN: %s (%s, IP: %s)", vpn.Name, vpn.Type, vpn.IP)
		}
	})

	// 6. Signal handling
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Println("[SHUTDOWN] 收到终止信号，正在关闭 AERO OS...")
		appService.StopAllProfiles()
		netDaemon.Stop()
		os.Exit(0)
	}()

	// 7. Register all native IPC functions and launch window
	deps := &desk.IPCDependencies{
		AppService:  appService,
		DataDir:     dataDir,
		AppDB:       appDB,
		NetBridge:   netBridge,
		NetDaemon:   netDaemon,
		AIScanner:   aiScanner,
		AIExecutor:  aiExecutor,
		AIToolStore: aiStore,
		APIVault:    apiVault,
		APITester:   apiTester,
		Detector:    detector,
		DirSelector: selectDirectoryDialog,
	}

	runDesktopWindow(deps, netDaemon)
	appService.StopAllProfiles() // 窗口关闭：先软关闭运行中的环境，再退出
}
