// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// AppService 核心业务协调总线
type AppService struct {
	DB               *sql.DB
	SysProxyDetector SysProxyDetector
	DataDir          string
	ServerPort       int
	healthTicker     *time.Ticker
	healthStopChan   chan struct{}
	statusCache      sync.Map      // profID(int64) -> status(string)
	browser          *BrowserPorts // 浏览器模块依赖（见 browser_api.go）
	checkMu          sync.Mutex
	checkSvc         *BrowserCheckService // 本地自检页服务，首次需要时启动
	mu               sync.RWMutex
	startMu          sync.Mutex
	starting         map[int64]*startState // 正在启动的环境（启动含出口检查与探测，可能持续十几秒）
}

// startState 记录一次进行中的启动；用户在启动期间点停止时置 stopRequested，启动在各个阶段检查它并撤销。
type startState struct{ stopRequested bool }

// beginStart 登记一次启动；该环境已在启动中则返回 false（重复启动会起两个中继和两个浏览器抢同一个数据目录）。
func (s *AppService) beginStart(id int64) (*startState, bool) {
	s.startMu.Lock()
	defer s.startMu.Unlock()
	if s.starting == nil {
		s.starting = map[int64]*startState{}
	}
	if _, busy := s.starting[id]; busy {
		return nil, false
	}
	st := &startState{}
	s.starting[id] = st
	return st, true
}

func (s *AppService) endStart(id int64) {
	s.startMu.Lock()
	delete(s.starting, id)
	s.startMu.Unlock()
}

// requestStopDuringStart 若该环境正在启动，标记“用户要求停止”并返回 true。
func (s *AppService) requestStopDuringStart(id int64) bool {
	s.startMu.Lock()
	defer s.startMu.Unlock()
	st, ok := s.starting[id]
	if ok {
		st.stopRequested = true
	}
	return ok
}

func (s *AppService) stopWasRequested(id int64) bool {
	s.startMu.Lock()
	defer s.startMu.Unlock()
	st, ok := s.starting[id]
	return ok && st.stopRequested
}

var (
	GlobalService *AppService
	serviceOnce   sync.Once
)

// InitAppService 初始化全局服务
func InitAppService(db *sql.DB, detector SysProxyDetector, dataDir string, port int) *AppService {
	if port <= 0 {
		port = 18888
	}
	serviceOnce.Do(func() {
		GlobalService = &AppService{
			DB:               db,
			SysProxyDetector: detector,
			DataDir:          dataDir,
			ServerPort:       port,
			healthStopChan:   make(chan struct{}),
			browser:          NewBrowserPorts(func() string { return MixedProxyAddr() }, log.Printf),
		}
		// 把旧版明文代理密码加密（迁移前自动备份）；失败只记日志，旧明文仍可读取。
		if db != nil && dataDir != "" {
			if err := BrowserMigrateProxySecrets(db, dataDir); err != nil {
				log.Printf("[BROWSER] 代理密码加密迁移失败（保持原状）: %v", err)
			}
		}
	})

	if GlobalService != nil {
		GlobalService.mu.Lock()
		if db != nil {
			GlobalService.DB = db
		}
		if detector != nil {
			GlobalService.SysProxyDetector = detector
		}
		if dataDir != "" {
			GlobalService.DataDir = dataDir
		}
		if port > 0 {
			GlobalService.ServerPort = port
		}
		GlobalService.mu.Unlock()
	}
	return GlobalService
}

// SetProfileStatusCache 更新环境运行状态内存快照
func (s *AppService) SetProfileStatusCache(id int64, status string) {
	s.statusCache.Store(id, status)
}

// GetProfileStatusCache 获取环境运行状态内存快照
func (s *AppService) GetProfileStatusCache(id int64) (string, bool) {
	if val, ok := s.statusCache.Load(id); ok {
		if str, ok := val.(string); ok {
			return str, true
		}
	}
	return "", false
}

// getCurrentUserID 获取当前会话的用户ID (未登录则默认为 1)
func (s *AppService) getCurrentUserID() int64 {
	if s.DB == nil {
		return 1
	}
	var val string
	if err := s.DB.QueryRow(`SELECT val FROM app_session WHERE key = 'current_user_id'`).Scan(&val); err == nil {
		if id, err := strconv.ParseInt(val, 10, 64); err == nil && id > 0 {
			return id
		}
	}
	return 1
}

// StartProfile 启动指定环境的浏览器进程
func (s *AppService) StartProfile(id int64) error {
	if _, ok := s.beginStart(id); !ok {
		return errStartBusy
	}
	defer s.endStart(id)
	if IsProfileRunning(id) { // 还在运行，或刚点了停止、浏览器正在落盘会话：不能在同一数据目录上再起一个
		return errStartRunning
	}
	var kernelType, kernelVersion, fpJSON, notes string
	var proxyID int64
	var lastLaunchedAt sql.NullTime
	err := s.DB.QueryRow(`SELECT kernel_type, kernel_version, notes, proxy_id, fingerprint_config, last_launched_at FROM profiles WHERE id = ?`, id).Scan(&kernelType, &kernelVersion, &notes, &proxyID, &fpJSON, &lastLaunchedAt)
	if err != nil {
		return fmt.Errorf("未找到环境 %d: %w", id, err)
	}

	if kernelType == "safari" && !safariSupported() {
		return errSafariUnsupported
	}
	var fp FingerprintConfig
	_ = json.Unmarshal([]byte(fpJSON), &fp)
	var profName string
	_ = s.DB.QueryRow(`SELECT name FROM profiles WHERE id = ?`, id).Scan(&profName)

	t0 := time.Now()
	go warmKernelDir(s.kernelRootForWarm(kernelType, kernelVersion)) // 把冷读内核大文件的时间与下面的出站准备、出口探测重叠
	egress, proxyCfg, extraFlags, err := s.openProfileEgress(&fp, proxyID)
	if err != nil {
		s.SetProfileStatusCache(id, "error")
		_, _ = s.DB.Exec(`UPDATE profiles SET status = 'error' WHERE id = ?`, id)
		return err
	}
	tEgress := time.Since(t0)
	if s.stopWasRequested(id) {
		egress.Close()
		s.SetProfileStatusCache(id, "stopped")
		return errStartCancelled
	}
	var exit *OutboundInfo
	if fp.GeoFollow {
		exit = s.followExitGeo(&fp, proxyCfg) // 出口所在地决定时区与语言；探测失败时沿用已存值
	}
	if kernelType == "firefox" {
		fp.limitHardwareToHost() // 见 limitHardwareToHost：不然 Worker 与页面的核数对不上
	}
	tGeo := time.Since(t0) - tEgress
	if s.stopWasRequested(id) {
		egress.Close()
		s.SetProfileStatusCache(id, "stopped")
		return errStartCancelled
	}

	hasCustomURL := false
	startupURL := ""
	if strings.Contains(notes, "启动: ") {
		idx := strings.Index(notes, "启动: ")
		cand := strings.TrimSpace(notes[idx+len("启动: "):])
		if strings.Contains(cand, " ") {
			cand = strings.Split(cand, " ")[0]
		}
		isLegacyCheck := strings.Contains(cand, "whoer.net") || strings.Contains(cand, "browserleaks.com") || strings.Contains(cand, "ipinfo.io")
		if cand != "" && !isLegacyCheck {
			startupURL = cand
			hasCustomURL = true
		}
	}

	// Aero 外观：主题、新标签页（含自检入口）、窗口标题与图标。
	// 起始页（首次启动打开）与自检入口是同一个本地页：连接信息（出口 IP、位置、出站方式，并在浏览器里实测出口）+ 指纹自检；
	// Chrome 与 Firefox 都用它。
	exp := fp.checkExpectFor(kernelType)
	exp.Env, exp.Egress = profName, s.describeEgressBrief(&fp, proxyID)
	exp.Kernel = kernelLabel(kernelType, kernelVersion)
	exp.Exit = exitInfoFrom(exit)
	if exp.Exit != nil {
		exp.Geo = fmt.Sprintf("时区与语言已按出口位置（%s）设置为 %s / %s", fp.Country, fp.Timezone, strings.Join(fp.Languages, ", "))
	} else if fp.GeoFollow {
		exp.Geo = "出口探测失败，沿用已保存的时区与语言"
	} else {
		exp.Geo = "未开启“跟随出口位置”，使用环境里保存的时区与语言"
	}
	checkURL := s.localCheckURL(id, exp)
	if svc := s.checkService(); svc != nil {
		svc.SetStableStatus(s.DataDir, id, func() any { return egress.Stats() })
	}
	brand := BrowserBrand{
		ProfileID: id, Name: profName, Accent: BrowserAccentHue(id), Egress: exp.Egress,
		Country: fp.Country, Timezone: fp.Timezone, Language: strings.Join(fp.Languages, ", "), Platform: fp.Platform,
		Hardware: fmt.Sprintf("%d 核 / %d GB · %d×%d", fp.HardwareConcurrency, fp.DeviceMemory, fp.ScreenWidth, fp.ScreenHeight),
		CheckURL: checkURL, Theme: LoadUIPrefs(s.DataDir).BrowserTheme,
	}
	if x := exp.Exit; x != nil {
		brand.ExitIP, brand.ExitWhere, brand.ExitISP = x.IP, strings.TrimSpace(x.Country+" "+x.City), x.ISP
	}
	BrowserSetBrand(brand)

	// 启动页只在“没有可恢复的会话”时才打开：已有会话就只恢复它（标签页与历史原样回来），不再多开任何页
	//（Firefox 的“恢复会话 + 命令行网址”会各开一份；Chrome 的自定义启动页会顶掉上次的标签页）。
	// 没有会话时：有自定义启动页用它；否则只有首次启动打开本环境的信息页。
	if BrowserHasSession(s.DataDir, id, kernelType) {
		startupURL = ""
	} else if !hasCustomURL && !lastLaunchedAt.Valid {
		checkLocale := GetHostSystemLocale()
		if len(fp.Languages) > 0 && fp.Languages[0] != "" && !strings.EqualFold(fp.Languages[0], "system") {
			checkLocale = fp.Languages[0]
		}
		startupURL = GetDefaultFingerprintCheckURL(checkLocale) // 本地页起不来时的兜底（外部检测站）
		if checkURL != "" {
			startupURL = checkURL
		}
	}

	var specificPath string
	if kernelVersion != "" {
		// 内核目录名来自数据库里的环境记录：同样校验，不合法时当作没有指定内核。
		if _, targetDir, err := kernelDirFor(s.DataDir, kernelType, kernelVersion); err == nil {
			if loc := LocateDownloadedKernel(targetDir, kernelType); loc != "" {
				specificPath = loc
			}
		}
	}

	var launchErr error
	var cInst *ChromeInstance
	var fInst *FirefoxInstance
	var sInst *SafariInstance
	if kernelType == "firefox" {
		fInst, launchErr = LaunchFirefox(specificPath, s.DataDir, id, proxyCfg, &fp, startupURL)
	} else if kernelType == "safari" {
		sInst, launchErr = LaunchSafari(specificPath, s.DataDir, id, proxyCfg, &fp, startupURL)
	} else {
		cInst, launchErr = LaunchChrome(specificPath, s.DataDir, id, proxyCfg, &fp, startupURL, extraFlags)
	}

	if launchErr != nil {
		egress.Close()
		s.SetProfileStatusCache(id, "error")
		_, _ = s.DB.Exec(`UPDATE profiles SET status = 'error' WHERE id = ?`, id)
		return launchErr
	}

	if s.stopWasRequested(id) { // 浏览器已起来但用户在启动期间点了停止：撤销
		_ = StopProfileInstance(id)
		s.SetProfileStatusCache(id, "stopped")
		_, _ = s.DB.Exec(`UPDATE profiles SET status = 'stopped' WHERE id = ?`, id)
		return errStartCancelled
	}
	if startupURL != "" && startupURL == checkURL {
		go s.logCheckReport(id, checkURL) // 起始页是自检页：记录自检结果
	}
	log.Printf("[BROWSER] 环境 #%d 启动耗时：出站准备 %dms，出口位置跟随 %dms，浏览器就绪 %dms，合计 %dms",
		id, tEgress.Milliseconds(), tGeo.Milliseconds(), (time.Since(t0) - tEgress - tGeo).Milliseconds(), time.Since(t0).Milliseconds())
	s.SetProfileStatusCache(id, "running")
	now := time.Now()
	_, _ = s.DB.Exec(`UPDATE profiles SET status = 'running', last_launched_at = ? WHERE id = ?`, now, id)

	go func(profID int64, c *ChromeInstance, f *FirefoxInstance, sf *SafariInstance) {
		if c != nil {
			<-c.ExitChan
		} else if f != nil {
			<-f.ExitChan
		} else if sf != nil {
			<-sf.ExitChan
		}
		egress.Close() // 环境退出后释放本地代理中继
		if svc := s.checkService(); svc != nil {
			svc.SetStableStatus(s.DataDir, profID, nil) // 撤掉状态来源，不再持有已关闭的出站句柄
		}
		s.SetProfileStatusCache(profID, "stopped")
		_, _ = s.DB.Exec(`UPDATE profiles SET status = 'stopped' WHERE id = ?`, profID)
		log.Printf("[INFO] 环境 #%d 浏览器已关闭，状态已自动变更为 [stopped]\n", profID)
	}(id, cInst, fInst, sInst)

	return nil
}

// kernelLabel 生成展示用的内核名，如 "Chrome 158"。
func kernelLabel(kernelType, version string) string {
	if kernelType == "" {
		return ""
	}
	return strings.TrimSpace(strings.ToUpper(kernelType[:1]) + kernelType[1:] + " " + version)
}

// kernelRootForWarm 返回要预热的内核目录：环境指定了版本就用它，否则取第一个同类型的已下载内核；找不到返回空串。
func (s *AppService) kernelRootForWarm(kernelType, kernelVersion string) string {
	if kernelType == "safari" {
		return ""
	}
	if kernelVersion != "" {
		if _, dir, err := kernelDirFor(s.DataDir, kernelType, kernelVersion); err == nil {
			if LocateDownloadedKernel(dir, kernelType) != "" {
				return dir
			}
		}
		return ""
	}
	entries, err := os.ReadDir(filepath.Join(s.DataDir, "kernels"))
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), kernelType) {
			return filepath.Join(s.DataDir, "kernels", e.Name())
		}
	}
	return ""
}

// errStartCancelled 表示启动期间用户点了停止，启动已撤销。
var errStartCancelled = errors.New("启动已被用户停止")

// errStartBusy 表示该环境已经在启动中，本次重复请求被忽略。
var errStartBusy = errors.New("该环境正在启动中，请稍候")

// errStartRunning 表示该环境的浏览器还在运行（或正在关闭），本次启动被拒绝。
var errStartRunning = errors.New("该环境仍在运行或正在关闭（浏览器在保存会话），请稍后再启动")

// StopProfile 停止运行中的环境。关闭浏览器最多要等十几秒让它落盘会话，批量停止请并行调用。
func (s *AppService) StopProfile(id int64) error {
	s.requestStopDuringStart(id) // 正在启动的环境：让启动流程在下一个检查点撤销
	s.SetProfileStatusCache(id, "stopped")
	_ = StopProfileInstance(id)
	_, err := s.DB.Exec(`UPDATE profiles SET status = 'stopped' WHERE id = ?`, id)
	return err
}

// StopAllProfiles 软关闭所有运行中的环境（让浏览器保存会话）。桌面端退出前必须先调用：
// 常驻注入会话随桌面进程结束，新开的标签页之后会失去引擎层覆写（ADR-0020 决定 4）。
func (s *AppService) StopAllProfiles() {
	ids := map[int64]bool{}
	activeInstancesMu.RLock()
	for id := range activeInstances {
		ids[id] = true
	}
	activeInstancesMu.RUnlock()
	activeFirefoxMu.RLock()
	for id := range activeFirefox {
		ids[id] = true
	}
	activeFirefoxMu.RUnlock()
	activeSafariMu.RLock()
	for id := range activeSafari {
		ids[id] = true
	}
	activeSafariMu.RUnlock()
	var wg sync.WaitGroup
	for id := range ids { // 并行：每个环境的优雅关闭最多要等十几秒
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.StopProfile(id); err != nil {
				log.Printf("[SHUTDOWN] 停止环境 #%d 失败: %v", id, err)
			}
		}()
	}
	wg.Wait()
}

// CreateProfileRequest 高级指纹环境创建与编辑参数
type CreateProfileRequest struct {
	ID            int64  `json:"id"`
	UserID        int64  `json:"user_id"`
	Name          string `json:"name"`
	Notes         string `json:"notes"`
	KernelType    string `json:"kernel_type"`
	KernelVersion string `json:"kernel_version"`
	Country       string `json:"country"`
	ProxyMode     string `json:"proxy_mode"` // vpn, sys, custom, direct
	ProxyRaw      string `json:"proxy_raw"`
	Timezone      string `json:"timezone"`
	Languages     string `json:"languages"` // 逗号分隔例如 "en-US,en"
	Platform      string `json:"platform"`  // "Win32", "MacIntel", "Linux x86_64"
	UserAgent     string `json:"user_agent"`
	Resolution    string `json:"resolution"` // "1920x1080"
	CPUCores      int    `json:"cpu_cores"`
	MemoryGB      int    `json:"memory_gb"`
	WebGLVendor   string `json:"webgl_vendor"`
	WebGLRenderer string `json:"webgl_renderer"`
	CanvasNoise   bool   `json:"canvas_noise"`
	AudioNoise    bool   `json:"audio_noise"`
	WebRTCBlock   bool   `json:"webrtc_block"`
	GeoFollow     bool   `json:"geo_follow"`     // 启动时按出口 IP 更新国家、时区与语言
	ProxyViaAero  bool   `json:"proxy_via_aero"` // 旧字段：等价于 ProxyChain="aero"
	ProxyChain    string `json:"proxy_chain"`    // 住宅 IP（custom）的链式上一跳："aero" | "system" | ""
	ProxyProtocol string `json:"proxy_protocol"` // 住宅代理协议：http | https | socks5；空或 auto 按代理串（没有则 http）
	SystemProxy   string `json:"system_proxy"`   // 系统代理方式下指定的本机代理 scheme://host:port；空为自动
	ProxyID       int64  `json:"proxy_id"`       // 住宅 IP：复用已保存的代理行（来自“常用出口”），不必重填地址与账密
	StartupURL    string `json:"startup_url"`
}

// CreateProfile 创建新环境并自动生成指纹
func (s *AppService) CreateProfile(name, kernelType, country, proxyRaw string) (*Profile, error) {
	return s.CreateProfileAdvanced(&CreateProfileRequest{
		Name:       name,
		KernelType: kernelType,
		Country:    country,
		ProxyRaw:   proxyRaw,
	})
}

// CreateProfileAdvanced 创建全维度可配置的指纹环境
func (s *AppService) CreateProfileAdvanced(req *CreateProfileRequest) (*Profile, error) {
	if req.Name == "" {
		return nil, errors.New("环境名称不能为空")
	}
	if req.KernelType == "" {
		req.KernelType = "chrome"
	}
	if req.KernelType == "safari" && !safariSupported() {
		return nil, errSafariUnsupported
	}
	if req.Country == "" {
		req.Country = "US"
	}

	fp := GenerateFingerprintForPreset("", req.Country, req.KernelType, req.KernelVersion, requestedPreset(req))

	if req.Timezone != "" {
		fp.Timezone = req.Timezone
	}
	// 语言没填时跟随国家预设，不取宿主系统语言（会与出口地区矛盾，ADR-0020 决定 7）；显式选“跟随系统”才取宿主。
	if strings.TrimSpace(req.Languages) != "" {
		fp.Languages = ResolveProfileLanguages(req.Languages)
	}
	if req.Platform != "" {
		fp.Platform = req.Platform
	}
	if req.UserAgent != "" {
		fp.UserAgent = req.UserAgent
	}
	if req.Resolution != "" {
		parts := strings.Split(req.Resolution, "x")
		if len(parts) == 2 {
			w, _ := strconv.Atoi(parts[0])
			h, _ := strconv.Atoi(parts[1])
			if w > 0 && h > 0 {
				fp.ScreenWidth = w
				fp.ScreenHeight = h
			}
		}
	}
	if req.CPUCores > 0 {
		fp.HardwareConcurrency = req.CPUCores
	}
	if req.MemoryGB > 0 {
		fp.DeviceMemory = req.MemoryGB
	}
	if req.WebGLVendor != "" {
		fp.WebGLVendor = req.WebGLVendor
	}
	if req.WebGLRenderer != "" {
		fp.WebGLRenderer = req.WebGLRenderer
	}
	if !req.CanvasNoise {
		fp.CanvasNoise = 0
	}
	if !req.AudioNoise {
		fp.AudioNoise = 0
	}
	fp.WebRTCBlock = req.WebRTCBlock
	fp.GeoFollow = req.GeoFollow
	fp.Normalize()

	fpBytes, _ := json.Marshal(fp)

	userID := req.UserID
	if userID <= 0 {
		userID = s.getCurrentUserID()
	}

	mode, err := resolveRequestedEgressMode(req.ProxyMode, req.ProxyRaw)
	if err != nil {
		return nil, err
	}
	var proxyID int64
	if mode == BrowserEgressCustom {
		switch {
		case strings.TrimSpace(req.ProxyRaw) != "":
			proxyID, err = s.saveCustomProxyProto(userID, req.ProxyRaw, req.ProxyProtocol)
			if err != nil {
				return nil, fmt.Errorf("保存代理失败: %w", err)
			}
		case s.proxyExists(req.ProxyID):
			proxyID = req.ProxyID // 复用已保存的代理（常用出口）
		default:
			return nil, errors.New("DESK_EGRESS_CUSTOM_MISSING: 出站模式为住宅 IP，请填写代理地址或选择一个常用出口")
		}
	}
	fp.ProxyMode = mode
	if fp.ProxyChain, err = resolveRequestedChain(mode, req); err != nil {
		return nil, err
	}
	if fp.SystemProxy, err = resolveRequestedSystemProxy(mode, req); err != nil {
		return nil, err
	}
	fp.ProxyViaAero = false // 旧字段不再写，读时由 EffectiveChain 兼容
	fpBytes, _ = json.Marshal(fp)

	notes := req.Notes
	if req.StartupURL != "" {
		if notes != "" {
			notes += " | 启动: " + req.StartupURL
		} else {
			notes = "启动: " + req.StartupURL
		}
	}

	res, err := s.DB.Exec(`INSERT INTO profiles (user_id, name, notes, kernel_type, kernel_version, proxy_id, fingerprint_config, data_dir, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'stopped')`,
		userID, req.Name, notes, req.KernelType, req.KernelVersion, proxyID, string(fpBytes), s.DataDir,
	)
	if err != nil {
		return nil, err
	}

	id, _ := res.LastInsertId()
	return &Profile{
		ID:                id,
		UserID:            userID,
		Name:              req.Name,
		Notes:             notes,
		KernelType:        req.KernelType,
		KernelVersion:     req.KernelVersion,
		ProxyID:           proxyID,
		FingerprintConfig: string(fpBytes),
		DataDir:           s.DataDir,
		Status:            "stopped",
		CreatedAt:         time.Now(),
	}, nil
}

// UpdateProfileAdvanced 编辑更新既有指纹环境
func (s *AppService) UpdateProfileAdvanced(req *CreateProfileRequest) (*Profile, error) {
	if req.ID <= 0 {
		return nil, errors.New("无效的环境ID")
	}
	if req.Name == "" {
		return nil, errors.New("环境名称不能为空")
	}

	if req.KernelType == "safari" && !safariSupported() {
		return nil, errSafariUnsupported
	}
	var oldKernel, oldVer, oldFP, oldNotes string
	var oldProxyID int64
	err := s.DB.QueryRow(`SELECT kernel_type, kernel_version, notes, proxy_id, fingerprint_config FROM profiles WHERE id = ?`, req.ID).Scan(&oldKernel, &oldVer, &oldNotes, &oldProxyID, &oldFP)
	if err != nil {
		return nil, fmt.Errorf("未找到待编辑环境 %d: %w", req.ID, err)
	}

	var fp FingerprintConfig
	if err := json.Unmarshal([]byte(oldFP), &fp); err != nil {
		fp = *GenerateFingerprintForPreset("", req.Country, req.KernelType, req.KernelVersion, requestedPreset(req))
	}
	if cc := strings.ToUpper(strings.TrimSpace(req.Country)); cc != "" {
		if _, ok := CountryConfigMapping[cc]; ok {
			fp.Country = cc
		}
	}

	if req.Timezone != "" {
		fp.Timezone = req.Timezone
	}
	if req.Languages != "" {
		fp.Languages = ResolveProfileLanguages(req.Languages)
	}
	if req.Platform != "" {
		fp.Platform = req.Platform
	}
	if req.UserAgent != "" {
		fp.UserAgent = req.UserAgent
	}
	if req.Resolution != "" {
		parts := strings.Split(req.Resolution, "x")
		if len(parts) == 2 {
			w, _ := strconv.Atoi(parts[0])
			h, _ := strconv.Atoi(parts[1])
			if w > 0 && h > 0 {
				fp.ScreenWidth = w
				fp.ScreenHeight = h
			}
		}
	}
	if req.CPUCores > 0 {
		fp.HardwareConcurrency = req.CPUCores
	}
	if req.MemoryGB > 0 {
		fp.DeviceMemory = req.MemoryGB
	}
	if req.WebGLVendor != "" {
		fp.WebGLVendor = req.WebGLVendor
	}
	if req.WebGLRenderer != "" {
		fp.WebGLRenderer = req.WebGLRenderer
	}
	if !req.CanvasNoise {
		fp.CanvasNoise = 0
	} else if fp.CanvasNoise == 0 {
		fp.CanvasNoise = -0.0005
	}
	if !req.AudioNoise {
		fp.AudioNoise = 0
	} else if fp.AudioNoise == 0 {
		fp.AudioNoise = 0.0001
	}
	fp.WebRTCBlock = req.WebRTCBlock
	fp.GeoFollow = req.GeoFollow
	fp.Normalize()

	fpBytes, _ := json.Marshal(fp)

	mode, err := resolveRequestedEgressMode(req.ProxyMode, req.ProxyRaw)
	if err != nil {
		return nil, err
	}
	proxyID := oldProxyID
	if mode == BrowserEgressCustom {
		if strings.TrimSpace(req.ProxyRaw) != "" {
			proxyID, err = s.saveCustomProxyProto(s.getCurrentUserID(), req.ProxyRaw, req.ProxyProtocol)
			if err != nil {
				return nil, fmt.Errorf("保存代理失败: %w", err)
			}
		} else if s.proxyExists(req.ProxyID) {
			proxyID = req.ProxyID // 改选了另一个已保存的代理（常用出口）
		} else if proxyID <= 0 {
			return nil, errors.New("DESK_EGRESS_CUSTOM_MISSING: 出站模式为住宅 IP，请填写代理地址或选择一个常用出口")
		} else if p := strings.ToLower(strings.TrimSpace(req.ProxyProtocol)); p != "" && p != "auto" {
			// 没重填地址只改了协议：取出已保存的代理（含解密后的密码），换协议后另存/复用一条。
			cfg, lerr := s.loadProxyConfig(proxyID)
			if lerr != nil {
				return nil, fmt.Errorf("读取已保存的代理失败: %w", lerr)
			}
			if cfg.Protocol != p { // 协议没变就不动（编辑弹窗会回显已保存的协议，每次保存都会带上）
				if cfg, lerr = ApplyProxyProtocol(cfg, p); lerr != nil {
					return nil, lerr
				}
				if proxyID, err = s.saveProxyConfig(s.getCurrentUserID(), cfg); err != nil {
					return nil, fmt.Errorf("保存代理失败: %w", err)
				}
			}
		}
	} else {
		proxyID = 0
	}
	fp.ProxyMode = mode
	if fp.ProxyChain, err = resolveRequestedChain(mode, req); err != nil {
		return nil, err
	}
	if fp.SystemProxy, err = resolveRequestedSystemProxy(mode, req); err != nil {
		return nil, err
	}
	fp.ProxyViaAero = false // 旧字段不再写，读时由 EffectiveChain 兼容
	fpBytes, _ = json.Marshal(fp)

	notes := req.Notes
	if req.StartupURL != "" {
		if strings.Contains(notes, "启动: ") {
			idx := strings.Index(notes, "启动: ")
			notes = strings.TrimSpace(notes[:idx])
		}
		if notes != "" {
			notes += " | 启动: " + req.StartupURL
		} else {
			notes = "启动: " + req.StartupURL
		}
	} else if strings.Contains(notes, "启动: ") {
		idx := strings.Index(notes, "启动: ")
		notes = strings.TrimRight(strings.TrimSpace(notes[:idx]), "|")
		notes = strings.TrimSpace(notes)
	}

	_, err = s.DB.Exec(`UPDATE profiles SET name = ?, notes = ?, kernel_type = ?, kernel_version = ?, proxy_id = ?, fingerprint_config = ? WHERE id = ?`,
		req.Name, notes, req.KernelType, req.KernelVersion, proxyID, string(fpBytes), req.ID,
	)
	if err != nil {
		return nil, fmt.Errorf("更新环境失败: %w", err)
	}

	var updated Profile
	_ = s.DB.QueryRow(`SELECT id, user_id, name, notes, icon_color, kernel_type, kernel_version, proxy_id, fingerprint_config, data_dir, status, last_launched_at, created_at FROM profiles WHERE id = ?`, req.ID).Scan(
		&updated.ID, &updated.UserID, &updated.Name, &updated.Notes, &updated.IconColor, &updated.KernelType, &updated.KernelVersion, &updated.ProxyID, &updated.FingerprintConfig, &updated.DataDir, &updated.Status, &updated.LastLaunchedAt, &updated.CreatedAt,
	)
	return &updated, nil
}

// ListProfiles 查询环境列表并自愈异常状态。支持多用户隔离查询（可选传入 targetUserID 或自动使用当前会话 user_id）
func (s *AppService) ListProfiles(userIDs ...int64) ([]*Profile, error) {
	var targetUserID int64 = 0
	if len(userIDs) > 0 {
		targetUserID = userIDs[0]
	} else {
		targetUserID = s.getCurrentUserID()
	}

	var rows *sql.Rows
	var err error
	if targetUserID > 0 {
		rows, err = s.DB.Query(`SELECT id, user_id, name, notes, icon_color, kernel_type, kernel_version, proxy_id, fingerprint_config, data_dir, status, last_launched_at, created_at FROM profiles WHERE user_id = ? ORDER BY id DESC`, targetUserID)
	} else {
		rows, err = s.DB.Query(`SELECT id, user_id, name, notes, icon_color, kernel_type, kernel_version, proxy_id, fingerprint_config, data_dir, status, last_launched_at, created_at FROM profiles ORDER BY id DESC`)
	}
	if err != nil {
		return nil, err
	}
	var list []*Profile
	for rows.Next() {
		var p Profile
		err := rows.Scan(&p.ID, &p.UserID, &p.Name, &p.Notes, &p.IconColor, &p.KernelType, &p.KernelVersion, &p.ProxyID, &p.FingerprintConfig, &p.DataDir, &p.Status, &p.LastLaunchedAt, &p.CreatedAt)
		if err != nil {
			continue
		}
		list = append(list, &p)
	}
	_ = rows.Close()

	var desyncIDs []int64
	for _, p := range list {
		if memStatus, ok := s.GetProfileStatusCache(p.ID); ok {
			p.Status = memStatus
			continue
		}
		isRunning := IsProfileRunning(p.ID)
		if isRunning {
			p.Status = "running"
			s.SetProfileStatusCache(p.ID, "running")
		} else {
			if p.Status == "running" {
				p.Status = "stopped"
				desyncIDs = append(desyncIDs, p.ID)
			}
			s.SetProfileStatusCache(p.ID, "stopped")
		}
	}

	if len(desyncIDs) > 0 {
		go func(ids []int64) {
			for _, id := range ids {
				_, _ = s.DB.Exec(`UPDATE profiles SET status = 'stopped' WHERE id = ?`, id)
			}
		}(desyncIDs)
	}

	return list, nil
}

// ResolveProfileLanguages 将语言设置动态解析为与宿主系统完全匹配的语言切片
func ResolveProfileLanguages(lang string) []string {
	lang = strings.TrimSpace(lang)
	if lang == "" || strings.EqualFold(lang, "system") {
		sysLocale := GetHostSystemLocale()
		low := strings.ToLower(sysLocale)
		if strings.HasPrefix(low, "zh") {
			if strings.Contains(low, "tw") {
				return []string{"zh-TW", "zh"}
			}
			if strings.Contains(low, "hk") {
				return []string{"zh-HK", "zh"}
			}
			return []string{"zh-CN", "zh"}
		}
		if strings.HasPrefix(low, "ja") {
			return []string{"ja-JP", "ja"}
		}
		if strings.HasPrefix(low, "de") {
			return []string{"de-DE", "de"}
		}
		if strings.HasPrefix(low, "fr") {
			return []string{"fr-FR", "fr"}
		}
		if strings.HasPrefix(low, "ru") {
			return []string{"ru-RU", "ru"}
		}
		if strings.HasPrefix(low, "es") {
			return []string{"es-ES", "es"}
		}
		if strings.HasPrefix(low, "ko") {
			return []string{"ko-KR", "ko"}
		}
		if strings.HasPrefix(low, "it") {
			return []string{"it-IT", "it"}
		}
		if strings.HasPrefix(low, "en") {
			if strings.Contains(low, "gb") || strings.Contains(low, "uk") {
				return []string{"en-GB", "en"}
			}
			return []string{"en-US", "en"}
		}
		return []string{sysLocale, "en"}
	}

	var langs []string
	for _, l := range strings.Split(lang, ",") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.EqualFold(l, "system") {
			langs = append(langs, l)
		}
	}
	if len(langs) == 0 {
		return ResolveProfileLanguages("system")
	}
	return langs
}

// UpdateProfileLanguage 更新并持久化环境的语言设置
func (s *AppService) UpdateProfileLanguage(id int64, languages string) error {
	langs := ResolveProfileLanguages(languages)
	var fpJSON string
	err := s.DB.QueryRow(`SELECT fingerprint_config FROM profiles WHERE id = ?`, id).Scan(&fpJSON)
	if err != nil {
		return fmt.Errorf("未找到待更新语言的环境 #%d: %w", id, err)
	}

	var fp FingerprintConfig
	_ = json.Unmarshal([]byte(fpJSON), &fp)
	fp.Languages = langs

	newBytes, err := json.Marshal(fp)
	if err != nil {
		return fmt.Errorf("序列化指纹配置失败: %w", err)
	}

	s.mu.Lock()
	_, err = s.DB.Exec(`UPDATE profiles SET fingerprint_config = ? WHERE id = ?`, string(newBytes), id)
	s.mu.Unlock()

	log.Printf("[OK] 环境 #%d 语言配置已持久化更新为: %v\n", id, langs)
	return err
}

// DeleteProfile 停止并删除指定指纹环境及沙箱数据
func (s *AppService) DeleteProfile(id int64) error {
	_ = s.StopProfile(id)
	_, err := s.DB.Exec(`DELETE FROM profiles WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("删除环境数据库记录失败: %w", err)
	}
	profileDir := filepath.Join(s.DataDir, "profiles", strconv.FormatInt(id, 10))
	_ = os.RemoveAll(profileDir)
	return nil
}

// CloneProfile 克隆复制一个既有环境并生成独立微调指纹
func (s *AppService) CloneProfile(id int64) (*Profile, error) {
	var p Profile
	err := s.DB.QueryRow(`SELECT id, user_id, name, notes, icon_color, kernel_type, kernel_version, proxy_id, fingerprint_config, data_dir, status FROM profiles WHERE id = ?`, id).Scan(
		&p.ID, &p.UserID, &p.Name, &p.Notes, &p.IconColor, &p.KernelType, &p.KernelVersion, &p.ProxyID, &p.FingerprintConfig, &p.DataDir, &p.Status,
	)
	if err != nil {
		return nil, fmt.Errorf("未找到要克隆的环境: %w", err)
	}

	var fp FingerprintConfig
	_ = json.Unmarshal([]byte(p.FingerprintConfig), &fp)
	fp.Regenerate(p.KernelType, p.KernelVersion) // 新种子与新硬件参数：克隆体不能和原环境指纹相同
	fpBytes, _ := json.Marshal(fp)

	userID := p.UserID
	if userID <= 0 {
		userID = s.getCurrentUserID()
	}

	cloneName := p.Name + " (副本)"
	res, err := s.DB.Exec(`INSERT INTO profiles (user_id, name, notes, kernel_type, kernel_version, proxy_id, fingerprint_config, data_dir, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'stopped')`,
		userID, cloneName, p.Notes, p.KernelType, p.KernelVersion, p.ProxyID, string(fpBytes), s.DataDir,
	)
	if err != nil {
		return nil, err
	}
	newID, _ := res.LastInsertId()
	p.ID = newID
	p.UserID = userID
	p.Name = cloneName
	p.Status = "stopped"
	p.FingerprintConfig = string(fpBytes)
	p.CreatedAt = time.Now()
	return &p, nil
}

// GetProfile 获取指定 ID 的环境详情
func (s *AppService) GetProfile(id int64) (*Profile, error) {
	var p Profile
	err := s.DB.QueryRow(`SELECT id, user_id, name, notes, icon_color, kernel_type, kernel_version, proxy_id, fingerprint_config, data_dir, status, last_launched_at, created_at FROM profiles WHERE id = ?`, id).Scan(
		&p.ID, &p.UserID, &p.Name, &p.Notes, &p.IconColor, &p.KernelType, &p.KernelVersion, &p.ProxyID, &p.FingerprintConfig, &p.DataDir, &p.Status, &p.LastLaunchedAt, &p.CreatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("未找到环境 %d: %w", id, err)
	}
	return &p, nil
}

// GetProxyConfig 获取关联的代理配置（密码已解密，仅供进程内使用，不得返回给界面）
func (s *AppService) GetProxyConfig(proxyID int64) (*ProxyConfig, error) {
	return s.loadProxyConfig(proxyID)
}

// ExportProfileConfig 将指定环境导出为外部 JSON 配置文件
func (s *AppService) ExportProfileConfig(profileID int64, exportPath string) error {
	p, err := s.GetProfile(profileID)
	if err != nil {
		return err
	}
	var proxyCfg *ProxyConfig
	if p.ProxyID > 0 {
		proxyCfg, _ = s.GetProxyConfig(p.ProxyID)
	}
	var fp FingerprintConfig
	if p.FingerprintConfig != "" {
		_ = json.Unmarshal([]byte(p.FingerprintConfig), &fp)
	}
	return ExportProfileConfig(p, proxyCfg, &fp, exportPath)
}

// ImportProfileConfig 从外部 JSON 配置文件导入创建新环境
func (s *AppService) ImportProfileConfig(importPath string) (*Profile, error) {
	dto, err := ImportProfileConfig(importPath)
	if err != nil {
		return nil, err
	}
	req := &CreateProfileRequest{
		UserID:        s.getCurrentUserID(),
		Name:          dto.Name,
		Notes:         dto.Notes,
		KernelType:    dto.KernelType,
		KernelVersion: dto.KernelVersion,
	}
	if dto.FingerprintConfig != nil {
		req.Languages = strings.Join(dto.FingerprintConfig.Languages, ",")
		req.Timezone = dto.FingerprintConfig.Timezone
		if dto.FingerprintConfig.ScreenWidth > 0 && dto.FingerprintConfig.ScreenHeight > 0 {
			req.Resolution = fmt.Sprintf("%dx%d", dto.FingerprintConfig.ScreenWidth, dto.FingerprintConfig.ScreenHeight)
		}
		req.CPUCores = dto.FingerprintConfig.HardwareConcurrency
		req.MemoryGB = dto.FingerprintConfig.DeviceMemory
		req.WebGLVendor = dto.FingerprintConfig.WebGLVendor
		req.WebGLRenderer = dto.FingerprintConfig.WebGLRenderer
		req.CanvasNoise = dto.FingerprintConfig.CanvasNoise != 0
		req.AudioNoise = dto.FingerprintConfig.AudioNoise != 0
		req.UserAgent = dto.FingerprintConfig.UserAgent
		req.Platform = dto.FingerprintConfig.Platform
	}
	if dto.ProxyHost != "" && dto.ProxyPort > 0 {
		req.ProxyMode = "custom"
		req.ProxyRaw = fmt.Sprintf("%s://%s:%d", dto.ProxyProtocol, dto.ProxyHost, dto.ProxyPort)
	}
	return s.CreateProfileAdvanced(req)
}

// BatchStartProfiles 批量启动环境
func (s *AppService) BatchStartProfiles(ids []int64) map[string]interface{} {
	success := 0
	failed := 0
	var errs []string
	for _, id := range ids {
		if err := s.StartProfile(id); err != nil {
			failed++
			errs = append(errs, fmt.Sprintf("ID %d: %v", id, err))
		} else {
			success++
		}
	}
	return map[string]interface{}{
		"success_count": success,
		"failed_count":  failed,
		"errors":        errs,
	}
}

// BatchStopProfiles 批量停止环境
func (s *AppService) BatchStopProfiles(ids []int64) map[string]interface{} {
	var wg sync.WaitGroup
	for _, id := range ids { // 并行：每个环境的关闭最多要等十几秒
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.StopProfile(id)
		}()
	}
	wg.Wait()
	return map[string]interface{}{"stopped_count": len(ids)}
}

// BatchDeleteProfiles 批量删除环境
func (s *AppService) BatchDeleteProfiles(ids []int64) map[string]interface{} {
	deleted := 0
	for _, id := range ids {
		if err := s.DeleteProfile(id); err == nil {
			deleted++
		}
	}
	return map[string]interface{}{"deleted_count": deleted}
}

// StartProxyHealthPoller 启动后台代理健康定期轮询协程
func (s *AppService) StartProxyHealthPoller(interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	s.healthTicker = time.NewTicker(interval)

	go func() {
		for {
			select {
			case <-s.healthTicker.C:
				s.CheckAllProxiesHealth()
			case <-s.healthStopChan:
				return
			}
		}
	}()
}

// CheckAllProxiesHealth 检查所有已保存代理的健康状态
func (s *AppService) CheckAllProxiesHealth() {
	rows, err := s.DB.Query(`SELECT id, raw_input, protocol, host, port, COALESCE(username,''), COALESCE(password,'') FROM proxies`)
	if err != nil {
		return
	}

	type proxyItem struct {
		id  int64
		cfg *ProxyConfig
	}
	var items []proxyItem

	for rows.Next() {
		var id int64
		var raw, proto, host, user, pass string
		var port int
		if err := rows.Scan(&id, &raw, &proto, &host, &port, &user, &pass); err != nil {
			continue
		}
		if plain, err := BrowserOpenSecret(s.DataDir, pass); err == nil {
			pass = plain
		} else {
			log.Printf("[BROWSER] 代理 #%d 密码无法解密，跳过健康检测: %v", id, err)
			continue
		}
		items = append(items, proxyItem{
			id: id,
			cfg: &ProxyConfig{
				Enabled:  true,
				Protocol: proto,
				Host:     host,
				Port:     port,
				Username: user,
				Password: pass,
			},
		})
	}
	_ = rows.Close()

	if len(items) == 0 {
		return
	}

	maxWorkers := 8
	if len(items) < maxWorkers {
		maxWorkers = len(items)
	}
	sem := make(chan struct{}, maxWorkers)
	var wg sync.WaitGroup

	for _, it := range items {
		wg.Add(1)
		go func(item proxyItem) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			info, _ := TestOutbound(ctx, item.cfg, 6*time.Second)
			cancel()

			if info != nil {
				s.mu.Lock()
				_, _ = s.DB.Exec(`UPDATE proxies SET outbound_ip = ?, latency_ms = ?, status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
					info.OutboundIP, info.LatencyMs, info.Status, item.id,
				)
				s.mu.Unlock()
			}
		}(it)
	}
	wg.Wait()
}

// StopHealthPoller 停止健康检测定时器
func (s *AppService) StopHealthPoller() {
	if s.healthTicker != nil {
		s.healthTicker.Stop()
	}
	if s.healthStopChan != nil {
		select {
		case s.healthStopChan <- struct{}{}:
		default:
		}
	}
}

// VPNInfo VPN/TUN 状态模型
type VPNInfo struct {
	Detected  bool   `json:"detected"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	IP        string `json:"ip"`
	IsActive  bool   `json:"is_active"`
	CheckedAt string `json:"checked_at"`
}

// UnifiedConfig 跨平台唯一配置文件模型
type UnifiedConfig struct {
	AppVersion  string       `json:"app_version"`
	LastUpdated string       `json:"last_updated"`
	OS          string       `json:"os"`
	VPN         VPNInfo      `json:"vpn"`
	SystemProxy ProxyConfig  `json:"system_proxy"`
	Settings    AppSettings  `json:"settings"`
	Profiles    []*Profile   `json:"profiles"`
	Proxies     []*ProxyItem `json:"proxies"`
}

type AppSettings struct {
	DefaultKernel string `json:"default_kernel"`
	AutoCheckVPN  bool   `json:"auto_check_vpn"`
	WindowWidth   int    `json:"window_width"`
	WindowHeight  int    `json:"window_height"`
}

var (
	globalConfig   *UnifiedConfig
	configMutex    sync.RWMutex
	configFilePath string
)

func DefaultConfigPath() string {
	return "config.json"
}

// LoadOrCreateUnifiedConfig 加载单一全局配置文件
func LoadOrCreateUnifiedConfig(path string) (*UnifiedConfig, error) {
	configMutex.Lock()
	defer configMutex.Unlock()

	if path == "" {
		path = DefaultConfigPath()
	}
	configFilePath = path

	if _, err := os.Stat(path); os.IsNotExist(err) {
		cfg := &UnifiedConfig{
			AppVersion:  "2.0",
			LastUpdated: time.Now().Format(time.RFC3339),
			OS:          runtime.GOOS,
			VPN: VPNInfo{
				Detected: false,
			},
			SystemProxy: ProxyConfig{
				Enabled: false,
			},
			Settings: AppSettings{
				DefaultKernel: "chrome",
				AutoCheckVPN:  true,
				WindowWidth:   1120,
				WindowHeight:  760,
			},
			Profiles: make([]*Profile, 0),
			Proxies:  make([]*ProxyItem, 0),
		}

		data, err := json.MarshalIndent(cfg, "", "  ")
		if err == nil {
			_ = os.WriteFile(path, data, 0644)
		}
		globalConfig = cfg
		return globalConfig, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置文件失败: %w", err)
	}

	var cfg UnifiedConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("解析配置文件 JSON 失败: %w", err)
	}

	globalConfig = &cfg
	return globalConfig, nil
}

// GetUnifiedConfig 获取当前全局内存配置
func GetUnifiedConfig() *UnifiedConfig {
	configMutex.RLock()
	defer configMutex.RUnlock()
	return globalConfig
}

// SaveUnifiedConfig 保存全局配置回唯一配置文件
func SaveUnifiedConfig(cfg *UnifiedConfig) error {
	configMutex.Lock()
	defer configMutex.Unlock()

	if cfg == nil {
		cfg = globalConfig
	}
	if cfg == nil {
		return fmt.Errorf("未初始化的配置")
	}

	cfg.LastUpdated = time.Now().Format(time.RFC3339)
	cfg.OS = runtime.GOOS

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化配置失败: %w", err)
	}

	path := configFilePath
	if path == "" {
		path = DefaultConfigPath()
	}

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0755)
	}

	return os.WriteFile(path, data, 0644)
}

// DetectSystemVPN 跨平台智能检测系统是否已开启 VPN / TUN 虚拟网卡
func DetectSystemVPN() (*VPNInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	vpnKeywords := []string{
		"aero0", "wintun",
		"singbox", "sing-tun", "sing_box",
		"tap", "tun",
		"wireguard", "wg",
		"tailscale", "zerotier",
		"clash", "clash_tun",
		"openvpn",
		"utun", "ppp", "ipsec",
	}

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		nameLower := strings.ToLower(iface.Name)
		if isAeroTUNName(nameLower) {
			continue // Aero 自己的虚拟网卡不算“系统 VPN”：系统出口检测与 Aero 要分开（见 DetectAeroTUN）
		}
		for _, kw := range vpnKeywords {
			if strings.Contains(nameLower, kw) {
				addrs, _ := iface.Addrs()
				var ipStr string
				for _, a := range addrs {
					if ipNet, ok := a.(*net.IPNet); ok && !ipNet.IP.IsLoopback() {
						if ipNet.IP.To4() != nil {
							ipStr = ipNet.IP.String()
							break
						}
					}
				}

				typeName := "TUN/VPN"
				if strings.Contains(nameLower, "aero") {
					typeName = "AERO TUN"
				} else if strings.Contains(nameLower, "wireguard") || strings.Contains(nameLower, "wg") {
					typeName = "WireGuard"
				} else if strings.Contains(nameLower, "tailscale") {
					typeName = "Tailscale"
				} else if strings.Contains(nameLower, "utun") {
					typeName = "macOS utun"
				}

				return &VPNInfo{
					Detected:  true,
					Name:      iface.Name,
					Type:      typeName,
					IP:        ipStr,
					IsActive:  true,
					CheckedAt: time.Now().Format("15:04:05"),
				}, nil
			}
		}
	}

	return &VPNInfo{
		Detected:  false,
		CheckedAt: time.Now().Format("15:04:05"),
	}, nil
}

// isAeroTUNName 判断（小写的）网卡名是否是 Aero 客户端自己的虚拟网卡 aero0。
func isAeroTUNName(nameLower string) bool {
	return nameLower == "aero0" || strings.HasPrefix(nameLower, "aero0 ")
}

// DetectAeroTUN 报告 Aero 客户端自己的虚拟网卡是否在运行。它开着时，宿主网络（直连、系统出口）的流量会被它按分流规则接管，
// 系统出口就不再独立于 Aero；界面据此提示。
func DetectAeroTUN() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp != 0 && isAeroTUNName(strings.ToLower(iface.Name)) {
			return true
		}
	}
	return false
}

// BackgroundAsyncVPNCheck 异步后台执行 VPN 探测并自动写入单配置文件
func BackgroundAsyncVPNCheck(onDetected func(info *VPNInfo)) {
	go func() {
		time.Sleep(1 * time.Second)

		vpn, err := DetectSystemVPN()
		if err == nil && vpn.Detected {
			configMutex.Lock()
			if globalConfig != nil {
				globalConfig.VPN = *vpn
			}
			configMutex.Unlock()
			_ = SaveUnifiedConfig(nil)

			if onDetected != nil {
				onDetected(vpn)
			}
		}
	}()
}

// requestedPreset 决定新建环境用哪个 OS 预设：显式平台或 UA 优先，否则与宿主系统同族。
func requestedPreset(req *CreateProfileRequest) string {
	if id := presetForPlatform(req.Platform); id != "" {
		return id
	}
	if id := presetForUA(req.UserAgent); id != "" {
		return id
	}
	return HostPresetID()
}
