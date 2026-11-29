// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	cachedOfficialKernels   []KernelVersionInfo
	cachedOfficialKernelsMu sync.RWMutex
)

func copyDir(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode())
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		return copyFile(path, target)
	})
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, in)
	return err
}

// unzipWorkers 是解压并行度：Windows 上每个新写入的文件都要过一次实时扫描，多个文件同时写能把等待重叠起来。
const unzipWorkers = 4

func unzipArchive(src, dest string) error { return unzipArchiveProgress(src, dest, nil) }

// unzipArchiveProgress 并行解压 zip 到 dest；progress 收到已解压的文件数与总数（可为 nil，可能被多个协程并发调用，须自行加锁）。
// 先顺序建好目录并检查所有路径（防 zip slip），再用工作协程写文件。任一文件失败即中止并返回第一个错误。
func unzipArchiveProgress(src, dest string, progress func(done, total int)) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()

	cleanDest := filepath.Clean(dest)
	var files []*zip.File
	seen := map[string]bool{}
	for _, f := range r.File {
		fpath := filepath.Join(dest, f.Name)
		if !strings.HasPrefix(fpath, cleanDest+string(os.PathSeparator)) {
			return fmt.Errorf("非法路径: %s", fpath)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(fpath, os.ModePerm); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(fpath), os.ModePerm); err != nil {
			return err
		}
		if seen[fpath] { // 重名条目会让两个工作协程同时截断写同一个文件，直接拒绝
			return fmt.Errorf("压缩包里有重名条目: %s", f.Name)
		}
		seen[fpath] = true
		files = append(files, f)
	}

	jobs := make(chan *zip.File)
	var wg sync.WaitGroup
	var once sync.Once
	var firstErr error
	var done atomic.Int64
	stop := make(chan struct{})
	fail := func(err error) {
		once.Do(func() {
			firstErr = err
			close(stop)
		})
	}
	for i := 0; i < min(unzipWorkers, max(len(files), 1)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				if err := extractZipFile(f, filepath.Join(dest, f.Name)); err != nil {
					fail(err)
					return
				}
				n := int(done.Add(1))
				if progress != nil {
					progress(n, len(files))
				}
			}
		}()
	}
feed:
	for _, f := range files {
		select {
		case jobs <- f:
		case <-stop:
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	return firstErr
}

// extractZipFile 把一个 zip 条目写到 fpath（目录已存在）。
func extractZipFile(f *zip.File, fpath string) error {
	outFile, err := os.OpenFile(fpath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode())
	if err != nil {
		return err
	}
	rc, err := f.Open()
	if err != nil {
		outFile.Close()
		return err
	}
	_, err = io.Copy(outFile, rc)
	rc.Close()
	if cerr := outFile.Close(); err == nil {
		err = cerr
	}
	return err
}

func getCfTPlatform() string {
	if runtime.GOOS == "windows" {
		return "win64"
	} else if runtime.GOOS == "darwin" {
		if runtime.GOARCH == "arm64" {
			return "mac-arm64"
		}
		return "mac-x64"
	}
	return "linux64"
}

func getChromeCfTDownloadURL(version string) string {
	platform := getCfTPlatform()
	return fmt.Sprintf("https://storage.googleapis.com/chrome-for-testing-public/%s/%s/chrome-%s.zip", version, platform, platform)
}

func getSystemFirefoxLocale() string {
	sys := GetHostSystemLocale()
	low := strings.ToLower(sys)
	if strings.HasPrefix(low, "zh") {
		if strings.Contains(low, "tw") {
			return "zh-TW"
		}
		return "zh-CN"
	}
	if strings.HasPrefix(low, "en") {
		if strings.Contains(low, "gb") || strings.Contains(low, "uk") {
			return "en-GB"
		}
		return "en-US"
	}
	if strings.HasPrefix(low, "ja") {
		return "ja"
	}
	if strings.HasPrefix(low, "de") {
		return "de"
	}
	if strings.HasPrefix(low, "fr") {
		return "fr"
	}
	if strings.HasPrefix(low, "ru") {
		return "ru"
	}
	if strings.HasPrefix(low, "es") {
		return "es-ES"
	}
	if strings.HasPrefix(low, "it") {
		return "it"
	}
	return "en-US"
}

// Firefox 内核来自 Playwright 发布的 Firefox 构建（cdn.playwright.dev/builds/firefox/<构建号>/…），构建号与 Firefox 版本一一对应。
// 下表是已核实可下载的（2026-11-27 实测 HTTP 200），按版本从新到旧；运行时会用 Playwright 的 browsers.json 补充更新的版本。
var (
	firefoxBuildsMu sync.RWMutex
	firefoxBuilds   = []firefoxBuild{
		{"160.0", "1584"}, {"159.0", "1578"}, {"158.0", "1570"}, {"157.0", "1562"}, {"156.0", "1549"},
	}
)

type firefoxBuild struct{ Version, Revision string }

// recentFirefoxBuilds 返回最新的 n 个已知构建（按版本从新到旧）。
func recentFirefoxBuilds(n int) []firefoxBuild {
	firefoxBuildsMu.RLock()
	defer firefoxBuildsMu.RUnlock()
	if n > len(firefoxBuilds) {
		n = len(firefoxBuilds)
	}
	return append([]firefoxBuild(nil), firefoxBuilds[:n]...)
}

// noteFirefoxBuild 登记一个构建（运行时从 Playwright 取到更新的版本时），保持从新到旧且不重复。
func noteFirefoxBuild(version, revision string) {
	if version == "" || revision == "" {
		return
	}
	firefoxBuildsMu.Lock()
	defer firefoxBuildsMu.Unlock()
	for _, b := range firefoxBuilds {
		if b.Version == version {
			return
		}
	}
	firefoxBuilds = append(firefoxBuilds, firefoxBuild{version, revision})
	sort.SliceStable(firefoxBuilds, func(i, j int) bool { return versionLess(firefoxBuilds[j].Version, firefoxBuilds[i].Version) })
}

// versionLess 按数字段比较版本号（"159.0" < "160.0"）。
func versionLess(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y int
		if i < len(as) {
			x, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			y, _ = strconv.Atoi(bs[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}

func getFirefoxPlaywrightRevision(version string) string {
	firefoxBuildsMu.RLock()
	defer firefoxBuildsMu.RUnlock()
	major := strings.Split(version, ".")[0]
	for _, b := range firefoxBuilds {
		if b.Version == version {
			return b.Revision
		}
	}
	for _, b := range firefoxBuilds { // 版本号带小版本（如 160.0.2）时按主版本匹配
		if strings.Split(b.Version, ".")[0] == major {
			return b.Revision
		}
	}
	return firefoxBuilds[0].Revision
}

func getFirefoxDownloadURL(version string) string {
	rev := getFirefoxPlaywrightRevision(version)
	if runtime.GOOS == "darwin" {
		if runtime.GOARCH == "arm64" {
			return fmt.Sprintf("https://cdn.playwright.dev/builds/firefox/%s/firefox-mac-arm64.zip", rev)
		}
		return fmt.Sprintf("https://cdn.playwright.dev/builds/firefox/%s/firefox-mac.zip", rev)
	}
	return fmt.Sprintf("https://cdn.playwright.dev/builds/firefox/%s/firefox-win64.zip", rev)
}

// isKernelExecutableValid 严格校验内核主程序及必备动态链接库完整性，杜绝空壳、残缺文件
func isKernelExecutableValid(path, kernelType string) bool {
	if path == "" {
		return false
	}
	if kernelType == "safari" && path == "emulated" {
		return true
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	if info.Size() < 100*1024 {
		return false
	}

	dir := filepath.Dir(path)

	if runtime.GOOS == "windows" {
		if kernelType == "firefox" {
			hasXul := fileExistsAndNonEmpty(filepath.Join(dir, "xul.dll"))
			hasOmni := fileExistsAndNonEmpty(filepath.Join(dir, "omni.ja")) ||
				fileExistsAndNonEmpty(filepath.Join(dir, "browser", "omni.ja"))
			if !hasXul && !hasOmni {
				return false
			}
		} else if kernelType == "chrome" || kernelType == "safari" {
			hasDll := fileExistsAndNonEmpty(filepath.Join(dir, "chrome.dll"))
			hasPak := fileExistsAndNonEmpty(filepath.Join(dir, "resources.pak")) ||
				fileExistsAndNonEmpty(filepath.Join(dir, "chrome_100_percent.pak"))
			if !hasDll && !hasPak && kernelType != "safari" {
				return false
			}
		}
	}
	return true
}

func fileExistsAndNonEmpty(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	return info.Size() > 0
}

// 官方版本清单的离线兜底：没有网络时界面也显示最近两代（2026-11-27 核实：Chrome 稳定版 158，上一代 157；Firefox 160、159）。
func fallbackOfficialKernels() []KernelVersionInfo {
	list := []KernelVersionInfo{
		{Type: "chrome", Version: "158.0.8127.88", Milestone: "158", DownloadURL: getChromeCfTDownloadURL("158.0.8127.88")},
		{Type: "chrome", Version: "157.0.8103.78", Milestone: "157", DownloadURL: getChromeCfTDownloadURL("157.0.8103.78")},
	}
	for _, b := range recentFirefoxBuilds(2) {
		list = append(list, KernelVersionInfo{Type: "firefox", Version: b.Version, Milestone: strings.Split(b.Version, ".")[0], DownloadURL: getFirefoxDownloadURL(b.Version)})
	}
	return list
}

var (
	officialOnline      bool      // 缓存的清单是否来自在线查询（否则是离线兜底）
	officialLastAttempt time.Time // 最近一次在线查询的时间
)

// GetFastOfficialKernels 毫秒级返回官方版本清单（最近两代 Chrome 与 Firefox）。
// 立即返回缓存或离线兜底；后台在线刷新（先直连，失败再经本机 Aero 代理），失败后最多每分钟重试一次，不会永远停在旧清单上。
func GetFastOfficialKernels() []KernelVersionInfo {
	cachedOfficialKernelsMu.Lock()
	if len(cachedOfficialKernels) == 0 {
		cachedOfficialKernels = fallbackOfficialKernels()
		officialOnline = false
	}
	res := make([]KernelVersionInfo, len(cachedOfficialKernels))
	copy(res, cachedOfficialKernels)
	refresh := !officialOnline && time.Since(officialLastAttempt) > time.Minute
	if refresh {
		officialLastAttempt = time.Now()
	}
	cachedOfficialKernelsMu.Unlock()

	if refresh {
		go func() {
			latest, ok := fetchOfficialKernelsOnline()
			if !ok {
				return
			}
			cachedOfficialKernelsMu.Lock()
			cachedOfficialKernels = latest
			officialOnline = true
			cachedOfficialKernelsMu.Unlock()
		}()
	}
	return res
}

// fetchOfficialKernelsOnline 先直连、再经本机代理查询在线版本；只有 Chrome 与 Firefox 都取到才算成功。
func fetchOfficialKernelsOnline() ([]KernelVersionInfo, bool) {
	var proxies []*ProxyConfig
	proxies = append(proxies, nil)
	if h, ps, err := net.SplitHostPort(MixedProxyAddr()); err == nil {
		if p, err := strconv.Atoi(ps); err == nil && p > 0 {
			proxies = append(proxies, &ProxyConfig{Enabled: true, Protocol: "http", Host: h, Port: p})
		}
	}
	for _, pc := range proxies {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		list, ok := fetchRecentKernelsOnline(ctx, pc)
		cancel()
		if ok {
			return list, true
		}
	}
	return nil, false
}

// InvalidateOfficialKernelsCache 清理官方内核内存缓存
func InvalidateOfficialKernelsCache() {
	cachedOfficialKernelsMu.Lock()
	cachedOfficialKernels = nil
	cachedOfficialKernelsMu.Unlock()
}

// DetectLocalBrowsers 智能扫描宿主机已安装的 Chrome 和 Firefox 路径
func DetectLocalBrowsers() []LocalBrowserPath {
	var results []LocalBrowserPath

	if runtime.GOOS == "windows" {
		chromePaths := []string{
			`C:\Program Files\Google\Chrome\Application\chrome.exe`,
			`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
			filepath.Join(os.Getenv("LOCALAPPDATA"), `Google\Chrome\Application\chrome.exe`),
		}
		for _, p := range chromePaths {
			if _, err := os.Stat(p); err == nil {
				results = append(results, LocalBrowserPath{Type: "chrome", Path: p})
				break
			}
		}

		firefoxPaths := []string{
			`C:\Program Files\Mozilla Firefox\firefox.exe`,
			`C:\Program Files (x86)\Mozilla Firefox\firefox.exe`,
			filepath.Join(os.Getenv("LOCALAPPDATA"), `Mozilla Firefox\firefox.exe`),
		}
		for _, p := range firefoxPaths {
			if _, err := os.Stat(p); err == nil {
				results = append(results, LocalBrowserPath{Type: "firefox", Path: p})
				break
			}
		}
	} else if runtime.GOOS == "darwin" {
		chromePath := "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
		if _, err := os.Stat(chromePath); err == nil {
			results = append(results, LocalBrowserPath{Type: "chrome", Path: chromePath})
		}
		firefoxPath := "/Applications/Firefox.app/Contents/MacOS/firefox"
		if _, err := os.Stat(firefoxPath); err == nil {
			results = append(results, LocalBrowserPath{Type: "firefox", Path: firefoxPath})
		}
	}

	return results
}

// FetchRecentKernels 获取 Chrome 与 Firefox 官方最近两代版本信息；某一项取不到时用离线兜底补齐。
func FetchRecentKernels(ctx context.Context, proxyCfg *ProxyConfig) ([]KernelVersionInfo, error) {
	list, _ := fetchRecentKernelsOnline(ctx, proxyCfg)
	return list, nil
}

// fetchRecentKernelsOnline 返回清单与“是否全部来自在线查询”。
func fetchRecentKernelsOnline(ctx context.Context, proxyCfg *ProxyConfig) ([]KernelVersionInfo, bool) {
	client, err := BuildHTTPClient(proxyCfg, 8*time.Second)
	if err != nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	fb := fallbackOfficialKernels()
	var list []KernelVersionInfo
	okAll := true

	if chrome, err := fetchChromeCfTVersions(ctx, client); err == nil && len(chrome) > 0 {
		list = append(list, chrome...)
	} else {
		okAll = false
		list = append(list, fb[:2]...)
	}
	if ff, err := fetchFirefoxVersions(ctx, client); err == nil && len(ff) > 0 {
		list = append(list, ff...)
	} else {
		okAll = false
		list = append(list, fb[2:]...)
	}
	return list, okAll
}

// fetchChromeCfTVersions 取 Chrome for Testing 最近两代稳定版：当前稳定版与上一个里程碑的最新版。
func fetchChromeCfTVersions(ctx context.Context, client *http.Client) ([]KernelVersionInfo, error) {
	getJSON := func(url string, v any) error {
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%s 状态 %d", url, resp.StatusCode)
		}
		return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(v)
	}
	var good struct {
		Channels struct {
			Stable struct {
				Version string `json:"version"`
			} `json:"Stable"`
		} `json:"channels"`
	}
	if err := getJSON("https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions.json", &good); err != nil {
		return nil, err
	}
	cur := good.Channels.Stable.Version
	curMajor, err := strconv.Atoi(strings.Split(cur, ".")[0])
	if err != nil || curMajor < 100 {
		return nil, fmt.Errorf("稳定版版本号异常: %q", cur)
	}
	res := []KernelVersionInfo{{Type: "chrome", Version: cur, Milestone: strconv.Itoa(curMajor), DownloadURL: getChromeCfTDownloadURL(cur)}}

	var per struct {
		Milestones map[string]struct {
			Version string `json:"version"`
		} `json:"milestones"`
	}
	if err := getJSON("https://googlechromelabs.github.io/chrome-for-testing/latest-versions-per-milestone.json", &per); err != nil {
		return res, nil // 只拿到当前稳定版也可用；上一代由调用方用兜底补
	}
	prevKey := strconv.Itoa(curMajor - 1)
	if m, ok := per.Milestones[prevKey]; ok && m.Version != "" {
		res = append(res, KernelVersionInfo{Type: "chrome", Version: m.Version, Milestone: prevKey, DownloadURL: getChromeCfTDownloadURL(m.Version)})
	}
	return res, nil
}

// fetchFirefoxVersions 取 Firefox 最近两代：以 Playwright 的 browsers.json 为准（它决定有哪个构建可下载），
// 取到更新的版本就登记进构建表；返回表里最新的两个。
func fetchFirefoxVersions(ctx context.Context, client *http.Client) ([]KernelVersionInfo, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "https://raw.githubusercontent.com/microsoft/playwright/main/packages/playwright-core/browsers.json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Playwright browsers.json 状态 %d", resp.StatusCode)
	}
	var data struct {
		Browsers []struct {
			Name           string `json:"name"`
			Revision       string `json:"revision"`
			BrowserVersion string `json:"browserVersion"`
		} `json:"browsers"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&data); err != nil {
		return nil, err
	}
	for _, b := range data.Browsers {
		if b.Name == "firefox" && b.BrowserVersion != "" && b.Revision != "" {
			noteFirefoxBuild(b.BrowserVersion, b.Revision)
		}
	}
	var res []KernelVersionInfo
	for _, b := range recentFirefoxBuilds(2) {
		res = append(res, KernelVersionInfo{Type: "firefox", Version: b.Version, Milestone: strings.Split(b.Version, ".")[0], DownloadURL: getFirefoxDownloadURL(b.Version)})
	}
	return res, nil
}

// createKernelHTTPClient 创建支持本地代理回退的高可用 HTTP 客户端
func createKernelHTTPClient(useProxy bool) *http.Client {
	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	if useProxy {
		if pURL, err := url.Parse("http://" + MixedProxyAddr()); err == nil {
			transport.Proxy = http.ProxyURL(pURL)
		}
	} else {
		transport.Proxy = http.ProxyFromEnvironment
	}
	return &http.Client{
		Transport:     transport,
		Timeout:       0,
		CheckRedirect: checkKernelRedirect,
	}
}

// DownloadAndExtractKernel 下载并解压内核至目标目录
var kernelURLVersionRe = regexp.MustCompile(`/(\d+\.\d+\.\d+\.\d+)/`)

func DownloadAndExtractKernel(ctx context.Context, dlURL, targetDir string, progressFn func(percent int)) error {
	if dlURL == "" {
		return errors.New("下载链接为空")
	}

	kernelType := "chrome"
	if strings.Contains(strings.ToLower(targetDir), "firefox") || strings.Contains(strings.ToLower(dlURL), "firefox") {
		kernelType = "firefox"
	}

	parentDir := filepath.Dir(targetDir)
	if err := os.MkdirAll(parentDir, 0755); err != nil {
		return fmt.Errorf("创建内核存储根目录失败: %w", err)
	}

	// 1. 创建隔离的 staging 临时工作区
	stagingDir, err := os.MkdirTemp(parentDir, ".staging_*")
	if err != nil {
		return fmt.Errorf("创建临时解压工作区失败: %w", err)
	}
	defer os.RemoveAll(stagingDir)

	finalURLPath := strings.ToLower(dlURL)
	isExe := strings.HasSuffix(finalURLPath, ".exe") || strings.Contains(finalURLPath, ".exe")
	isDmg := strings.HasSuffix(finalURLPath, ".dmg") || strings.Contains(finalURLPath, ".dmg")

	tmpPackage := filepath.Join(stagingDir, "package.tmp")
	if isExe {
		tmpPackage = filepath.Join(stagingDir, "setup.exe")
	} else if isDmg {
		tmpPackage = filepath.Join(stagingDir, "package.dmg")
	} else {
		tmpPackage = filepath.Join(stagingDir, "package.zip")
	}

	var downloaded int64
	var total int64
	maxRetries := 5
	var lastErr error
	useProxy := false

	// 先走多线路并行下载（测速选线、分块并行、慢线路自动让位）；成功则跳过下面的单流循环，
	// 服务器不支持 Range 或所有线路试读失败时才退回单流。
	// Chrome 与 Firefox：先向官方取 MD5；取到才把镜像（cdn.npmmirror.com）加为备用线路，下载完成后一律核对 MD5。
	// 取 MD5 与直连、本机代理线路的试读同时进行（extraFn 在后台协程里阻塞），不拖慢开始时间。
	var wantMD5 []byte
	extraFn := func() []*kdlRoute {
		var clients []*http.Client
		for _, r := range kdlRoutesFn() {
			clients = append(clients, r.client)
		}
		info, ierr := officialKernelInfo(ctx, dlURL, clients)
		for _, c := range clients {
			c.CloseIdleConnections() // 这些客户端只用于取 MD5，用完释放连接
		}
		if ierr != nil {
			if ctx.Err() == nil {
				log.Printf("[KERNEL-FETCH] 未取到官方 MD5，不使用镜像、也不校验: %v", ierr)
			}
			return nil
		}
		wantMD5 = info.MD5 // downloadParallelLazy 返回前会等本函数结束，之后读它是安全的
		mu := mirrorURLFor(dlURL)
		if mu == "" {
			return nil
		}
		mc := createKernelHTTPClient(false)
		mc.CheckRedirect = checkMirrorRedirect // 镜像的重定向只能留在镜像白名单内
		return []*kdlRoute{{label: "镜像 " + kernelMirrorHost, client: mc, url: mu, wantSize: info.Size}}
	}

	if !isExe && !isDmg {
		perr := downloadParallelLazy(ctx, dlURL, tmpPackage, progressFn, extraFn)
		if perr == nil && wantMD5 != nil {
			perr = verifyFileMD5(tmpPackage, wantMD5) // 混用镜像线路时尤其需要：不符则丢弃，退回官方单流
		}
		if perr == nil {
			maxRetries = 0
		} else if ctx.Err() != nil {
			return ctx.Err()
		} else {
			log.Printf("[KERNEL-FETCH] 并行下载未成功，退回单流下载: %v", perr)
			_ = os.Remove(tmpPackage) // 清掉并行下载留下的半截文件
		}
	}

	for attempt := 0; attempt < maxRetries; attempt++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		req, err := http.NewRequestWithContext(ctx, "GET", dlURL, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
		if downloaded > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", downloaded))
		}

		client := createKernelHTTPClient(useProxy)
		resp, err := client.Do(req)
		if err != nil {
			if !useProxy {
				log.Printf("[KERNEL-FETCH] 直连官方源超时或失败 (%v)，自动切换至本地代理 %s 进行境内网络重试...", err, MixedProxyAddr())
				useProxy = true
			} else {
				log.Printf("[KERNEL-FETCH] 本地代理重试官方内核源失败 (第 %d/%d 次): %v", attempt+1, maxRetries, err)
			}
			lastErr = fmt.Errorf("网络连接官方源失败: %w", err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(1 * time.Second):
			}
			continue
		}

		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
			resp.Body.Close()
			if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && total > 0 && downloaded >= total {
				break
			}
			if !useProxy {
				log.Printf("[KERNEL-FETCH] 官方源返回异常状态码 %d，自动切换本地代理 %s 进行重试...", resp.StatusCode, MixedProxyAddr())
				useProxy = true
				lastErr = fmt.Errorf("下载官方内核返回异常状态码: %d", resp.StatusCode)
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(1 * time.Second):
				}
				continue
			}
			return fmt.Errorf("下载官方内核返回异常状态码: %d", resp.StatusCode)
		}

		if resp.StatusCode == http.StatusOK {
			downloaded = 0
			total = resp.ContentLength
			_ = os.Remove(tmpPackage)
		} else if resp.StatusCode == http.StatusPartialContent {
			if total == 0 && resp.ContentLength > 0 {
				total = downloaded + resp.ContentLength
			}
		}

		openFlag := os.O_CREATE | os.O_WRONLY
		if downloaded > 0 {
			openFlag |= os.O_APPEND
		}
		out, err := os.OpenFile(tmpPackage, openFlag, 0644)
		if err != nil {
			resp.Body.Close()
			return fmt.Errorf("打开临时安装包失败: %w", err)
		}

		buf := make([]byte, 64*1024)
		var readErr error
		for {
			select {
			case <-ctx.Done():
				out.Close()
				resp.Body.Close()
				return ctx.Err()
			default:
			}

			n, rErr := resp.Body.Read(buf)
			if n > 0 {
				if _, wErr := out.Write(buf[:n]); wErr != nil {
					out.Close()
					resp.Body.Close()
					return fmt.Errorf("写入临时安装包失败 (可能磁盘空间不足): %w", wErr)
				}
				downloaded += int64(n)
				if total > 0 && progressFn != nil {
					pct := int(float64(downloaded) / float64(total) * 70)
					if pct < 1 {
						pct = 1
					}
					if pct > 70 {
						pct = 70
					}
					progressFn(pct)
				}
			}
			if rErr != nil {
				readErr = rErr
				break
			}
		}
		out.Close()
		resp.Body.Close()

		if readErr == io.EOF {
			lastErr = nil
			break
		}
		if !useProxy {
			log.Printf("[KERNEL-FETCH] 官方源网络流中断 (%v)，自动切换至本地代理 %s 重试...", readErr, MixedProxyAddr())
			useProxy = true
		}
		lastErr = fmt.Errorf("网络流中断: %w (已自动保持断点，准备重试)", readErr)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(1 * time.Second):
		}
	}

	if lastErr != nil {
		return lastErr
	}
	if wantMD5 != nil && maxRetries > 0 { // 并行下载路径已在上面核对过
		if err := verifyFileMD5(tmpPackage, wantMD5); err != nil {
			return fmt.Errorf("内核包校验失败，已丢弃: %w", err)
		}
	}

	if progressFn != nil {
		progressFn(75)
	}

	// 2. 解压到 staging 内部的 extracted 目录
	extractedDir := filepath.Join(stagingDir, "extracted")
	if err := os.MkdirAll(extractedDir, 0755); err != nil {
		return fmt.Errorf("创建临时解压目标目录失败: %w", err)
	}

	if isExe {
		if runtime.GOOS == "windows" {
			tarCmd := exec.Command("tar.exe", "-xf", tmpPackage, "-C", extractedDir)
			if err := tarCmd.Run(); err != nil {
				return fmt.Errorf("解压安装包失败: %w", err)
			}
			coreDir := filepath.Join(extractedDir, "core")
			if fi, err := os.Stat(coreDir); err == nil && fi.IsDir() {
				entries, _ := os.ReadDir(coreDir)
				for _, entry := range entries {
					oldP := filepath.Join(coreDir, entry.Name())
					newP := filepath.Join(extractedDir, entry.Name())
					_ = os.Rename(oldP, newP)
				}
				_ = os.RemoveAll(coreDir)
			}
			_ = os.Remove(filepath.Join(extractedDir, "setup.exe"))
		} else {
			return fmt.Errorf("当前平台不支持 .exe 格式内核包，请使用 zip/dmg 格式")
		}
		CleanInstallerArtifacts(extractedDir)

	} else if isDmg {
		if runtime.GOOS == "darwin" {
			mountDir := filepath.Join(stagingDir, "dmg_mount")
			_ = os.MkdirAll(mountDir, 0755)
			cmd := exec.Command("hdiutil", "attach", tmpPackage, "-mountpoint", mountDir, "-nobrowse", "-quiet")
			if err := cmd.Run(); err == nil {
				entries, _ := os.ReadDir(mountDir)
				for _, entry := range entries {
					if strings.HasSuffix(entry.Name(), ".app") {
						srcApp := filepath.Join(mountDir, entry.Name())
						dstApp := filepath.Join(extractedDir, entry.Name())
						_ = exec.Command("cp", "-R", srcApp, dstApp).Run()
						break
					}
				}
				_ = exec.Command("hdiutil", "detach", mountDir, "-quiet").Run()
			}
		}
	} else {
		// 解压占 75→90：每解完一部分文件汇报一次（多个工作协程并发回调，这里加锁并只在百分比前进时才通知）。
		var pmu sync.Mutex
		lastPct := 75
		err := unzipArchiveProgress(tmpPackage, extractedDir, func(done, total int) {
			if progressFn == nil || total == 0 {
				return
			}
			pct := 75 + done*15/total
			pmu.Lock()
			defer pmu.Unlock()
			if pct > lastPct {
				lastPct = pct
				progressFn(pct)
			}
		})
		if err != nil {
			return fmt.Errorf("解压 zip 压缩包失败: %w", err)
		}
	}

	// 解压完就不再需要安装包（约 200 MB）：立刻删掉，别让它和解压结果一起占着磁盘直到流程结束。
	_ = os.Remove(tmpPackage)

	if progressFn != nil {
		progressFn(90)
	}

	// 3. 严格完整性自检
	validPath := LocateDownloadedKernel(extractedDir, kernelType)
	if validPath == "" || !isKernelExecutableValid(validPath, kernelType) {
		return fmt.Errorf("内核完整性校验未通过: 缺失核心组件或文件损坏")
	}

	if progressFn != nil {
		progressFn(95)
	}

	// 4. 清理旧目录并原子替换
	_ = CleanKernelDir(targetDir)

	if err := os.Rename(extractedDir, targetDir); err != nil {
		if cErr := copyDir(extractedDir, targetDir); cErr != nil {
			return fmt.Errorf("部署内核至目标目录失败: %w", cErr)
		}
	}

	// 5. 目标目录最终验收
	finalPath := LocateDownloadedKernel(targetDir, kernelType)
	if finalPath == "" || !isKernelExecutableValid(finalPath, kernelType) {
		_ = CleanKernelDir(targetDir)
		return fmt.Errorf("内核部署验证失败，已自动回滚清理")
	}

	if runtime.GOOS == "darwin" {
		_ = os.Chmod(finalPath, 0755)
		_ = exec.Command("xattr", "-dr", "com.apple.quarantine", targetDir).Run()
	}

	// 记下完整版本号（下载地址里带），启动时据此对齐 UA 与 Client Hints；Windows 上 chrome.exe 无法用 --version 取版本。
	if m := kernelURLVersionRe.FindStringSubmatch(dlURL); m != nil {
		_ = os.WriteFile(filepath.Join(targetDir, "kernel.version"), []byte(m[1]+"\n"), 0o644) // 写失败只是少了一个提示文件
	}
	CleanInstallerArtifacts(targetDir)
	if kernelType == "firefox" {
		SanitizeFirefoxKernel(targetDir)
	}

	if progressFn != nil {
		progressFn(100)
	}
	go warmKernelDir(targetDir) // 趁刚写入、杀毒扫描尚未做完时在后台读一遍，第一次启动环境时就不用再等
	return nil
}
