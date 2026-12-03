// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

type ToolInfo struct {
	Key        string `json:"key"`
	Name       string `json:"name"`
	Icon       string `json:"icon"`
	Installed  bool   `json:"installed"`
	Path       string `json:"path"`
	Version    string `json:"version,omitempty"`
	CWD        string `json:"cwd"`
	Type       string `json:"type"` // "desktop" | "cli"
	DefaultCmd string `json:"default_cmd"`
}

type ToolStore struct {
	filePath string
	cwds     map[string]string
	mu       sync.RWMutex
}

func NewToolStore(dataDir string) *ToolStore {
	fp := filepath.Join(dataDir, "aitools.json")
	s := &ToolStore{
		filePath: fp,
		cwds:     make(map[string]string),
	}
	s.load()
	return s
}

func (s *ToolStore) SetCWD(key, cwd string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cwds[key] = cwd
	s.save()
}

func (s *ToolStore) GetCWD(key string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if c, ok := s.cwds[key]; ok && c != "" {
		return c
	}
	home, err := os.UserHomeDir()
	if err == nil {
		return home
	}
	cwd, _ := os.Getwd()
	return cwd
}

func (s *ToolStore) load() {
	b, err := os.ReadFile(s.filePath)
	if err == nil {
		_ = json.Unmarshal(b, &s.cwds)
	}
}

func (s *ToolStore) save() {
	b, err := json.MarshalIndent(s.cwds, "", "  ")
	if err == nil {
		_ = os.MkdirAll(filepath.Dir(s.filePath), 0755)
		_ = os.WriteFile(s.filePath, b, 0644)
	}
}

type Executor struct {
	scanner *Scanner
	proxy   string // 固定地址（兜底），例如 "127.0.0.1:55555"

	proxyFn func() string // 非空时优先使用：实时取客户端常驻代理的真实地址
}

// SetProxyProvider 指定实时取代理地址的函数（客户端可能因端口被占用而回退到备用端口）。
func (e *Executor) SetProxyProvider(fn func() string) { e.proxyFn = fn }

// currentProxy 返回当前应注入的代理地址。
func (e *Executor) currentProxy() string {
	if e.proxyFn != nil {
		if a := e.proxyFn(); a != "" {
			return a
		}
	}
	return e.proxy
}

func NewExecutor(scanner *Scanner, proxyAddr string) *Executor {
	if proxyAddr == "" {
		proxyAddr = "127.0.0.1:55555"
	}
	return &Executor{
		scanner: scanner,
		proxy:   proxyAddr,
	}
}

// hostTempKeys 本程序启动时会改写的环境变量（临时目录与客户端数据目录，见 cmd/desk/portable.go）。
var hostTempKeys = []string{"TMP", "TEMP", "TMPDIR", "AERO_DATA_DIR"}

var hostTempEnv struct {
	mu       sync.Mutex
	captured bool
	vals     map[string]string // 原始值；不在表里表示启动时未设置
}

// CaptureHostTempEnv 在本程序改写临时目录相关环境变量之前，记下它们的原始值。
// AI 工具是长期运行的外部程序：若继承指向 data/tmp 的 TMP，会被“清理存储”按 24 小时规则清掉仍在使用的目录，
// 所以启动它们时要恢复原始值（见 BuildProxyEnv）。必须在 usePortableDirs 之前调用，只记录一次。
func CaptureHostTempEnv() {
	hostTempEnv.mu.Lock()
	defer hostTempEnv.mu.Unlock()
	if hostTempEnv.captured {
		return
	}
	hostTempEnv.captured = true
	hostTempEnv.vals = map[string]string{}
	for _, k := range hostTempKeys {
		if v, ok := os.LookupEnv(k); ok {
			hostTempEnv.vals[k] = v
		}
	}
}

// restoreHostTempEnv 把 env 里的临时目录相关变量还原成启动时的样子（未设置的就去掉）；没有记录原始值时原样返回。
func restoreHostTempEnv(env []string) []string {
	hostTempEnv.mu.Lock()
	defer hostTempEnv.mu.Unlock()
	if !hostTempEnv.captured {
		return env
	}
	out := make([]string, 0, len(env)+len(hostTempKeys))
	for _, kv := range env {
		name := kv
		if i := strings.IndexByte(kv, '='); i > 0 { // i>0：Windows 上有以 = 开头的特殊变量，原样保留
			name = kv[:i]
		}
		drop := false
		for _, k := range hostTempKeys {
			if strings.EqualFold(name, k) {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, kv)
		}
	}
	for _, k := range hostTempKeys {
		if v, ok := hostTempEnv.vals[k]; ok {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func (e *Executor) BuildProxyEnv() []string {
	env := restoreHostTempEnv(os.Environ())
	filtered := make([]string, 0, len(env)+8)

	for _, kv := range env {
		upper := strings.ToUpper(kv)
		if strings.HasPrefix(upper, "HTTP_PROXY=") ||
			strings.HasPrefix(upper, "HTTPS_PROXY=") ||
			strings.HasPrefix(upper, "ALL_PROXY=") ||
			strings.HasPrefix(upper, "NO_PROXY=") {
			continue
		}
		filtered = append(filtered, kv)
	}

	proxy := e.currentProxy()
	httpProxy := fmt.Sprintf("http://%s", proxy)
	socksProxy := fmt.Sprintf("socks5://%s", proxy)

	filtered = append(filtered,
		"HTTP_PROXY="+httpProxy,
		"http_proxy="+httpProxy,
		"HTTPS_PROXY="+httpProxy,
		"https_proxy="+httpProxy,
		"ALL_PROXY="+socksProxy,
		"all_proxy="+socksProxy,
		"NO_PROXY=localhost,127.0.0.1,::1",
		"no_proxy=localhost,127.0.0.1,::1",
	)

	return filtered
}

// cmdTitleUnsafe 是 cmd 解析命令行时有特殊含义的字符；窗口标题只用于显示，遇到就替换成 '_'。
const cmdTitleUnsafe = "&|<>^\"%!()"

// buildConsoleCmdLine 拼出 Windows 新控制台窗口里 cmd 的完整命令行（供 SysProcAttr.CmdLine 原样使用），
// 形如 cmd.exe /d /v:off /s /k "title <标题> && "<path>""。
// /s 让 cmd 只去掉 /k 后整段的首尾两个引号，剩下的 `title ... && "path"` 由新窗口里的 cmd 执行；
// 不再经过 `cmd /c start`，&& 不会被外层 cmd 解释。/d 跳过 AutoRun；/v:off 关闭延迟展开（注册表开启时 ! 会被展开）。
// 标题处在引号外，其中的 cmd 元字符与控制字符一律替换为 '_'（标题含代理地址，来源不完全可控）。
// path 放在引号内，空格、&、^、( ) 都是字面量；含 '"'、'%'（引号内仍会做变量展开）或换行时拒绝。
// path 为空时只设置标题（终端）。
func buildConsoleCmdLine(title, path string) (string, error) {
	var t strings.Builder
	for _, r := range title {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(cmdTitleUnsafe, r) {
			t.WriteByte('_')
			continue
		}
		t.WriteRune(r)
	}
	inner := "title " + t.String()
	if path != "" {
		if strings.ContainsAny(path, "\"%\r\n") {
			return "", fmt.Errorf("程序路径含有 cmd 无法安全引用的字符（\" 或 %% 或换行）：%q", path)
		}
		inner += ` && "` + path + `"`
	}
	return `cmd.exe /d /v:off /s /k "` + inner + `"`, nil
}

func (e *Executor) Launch(toolKey, cwdOverride string) (string, error) {
	path, installed := e.scanner.findExecutable(toolKey)
	if !installed || path == "" {
		return "", fmt.Errorf("未检测到 %s 安装路径，请先安装该工具", toolKey)
	}

	cwd := cwdOverride
	if cwd == "" {
		cwd = e.scanner.store.GetCWD(toolKey)
	}
	if fi, err := os.Stat(cwd); err != nil || !fi.IsDir() {
		cwd, _ = os.Getwd()
	}

	env := e.BuildProxyEnv()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		if toolKey == "claude" || toolKey == "terminal" {
			title := strings.ToUpper(toolKey[:1]) + toolKey[1:] + " [AERO OS Proxy: " + e.currentProxy() + "]"
			runPath := ""
			if toolKey == "claude" {
				runPath = path
			}
			cmdLine, err := buildConsoleCmdLine(title, runPath)
			if err != nil {
				return "", err
			}
			// 命令行经 SysProcAttr.CmdLine 原样交给 CreateProcess，不经 Go 的参数转义
			cmd = exec.Command("cmd.exe")
			setConsoleCmdLine(cmd, cmdLine)
		} else {
			cmd = exec.Command(path)
			setSysProcAttr(cmd)
		}
	} else {
		if toolKey == "claude" || toolKey == "terminal" {
			cmd = exec.Command("open", "-a", "Terminal", cwd)
		} else {
			cmd = exec.Command("open", "-a", path)
		}
	}

	cmd.Dir = cwd
	cmd.Env = env

	if err := cmd.Start(); err != nil {
		GlobalLogger.Log("ERROR", "AITOOLS", fmt.Sprintf("启动 %s 失败: %v", toolKey, err))
		return "", fmt.Errorf("启动失败: %w", err)
	}
	// 回收子进程：否则每次启动都留下一个进程句柄（Unix 上是僵尸进程）。退出码只记日志。
	go func(name string) {
		if err := cmd.Wait(); err != nil {
			GlobalLogger.Log("INFO", "AITOOLS", fmt.Sprintf("%s 进程已退出: %v", name, err))
		}
	}(toolKey)

	msg := fmt.Sprintf("已成功启动 %s (已自动注入高速代理 %s, 工作目录: %s)", toolKey, e.currentProxy(), cwd)
	GlobalLogger.Log("INFO", "AITOOLS", msg)
	return msg, nil
}

type Scanner struct {
	store *ToolStore
}

func NewScanner(store *ToolStore) *Scanner {
	return &Scanner{store: store}
}

// ScanAll returns list of detected tools with active CWD
func (s *Scanner) ScanAll() []ToolInfo {
	tools := []ToolInfo{
		{
			Key:        "claude",
			Name:       "Claude Code",
			Icon:       "🤖",
			Type:       "cli",
			DefaultCmd: "claude",
		},
		{
			Key:        "cursor",
			Name:       "Cursor",
			Icon:       "⚡",
			Type:       "desktop",
			DefaultCmd: "cursor",
		},
		{
			Key:        "windsurf",
			Name:       "Windsurf",
			Icon:       "🏄",
			Type:       "desktop",
			DefaultCmd: "windsurf",
		},
		{
			Key:        "vscode",
			Name:       "VS Code",
			Icon:       "💻",
			Type:       "desktop",
			DefaultCmd: "code",
		},
		{
			Key:        "terminal",
			Name:       "系统终端 (代理已注入)",
			Icon:       "📟",
			Type:       "cli",
			DefaultCmd: "cmd.exe",
		},
	}

	for i := range tools {
		tools[i].CWD = s.store.GetCWD(tools[i].Key)
		path, installed := s.findExecutable(tools[i].Key)
		tools[i].Installed = installed
		tools[i].Path = path
	}

	return tools
}

func (s *Scanner) findExecutable(key string) (string, bool) {
	if runtime.GOOS == "windows" {
		localApp := os.Getenv("LOCALAPPDATA")
		progFiles := os.Getenv("ProgramFiles")
		userProfile := os.Getenv("USERPROFILE")

		candidates := map[string][]string{
			"claude": {
				filepath.Join(os.Getenv("APPDATA"), "npm", "claude.cmd"),
				filepath.Join(userProfile, ".npm-global", "claude.cmd"),
				filepath.Join(userProfile, "AppData", "Roaming", "npm", "claude.cmd"),
			},
			"cursor": {
				filepath.Join(localApp, "Programs", "cursor", "Cursor.exe"),
				filepath.Join(progFiles, "Cursor", "Cursor.exe"),
			},
			"windsurf": {
				filepath.Join(localApp, "Programs", "Windsurf", "Windsurf.exe"),
				filepath.Join(progFiles, "Windsurf", "Windsurf.exe"),
			},
			"vscode": {
				filepath.Join(localApp, "Programs", "Microsoft VS Code", "Code.exe"),
				filepath.Join(progFiles, "Microsoft VS Code", "Code.exe"),
			},
			"terminal": {
				"cmd.exe",
				"powershell.exe",
			},
		}

		for _, p := range candidates[key] {
			if strings.EqualFold(p, "cmd.exe") || strings.EqualFold(p, "powershell.exe") {
				return p, true
			}
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				return p, true
			}
		}

		targetBin := key
		if key == "vscode" {
			targetBin = "code"
		}
		if lp, err := exec.LookPath(targetBin); err == nil {
			return lp, true
		}
	} else {
		macCandidates := map[string][]string{
			"claude": {
				"/usr/local/bin/claude",
				"/opt/homebrew/bin/claude",
			},
			"cursor": {
				"/Applications/Cursor.app/Contents/MacOS/Cursor",
			},
			"windsurf": {
				"/Applications/Windsurf.app/Contents/MacOS/Windsurf",
			},
			"vscode": {
				"/Applications/Visual Studio Code.app/Contents/MacOS/Electron",
			},
			"terminal": {
				"/bin/zsh",
				"/bin/bash",
			},
		}

		for _, p := range macCandidates[key] {
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				return p, true
			}
		}

		targetBin := key
		if key == "vscode" {
			targetBin = "code"
		}
		if lp, err := exec.LookPath(targetBin); err == nil {
			return lp, true
		}
	}

	return "", false
}
