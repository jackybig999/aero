// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// 游戏名单（契约 C15，ADR-0028）：一份静态文本文件，节点不做逐用户计算；客户端同步后在本地给命中的包高优先级。
// 内置默认名单；运维可在数据目录放 geodata_game.txt 替换（有效才采用，否则回退内置并记日志）。
// 鉴权与直连名单（C8）完全相同，由 Server.ServeHTTP 在调用 TryServe 之前完成。

//go:embed gamedata_default.txt
var defaultGameRules []byte

const (
	gameDataPath      = "/api/v1/geodata/game"
	gameDataFileName  = "geodata_game.txt"
	gameDataMaxBytes  = 256 << 10 // 响应体与覆盖文件的大小上限
	gameDataMaxRules  = 4096
	gameDataMaxLine   = 128
	gameMaxPortSpan   = 1000 // 一条端口规则最多覆盖的端口数
	gameMinCIDRPrefix = 12
	gameMaxProcName   = 64
	// 覆盖总量上限（契约 C15，与客户端一致）：按文件内出现顺序先到先得，超出的规则不计入有效规则。
	gameMaxPortsPerProto = 4096
	gameMaxCIDRs         = 256
	gameMaxCIDRAddrs     = 1 << 22
	// gameReloadEvery 是检查覆盖文件是否变化的最小间隔：每个请求最多一次 stat，不会读盘。
	gameReloadEvery = 30 * time.Second
)

// isGameDataPath 报告路径是否是游戏名单接口（含结尾斜杠）。
func isGameDataPath(path string) bool {
	return path == gameDataPath || path == gameDataPath+"/"
}

// GameDataHandler 提供游戏名单。零值不可用，用 NewGameDataHandler。
type GameDataHandler struct {
	path string // 覆盖文件路径

	writeMu   sync.Mutex // 串行化管理接口的替换与恢复（SetOverride/ClearOverride）
	mu        sync.RWMutex
	data      []byte
	etag      string
	override  bool      // 当前生效的是覆盖文件（无效的覆盖文件会回退内置，此时为 false，但 modTime/modSize 仍记着它以免重复读）
	modTime   time.Time // 当前生效数据对应的覆盖文件修改时间（零值表示用内置）
	modSize   int64     // 同上，文件大小（与修改时间一起判断是否变化：1 秒精度的文件系统或 cp -p 只看时间会漏）
	lastCheck time.Time
	now       func() time.Time
}

// NewGameDataHandler 先尝试数据目录里的覆盖文件，无效或不存在则用内置名单。
func NewGameDataHandler(dataDir string) *GameDataHandler {
	if dataDir == "" {
		dataDir = "./data"
	}
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	h := &GameDataHandler{path: filepath.Join(dataDir, gameDataFileName), now: time.Now}
	h.setLocked(defaultGameRules, time.Time{})
	h.reload(true)
	return h
}

func (h *GameDataHandler) setLocked(data []byte, mod time.Time) {
	sum := sha256.Sum256(data)
	h.data = data
	h.etag = fmt.Sprintf("\"%x\"", sum)
	h.modTime = mod
	h.override = !mod.IsZero()
}

// reload 检查覆盖文件：force 为假时距上次检查不足 gameReloadEvery 就直接返回（先在读锁下判断，常见路径不串行）。
func (h *GameDataHandler) reload(force bool) {
	if !force {
		h.mu.RLock()
		recent := h.now().Sub(h.lastCheck) < gameReloadEvery
		h.mu.RUnlock()
		if recent {
			return
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	if !force && now.Sub(h.lastCheck) < gameReloadEvery { // 等锁期间别人已检查过
		return
	}
	h.lastCheck = now
	fi, err := os.Stat(h.path)
	if err != nil {
		if !h.modTime.IsZero() { // 覆盖文件被删除：回退内置
			h.setLocked(defaultGameRules, time.Time{})
			h.modSize = 0
		}
		return
	}
	if fi.ModTime().Equal(h.modTime) && fi.Size() == h.modSize {
		return
	}
	data, err := readGameOverride(h.path)
	if err != nil || validGameRuleCount(data) == 0 {
		log.Printf("[GAMEDATA] 覆盖文件 %s 无效（读不了、超过 %d 字节或没有有效规则），使用内置名单", h.path, gameDataMaxBytes)
		h.setLocked(defaultGameRules, time.Time{})
		h.modTime, h.modSize = fi.ModTime(), fi.Size() // 记下，文件没再变化就不重复读和记日志
		return
	}
	h.setLocked(data, fi.ModTime())
	h.modSize = fi.Size()
}

// readGameOverride 读覆盖文件，最多读 gameDataMaxBytes+1 字节，超限报错（不把超大文件整个读进内存）。
func readGameOverride(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, gameDataMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > gameDataMaxBytes {
		return nil, fmt.Errorf("override file exceeds %d bytes", gameDataMaxBytes)
	}
	return b, nil
}

// TryServe 处理 GET/HEAD /api/v1/geodata/game；调用方必须先完成鉴权。
func (h *GameDataHandler) TryServe(w http.ResponseWriter, r *http.Request) bool {
	if h == nil || !isGameDataPath(r.URL.Path) {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return true
	}
	h.reload(false)
	h.mu.RLock()
	etag, data := h.etag, h.data
	h.mu.RUnlock()

	w.Header().Set("ETag", etag)
	if inm := r.Header.Get("If-None-Match"); inm != "" && strings.Trim(inm, `"`) == strings.Trim(etag, `"`) {
		w.WriteHeader(http.StatusNotModified)
		return true
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
	return true
}

// ETag 返回当前名单的 ETag（测试与状态用）。
func (h *GameDataHandler) ETag() string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.etag
}

// validGameRuleCount 返回文件里按 C15 校验通过的规则条数：逐行校验，并按文件内出现顺序累计覆盖上限
// （每协议端口总宽度、cidr 条数与地址数），超出上限的规则不计；条数最多计到 gameDataMaxRules。
func validGameRuleCount(data []byte) int {
	n, udpN, tcpN, cidrN := 0, 0, 0, 0
	var cidrAddrs uint64
	for _, line := range strings.Split(string(data), "\n") {
		if n >= gameDataMaxRules {
			break
		}
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if !validGameRuleLine(line) {
			continue
		}
		f := strings.Fields(line)
		switch f[0] {
		case "udp", "tcp":
			lo, hi, _ := parseGamePortRange(f[1])
			w := hi - lo + 1
			if f[0] == "udp" {
				if udpN+w > gameMaxPortsPerProto {
					continue
				}
				udpN += w
			} else {
				if tcpN+w > gameMaxPortsPerProto {
					continue
				}
				tcpN += w
			}
		case "cidr":
			p, _ := netip.ParsePrefix(f[1])
			a := uint64(1) << (32 - p.Bits())
			if cidrN >= gameMaxCIDRs || cidrAddrs+a > gameMaxCIDRAddrs {
				continue
			}
			cidrN++
			cidrAddrs += a
		}
		n++
	}
	return n
}

func validGameRuleLine(line string) bool {
	line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	if line == "" || strings.HasPrefix(line, "#") || len(line) > gameDataMaxLine {
		return false
	}
	f := strings.Fields(line)
	if len(f) != 2 {
		return false
	}
	switch f[0] {
	case "udp", "tcp":
		lo, hi, ok := parseGamePortRange(f[1])
		return ok && hi-lo+1 <= gameMaxPortSpan && lo >= 1
	case "cidr":
		p, err := netip.ParsePrefix(f[1])
		return err == nil && p.Addr().Is4() && p.Bits() >= gameMinCIDRPrefix
	case "proc":
		if len(f[1]) > gameMaxProcName {
			return false
		}
		for _, c := range f[1] {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
				return false
			}
		}
		return true
	}
	return false
}

// parseGamePortRange 解析 "80" 或 "27000-27100"，端口范围 1..65535 且 lo ≤ hi。
func parseGamePortRange(s string) (lo, hi int, ok bool) {
	a, b, isRange := strings.Cut(s, "-")
	l, err := strconv.Atoi(a)
	if err != nil || l < 1 || l > 65535 {
		return 0, 0, false
	}
	if !isRange {
		return l, l, true
	}
	h, err := strconv.Atoi(b)
	if err != nil || h < l || h > 65535 {
		return 0, 0, false
	}
	return l, h, true
}

// ---- 控制台/中台管理（C13 /admin/v1/gamedata）：查看、替换、恢复内置 ----

// GameDataStatus 是当前生效名单的概况。
type GameDataStatus struct {
	Source       string `json:"source"`        // builtin | override
	Rules        int    `json:"rules"`         // 有效规则条数（按 C15 校验，含覆盖上限）
	IgnoredLines int    `json:"ignored_lines"` // 非空、非注释但无效（或超过上限而未计入）的行数
	Bytes        int    `json:"bytes"`
	ETag         string `json:"etag"`
	UpdatedAt    int64  `json:"updated_at"` // 覆盖文件的修改时间（Unix 秒）；内置为 0
}

// gameRuleStats 返回有效规则数与被忽略的行数（非空、非注释，却不算有效规则）。
func gameRuleStats(data []byte) (valid, ignored int) {
	valid = validGameRuleCount(data)
	candidates := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line != "" && !strings.HasPrefix(line, "#") {
			candidates++
		}
	}
	return valid, max(0, candidates-valid)
}

// Status 返回当前名单概况与原文（text 供编辑器显示；调用方决定是否返回）。
func (h *GameDataHandler) Status() (GameDataStatus, []byte) {
	h.reload(true) // 管理接口看到的必须是磁盘上的最新状态，不等 30 秒的节流
	h.mu.RLock()
	defer h.mu.RUnlock()
	st := GameDataStatus{Source: "builtin", Bytes: len(h.data), ETag: h.etag}
	if h.override {
		st.Source, st.UpdatedAt = "override", h.modTime.Unix()
	}
	st.Rules, st.IgnoredLines = gameRuleStats(h.data)
	return st, h.data
}

// ErrGameDataInvalid 表示提交的名单没有任何有效规则或超过大小上限。
var ErrGameDataInvalid = fmt.Errorf("game list has no valid rule, is not UTF-8 text, or is too large")

// SetOverride 把 data 原子写成覆盖文件并立即生效：先校验（大小上限、至少一条有效规则），失败不动现有文件。
// 返回写入后的概况。写入与重载在同一把锁内，并发替换不会交错。
func (h *GameDataHandler) SetOverride(data []byte) (GameDataStatus, error) {
	if len(data) > gameDataMaxBytes || !utf8.Valid(data) || validGameRuleCount(data) == 0 {
		return GameDataStatus{}, ErrGameDataInvalid
	}
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(h.path), 0o700); err != nil {
		return GameDataStatus{}, err
	}
	if err := writeFileAtomic(h.path, data, 0o600); err != nil {
		return GameDataStatus{}, err
	}
	mod, size := h.now(), int64(len(data))
	if fi, err := os.Stat(h.path); err == nil { // 文件已替换成功：stat 失败也不能返回错误（调用方会以为没写成），用当前时间与内容长度代替
		mod, size = fi.ModTime(), fi.Size()
	} else {
		log.Printf("[GAMEDATA] stat %s after replace: %v", h.path, err)
	}
	h.mu.Lock() // 直接把刚写入的内容设为生效：不依赖 reload 的“修改时间 + 大小”比较（同大小、粗粒度时间戳的文件系统上会漏掉这次替换）
	h.setLocked(append([]byte(nil), data...), mod)
	h.modSize = size
	h.lastCheck = h.now()
	h.mu.Unlock()
	st, _ := h.Status()
	return st, nil
}

// ClearOverride 删除覆盖文件，恢复内置名单（没有覆盖文件也算成功）。
func (h *GameDataHandler) ClearOverride() (GameDataStatus, error) {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	if err := os.Remove(h.path); err != nil && !os.IsNotExist(err) {
		return GameDataStatus{}, err
	}
	st, _ := h.Status()
	return st, nil
}
