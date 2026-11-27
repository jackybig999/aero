// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"runtime"
	"strings"
	"time"
)

// FingerprintConfig 完整指纹参数模型
type FingerprintConfig struct {
	Seed                string   `json:"seed"`
	UserAgent           string   `json:"user_agent"`
	Platform            string   `json:"platform"`  // "Win32", "MacIntel"
	Languages           []string `json:"languages"` // ["en-US", "en"], ["ja-JP", "ja"]
	Timezone            string   `json:"timezone"`  // "America/New_York", "Asia/Tokyo"
	ScreenWidth         int      `json:"screen_width"`
	ScreenHeight        int      `json:"screen_height"`
	ColorDepth          int      `json:"color_depth"`
	DevicePixelRatio    float64  `json:"device_pixel_ratio"`
	HardwareConcurrency int      `json:"hardware_concurrency"` // CPU 核心数
	DeviceMemory        int      `json:"device_memory"`        // 内存大小 (GB)
	WebGLVendor         string   `json:"webgl_vendor"`         // "Google Inc. (Apple)", "Intel Inc."
	WebGLRenderer       string   `json:"webgl_renderer"`       // "ANGLE (Apple, Apple M2 Pro, OpenGL 4.1)"
	CanvasNoise         float64  `json:"canvas_noise"`
	AudioNoise          float64  `json:"audio_noise"`
	SchemaVersion       int      `json:"schema_version,omitempty"`
	Preset              string   `json:"preset,omitempty"`  // win | mac | linux
	Country             string   `json:"country,omitempty"` // ISO 国家码
	WebRTCBlock         bool     `json:"webrtc_block,omitempty"`
	GeoFollow           bool     `json:"geo_follow,omitempty"`     // 启动时按出口 IP 更新国家、时区与语言
	ProxyViaAero        bool     `json:"proxy_via_aero,omitempty"` // 旧字段：住宅代理经 Aero 串联；只读兼容，新数据写 ProxyChain
	ProxyChain          string   `json:"proxy_chain,omitempty"`    // 住宅 IP（custom）的链式上一跳："aero" | "system" | "local:<url>" | ""（直连住宅代理）
	SystemProxy         string   `json:"system_proxy,omitempty"`   // 系统代理模式下指定使用的本机代理（scheme://host:port）；空表示自动（系统代理设置，没有则沿用宿主网络）
	ProxyMode           string   `json:"proxy_mode,omitempty"`     // 出站模式 aero/custom/direct/system；空表示旧环境，见 effectiveEgressMode
}

// CountryConfigMapping 国家代码对应推荐时区与语言
var CountryConfigMapping = map[string]struct {
	Timezone  string
	Languages []string
}{
	"US": {Timezone: "America/New_York", Languages: []string{"en-US", "en"}},
	"JP": {Timezone: "Asia/Tokyo", Languages: []string{"ja-JP", "ja"}},
	"GB": {Timezone: "Europe/London", Languages: []string{"en-GB", "en"}},
	"DE": {Timezone: "Europe/Berlin", Languages: []string{"de-DE", "de"}},
	"FR": {Timezone: "Europe/Paris", Languages: []string{"fr-FR", "fr"}},
	"SG": {Timezone: "Asia/Singapore", Languages: []string{"en-SG", "en", "zh-CN"}},
	"HK": {Timezone: "Asia/Hong_Kong", Languages: []string{"zh-HK", "zh", "en"}},
	"TW": {Timezone: "Asia/Taipei", Languages: []string{"zh-TW", "zh", "en"}},
	"CN": {Timezone: "Asia/Shanghai", Languages: []string{"zh-CN", "zh"}},
}

// fingerprintSchemaVersion 是 FingerprintConfig 的格式版本；旧配置（0 或缺省）按缺省值兼容读取，不做破坏性迁移。
const fingerprintSchemaVersion = 2

// 预设 ID（ADR-0020 决定 7）：同一预设内的 UA、平台、GPU、分辨率、CPU、内存成套，不跨预设混用。
const (
	PresetWin   = "win"
	PresetMac   = "mac"
	PresetLinux = "linux"
)

type fpGPU struct{ Vendor, Renderer string }

type fpPreset struct {
	ID       string
	Platform string // navigator.platform
	UAOS     string // UA 括号里的系统部分（Chrome）
	FFOS     string // Firefox UA 的系统部分，rv 由调用方拼接
	GPUs     []fpGPU
	Screens  [][2]int
	CPUs     []int
	Mems     []int // navigator.deviceMemory 上限 8（Chrome 取值桶 0.25–8）
}

var fpPresets = map[string]fpPreset{
	PresetWin: {
		ID: PresetWin, Platform: "Win32", UAOS: "Windows NT 10.0; Win64; x64", FFOS: "Windows NT 10.0; Win64; x64",
		GPUs: []fpGPU{
			{"Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"},
			{"Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)"},
			{"Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)"},
			{"Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"},
			{"Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6700 XT Direct3D11 vs_5_0 ps_5_0, D3D11)"},
			{"Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon(TM) Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"},
		},
		Screens: [][2]int{{1920, 1080}, {1536, 864}, {2560, 1440}, {1366, 768}, {1600, 900}},
		CPUs:    []int{4, 6, 8, 12, 16}, Mems: []int{4, 8, 8},
	},
	PresetMac: {
		ID: PresetMac, Platform: "MacIntel", UAOS: "Macintosh; Intel Mac OS X 10_15_7", FFOS: "Macintosh; Intel Mac OS X 10.15",
		GPUs: []fpGPU{
			{"Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)"},
			{"Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)"},
			{"Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)"},
		},
		Screens: [][2]int{{1440, 900}, {1512, 982}, {1728, 1117}, {1680, 1050}},
		CPUs:    []int{8, 10, 12}, Mems: []int{8},
	},
	PresetLinux: {
		ID: PresetLinux, Platform: "Linux x86_64", UAOS: "X11; Linux x86_64", FFOS: "X11; Linux x86_64",
		GPUs: []fpGPU{
			{"Google Inc. (Intel)", "ANGLE (Intel, Mesa Intel(R) UHD Graphics 630 (CFL GT2), OpenGL 4.6)"},
			{"Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600 (radeonsi, navi23, LLVM 15.0.7, DRM 3.54, 6.1.0), OpenGL 4.6)"},
			{"Google Inc. (NVIDIA Corporation)", "ANGLE (NVIDIA Corporation, NVIDIA GeForce GTX 1660/PCIe/SSE2, OpenGL 4.5.0 NVIDIA 535.171.04)"},
		},
		Screens: [][2]int{{1920, 1080}, {2560, 1440}, {1366, 768}},
		CPUs:    []int{4, 8, 12, 16}, Mems: []int{4, 8, 8},
	},
}

// HostPresetID 返回与宿主系统同族的预设：浏览器真实的 Client Hints 平台与 UA 声明的系统一致时，
// 新标签页首个请求里无法覆写的真实 sec-ch-ua-platform 才不会和 UA 矛盾。
func HostPresetID() string {
	switch runtime.GOOS {
	case "windows":
		return PresetWin
	case "darwin":
		return PresetMac
	}
	return PresetLinux
}

// presetForPlatform 把 navigator.platform 取值映射到预设；无法识别返回空串。
func presetForPlatform(platform string) string {
	switch {
	case platform == "Win32":
		return PresetWin
	case platform == "MacIntel":
		return PresetMac
	case strings.HasPrefix(platform, "Linux"):
		return PresetLinux
	}
	return ""
}

// presetForUA 由 UA 里的系统部分判断预设；无法识别返回空串。
func presetForUA(ua string) string {
	switch {
	case strings.Contains(ua, "Windows"):
		return PresetWin
	case strings.Contains(ua, "Macintosh") || strings.Contains(ua, "Mac OS X"):
		return PresetMac
	case strings.Contains(ua, "Linux") || strings.Contains(ua, "X11"):
		return PresetLinux
	}
	return ""
}

// GenerateFingerprintConfig 按 Windows 预设生成确定性指纹（兼容旧调用方与测试）；新建环境请用 GenerateFingerprintForPreset。
func GenerateFingerprintConfig(seed string, countryCode string, kernelType, kernelVersion string) *FingerprintConfig {
	return GenerateFingerprintForPreset(seed, countryCode, kernelType, kernelVersion, PresetWin)
}

// GenerateFingerprintForPreset 根据 Seed、出站国家、内核与预设生成确定性指纹参数。
// Safari 一律用 mac 预设；未知预设按 Windows 处理。
func GenerateFingerprintForPreset(seed string, countryCode string, kernelType, kernelVersion, presetID string) *FingerprintConfig {
	if seed == "" {
		hash := md5.Sum([]byte(fmt.Sprintf("%d", rand.Int63())))
		seed = hex.EncodeToString(hash[:])[:8]
	}
	if kernelType == "safari" {
		presetID = PresetMac
	}
	pr, ok := fpPresets[presetID]
	if !ok {
		pr = fpPresets[PresetWin]
	}

	h := md5.Sum([]byte(seed))
	intSeed := int64(h[0]) | int64(h[1])<<8 | int64(h[2])<<16 | int64(h[3])<<24
	r := rand.New(rand.NewSource(intSeed))

	cfg := &FingerprintConfig{Seed: seed, SchemaVersion: fingerprintSchemaVersion, Preset: pr.ID}

	countryCode = strings.ToUpper(strings.TrimSpace(countryCode))
	if mapping, ok := CountryConfigMapping[countryCode]; ok {
		cfg.Country = countryCode
		cfg.Timezone = mapping.Timezone
		cfg.Languages = append([]string(nil), mapping.Languages...)
	} else {
		cfg.Country = "US"
		cfg.Timezone = "America/New_York"
		cfg.Languages = []string{"en-US", "en"}
	}

	sp := pr.Screens[r.Intn(len(pr.Screens))]
	cfg.ScreenWidth, cfg.ScreenHeight = sp[0], sp[1]
	cfg.ColorDepth = 24
	cfg.DevicePixelRatio = 1.0
	if pr.ID == PresetMac {
		cfg.DevicePixelRatio = 2.0
	}
	cfg.HardwareConcurrency = pr.CPUs[r.Intn(len(pr.CPUs))]
	cfg.DeviceMemory = pr.Mems[r.Intn(len(pr.Mems))]
	gpu := pr.GPUs[r.Intn(len(pr.GPUs))]
	cfg.WebGLVendor, cfg.WebGLRenderer = gpu.Vendor, gpu.Renderer
	cfg.Platform = pr.Platform

	switch kernelType {
	case "safari":
		cfg.UserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15"
	case "firefox":
		v := kernelVersion
		if v == "" {
			v = "134.0"
		}
		cfg.UserAgent = fmt.Sprintf("Mozilla/5.0 (%s; rv:%s) Gecko/20100101 Firefox/%s", pr.FFOS, v, v)
	default:
		v := kernelVersion
		if v == "" {
			v = "133.0.6943.98"
		}
		major := strings.Split(v, ".")[0]
		cfg.UserAgent = fmt.Sprintf("Mozilla/5.0 (%s) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Safari/537.36", pr.UAOS, major)
	}

	cfg.CanvasNoise = (r.Float64() - 0.5) * 0.002
	if cfg.CanvasNoise == 0 {
		cfg.CanvasNoise = -0.0005
	}
	cfg.AudioNoise = (r.Float64() - 0.5) * 0.0002
	if cfg.AudioNoise == 0 {
		cfg.AudioNoise = 0.0001
	}
	return cfg
}

// Normalize 让配置自洽：以 UA 声明的系统为准，修正 navigator.platform，并在 GPU 与该系统不匹配时按种子换成同预设的 GPU
// （例如 Windows UA 不能配 Apple GPU）。用于用户手动覆写 UA 或平台之后。
func (c *FingerprintConfig) Normalize() {
	id := presetForUA(c.UserAgent)
	if id == "" {
		id = presetForPlatform(c.Platform)
	}
	pr, ok := fpPresets[id]
	if !ok {
		return
	}
	c.Preset = pr.ID
	c.Platform = pr.Platform
	c.SchemaVersion = fingerprintSchemaVersion
	// GPU 必须属于该预设的集合（Windows UA 不能配 Apple 或 Mesa，Linux UA 不能配 D3D11）。
	// 不在集合里时换成同厂商的预设 GPU（保留用户选的厂商倾向），没有同厂商的就按种子选。
	for _, g := range pr.GPUs {
		if g.Renderer == c.WebGLRenderer {
			return
		}
	}
	h := md5.Sum([]byte(c.Seed))
	pick := pr.GPUs
	if fam := gpuFamily(c.WebGLVendor + " " + c.WebGLRenderer); fam != "" {
		var same []fpGPU
		for _, g := range pr.GPUs {
			if gpuFamily(g.Vendor+" "+g.Renderer) == fam {
				same = append(same, g)
			}
		}
		if len(same) > 0 {
			pick = same
		}
	}
	g := pick[int(h[4])%len(pick)]
	c.WebGLVendor, c.WebGLRenderer = g.Vendor, g.Renderer
}

// gpuFamily 粗分 GPU 厂商；无法识别返回空串。
func gpuFamily(s string) string {
	l := strings.ToLower(s)
	switch {
	case strings.Contains(l, "apple"):
		return "apple"
	case strings.Contains(l, "nvidia"):
		return "nvidia"
	case strings.Contains(l, "amd") || strings.Contains(l, "radeon"):
		return "amd"
	case strings.Contains(l, "intel"):
		return "intel"
	}
	return ""
}

// Regenerate 保留用户选择的语言、时区与出站，换掉种子与硬件相关参数（用于克隆，避免两个环境指纹相同、可被关联）。
func (c *FingerprintConfig) Regenerate(kernelType, kernelVersion string) {
	preset := c.Preset
	if preset == "" {
		preset = presetForUA(c.UserAgent)
	}
	fresh := GenerateFingerprintForPreset("", c.Country, kernelType, kernelVersion, preset)
	keep := *c
	*c = *fresh
	c.Timezone, c.Languages, c.Country = keep.Timezone, keep.Languages, keep.Country
	c.ProxyMode, c.GeoFollow, c.WebRTCBlock = keep.ProxyMode, keep.GeoFollow, keep.WebRTCBlock
	c.ProxyViaAero, c.ProxyChain, c.SystemProxy = keep.ProxyViaAero, keep.ProxyChain, keep.SystemProxy
	if keep.CanvasNoise == 0 { // 用户关掉的噪声保持关闭
		c.CanvasNoise = 0
	}
	if keep.AudioNoise == 0 {
		c.AudioNoise = 0
	}
}

// applyOutbound 按出口探测结果更新国家、时区与语言（出口 IP 的所在地才是网站看到的位置）。
// 探测结果没有可用国家时不改动。返回是否有改动。
func (c *FingerprintConfig) applyOutbound(info *OutboundInfo) bool {
	if info == nil || info.Status != "ok" {
		return false
	}
	cc := strings.ToUpper(strings.TrimSpace(info.CountryCode))
	m, ok := CountryConfigMapping[cc]
	if !ok {
		return false
	}
	c.Country = cc
	c.Timezone = m.Timezone
	if info.Timezone != "" {
		// 探测经明文 HTTP 取得，先确认是合法的 IANA 时区再采用（比国家默认更准，适用于多时区国家）。
		if _, err := time.LoadLocation(info.Timezone); err == nil {
			c.Timezone = info.Timezone
		}
	}
	c.Languages = append([]string(nil), m.Languages...)
	return true
}

// BuildFingerprintScript 生成旧版注入脚本，目前只有 Firefox（实验性）还在用；Chrome 已改用 browser_script.go 的新脚本（ADR-0020 决定 5）。
func BuildFingerprintScript(cfg *FingerprintConfig) string {
	langJSON, _ := json.Marshal(cfg.Languages)
	platformJSON, _ := json.Marshal(cfg.Platform)
	tzJSON, _ := json.Marshal(cfg.Timezone)
	vendorJSON, _ := json.Marshal(cfg.WebGLVendor)
	rendererJSON, _ := json.Marshal(cfg.WebGLRenderer)

	return fmt.Sprintf(`(function() {
    'use strict';

    try {
        Object.defineProperty(navigator, 'webdriver', {
            get: () => undefined,
            configurable: true
        });
        delete Object.getPrototypeOf(navigator).webdriver;
    } catch (e) {}

    try {
        Object.defineProperty(navigator, 'platform', { get: () => %s });
        Object.defineProperty(navigator, 'languages', { get: () => %s });
        Object.defineProperty(navigator, 'hardwareConcurrency', { get: () => %d });
        Object.defineProperty(navigator, 'deviceMemory', { get: () => %d });
        if (navigator.platform === 'MacIntel' && typeof window !== 'undefined') {
            delete window.chrome;
        }
    } catch (e) {}

    try {
        Object.defineProperty(screen, 'width', { get: () => %d });
        Object.defineProperty(screen, 'height', { get: () => %d });
        Object.defineProperty(screen, 'availWidth', { get: () => %d });
        Object.defineProperty(screen, 'availHeight', { get: () => %d - 40 });
        Object.defineProperty(screen, 'colorDepth', { get: () => %d });
        Object.defineProperty(screen, 'pixelDepth', { get: () => %d });
        Object.defineProperty(window, 'devicePixelRatio', { get: () => %f });
    } catch (e) {}

    try {
        const targetTz = %s;
        if (targetTz) {
            const origDateTimeFormat = Intl.DateTimeFormat;
            const origResolvedOptions = origDateTimeFormat.prototype.resolvedOptions;
            origDateTimeFormat.prototype.resolvedOptions = function() {
                const res = origResolvedOptions.apply(this, arguments);
                res.timeZone = targetTz;
                return res;
            };
            Date.prototype.getTimezoneOffset = function() {
                try {
                    const now = this || new Date();
                    const utcDate = new Date(now.toLocaleString('en-US', { timeZone: 'UTC' }));
                    const tzDate = new Date(now.toLocaleString('en-US', { timeZone: targetTz }));
                    return Math.round((utcDate.getTime() - tzDate.getTime()) / 60000);
                } catch (err) {
                    return 0;
                }
            };
        }
    } catch (e) {}

    try {
        const getParameterOrig = WebGLRenderingContext.prototype.getParameter;
        WebGLRenderingContext.prototype.getParameter = function(param) {
            if (param === 37445) { // UNMASKED_VENDOR_WEBGL
                return %s;
            }
            if (param === 37446) { // UNMASKED_RENDERER_WEBGL
                return %s;
            }
            return getParameterOrig.apply(this, arguments);
        };
        if (typeof WebGL2RenderingContext !== 'undefined') {
            const getParameter2 = WebGL2RenderingContext.prototype.getParameter;
            WebGL2RenderingContext.prototype.getParameter = function(param) {
                if (param === 37445) return %s;
                if (param === 37446) return %s;
                return getParameter2.apply(this, arguments);
            };
        }
    } catch (e) {}

    try {
        const toDataURLOrig = HTMLCanvasElement.prototype.toDataURL;
        HTMLCanvasElement.prototype.toDataURL = function(type) {
            const ctx = this.getContext('2d');
            if (ctx && this.width > 0 && this.height > 0) {
                try {
                    const imgData = ctx.getImageData(0, 0, Math.min(this.width, 16), Math.min(this.height, 16));
                    for (let i = 0; i < imgData.data.length; i += 8) {
                        imgData.data[i] = (imgData.data[i] + Math.round(%f * 1000)) %% 256;
                    }
                    ctx.putImageData(imgData, 0, 0);
                } catch (err) {}
            }
            return toDataURLOrig.apply(this, arguments);
        };
    } catch (e) {}

    try {
        const origGetChannelData = AudioBuffer.prototype.getChannelData;
        AudioBuffer.prototype.getChannelData = function() {
            const data = origGetChannelData.apply(this, arguments);
            for (let i = 0; i < data.length; i += 100) {
                data[i] += %f;
            }
            return data;
        };
    } catch (e) {}

})();`,
		string(platformJSON),
		string(langJSON),
		cfg.HardwareConcurrency,
		cfg.DeviceMemory,
		cfg.ScreenWidth,
		cfg.ScreenHeight,
		cfg.ScreenWidth,
		cfg.ScreenHeight,
		cfg.ColorDepth,
		cfg.ColorDepth,
		cfg.DevicePixelRatio,
		string(tzJSON),
		string(vendorJSON),
		string(rendererJSON),
		string(vendorJSON),
		string(rendererJSON),
		cfg.CanvasNoise,
		cfg.AudioNoise,
	)
}

// browserScriptParams 把指纹配置转成注入脚本参数（Chrome 常驻 CDP 注入用）。
func (c *FingerprintConfig) browserScriptParams() BrowserScriptParams {
	p := BrowserScriptParams{
		Seed:         c.Seed,
		Platform:     c.Platform,
		Hardware:     c.HardwareConcurrency,
		DeviceMemory: c.DeviceMemory,
		ScreenWidth:  c.ScreenWidth,
		ScreenHeight: c.ScreenHeight,
		ColorDepth:   c.ColorDepth,
		GLVendor:     c.WebGLVendor,
		GLRenderer:   c.WebGLRenderer,
		CanvasNoise:  c.CanvasNoise != 0,
		UserAgent:    c.UserAgent,
	}
	if c.AudioNoise != 0 {
		p.AudioNoise = math.Abs(c.AudioNoise)
	}
	switch c.Platform {
	case "Win32":
		p.AvailHeight = c.ScreenHeight - 40 // 任务栏
	case "MacIntel":
		p.AvailHeight = c.ScreenHeight - 25 // 菜单栏
	}
	if strings.Contains(c.WebGLRenderer, "Apple M") {
		p.UAArch = "arm"
	}
	return p
}

// checkExpect 生成本地检测页用的期望值：检测页读到的实际值必须与之一致。
func (c *FingerprintConfig) checkExpect() BrowserCheckExpect {
	e := BrowserCheckExpect{
		Timezone: c.Timezone, Platform: c.Platform, Hardware: c.HardwareConcurrency, DeviceMemory: c.DeviceMemory,
		ScreenWidth: c.ScreenWidth, ScreenHeight: c.ScreenHeight, GLRenderer: c.WebGLRenderer,
		CheckCanvas: c.CanvasNoise != 0, CheckNativeSrc: true,
	}
	if len(c.Languages) > 0 {
		e.Language = c.Languages[0]
	}
	switch presetForUA(c.UserAgent) {
	case PresetWin:
		e.UAContains, e.UADPlatform = "Windows NT 10.0", "Windows"
	case PresetMac:
		e.UAContains, e.UADPlatform = "Macintosh", "macOS"
	case PresetLinux:
		e.UAContains, e.UADPlatform = "Linux", "Linux"
	}
	return e
}

// EffectiveChain 返回住宅 IP 的链式上一跳；旧数据只有 ProxyViaAero 时按 aero 处理。
func (c *FingerprintConfig) EffectiveChain() string {
	if c.ProxyChain != "" {
		return c.ProxyChain
	}
	if c.ProxyViaAero {
		return BrowserChainAero
	}
	return ""
}
