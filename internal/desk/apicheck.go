// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type APIProviderConfig struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	BaseURL     string `json:"base_url"`
	DefaultURL  string `json:"default_url"`
	APIKey      string `json:"api_key"`
	Status      string `json:"status"` // "untested", "valid", "invalid", "error"
	LatencyMS   int64  `json:"latency_ms"`
	LastChecked string `json:"last_checked"`
	Model       string `json:"model"`
}

type APIVault struct {
	filePath  string
	providers map[string]*APIProviderConfig
	mu        sync.RWMutex
}

func NewAPIVault(dataDir string) *APIVault {
	fp := filepath.Join(dataDir, "apimatrix.json")
	v := &APIVault{
		filePath:  fp,
		providers: make(map[string]*APIProviderConfig),
	}
	v.initDefaults()
	v.load()
	return v
}

func (v *APIVault) initDefaults() {
	defaults := []APIProviderConfig{
		{ID: "openai", Name: "OpenAI", DefaultURL: "https://api.openai.com/v1", Model: "gpt-4o"},
		{ID: "anthropic", Name: "Anthropic Claude", DefaultURL: "https://api.anthropic.com/v1", Model: "claude-3-7-sonnet"},
		{ID: "gemini", Name: "Google Gemini", DefaultURL: "https://generativelanguage.googleapis.com/v1beta", Model: "gemini-2.5-pro"},
		{ID: "deepseek", Name: "DeepSeek", DefaultURL: "https://api.deepseek.com/v1", Model: "deepseek-chat"},
		{ID: "openrouter", Name: "OpenRouter", DefaultURL: "https://openrouter.ai/api/v1", Model: "auto"},
		{ID: "groq", Name: "Groq", DefaultURL: "https://api.groq.com/openai/v1", Model: "llama-3.3-70b-versatile"},
	}

	for _, d := range defaults {
		cfg := d
		cfg.BaseURL = cfg.DefaultURL
		cfg.Status = "untested"
		v.providers[cfg.ID] = &cfg
	}
}

func (v *APIVault) getAllLocked() []*APIProviderConfig {
	res := make([]*APIProviderConfig, 0, len(v.providers))
	order := []string{"openai", "anthropic", "gemini", "deepseek", "openrouter", "groq"}
	seen := make(map[string]bool)
	for _, id := range order {
		if p, ok := v.providers[id]; ok {
			res = append(res, p)
			seen[id] = true
		}
	}
	for id, p := range v.providers {
		if !seen[id] {
			res = append(res, p)
		}
	}
	return res
}

// GetAll 返回所有提供商配置的拷贝：调用方在锁外读写它们，不会与 SaveKey/UpdateStatus 竞争。
func (v *APIVault) GetAll() []*APIProviderConfig {
	v.mu.RLock()
	defer v.mu.RUnlock()
	src := v.getAllLocked()
	res := make([]*APIProviderConfig, len(src))
	for i, p := range src {
		cp := *p
		res[i] = &cp
	}
	return res
}

// SaveKey 保存某个提供商的 Key 与 Base URL；写盘失败时回滚内存并返回错误，不假装成功。
func (v *APIVault) SaveKey(id, key, baseURL string) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	old, existed := v.providers[id]
	var backup APIProviderConfig
	if existed {
		backup = *old
		old.APIKey = key
		if baseURL != "" {
			old.BaseURL = baseURL
		}
	} else {
		v.providers[id] = &APIProviderConfig{
			ID:      id,
			Name:    id,
			APIKey:  key,
			BaseURL: baseURL,
			Status:  "untested",
		}
	}
	if err := v.saveLocked(); err != nil {
		if existed {
			*old = backup
		} else {
			delete(v.providers, id)
		}
		return fmt.Errorf("保存 API 配置失败: %w", err)
	}
	return nil
}

func (v *APIVault) UpdateStatus(id, status string, latency int64, checkedAt string) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if p, ok := v.providers[id]; ok {
		p.Status = status
		p.LatencyMS = latency
		p.LastChecked = checkedAt
		if err := v.saveLocked(); err != nil {
			GlobalLogger.Log("WARN", "APIMATRIX", fmt.Sprintf("[%s] 状态写盘失败: %v", id, err))
		}
	}
}

func (v *APIVault) load() {
	b, err := os.ReadFile(v.filePath)
	if err == nil {
		_ = os.Chmod(v.filePath, 0600) // 旧版本以 0644 写入；含明文 Key，顺手收紧（Windows 上无效果）
		var list []*APIProviderConfig
		if err := json.Unmarshal(b, &list); err == nil {
			for _, item := range list {
				if item.ID != "" {
					if existing, ok := v.providers[item.ID]; ok {
						existing.APIKey = item.APIKey
						if item.BaseURL != "" {
							existing.BaseURL = item.BaseURL
						}
						existing.Status = item.Status
						existing.LatencyMS = item.LatencyMS
						existing.LastChecked = item.LastChecked
					} else {
						v.providers[item.ID] = item
					}
				}
			}
		}
	}
}

// saveLocked 原子写盘：同目录临时文件（0600）写完并 fsync 后再 rename，崩溃或写满磁盘时不会留下半截文件。
func (v *APIVault) saveLocked() error {
	b, err := json.MarshalIndent(v.getAllLocked(), "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(v.filePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".apimatrix-*.tmp") // CreateTemp 创建的文件权限为 0600
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, v.filePath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

type Tester struct {
	vault     *APIVault
	proxyAddr string
	proxyFn   func() string
	client    *http.Client
}

// SetProxyProvider 指定实时取代理地址的函数（客户端可能因端口被占用而回退到备用端口）。
func (t *Tester) SetProxyProvider(fn func() string) { t.proxyFn = fn }

// currentProxy 返回当前应使用的代理地址；没有提供函数时用构造时给定的固定地址。
func (t *Tester) currentProxy() string {
	if t.proxyFn != nil {
		if a := t.proxyFn(); a != "" {
			return a
		}
	}
	return t.proxyAddr
}

func NewTester(vault *APIVault, proxyAddr string) *Tester {
	return &Tester{
		vault:     vault,
		proxyAddr: proxyAddr,
	}
}

// SetHTTPClient sets a custom HTTP client (useful for in-memory testing)
func (t *Tester) SetHTTPClient(client *http.Client) {
	t.client = client
}

func (t *Tester) TestProvider(id string) (string, int64, error) {
	all := t.vault.GetAll()
	var target *APIProviderConfig
	for _, p := range all {
		if p.ID == id {
			target = p
			break
		}
	}

	if target == nil {
		return "error", 0, fmt.Errorf("unknown provider: %s", id)
	}

	if target.APIKey == "" {
		t.vault.UpdateStatus(id, "untested", 0, time.Now().Format("15:04:05"))
		return "untested", 0, fmt.Errorf("未配置 API Key")
	}

	client := t.newClient()
	if t.client == nil {
		defer client.CloseIdleConnections() // 每次测试新建传输层，用完关掉空闲连接
	}

	start := time.Now()
	testURL := target.BaseURL
	if testURL == "" {
		testURL = target.DefaultURL
	}

	// Gemini 的 Key 只放在 x-goog-api-key 头里，不拼进查询串：URL 会随错误写进日志与界面。

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", testURL, nil)
	if err != nil {
		return "error", 0, errors.New("Base URL 无效") // 不回传原错误：url.Error 会带出完整 URL
	}

	req.Header.Set("User-Agent", "AERO-OS-KeyMatrix/2.0")
	if id == "anthropic" {
		req.Header.Set("x-api-key", target.APIKey)
		req.Header.Set("anthropic-version", "2023-06-01")
	} else if id == "gemini" {
		req.Header.Set("x-goog-api-key", target.APIKey)
	} else {
		req.Header.Set("Authorization", "Bearer "+target.APIKey)
	}

	resp, err := client.Do(req)
	latency := time.Since(start).Milliseconds()

	status := "error"
	if err != nil {
		status = "error"
		err = sanitizeRequestError(err) // 去掉 url.Error 里的完整 URL（Base URL 里可能带有 key 等参数）
		GlobalLogger.Log("WARN", "APIMATRIX", fmt.Sprintf("[%s] 连通性测试异常 (%dms): %v", target.Name, latency, err))
	} else {
		defer resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
			status = "valid"
		} else if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			status = "invalid"
		} else {
			status = "error"
		}
		GlobalLogger.Log("INFO", "APIMATRIX", fmt.Sprintf("[%s] 连通性检测完成: status=%s, code=%d, 时延=%dms", target.Name, status, resp.StatusCode, latency))
	}

	nowStr := time.Now().Format("15:04:05")
	t.vault.UpdateStatus(id, status, latency, nowStr)
	return status, latency, err
}

// sanitizeRequestError 去掉 *url.Error 携带的请求 URL，只留底层错误：URL 可能含有用户填写的凭据。
func sanitizeRequestError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return fmt.Errorf("请求失败: %w", ue.Err)
	}
	return err
}

// newClient 返回测试用的 HTTP 客户端：注入的客户端优先，否则用默认 TLS 校验的传输层（经本地代理时走代理）。
func (t *Tester) newClient() *http.Client {
	if t.client != nil {
		return t.client
	}
	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: 5 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	if addr := t.currentProxy(); addr != "" {
		if proxyURL, err := url.Parse("http://" + addr); err == nil {
			transport.Proxy = http.ProxyURL(proxyURL)
		}
	}
	return &http.Client{
		Transport: transport,
		Timeout:   8 * time.Second,
	}
}
