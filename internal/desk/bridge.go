// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultAPIEndpoint = "http://127.0.0.1:19877"
	DefaultMixedProxy  = "127.0.0.1:55555"
)

// NetStatus represents the live network state returned from Client API
type NetStatus struct {
	Connected   bool   `json:"connected"`
	Mode        string `json:"mode"`
	Listen      string `json:"listen"`
	Node        string `json:"node"`
	RTTMs       int64  `json:"rtt_ms"`
	SubURL      string `json:"sub_url"`
	SubURLMask  string `json:"sub_url_mask"`
	LastError   string `json:"last_error"`
	ProbeOK     *bool  `json:"probe_ok,omitempty"`
	ProbeMS     int64  `json:"probe_ms,omitempty"`
	ProbeDetail string `json:"probe_detail,omitempty"`
	Protocol    string `json:"protocol"`
	ISP         string `json:"isp"`
	SNI         string `json:"sni"`

	// 国内直连规则：引擎内规则总数、最近一次成功获取的 Unix 秒（0=尚未下载，仅内置规则）、最近一次失败原因
	GeoRuleCount int    `json:"geo_rule_count"`
	GeoUpdatedAt int64  `json:"geo_updated_at"`
	GeoError     string `json:"geo_error"`

	// 本地常驻代理是否在监听（Listen 是它的真实地址：默认端口不可用时是备用端口）；
	// Degraded 表示请求的是 TUN 但虚拟网卡不可用，当前仅本地代理可用。
	ResidentListening bool   `json:"resident_listening"`
	Degraded          bool   `json:"degraded"`
	DegradedReason    string `json:"degraded_reason"`
}

// MixedProxyAddr 返回桌面端当前应使用的本地代理地址（客户端常驻代理的真实监听地址）。
// 默认 55555 在 Windows 上可能落在系统端口排除段而被客户端换到别的端口，所以不能写死：
// 启动时由 main 指向 ClientBridge.ListenAddr；未接线（例如测试）时退回默认值。
var MixedProxyAddr = func() string { return DefaultMixedProxy }

// ClientBridge manages HTTP communication with local aero-client daemon
type ClientBridge struct {
	endpoint string
	client   *http.Client
	listen   atomic.Pointer[string] // 最近一次从客户端状态读到的真实监听地址
}

// cachedListen 只读缓存，不发请求：状态读取失败的错误分支用它，避免客户端不可达时再多等一次超时。
func (b *ClientBridge) cachedListen() string {
	if p := b.listen.Load(); p != nil && *p != "" {
		return *p
	}
	return DefaultMixedProxy
}

// ListenAddr 返回客户端常驻代理的真实监听地址。读不到时（还没轮询过、客户端未启动）先尝试取一次状态，
// 仍不行则退回默认地址。
func (b *ClientBridge) ListenAddr() string {
	if p := b.listen.Load(); p != nil && *p != "" {
		return *p
	}
	if _, err := b.GetStatus(false); err == nil {
		if p := b.listen.Load(); p != nil && *p != "" {
			return *p
		}
	}
	return DefaultMixedProxy
}

// NewClientBridge creates a bridge connected to Client REST API
func NewClientBridge(endpoint string) *ClientBridge {
	if endpoint == "" {
		endpoint = DefaultAPIEndpoint
	}
	return &ClientBridge{
		endpoint: endpoint,
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// SetHTTPClient sets custom HTTP client for testing or custom transports
func (b *ClientBridge) SetHTTPClient(client *http.Client) {
	if client != nil {
		b.client = client
	}
}

// Ping checks if client API is reachable (probes /healthz with fallback to /health)
func (b *ClientBridge) Ping() bool {
	resp, err := b.client.Get(b.endpoint + "/healthz")
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return true
		}
	}
	respFallback, errFallback := b.client.Get(b.endpoint + "/health")
	if errFallback == nil {
		defer respFallback.Body.Close()
		return respFallback.StatusCode == http.StatusOK
	}
	return false
}

// GetStatus queries current network and connection state
func (b *ClientBridge) GetStatus(probe bool) (*NetStatus, error) {
	url := b.endpoint + "/api/v1/status"
	if probe {
		url += "?probe=1"
	}
	resp, err := b.client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("client api unreachable: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("status query failed (%d): %s", resp.StatusCode, string(body))
	}

	var st NetStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, fmt.Errorf("decode status failed: %w", err)
	}
	if st.Listen != "" {
		listen := st.Listen
		b.listen.Store(&listen)
	}
	return &st, nil
}

// SyncGeoData 让客户端立即从节点同步国内直连规则。返回客户端的应答
// （status=ok 时含 updated、count、total；status=error 时含 error）。
func (b *ClientBridge) SyncGeoData() (map[string]interface{}, error) {
	// 同步最多尝试多个节点，耗时可能超过普通请求的超时，单独放宽
	c := *b.client
	c.Timeout = 170 * time.Second // 需大于客户端同步接口的 150 秒上限
	resp, err := c.Post(b.endpoint+"/api/v1/geodata/sync", "application/json", nil)
	if err != nil {
		return nil, fmt.Errorf("geodata sync request failed: %w", err)
	}
	defer resp.Body.Close()
	var out map[string]interface{}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode geodata sync response: %w", err)
	}
	return out, nil
}

// checkClientReply 检查客户端对“动作类”接口的应答：HTTP 状态码非 2xx（含 429），
// 或应答体是 {"status":"error"}（客户端失败时返回 200 + 该体），都要作为错误交给调用方。
func checkClientReply(resp *http.Response, what string) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var res struct {
		Status string `json:"status"`
		Error  string `json:"error"`
	}
	_ = json.Unmarshal(body, &res) // 不是 JSON 时留空，下面按状态码处理

	if res.Status == "error" {
		msg := res.Error
		if msg == "" {
			msg = "未说明原因"
		}
		return fmt.Errorf("%s失败: %s", what, msg)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := res.Error
		if msg == "" {
			msg = strings.TrimSpace(string(body))
			if r := []rune(msg); len(r) > 200 {
				msg = string(r[:200])
			}
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			return fmt.Errorf("%s失败: 操作过于频繁，请稍后再试 (%d) %s", what, resp.StatusCode, msg)
		}
		return fmt.Errorf("%s失败 (HTTP %d): %s", what, resp.StatusCode, msg)
	}
	return nil
}

// Connect triggers network proxy/VPN connection
func (b *ClientBridge) Connect() error {
	resp, err := b.client.Post(b.endpoint+"/api/v1/connect", "application/json", nil)
	if err != nil {
		return fmt.Errorf("connect request failed: %w", err)
	}
	defer resp.Body.Close()
	return checkClientReply(resp, "连接")
}

// Disconnect releases proxy/VPN session
func (b *ClientBridge) Disconnect() error {
	resp, err := b.client.Post(b.endpoint+"/api/v1/disconnect", "application/json", nil)
	if err != nil {
		return fmt.Errorf("disconnect request failed: %w", err)
	}
	defer resp.Body.Close()
	return checkClientReply(resp, "断开")
}

// SetMode sets proxy mode ("sysproxy" or "tun")
func (b *ClientBridge) SetMode(mode string) error {
	payload, _ := json.Marshal(map[string]string{"mode": mode})
	resp, err := b.client.Post(b.endpoint+"/api/v1/mode", "application/json", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("set mode request failed: %w", err)
	}
	defer resp.Body.Close()
	return checkClientReply(resp, "切换模式")
}

// ImportSub imports a subscription URL into the client
func (b *ClientBridge) ImportSub(subURL string) error {
	payload, _ := json.Marshal(map[string]string{"sub": subURL})
	resp, err := b.client.Post(b.endpoint+"/api/v1/import", "application/json", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("import subscription failed: %w", err)
	}
	defer resp.Body.Close()
	return checkClientReply(resp, "导入订阅")
}

// Probe runs live latency probe
func (b *ClientBridge) Probe() (map[string]interface{}, error) {
	resp, err := b.client.Get(b.endpoint + "/api/v1/probe")
	if err != nil {
		return nil, fmt.Errorf("probe request failed: %w", err)
	}
	defer resp.Body.Close()

	var result map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}
	return result, nil
}

// NodeInfo 表示供应商线路节点的运行与探测状态
type NodeInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Address     string `json:"address"`
	IP          string `json:"ip,omitempty"`
	SNI         string `json:"sni"`
	LineType    string `json:"line_type,omitempty"`
	ISPAffinity string `json:"isp_affinity,omitempty"`
	Active      bool   `json:"active"`
	Connected   bool   `json:"connected"`
	Reachable   bool   `json:"reachable"`
	LatencyMs   int64  `json:"latency_ms"`
	LastProbeAt string `json:"last_probe_at,omitempty"`
}

// GetNodes 获取客户端当前供应商线路节点列表
func (b *ClientBridge) GetNodes() ([]NodeInfo, error) {
	resp, err := b.client.Get(b.endpoint + "/api/v1/nodes")
	if err != nil {
		return nil, fmt.Errorf("get nodes failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("get nodes status %d: %s", resp.StatusCode, string(body))
	}

	var res struct {
		Status string     `json:"status"`
		Nodes  []NodeInfo `json:"nodes"`
		Error  string     `json:"error,omitempty"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, fmt.Errorf("decode nodes failed: %w", err)
	}
	if res.Status == "error" {
		return nil, fmt.Errorf("client api error: %s", res.Error)
	}
	if res.Nodes == nil {
		return []NodeInfo{}, nil
	}
	return res.Nodes, nil
}

// ProbeNodes 并发探测所有节点延迟并返回最新结果
func (b *ClientBridge) ProbeNodes() ([]NodeInfo, error) {
	resp, err := b.client.Post(b.endpoint+"/api/v1/nodes/probe", "application/json", nil)
	if err != nil {
		return nil, fmt.Errorf("probe nodes failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("probe nodes status %d: %s", resp.StatusCode, string(body))
	}

	var res struct {
		Status string     `json:"status"`
		Nodes  []NodeInfo `json:"nodes"`
		Error  string     `json:"error,omitempty"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, fmt.Errorf("decode probe results failed: %w", err)
	}
	if res.Status == "error" {
		return nil, fmt.Errorf("client api error: %s", res.Error)
	}
	if res.Nodes == nil {
		return []NodeInfo{}, nil
	}
	return res.Nodes, nil
}

// SelectNode 切换激活节点 (无感平滑切线)
func (b *ClientBridge) SelectNode(address string) error {
	payload, err := json.Marshal(map[string]string{"address": address})
	if err != nil {
		return err
	}
	resp, err := b.client.Post(b.endpoint+"/api/v1/nodes/select", "application/json", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("select node failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("select node status %d: %s", resp.StatusCode, string(body))
	}

	var res struct {
		Status string `json:"status"`
		Error  string `json:"error,omitempty"`
		Active string `json:"active,omitempty"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return fmt.Errorf("decode select response failed: %w", err)
	}
	if res.Status == "error" {
		return fmt.Errorf("client switch node error: %s", res.Error)
	}
	return nil
}

// ClientDaemon 管理本地客户端后台守护进程
type ClientDaemon struct {
	bridge      *ClientBridge
	cmd         *exec.Cmd
	done        chan struct{} // cmd.Wait 返回后关闭
	startedByMe bool
	mu          sync.Mutex
}

func NewClientDaemon(bridge *ClientBridge) *ClientDaemon {
	return &ClientDaemon{
		bridge: bridge,
	}
}

// EnsureRunning checks if client is online, launching aero-client if offline
func (d *ClientDaemon) EnsureRunning() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.bridge.Ping() {
		log.Printf("[NETCORE] Client already active on 127.0.0.1:19877")
		return nil
	}

	binPath := d.findClientBinary()
	if binPath == "" {
		log.Printf("[NETCORE] aero-client not found, expecting external client")
		return nil
	}

	log.Printf("[NETCORE] Starting background client daemon: %s", binPath)
	cmd := exec.Command(binPath)
	hideProcessWindow(cmd)

	if err := cmd.Start(); err != nil {
		log.Printf("[NETCORE] Failed to launch client daemon: %v", err)
		return err
	}

	d.cmd = cmd
	d.startedByMe = true
	done := make(chan struct{})
	d.done = done
	go func() { // 守护进程自己退出时也要回收，不留僵尸
		_ = cmd.Wait()
		close(done)
	}()

	for i := 0; i < 25; i++ {
		time.Sleep(200 * time.Millisecond)
		if d.bridge.Ping() {
			log.Printf("[NETCORE] Client daemon is ready on 127.0.0.1:19877")
			return nil
		}
	}
	log.Printf("[NETCORE] Client daemon launched (pid=%d), waiting for initialization...", cmd.Process.Pid)
	return nil
}

// Stop cleanly terminates the daemon if it was started by AERO OS
func (d *ClientDaemon) Stop() {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.startedByMe && d.cmd != nil && d.cmd.Process != nil {
		_ = d.bridge.Disconnect()
		_ = d.cmd.Process.Kill()
		if d.done != nil {
			select { // Kill 之后等 Wait 回收，设上限避免卡住退出流程
			case <-d.done:
			case <-time.After(3 * time.Second):
			}
		}
		log.Printf("[NETCORE] Stopped client daemon pid=%d", d.cmd.Process.Pid)
		d.cmd = nil
		d.done = nil
		d.startedByMe = false
	}
}

func (d *ClientDaemon) findClientBinary() string {
	if env := os.Getenv("AERO_CLIENT_BIN"); env != "" {
		if fi, err := os.Stat(env); err == nil && !fi.IsDir() {
			return env
		}
	}

	var candidates []string
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(dir, "aero-client.exe"),
			filepath.Join(dir, "aero-client-cli.exe"),
			filepath.Join(dir, "aero-client"),
		)
	}
	// 只认可执行文件同目录：不再从当前工作目录或上级目录查找，避免被放在那里的同名程序劫持。

	for _, p := range candidates {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			abs, err := filepath.Abs(p)
			if err == nil {
				return abs
			}
			return p
		}
	}
	return ""
}
