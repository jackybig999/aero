// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// AERO Node Topology, VPS Machine Assets & Registry Subsystem
package ops

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ----------------------------------------------------------------------
// VPS Asset Domain Models & SecretBox
// ----------------------------------------------------------------------

type HostMetrics struct {
	CPUPercent  float64        `json:"cpu_percent"`
	MemTotalMB  float64        `json:"mem_total_mb"`
	MemUsedMB   float64        `json:"mem_used_mb"`
	MemPercent  float64        `json:"mem_percent"`
	DiskTotalGB float64        `json:"disk_total_gb"`
	DiskUsedGB  float64        `json:"disk_used_gb"`
	DiskPercent float64        `json:"disk_percent"`
	Load1       float64        `json:"load_1"`
	Load5       float64        `json:"load_5"`
	Load15      float64        `json:"load_15"`
	NetRxMbps   float64        `json:"net_rx_mbps"`
	NetTxMbps   float64        `json:"net_tx_mbps"`
	UptimeSec   int64          `json:"uptime_sec"`
	OS          string         `json:"os,omitempty"`
	Arch        string         `json:"arch,omitempty"`
	CollectedAt time.Time      `json:"collected_at"`
	Source      string         `json:"source"`
	ProbeOK     bool           `json:"probe_ok"`
	ProbeError  string         `json:"probe_error,omitempty"`
	LatencyMS   int64          `json:"latency_ms,omitempty"`
	Cert        map[string]any `json:"cert,omitempty"`
}

type VPSHost struct {
	ID                 uint64         `json:"id"`
	Name               string         `json:"name"`
	Role               string         `json:"role"`
	IP                 string         `json:"ip"`
	SSHPort            int            `json:"ssh_port"`
	SSHUsername        string         `json:"ssh_username"`
	HasPassword        bool           `json:"has_password"`
	Domain             string         `json:"domain,omitempty"`
	Remark             string         `json:"remark,omitempty"`
	Status             string         `json:"status"` // registered | online | offline | error
	HealthScore        int            `json:"health_score"`
	Tier               int            `json:"tier"` // 1: Nano/Edge (<=1G), 2: Standard (<=4G), 3: Enterprise (>4G)
	CapacityState      string         `json:"capacity_state"`
	IPCountry          string         `json:"ip_country,omitempty"`
	PurityScore        int            `json:"purity_score"`
	AIBlocked          bool           `json:"ai_blocked"`
	GoogleClean        bool           `json:"google_clean"`
	CFClean            bool           `json:"cf_clean"`
	IsWARPEgress       bool           `json:"is_warp_egress"`
	YouTubeLoc         string         `json:"youtube_loc,omitempty"`
	GeminiOK           bool           `json:"gemini_ok"`
	NativeGeminiOK     bool           `json:"native_gemini_ok"`
	IsCNMarked         bool           `json:"is_cn_marked"`
	IsRegionMismatched bool           `json:"is_region_mismatched"`
	WARPInstalled      bool           `json:"warp_installed"`
	WARPRunning        bool           `json:"warp_running"`
	WARPGeminiOK       bool           `json:"warp_gemini_ok"`
	Metrics            *HostMetrics   `json:"metrics,omitempty"`
	DNSStatus          *DNSStatusInfo `json:"dns_status,omitempty"`
	LastProbeAt        *time.Time     `json:"last_probe_at,omitempty"`
	LastPurityProbeAt  *time.Time     `json:"last_purity_probe_at,omitempty"`
	CreatedAt          time.Time      `json:"created_at"`
	UpdatedAt          time.Time      `json:"updated_at"`
}

type DNSStatusInfo struct {
	Matched     bool      `json:"matched"`
	IsCFProxy   bool      `json:"is_cf_proxy"`
	Domain      string    `json:"domain"`
	VPSIP       string    `json:"vps_ip"`
	ResolvedIPs []string  `json:"resolved_ips"`
	StatusText  string    `json:"status_text"`
	CheckedAt   time.Time `json:"checked_at"`
}

type PurityResult struct {
	VPSID              uint64    `json:"vps_id"`
	IPCountry          string    `json:"ip_country,omitempty"`
	PurityScore        int       `json:"purity_score"`
	AIBlocked          bool      `json:"ai_blocked"`
	GoogleClean        bool      `json:"google_clean"`
	CFClean            bool      `json:"cf_clean"`
	IsWARPEgress       bool      `json:"is_warp_egress"`
	YouTubeLoc         string    `json:"youtube_loc,omitempty"`
	GeminiOK           bool      `json:"gemini_ok"`
	NativeGeminiOK     bool      `json:"native_gemini_ok"`
	IsCNMarked         bool      `json:"is_cn_marked"`
	IsRegionMismatched bool      `json:"is_region_mismatched"`
	WARPInstalled      bool      `json:"warp_installed"`
	WARPRunning        bool      `json:"warp_running"`
	WARPGeminiOK       bool      `json:"warp_gemini_ok"`
	RawOutput          string    `json:"raw_output,omitempty"`
	ProbeAt            time.Time `json:"probe_at"`
	ProbeError         string    `json:"probe_error,omitempty"`
}

type UpdateVPSParams struct {
	Name        string `json:"name,omitempty"`
	Role        string `json:"role,omitempty"`
	SSHPort     int    `json:"ssh_port,omitempty"`
	SSHUsername string `json:"ssh_username,omitempty"`
	Remark      string `json:"remark,omitempty"`
}

type CreateVPSParams struct {
	Name        string
	Role        string
	IP          string
	SSHPort     int
	SSHUsername string
	SSHPassword string
	Domain      string
	Remark      string
}

type Credentials struct {
	VPSID       uint64 `json:"vps_id"`
	Name        string `json:"name"`
	IP          string `json:"ip"`
	SSHPort     int    `json:"ssh_port"`
	SSHUsername string `json:"ssh_username"`
	SSHPassword string `json:"ssh_password"`
	Domain      string `json:"domain,omitempty"`
}

// SecretBox 用 AES-256-GCM 加密落盘的敏感字段（SSH 口令、节点管理密钥）。
type SecretBox struct {
	gcm cipher.AEAD
}

const credKeyFile = "cred.key"

// errCredentialDecrypt 标记“凭据存在但解不开”，与“主机不存在”区分，供 HTTP 层返回 500 而非 404。
var errCredentialDecrypt = errors.New("credential decrypt failed")

// errVPSStorage 标记“服务端存储/加密失败”（不是调用方入参问题），HTTP 层据此返回 500 而非 422。
var errVPSStorage = errors.New("vps storage failure")

// errVPSNotFound / errVPSInvalid：目标不存在（404）与调用方入参不合法（422），供 HTTP 层用 errors.Is 分类。
var (
	errVPSNotFound = errors.New("not found")
	errVPSInvalid  = errors.New("invalid vps parameter")
)

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func passphraseGCM(pass string) (cipher.AEAD, error) {
	sum := sha256.Sum256([]byte(pass))
	return newGCM(sum[:])
}

// NewSecretBox 取主密钥：环境变量 SSH_CRED_KEY（非空，经 sha256 派生）；否则读取 dataDir/cred.key（64 位十六进制）；
// 文件不存在才用 CSPRNG 生成并原子写入（0600）。文件存在但内容无效时报错，绝不覆盖；没有任何内置默认口令。
func NewSecretBox(dataDir string) (*SecretBox, error) {
	if raw := strings.TrimSpace(os.Getenv("SSH_CRED_KEY")); raw != "" {
		g, err := passphraseGCM(raw)
		if err != nil {
			return nil, err
		}
		return &SecretBox{gcm: g}, nil
	}
	if dataDir == "" {
		return nil, errors.New("secret box: data dir is empty and SSH_CRED_KEY is not set")
	}
	key, err := loadOrCreateCredKey(filepath.Join(dataDir, credKeyFile))
	if err != nil {
		return nil, err
	}
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return &SecretBox{gcm: g}, nil
}

func loadOrCreateCredKey(path string) ([]byte, error) {
	for attempt := 0; attempt < 2; attempt++ {
		b, err := os.ReadFile(path)
		if err == nil {
			key, derr := hex.DecodeString(strings.TrimSpace(string(b)))
			if derr != nil || len(key) != 32 {
				return nil, fmt.Errorf("invalid credential key in %s: want 64 hex chars", path)
			}
			if info, serr := os.Stat(path); serr == nil && info.Mode().Perm()&0o077 != 0 {
				log.Printf("[SECURITY] %s 权限为 %v，应为 0600", path, info.Mode().Perm())
			}
			return key, nil
		}
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		key := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, key); err != nil {
			return nil, err
		}
		created, err := createFileExclusive0600(path, []byte(hex.EncodeToString(key)))
		if err != nil {
			return nil, fmt.Errorf("persist %s: %w", path, err)
		}
		if created {
			log.Printf("[SECURITY] Generated new credential key at %s", path)
			return key, nil
		}
		// 另一进程抢先创建了：丢弃自己生成的密钥，重读那一份。
	}
	return nil, fmt.Errorf("credential key %s keeps changing during startup", path)
}

// createFileExclusive0600 写临时文件并 fsync 后用硬链接发布到 path：path 已存在时不覆盖，返回 created=false。
// 发布后 fsync 父目录，避免断电后密钥文件丢失而依赖它的密文还在。
func createFileExclusive0600(path string, data []byte) (created bool, err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	_, werr := tmp.Write(data)
	if werr == nil {
		werr = tmp.Chmod(0o600)
	}
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return false, werr
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if os.IsExist(err) {
			return false, nil
		}
		return false, err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return true, nil
}

func (b *SecretBox) Encrypt(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if b == nil || b.gcm == nil {
		return "", errors.New("crypto box not initialized")
	}
	nonce := make([]byte, b.gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	out := b.gcm.Seal(nonce, nonce, []byte(plain), nil)
	return base64.StdEncoding.EncodeToString(out), nil
}

func (b *SecretBox) Decrypt(blob string) (string, error) {
	if blob == "" {
		return "", nil
	}
	if b == nil || b.gcm == nil {
		return "", errors.New("crypto box not initialized")
	}
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return "", fmt.Errorf("invalid ciphertext: %w", err)
	}
	ns := b.gcm.NonceSize()
	if len(raw) < ns {
		return "", errors.New("ciphertext too short")
	}
	plain, err := b.gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", fmt.Errorf("decrypt failed: %w", err)
	}
	return string(plain), nil
}

// ----------------------------------------------------------------------
// VPS Stores
// ----------------------------------------------------------------------

type VPSStore interface {
	Get(id uint64) (*VPSHost, error)
	List() ([]*VPSHost, error)
	Create(p CreateVPSParams) (*VPSHost, error)
	Update(id uint64, p UpdateVPSParams) (*VPSHost, error)
	Delete(id uint64) error
	UpdateMetrics(id uint64, m *HostMetrics, probeOK bool, errMsg string, latency int64) error
	UpdatePurity(id uint64, res *PurityResult) error
	UpdateDomain(id uint64, domain string) error
	UpdateDNSStatus(id uint64, st *DNSStatusInfo) error
	UpdatePassword(id uint64, password string) error
	GetCredentials(id uint64) (*Credentials, error)
}

type MemoryVPSStore struct {
	mu        sync.RWMutex
	next      uint64
	hosts     map[uint64]*VPSHost
	passwords map[uint64]string
}

func NewMemoryVPSStore() *MemoryVPSStore {
	return &MemoryVPSStore{
		hosts:     make(map[uint64]*VPSHost),
		passwords: make(map[uint64]string),
	}
}

func (m *MemoryVPSStore) Get(id uint64) (*VPSHost, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	h, ok := m.hosts[id]
	if !ok {
		return nil, errVPSNotFound
	}
	cp := *h
	return &cp, nil
}

func (m *MemoryVPSStore) List() ([]*VPSHost, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*VPSHost, 0, len(m.hosts))
	for _, h := range m.hosts {
		cp := *h
		out = append(out, &cp)
	}
	return out, nil
}

func (m *MemoryVPSStore) Create(p CreateVPSParams) (*VPSHost, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.next++
	id := m.next
	now := time.Now()
	h := &VPSHost{
		ID:          id,
		Name:        p.Name,
		Role:        p.Role,
		IP:          p.IP,
		SSHPort:     p.SSHPort,
		SSHUsername: p.SSHUsername,
		HasPassword: p.SSHPassword != "",
		Domain:      p.Domain,
		Remark:      p.Remark,
		Status:      "registered",
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	m.hosts[id] = h
	if p.SSHPassword != "" {
		m.passwords[id] = p.SSHPassword
	}
	cp := *h
	return &cp, nil
}

func (m *MemoryVPSStore) Update(id uint64, p UpdateVPSParams) (*VPSHost, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.hosts[id]
	if !ok {
		return nil, errVPSNotFound
	}
	if p.Name != "" {
		h.Name = p.Name
	}
	if p.Role != "" {
		h.Role = p.Role
	}
	if p.SSHPort > 0 {
		h.SSHPort = p.SSHPort
	}
	if p.SSHUsername != "" {
		h.SSHUsername = p.SSHUsername
	}
	if p.Remark != "" {
		h.Remark = p.Remark
	}
	h.UpdatedAt = time.Now()
	cp := *h
	return &cp, nil
}

func (m *MemoryVPSStore) Delete(id uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.hosts, id)
	delete(m.passwords, id)
	return nil
}

func (m *MemoryVPSStore) UpdateMetrics(id uint64, met *HostMetrics, probeOK bool, errMsg string, latency int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.hosts[id]
	if !ok {
		return errVPSNotFound
	}
	now := time.Now()
	h.LastProbeAt = &now
	h.UpdatedAt = now
	if met != nil {
		met.ProbeOK = probeOK
		met.ProbeError = errMsg
		met.LatencyMS = latency
		met.CollectedAt = now
		h.Metrics = met
		if probeOK {
			h.Status = "online"
			score, tier, state := CalculateCapacity(met)
			h.HealthScore = score
			h.Tier = tier
			h.CapacityState = state
		} else {
			h.Status = "offline"
			h.CapacityState = "offline"
		}
	} else {
		h.Status = "offline"
		h.CapacityState = "offline"
	}
	return nil
}

func (m *MemoryVPSStore) UpdatePurity(id uint64, res *PurityResult) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.hosts[id]
	if !ok {
		return errVPSNotFound
	}
	now := time.Now()
	h.LastPurityProbeAt = &now
	h.UpdatedAt = now
	if res != nil {
		h.IPCountry = res.IPCountry
		h.PurityScore = res.PurityScore
		h.AIBlocked = res.AIBlocked
		h.GoogleClean = res.GoogleClean
		h.CFClean = res.CFClean
		h.IsWARPEgress = res.IsWARPEgress
		h.YouTubeLoc = res.YouTubeLoc
		h.GeminiOK = res.GeminiOK
		h.NativeGeminiOK = res.NativeGeminiOK
		h.IsCNMarked = res.IsCNMarked
		h.IsRegionMismatched = res.IsRegionMismatched
		h.WARPInstalled = res.WARPInstalled
		h.WARPRunning = res.WARPRunning
		h.WARPGeminiOK = res.WARPGeminiOK
	}
	return nil
}

func (m *MemoryVPSStore) UpdateDomain(id uint64, domain string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.hosts[id]
	if !ok {
		return errVPSNotFound
	}
	h.Domain = domain
	h.UpdatedAt = time.Now()
	return nil
}

func (m *MemoryVPSStore) UpdateDNSStatus(id uint64, st *DNSStatusInfo) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.hosts[id]
	if !ok {
		return errVPSNotFound
	}
	h.DNSStatus = st
	h.UpdatedAt = time.Now()
	return nil
}

func (m *MemoryVPSStore) UpdatePassword(id uint64, password string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.hosts[id]
	if !ok {
		return errVPSNotFound
	}
	m.passwords[id] = password
	h.HasPassword = password != ""
	h.UpdatedAt = time.Now()
	return nil
}

func (m *MemoryVPSStore) GetCredentials(id uint64) (*Credentials, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	h, ok := m.hosts[id]
	if !ok {
		return nil, errVPSNotFound
	}
	return &Credentials{
		VPSID:       h.ID,
		Name:        h.Name,
		IP:          h.IP,
		SSHPort:     h.SSHPort,
		SSHUsername: h.SSHUsername,
		SSHPassword: m.passwords[id],
		Domain:      h.Domain,
	}, nil
}

// FileVPSStore provides JSON + AES-256 persistence for VPS assets
type FileVPSStore struct {
	mu        sync.RWMutex
	saveMu    sync.Mutex // 串行化落盘（固定的 .tmp 文件名不能被两个写者同时用）
	path      string
	box       *SecretBox
	next      uint64
	hosts     map[uint64]*VPSHost
	passwords map[uint64]string
}

// vpsPersistFormat 是 vps.json 的格式。主机 IP 随 hosts 明文保存（控制台本来就展示它）；
// 只有 SSH 口令是密文。旧版本多写的 "ips" 字段读取时忽略。
type vpsPersistFormat struct {
	Next      uint64              `json:"next"`
	NextID    uint64              `json:"next_id"`
	Hosts     map[uint64]*VPSHost `json:"hosts"`
	Passwords map[uint64]string   `json:"passwords"`
}

func NewFileVPSStore(path string, box *SecretBox) (*FileVPSStore, error) {
	s := &FileVPSStore{
		path:      path,
		box:       box,
		hosts:     make(map[uint64]*VPSHost),
		passwords: make(map[uint64]string),
	}
	if err := s.load(); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return s, nil
}

func (s *FileVPSStore) load() error {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	var doc vpsPersistFormat
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("corrupt vps store: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if doc.Next > 0 {
		s.next = doc.Next
	} else {
		s.next = doc.NextID
	}
	if doc.Hosts != nil {
		s.hosts = doc.Hosts
	}
	if doc.Passwords != nil {
		s.passwords = doc.Passwords
	}
	return nil
}

// save 自己加读锁取快照并序列化；调用方必须已释放 s.mu（写锁），否则死锁。
func (s *FileVPSStore) save() error {
	if s.path == "" {
		return nil
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.RLock()
	doc := vpsPersistFormat{
		Next:      s.next,
		NextID:    s.next,
		Hosts:     s.hosts,
		Passwords: s.passwords,
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	s.mu.RUnlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *FileVPSStore) Get(id uint64) (*VPSHost, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	h, ok := s.hosts[id]
	if !ok {
		return nil, errVPSNotFound
	}
	cp := *h
	return &cp, nil
}

func (s *FileVPSStore) List() ([]*VPSHost, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*VPSHost, 0, len(s.hosts))
	for _, h := range s.hosts {
		cp := *h
		out = append(out, &cp)
	}
	return out, nil
}

func (s *FileVPSStore) Create(p CreateVPSParams) (*VPSHost, error) {
	s.mu.Lock()
	s.next++
	id := s.next
	now := time.Now()
	h := &VPSHost{
		ID:          id,
		Name:        p.Name,
		Role:        p.Role,
		IP:          p.IP,
		SSHPort:     p.SSHPort,
		SSHUsername: p.SSHUsername,
		HasPassword: p.SSHPassword != "",
		Domain:      p.Domain,
		Remark:      p.Remark,
		Status:      "registered",
		HealthScore: 100,
		Tier:        2,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	s.hosts[id] = h
	if p.SSHPassword != "" {
		enc, err := s.encryptPasswordLocked(p.SSHPassword)
		if err != nil {
			delete(s.hosts, id)
			s.mu.Unlock()
			return nil, err
		}
		s.passwords[id] = enc
	}
	cp := *h
	s.mu.Unlock()
	if err := s.save(); err != nil {
		s.mu.Lock()
		delete(s.hosts, id)
		delete(s.passwords, id)
		s.mu.Unlock()
		// 并发的另一次 Create 可能已把这台主机写进磁盘快照：回滚后再尽力落盘一次，免得重启后“复活”。
		if err2 := s.save(); err2 != nil {
			log.Printf("[VPS] 回滚后重新落盘失败（磁盘以下一次成功保存为准）: %v", err2)
		}
		return nil, fmt.Errorf("persist vps: %w: %v", errVPSStorage, err)
	}
	return &cp, nil
}

func (s *FileVPSStore) Update(id uint64, p UpdateVPSParams) (*VPSHost, error) {
	s.mu.Lock()
	h, ok := s.hosts[id]
	if !ok {
		s.mu.Unlock()
		return nil, errVPSNotFound
	}
	if p.Name != "" {
		h.Name = p.Name
	}
	if p.Role != "" {
		h.Role = p.Role
	}
	if p.SSHPort > 0 {
		h.SSHPort = p.SSHPort
	}
	if p.SSHUsername != "" {
		h.SSHUsername = p.SSHUsername
	}
	if p.Remark != "" {
		h.Remark = p.Remark
	}
	h.UpdatedAt = time.Now()
	cp := *h
	s.mu.Unlock()
	if err := s.save(); err != nil {
		return nil, fmt.Errorf("persist vps: %w: %v", errVPSStorage, err)
	}
	return &cp, nil
}

func (s *FileVPSStore) Delete(id uint64) error {
	s.mu.Lock()
	delete(s.hosts, id)
	delete(s.passwords, id)
	s.mu.Unlock()
	return s.save()
}

func (s *FileVPSStore) UpdateMetrics(id uint64, met *HostMetrics, probeOK bool, errMsg string, latency int64) error {
	s.mu.Lock()
	h, ok := s.hosts[id]
	if !ok {
		s.mu.Unlock()
		return errVPSNotFound
	}
	now := time.Now()
	h.LastProbeAt = &now
	h.UpdatedAt = now
	if met != nil {
		met.ProbeOK = probeOK
		met.ProbeError = errMsg
		met.LatencyMS = latency
		met.CollectedAt = now
		h.Metrics = met
		if probeOK {
			h.Status = "online"
			score, tier, state := CalculateCapacity(met)
			h.HealthScore = score
			h.Tier = tier
			h.CapacityState = state
		} else {
			h.Status = "offline"
			h.CapacityState = "offline"
		}
	} else {
		h.Status = "offline"
		h.CapacityState = "offline"
	}
	s.mu.Unlock()
	return s.save()
}

func (s *FileVPSStore) UpdatePurity(id uint64, res *PurityResult) error {
	s.mu.Lock()
	h, ok := s.hosts[id]
	if !ok {
		s.mu.Unlock()
		return errVPSNotFound
	}
	now := time.Now()
	h.LastPurityProbeAt = &now
	h.UpdatedAt = now
	if res != nil {
		h.IPCountry = res.IPCountry
		h.PurityScore = res.PurityScore
		h.AIBlocked = res.AIBlocked
		h.GoogleClean = res.GoogleClean
		h.CFClean = res.CFClean
		h.IsWARPEgress = res.IsWARPEgress
		h.YouTubeLoc = res.YouTubeLoc
		h.GeminiOK = res.GeminiOK
		h.NativeGeminiOK = res.NativeGeminiOK
		h.IsCNMarked = res.IsCNMarked
		h.IsRegionMismatched = res.IsRegionMismatched
		h.WARPInstalled = res.WARPInstalled
		h.WARPRunning = res.WARPRunning
		h.WARPGeminiOK = res.WARPGeminiOK
	}
	s.mu.Unlock()
	return s.save()
}

func (s *FileVPSStore) UpdateDomain(id uint64, domain string) error {
	s.mu.Lock()
	h, ok := s.hosts[id]
	if !ok {
		s.mu.Unlock()
		return errVPSNotFound
	}
	h.Domain = domain
	h.UpdatedAt = time.Now()
	s.mu.Unlock()
	return s.save()
}

func (s *FileVPSStore) UpdateDNSStatus(id uint64, st *DNSStatusInfo) error {
	s.mu.Lock()
	h, ok := s.hosts[id]
	if !ok {
		s.mu.Unlock()
		return errVPSNotFound
	}
	h.DNSStatus = st
	h.UpdatedAt = time.Now()
	s.mu.Unlock()
	return s.save()
}

// encryptPasswordLocked 加密 SSH 口令；没有 SecretBox 或加密失败都返回错误，绝不静默丢弃或明文落盘。
func (s *FileVPSStore) encryptPasswordLocked(password string) (string, error) {
	if s.box == nil {
		return "", fmt.Errorf("cannot store ssh password: no secret box configured: %w", errVPSStorage)
	}
	enc, err := s.box.Encrypt(password)
	if err != nil {
		return "", fmt.Errorf("encrypt ssh password: %w: %v", errVPSStorage, err)
	}
	return enc, nil
}

func (s *FileVPSStore) UpdatePassword(id uint64, password string) error {
	s.mu.Lock()
	h, ok := s.hosts[id]
	if !ok {
		s.mu.Unlock()
		return errVPSNotFound
	}
	if password != "" {
		enc, err := s.encryptPasswordLocked(password)
		if err != nil {
			s.mu.Unlock()
			return err
		}
		s.passwords[id] = enc
		h.HasPassword = true
	} else {
		delete(s.passwords, id)
		h.HasPassword = false
	}
	h.UpdatedAt = time.Now()
	s.mu.Unlock()
	return s.save()
}

func (s *FileVPSStore) GetCredentials(id uint64) (*Credentials, error) {
	s.mu.RLock()
	h, ok := s.hosts[id]
	encPass := s.passwords[id]
	s.mu.RUnlock()
	if !ok {
		return nil, errVPSNotFound
	}
	pass := ""
	if encPass != "" {
		if s.box == nil {
			return nil, fmt.Errorf("ssh password is stored but no secret box is configured: %w", errCredentialDecrypt)
		}
		plain, err := s.box.Decrypt(encPass)
		if err != nil {
			return nil, fmt.Errorf("ssh password of vps %d cannot be decrypted (check SSH_CRED_KEY and %s): %w: %v", id, credKeyFile, errCredentialDecrypt, err)
		}
		pass = plain
	}
	return &Credentials{
		VPSID:       h.ID,
		Name:        h.Name,
		IP:          h.IP,
		SSHPort:     h.SSHPort,
		SSHUsername: h.SSHUsername,
		SSHPassword: pass,
		Domain:      h.Domain,
	}, nil
}

// ----------------------------------------------------------------------
// EndpointStore (aero_endpoints.json)
// ----------------------------------------------------------------------

type EndpointInfo struct {
	VPSID    uint64 `json:"vps_id"`
	Name     string `json:"name"`
	Region   string `json:"region,omitempty"`
	Host     string `json:"host"`
	IP       string `json:"ip,omitempty"`
	Port     int    `json:"port"`
	AdminKey string `json:"admin_key"`
	// AdminKeyEnc 只用于落盘：AdminKey 经 SecretBox 加密后的密文；内存里恒为空。
	AdminKeyEnc string `json:"admin_key_enc,omitempty"`
	HasAdmin    bool   `json:"has_admin"`
	// FeedKeyHash 是节点 C4 feed_key 的 SHA-256（hex）；明文只在安装时写入节点，中台不保存（ADR-0022）。
	FeedKeyHash string    `json:"feed_key_sha256,omitempty"`
	Installed   bool      `json:"installed"`
	Version     string    `json:"version,omitempty"`
	ECHConfig   string    `json:"ech_config,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func (ep *EndpointInfo) UnmarshalJSON(data []byte) error {
	type Alias EndpointInfo
	aux := struct {
		*Alias
		LegacyECH      string `json:"ech"`
		LegacyCamelECH string `json:"echConfig"`
	}{
		Alias: (*Alias)(ep),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if ep.ECHConfig == "" && aux.LegacyCamelECH != "" {
		ep.ECHConfig = aux.LegacyCamelECH
	}
	if ep.ECHConfig == "" && aux.LegacyECH != "" {
		ep.ECHConfig = aux.LegacyECH
	}
	return nil
}

// public 返回给管理接口的副本：不含节点管理密钥与 feed_key 哈希。
// 管理密钥只供中台后端调用节点 C13；前端靠 HasAdmin/admin_key_set 判断是否已登记，不需要明文。
func (ep EndpointInfo) public() EndpointInfo {
	ep.AdminKey = ""
	ep.FeedKeyHash = ""
	return ep
}

type EndpointStore struct {
	mu        sync.RWMutex
	path      string
	box       *SecretBox // 加解密节点管理密钥
	items     map[uint64]EndpointInfo
	relocated map[uint64]time.Time // 上次按端口表找节点的时刻（edge_relocate.go）
}

type endpointSnapshot struct {
	Items []EndpointInfo `json:"items"`
}

func NewEndpointStore(path string, box *SecretBox) (*EndpointStore, error) {
	if path == "" {
		path = filepath.Join("data", "aero_endpoints.json")
	}
	es := &EndpointStore{
		path:  path,
		box:   box,
		items: make(map[uint64]EndpointInfo),
	}
	// 文件不存在才当作空表；读不了或 JSON 损坏必须让启动失败——管理密钥只存在这里，
	// 静默当空表会让下一次 Upsert 整体覆盖，丢光全部节点的管理密钥。
	if err := es.load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load endpoint store %s: %w", path, err)
	}
	return es, nil
}

func (s *EndpointStore) load() error {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	var snap endpointSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	plaintext := false
	for _, it := range snap.Items {
		if it.AdminKeyEnc != "" {
			key, err := s.box.Decrypt(it.AdminKeyEnc)
			if err != nil { // 主密钥不对：让启动失败，不能把密文当“没有密钥”覆盖掉
				return fmt.Errorf("decrypt admin key of vps %d (wrong cred.key or SSH_CRED_KEY?): %w", it.VPSID, err)
			}
			it.AdminKey, it.AdminKeyEnc = key, ""
		} else if it.AdminKey != "" {
			plaintext = true
		}
		s.items[it.VPSID] = it
	}
	if plaintext { // 旧版本落的是明文：立即改写为密文
		return s.persistLocked()
	}
	return nil
}

func (s *EndpointStore) persistLocked() error {
	snap := endpointSnapshot{Items: make([]EndpointInfo, 0, len(s.items))}
	for _, it := range s.items {
		enc, err := s.box.Encrypt(it.AdminKey)
		if err != nil {
			return fmt.Errorf("encrypt admin key of vps %d: %w", it.VPSID, err)
		}
		it.AdminKey, it.AdminKeyEnc = "", enc
		snap.Items = append(snap.Items, it)
	}
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	// 临时文件 fsync 后再 rename，再 fsync 目录：断电不会留下截断的 JSON。
	if err := writeFileAtomic0600(s.path, b); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(s.path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (s *EndpointStore) Upsert(ep EndpointInfo) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep.UpdatedAt = time.Now()
	s.items[ep.VPSID] = ep
	return s.persistLocked()
}

// Modify 在锁内改一条已有登记：读出旧快照再整条 Upsert 会盖掉并发写入的字段（如 C4 密钥哈希）。
// 节点未登记时什么都不做（ok=false）。
func (s *EndpointStore) Modify(vpsID uint64, change func(*EndpointInfo)) (EndpointInfo, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := s.items[vpsID]
	if !ok {
		return EndpointInfo{}, false, nil
	}
	change(&ep)
	ep.UpdatedAt = time.Now()
	s.items[vpsID] = ep
	return ep, true, s.persistLocked()
}

func (s *EndpointStore) Delete(vpsID uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, vpsID)
	return s.persistLocked()
}

func (s *EndpointStore) Get(vpsID uint64) (EndpointInfo, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ep, ok := s.items[vpsID]
	return ep, ok
}

func (s *EndpointStore) List() []EndpointInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]EndpointInfo, 0, len(s.items))
	for _, ep := range s.items {
		out = append(out, ep)
	}
	return out
}

// ----------------------------------------------------------------------
// VPSService
// ----------------------------------------------------------------------

type VPSService struct {
	store       VPSStore
	box         *SecretBox
	eps         *EndpointStore
	issuer      TokenIssuer // 全新安装时把公钥写入节点 token_issuers，节点用它验下发签名
	feedURL     string      // C4 账户状态拉取地址（https）；非空时安装流程写入节点 feed_url 与新生成的 feed_key
	version     string      // 中台自身版本；节点安装同一版本
	acmeEmail   string      // 节点签发证书用的 Let's Encrypt 账户邮箱；空表示中台没配
	autoInstall bool        // 添加 VPS 后自动安装
}

// SetTokenIssuer 设置中台签名密钥，供安装流程写入节点配置的公钥。
func (s *VPSService) SetTokenIssuer(ti TokenIssuer) {
	s.issuer = ti
}

// SetVersion 设置中台版本：节点安装与中台同版本的 Release。
func (s *VPSService) SetVersion(v string) {
	s.version = v
}

// SetFeedURL 设置 C4 拉取地址；只接受 https（节点严格校验证书，ADR-0022）。空串表示不给节点配置 C4。
func (s *VPSService) SetFeedURL(raw string) error {
	if raw == "" {
		s.feedURL = ""
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("feed url must be https://<domain>/<path> without credentials or query, got %q", raw)
	}
	if net.ParseIP(u.Hostname()) != nil {
		return fmt.Errorf("feed url must use a domain name (certificate is verified by name), got %q", raw)
	}
	s.feedURL = u.String()
	return nil
}

func NewVPSService(s VPSStore, box *SecretBox, eps *EndpointStore) *VPSService {
	return &VPSService{store: s, box: box, eps: eps}
}

func (s *VPSService) Create(p CreateVPSParams) (*VPSHost, error) {
	p.IP = strings.TrimSpace(p.IP)
	p.Name = strings.TrimSpace(p.Name)
	p.SSHPassword = strings.TrimSpace(p.SSHPassword)
	p.SSHUsername = strings.TrimSpace(p.SSHUsername)
	p.Domain = strings.TrimSpace(p.Domain)
	if p.Name == "" || p.IP == "" {
		return nil, fmt.Errorf("name and ip required")
	}
	if p.Domain == "" {
		return nil, fmt.Errorf("域名为必填项：严禁未绑定域名的 VPS 接入中台，杜绝源站 IP 泄露")
	}
	if err := validateVPSDomain(p.Domain); err != nil {
		return nil, err
	}

	if p.SSHPort <= 0 {
		p.SSHPort = 22
	}
	if p.SSHUsername == "" {
		p.SSHUsername = "root"
	}
	if p.Role == "" {
		p.Role = "node"
	}
	if p.SSHPassword == "" {
		return nil, fmt.Errorf("ssh_password required")
	}
	host, err := s.store.Create(p)
	if err != nil {
		return nil, err
	}

	if host != nil {
		// 新增 VPS 接入时自动前置触发出口纯净度、YouTube/Gemini 及 WARP 状态异步探针
		go func(id uint64) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			_, _ = s.ProbePurity(ctx, id)
		}(host.ID)
		if s.autoInstall {
			// 端口传 0：节点默认 443，被占用时自己按端口表轮试。进度与失败原因在部署任务列表
			if _, err := s.StartInstall(host.ID, 0, host.Name); err != nil {
				log.Printf("[DEPLOY] auto install vps %d not started: %v", host.ID, err)
			}
		}
	}
	return host, nil
}

func (s *VPSService) List() ([]*VPSHost, error)       { return s.store.List() }
func (s *VPSService) Get(id uint64) (*VPSHost, error) { return s.store.Get(id) }

func (s *VPSService) Delete(id uint64) error {
	// 安装/卸载进行中不许删：后台任务会把刚删掉的节点重新登记
	if !tryLockVPS(id) {
		return errVPSBusy
	}
	defer unlockVPS(id)
	// 只忘记该 VPS（删除中台登记与凭据）；节点上的 edge 继续独立运行。要卸载请先运行卸载任务。
	err := s.store.Delete(id)
	if err == nil {
		if s.eps != nil {
			_ = s.eps.Delete(id)
		}
	}
	return err
}

func (s *VPSService) UpdateMeta(id uint64, p UpdateVPSParams) error {
	p.Name = strings.TrimSpace(p.Name)
	p.Role = strings.TrimSpace(p.Role)
	p.Remark = strings.TrimSpace(p.Remark)
	p.SSHUsername = strings.TrimSpace(p.SSHUsername)
	_, err := s.store.Update(id, p)
	return err
}

func (s *VPSService) UpdatePassword(id uint64, password string) error {
	return s.store.UpdatePassword(id, password)
}

// validateVPSDomain 与创建时同一套规则：必须是含点的域名，严禁纯 IP（杜绝源站 IP 泄露）。
func validateVPSDomain(domain string) error {
	if net.ParseIP(domain) != nil || !strings.Contains(domain, ".") {
		return fmt.Errorf("域名格式不合法：%s 不是有效的公网域名（严禁使用纯 IP 作为域名）: %w", domain, errVPSInvalid)
	}
	return nil
}

func (s *VPSService) UpdateDomain(id uint64, domain string) error {
	// 安装任务按开始时读到的域名写节点与登记，进行中不许改
	if !tryLockVPS(id) {
		return errVPSBusy
	}
	defer unlockVPS(id)
	domain = strings.TrimSpace(domain)
	cleanDomain := domain
	if h, _, err := net.SplitHostPort(domain); err == nil {
		cleanDomain = h
	}
	if cleanDomain != "" {
		if err := validateVPSDomain(cleanDomain); err != nil {
			return err
		}
	}
	err := s.store.UpdateDomain(id, cleanDomain)
	if err == nil {
		if s.eps != nil && cleanDomain != "" {
			_, _, _ = s.eps.Modify(id, func(ep *EndpointInfo) { ep.Host = cleanDomain })
		}
	}
	return err
}

func CalculateCapacity(m *HostMetrics) (score int, tier int, state string) {
	if m == nil || !m.ProbeOK {
		return 0, 1, "offline"
	}
	tier = 2
	if m.MemTotalMB > 0 {
		if m.MemTotalMB <= 1200 {
			tier = 1
		} else if m.MemTotalMB > 4500 {
			tier = 3
		}
	}

	s := 100.0
	if m.MemPercent > 90 {
		s -= 45
	} else if m.MemPercent > 80 {
		s -= 30
	} else if m.MemPercent > 70 {
		s -= 15
	}

	if m.CPUPercent > 90 {
		s -= 40
	} else if m.CPUPercent > 75 {
		s -= 25
	} else if m.CPUPercent > 50 {
		s -= 10
	}

	if m.LatencyMS > 400 {
		s -= 20
	} else if m.LatencyMS > 250 {
		s -= 10
	} else if m.LatencyMS > 150 {
		s -= 5
	}

	if s < 0 {
		s = 0
	}
	score = int(s)

	switch {
	case score >= 80:
		state = "excellent"
	case score >= 60:
		state = "good"
	case score >= 40:
		state = "heavy"
	default:
		state = "overload"
	}
	return score, tier, state
}

// ----------------------------------------------------------------------
// VPSHandler
// ----------------------------------------------------------------------

type VPSHandler struct {
	svc *VPSService
}

func NewVPSHandler(svc *VPSService) *VPSHandler {
	return &VPSHandler{svc: svc}
}

func (h *VPSHandler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/vps/", h.Create)
	mux.HandleFunc("GET /api/v1/vps/", h.List)
	mux.HandleFunc("GET /api/v1/vps/{id}/", h.Get)
	mux.HandleFunc("PATCH /api/v1/vps/{id}/", h.Patch)
	mux.HandleFunc("DELETE /api/v1/vps/{id}/", h.Delete)
	mux.HandleFunc("POST /api/v1/vps/{id}/purity-probe/", h.ProbePurity)
	mux.HandleFunc("POST /api/v1/vps/{id}/probe/", h.Probe)
	mux.HandleFunc("POST /api/v1/vps/{id}/verify-domain/", h.VerifyDomain)
	mux.HandleFunc("GET /api/v1/vps/cf-dns/status/", h.CFStatus)
	mux.HandleFunc("GET /api/v1/vps/{id}/diagnose/", h.Diagnose)
	mux.HandleFunc("POST /api/v1/vps/{id}/cert/renew/", h.RenewCert)
	mux.HandleFunc("POST /api/v1/vps/{id}/install-aero/", h.InstallAero)
	mux.HandleFunc("POST /api/v1/vps/{id}/forget-hostkey/", h.ForgetHostKey)
}

func parseVPSID(r *http.Request) (uint64, error) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || id == 0 {
		return 0, errors.New("invalid vps id")
	}
	return id, nil
}

func (h *VPSHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Role        string `json:"role"`
		IP          string `json:"ip"`
		SSHPort     int    `json:"ssh_port"`
		SSHUsername string `json:"ssh_username"`
		SSHPassword string `json:"ssh_password"`
		Domain      string `json:"domain"`
		Remark      string `json:"remark"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 422, errResp(1002, "invalid body"))
		return
	}
	v, err := h.svc.Create(CreateVPSParams{
		Name: req.Name, Role: req.Role, IP: req.IP, SSHPort: req.SSHPort,
		SSHUsername: req.SSHUsername, SSHPassword: req.SSHPassword,
		Domain: req.Domain, Remark: req.Remark,
	})
	if err != nil {
		status := 422
		if errors.Is(err, errVPSStorage) {
			status = 500
		}
		writeJSON(w, status, errResp(1002, err.Error()))
		return
	}
	writeJSON(w, 201, map[string]any{"code": 0, "data": v})
}

func (h *VPSHandler) List(w http.ResponseWriter, r *http.Request) {
	list, _ := h.svc.List()
	writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"results": list}})
}

func (h *VPSHandler) Get(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	v, err := h.svc.Get(id)
	if err != nil {
		writeJSON(w, 404, errResp(1001, "not found"))
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "data": v})
}

func (h *VPSHandler) Patch(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	var req struct {
		Name        string `json:"name"`
		Role        string `json:"role"`
		SSHPort     int    `json:"ssh_port"`
		SSHUsername string `json:"ssh_username"`
		SSHPassword string `json:"ssh_password"`
		Domain      string `json:"domain"`
		Remark      string `json:"remark"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 422, errResp(1002, "invalid body"))
		return
	}
	fail := func(what string, err error) {
		status := 500
		switch {
		case errors.Is(err, errVPSNotFound):
			status = 404
		case errors.Is(err, errVPSInvalid):
			status = 422
		case errors.Is(err, errVPSBusy):
			status = 409
		}
		writeJSON(w, status, errResp(1003, what+": "+err.Error()))
	}
	if req.SSHPassword != "" {
		if err := h.svc.UpdatePassword(id, req.SSHPassword); err != nil {
			fail("update ssh password", err)
			return
		}
	}
	if req.Domain != "" {
		if err := h.svc.UpdateDomain(id, req.Domain); err != nil {
			fail("update domain", err)
			return
		}
	}
	if err := h.svc.UpdateMeta(id, UpdateVPSParams{
		Name: req.Name, Role: req.Role, SSHPort: req.SSHPort, SSHUsername: req.SSHUsername, Remark: req.Remark,
	}); err != nil {
		fail("update vps", err)
		return
	}
	v, _ := h.svc.Get(id)
	writeJSON(w, 200, map[string]any{"code": 0, "data": v})
}

func (h *VPSHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	if err := h.svc.Delete(id); errors.Is(err, errVPSBusy) {
		writeJSON(w, http.StatusConflict, errResp(1005, err.Error()))
		return
	} else if err != nil {
		writeJSON(w, 500, errResp(1003, err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "message": "deleted"})
}

func (h *VPSHandler) Probe(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	if r.URL.Query().Get("force") == "true" || r.URL.Query().Get("force") == "1" {
		InvalidateDiagCache(id)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	m, err := h.svc.Probe(ctx, id)
	if err != nil {
		writeJSON(w, 500, errResp(1003, err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "data": m})
}

func (h *VPSHandler) ProbePurity(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res, err := h.svc.ProbePurity(ctx, id)
	if err != nil {
		writeJSON(w, 500, errResp(1003, err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "data": res})
}

func (h *VPSHandler) VerifyDomain(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	res, err := h.svc.VerifyDomain(ctx, id)
	if err != nil {
		writeJSON(w, 400, errResp(1004, err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "data": res})
}

// ForgetHostKey 重置该主机记录的 SSH 指纹（目标主机重装系统后指纹会变；仅管理员）。
func (h *VPSHandler) ForgetHostKey(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	cred, err := h.svc.store.GetCredentials(id)
	if err != nil {
		writeJSON(w, 404, errResp(1001, "vps not found"))
		return
	}
	port := cred.SSHPort
	if port <= 0 {
		port = 22
	}
	if err := sshHostKeys.Forget(cred.IP, port); err != nil {
		writeJSON(w, 500, errResp(1006, "reset host key failed"))
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "message": "ssh host key reset; the next install/upgrade will record a new one"})
}

func (h *VPSHandler) CFStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"configured": h.svc.CFReady()}})
}

func (h *VPSHandler) Diagnose(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	if r.URL.Query().Get("force") == "true" || r.URL.Query().Get("force") == "1" {
		InvalidateDiagCache(id)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	diag, err := h.svc.Diagnose(ctx, id)
	if err != nil {
		writeJSON(w, 500, errResp(1003, err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "data": diag})
}

func (h *VPSHandler) RenewCert(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	var req struct {
		Force bool `json:"force"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
			writeJSON(w, http.StatusBadRequest, errResp(1002, "invalid json body: "+err.Error()))
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	res, err := h.svc.RenewCert(ctx, id, req.Force)
	if err != nil {
		writeJSON(w, 502, map[string]any{"code": 1006, "message": err.Error(), "data": res})
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "data": res})
}

func (h *VPSHandler) InstallAero(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	ep, err := h.svc.RefreshEndpoint(r.Context(), id)
	if err != nil {
		writeJSON(w, 500, errResp(1003, err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "data": ep.public()})
}
