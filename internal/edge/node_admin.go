// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// 节点级只读设置与规则文件管理（C13 /admin/v1/node、/admin/v1/geodata、/admin/v1/gamedata；ADR-0031 第 6a 块）。
// 控制台与中台调用同一批接口。需要改端口、域名、限速等“要重启才生效”的配置仍走节点上的 `aero-edge config` 命令
// （用户 2026-11-17 决定），这里只如实报告当前生效值，不接受写入；规则文件（直连名单、游戏名单）是热生效的，可以管理。

const geodataUpdateInterval = 30 * time.Second // 立即同步每 30 秒至多一次（防止经管理接口反复打上游）

// NodeSettings 是节点当前生效的设置与身份（不含任何密钥、token、私钥路径或数据目录）。
type NodeSettings struct {
	Version                string `json:"version"`
	Protocol               string `json:"protocol"`
	APILevel               int    `json:"api_level"`
	Domain                 string `json:"domain"`         // 订阅与证书使用的主域名
	AdvertiseHost          string `json:"advertise_host"` // 订阅里写的主机；空表示同域名
	Listen                 string `json:"listen"`         // 主监听（如 :443）
	Role                   string `json:"role"`           // single | ingress | egress
	Profile                string `json:"profile"`
	CongestionControl      string `json:"congestion_control"` // bbr | cubic
	BWTotalMbps            int    `json:"bw_total_mbps"`      // 0 = 不做自适应公平限速
	MaxConn                int    `json:"max_conn"`           // 全局并发隧道上限（生效值）
	MaxConnUser            int    `json:"max_conn_user"`      // 0 = 档位默认
	RateIP                 int    `json:"rate_ip"`            // 每 IP 每秒新连接数；0 = 档位默认
	ConnectIP              bool   `json:"connect_ip"`
	ConnectIPRSessions     int    `json:"connect_ip_r_sessions"` // 生效值
	ECHEnabled             bool   `json:"ech_enabled"`
	AuthSignedToken        bool   `json:"auth_signed_token"`
	RemoteAdminV1          bool   `json:"remote_admin_v1"`
	FeedHost               string `json:"feed_host"`     // 中台账户同步地址的主机（不含路径与参数）；未配置为空
	NextHopAddr            string `json:"next_hop_addr"` // 多跳下一跳地址（不含凭据）；未配置为空
	AdminSubscriptionURL   string `json:"admin_subscription_url"`
	LocalUserCount         int    `json:"local_user_count"`
	TokenCount             int    `json:"token_count"`
	UserDefaultsConfigured bool   `json:"user_defaults_configured"`
}

func (s *Server) nodeSettings() NodeSettings {
	s.cfgMu.Lock()
	cfg := s.cfg
	userDefaults := cfg.UserDefaults != nil
	s.cfgMu.Unlock()
	ns := NodeSettings{
		Version: Version, Protocol: Protocol, APILevel: APILevel,
		Domain: s.primaryDomain(), AdvertiseHost: cfg.AdvertiseHost, Listen: cfg.Listen,
		Role: cfg.Role, Profile: cfg.Profile, CongestionControl: cfg.CongestionControl,
		BWTotalMbps: cfg.BWTotalMbps, MaxConn: DefaultMaxGlobal, MaxConnUser: cfg.MaxConnUser, RateIP: cfg.RateIP,
		ConnectIP:              cfg.ConnectIP == nil || *cfg.ConnectIP,
		ConnectIPRSessions:     defaultRSessions,
		ECHEnabled:             cfg.ECHEnabled,
		AuthSignedToken:        cfg.AuthSignedToken,
		RemoteAdminV1:          cfg.RemoteAdminV1 == nil || *cfg.RemoteAdminV1,
		NextHopAddr:            cfg.NextHopAddr,
		UserDefaultsConfigured: userDefaults,
	}
	if ns.Role == "" {
		ns.Role = "single"
	}
	if ns.CongestionControl == "" {
		ns.CongestionControl = DefaultCongestionControl
	}
	if cfg.MaxConn > 0 {
		ns.MaxConn = cfg.MaxConn
	}
	if s.quicServer != nil {
		ns.ConnectIPRSessions = s.quicServer.connectIPRSessions()
	}
	if u, err := url.Parse(cfg.FeedURL); err == nil && cfg.FeedURL != "" {
		ns.FeedHost = u.Host
	}
	if s.subStore != nil {
		if slug := s.subStore.AdminSlug(); slug != "" {
			ns.AdminSubscriptionURL = FormatZeroPortSubURL(ns.Domain, slug)
		}
		ns.LocalUserCount = len(s.subStore.ListUserSubs())
	}
	if s.tokenStore != nil && s.tokenStore.v != nil {
		ns.TokenCount = s.tokenStore.v.Count()
	}
	return ns
}

// GeoDataState 是直连名单（C8）的状态。
type GeoDataState struct {
	RulesCount  int    `json:"rules_count"`
	LastUpdated int64  `json:"last_updated"` // Unix 秒；还没成功同步过为 0
	ETag        string `json:"etag"`
}

func (s *Server) geoDataState() GeoDataState {
	if s.geoHandler == nil {
		return GeoDataState{}
	}
	n, at, etag := s.geoHandler.GetStatus()
	st := GeoDataState{RulesCount: n, ETag: etag}
	if !at.IsZero() {
		st.LastUpdated = at.Unix()
	}
	return st
}

// GameDataView 是游戏名单状态；text 只在 ?text=true 时返回（编辑器用）。字段平铺，与契约 GameDataView 一一对应。
type GameDataView struct {
	Source       string  `json:"source"`
	Rules        int     `json:"rules"`
	IgnoredLines int     `json:"ignored_lines"`
	Bytes        int     `json:"bytes"`
	ETag         string  `json:"etag"`
	UpdatedAt    int64   `json:"updated_at"`
	Text         *string `json:"text,omitempty"`
}

func gameDataView(st GameDataStatus, text *string) GameDataView {
	return GameDataView{Source: st.Source, Rules: st.Rules, IgnoredLines: st.IgnoredLines, Bytes: st.Bytes, ETag: st.ETag, UpdatedAt: st.UpdatedAt, Text: text}
}

// serveNode 处理本文件的路径；不是则返回 false。
func (a *remoteAdmin) serveNode(w http.ResponseWriter, r *http.Request) bool {
	s := a.s
	switch r.Method + " " + r.URL.Path {
	case "GET /admin/v1/node":
		writeAPIJSON(w, s.nodeSettings())
	case "GET /admin/v1/geodata":
		writeAPIJSON(w, s.geoDataState())
	case "POST /admin/v1/geodata/update":
		a.geoDataUpdate(w, r)
	case "GET /admin/v1/gamedata":
		if s.gameHandler == nil {
			writeProblem(w, http.StatusServiceUnavailable, "EDGE_INTERNAL", "game list unavailable")
			return true
		}
		st, data := s.gameHandler.Status()
		var text *string
		if r.URL.Query().Get("text") == "true" {
			t := string(data)
			text = &t
		}
		writeAPIJSON(w, gameDataView(st, text))
	case "PUT /admin/v1/gamedata":
		a.gameDataPut(w, r)
	case "DELETE /admin/v1/gamedata":
		if s.gameHandler == nil {
			writeProblem(w, http.StatusServiceUnavailable, "EDGE_INTERNAL", "game list unavailable")
			return true
		}
		st, err := s.gameHandler.ClearOverride()
		if err != nil {
			log.Printf("[ADMIN] gamedata clear: %v", err)
			writeProblem(w, http.StatusInternalServerError, "EDGE_INTERNAL", "internal error")
			return true
		}
		log.Printf("[ADMIN] game list override removed; using built-in (%d rules)", st.Rules)
		writeAPIJSON(w, gameDataView(st, nil))
	default:
		return false
	}
	return true
}

func (a *remoteAdmin) geoDataUpdate(w http.ResponseWriter, r *http.Request) {
	s := a.s
	if s.geoHandler == nil {
		writeProblem(w, http.StatusServiceUnavailable, "EDGE_INTERNAL", "geodata unavailable")
		return
	}
	a.geoMu.Lock()
	now := a.now()
	if wait := geodataUpdateInterval - now.Sub(a.lastGeoUpdate); wait > 0 && !a.lastGeoUpdate.IsZero() {
		a.geoMu.Unlock()
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeProblem(w, http.StatusTooManyRequests, "EDGE_RATE_LIMITED", "geodata was synced a moment ago")
		return
	}
	a.lastGeoUpdate = now
	a.geoMu.Unlock()
	if err := s.geoHandler.ForceUpdate(r.Context()); err != nil {
		log.Printf("[ADMIN] geodata update: %v", err)
		writeProblem(w, http.StatusBadGateway, "EDGE_UPSTREAM_FAILED", "all geodata upstreams failed")
		return
	}
	writeAPIJSON(w, s.geoDataState())
}

func (a *remoteAdmin) gameDataPut(w http.ResponseWriter, r *http.Request) {
	s := a.s
	if s.gameHandler == nil {
		writeProblem(w, http.StatusServiceUnavailable, "EDGE_INTERNAL", "game list unavailable")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, gameDataMaxBytes+1))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeProblem(w, http.StatusRequestEntityTooLarge, "EDGE_PAYLOAD_TOO_LARGE", "game list exceeds the size limit")
			return
		}
		writeProblem(w, http.StatusBadRequest, "EDGE_BAD_REQUEST", "cannot read body")
		return
	}
	st, err := s.gameHandler.SetOverride(body)
	switch {
	case errors.Is(err, ErrGameDataInvalid):
		if len(body) > gameDataMaxBytes {
			writeProblem(w, http.StatusRequestEntityTooLarge, "EDGE_PAYLOAD_TOO_LARGE", "game list exceeds the size limit")
		} else {
			writeProblem(w, http.StatusBadRequest, "EDGE_BAD_REQUEST", "game list has no valid rule or is not UTF-8 text")
		}
		return
	case err != nil:
		log.Printf("[ADMIN] gamedata put: %v", err)
		writeProblem(w, http.StatusInternalServerError, "EDGE_INTERNAL", "internal error")
		return
	}
	log.Printf("[ADMIN] game list replaced: %d rules (%d lines ignored)", st.Rules, st.IgnoredLines)
	writeAPIJSON(w, gameDataView(st, nil))
}
