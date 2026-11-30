// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// chainHandshakeTimeout 是住宅网关（SOCKS5/HTTP CONNECT）握手超时上限，测试可缩短。
var chainHandshakeTimeout = 15 * time.Second

const maxHTTPConnectHeaderBytes = 8 * 1024

// ChainProxyConfig 链式出站代理配置（VPS 经静态住宅网关出站）
type ChainProxyConfig struct {
	Enabled  bool   `json:"enabled"`
	Protocol string `json:"protocol"` // "socks5" or "http"
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// ChainProxyPublicConfig 返回给界面的脱敏配置（绝不包含密码）
type ChainProxyPublicConfig struct {
	Enabled     bool   `json:"enabled"`
	Protocol    string `json:"protocol"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username,omitempty"`
	PasswordSet bool   `json:"password_set"`
}

// ChainProxyUpdateRequest 本机接口更新请求；Password 为 nil 时保留原密码，Raw 非空时按住宅 IP 串解析覆盖。
type ChainProxyUpdateRequest struct {
	Enabled  bool    `json:"enabled"`
	Protocol string  `json:"protocol"`
	Host     string  `json:"host"`
	Port     int     `json:"port"`
	Username string  `json:"username"`
	Password *string `json:"password,omitempty"`
	Raw      string  `json:"raw,omitempty"`
}

func (c ChainProxyConfig) normalized() ChainProxyConfig {
	p := strings.ToLower(strings.TrimSpace(c.Protocol))
	if p == "socks5h" || p == "socks" {
		p = "socks5"
	}
	c.Protocol, c.Host, c.Username = p, strings.TrimSpace(c.Host), strings.TrimSpace(c.Username)
	return c
}

func (c ChainProxyConfig) public() ChainProxyPublicConfig {
	return ChainProxyPublicConfig{
		Enabled: c.Enabled, Protocol: c.Protocol, Host: c.Host, Port: c.Port,
		Username: c.Username, PasswordSet: c.Password != "",
	}
}

// Validate 校验链式代理配置；开启时要求完整协议/地址/端口，关闭时也拒绝非法端口或不支持的协议。
func (c ChainProxyConfig) Validate() error {
	c = c.normalized()
	if c.Protocol != "" && c.Protocol != "socks5" && c.Protocol != "http" {
		return fmt.Errorf("不支持的代理协议 %q（仅支持 socks5、http）", c.Protocol)
	}
	if !c.Enabled {
		if c.Port < 0 || c.Port > 65535 {
			return fmt.Errorf("代理端口无效（需 1-65535）: %d", c.Port)
		}
		return nil
	}
	if c.Protocol != "socks5" && c.Protocol != "http" {
		return fmt.Errorf("链式代理协议必须是 socks5 或 http")
	}
	if c.Host == "" {
		return errors.New("代理服务器地址不能为空")
	}
	if c.Port <= 0 || c.Port > 65535 {
		return fmt.Errorf("代理端口无效（需 1-65535）: %d", c.Port)
	}
	return nil
}

// ParseChainProxyString 解析住宅 IP 串（与桌面端 ParseProxyString 规则一致，但不支持 https）。
func ParseChainProxyString(raw string) (ChainProxyConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ChainProxyConfig{}, errors.New("代理字符串不能为空")
	}
	cfg := ChainProxyConfig{Enabled: true, Protocol: "http"}

	switch {
	case strings.Contains(raw, "://"):
		u, err := url.Parse(raw)
		if err != nil {
			return ChainProxyConfig{}, errors.New("解析代理 URI 失败（格式不正确）")
		}
		switch strings.ToLower(u.Scheme) {
		case "socks5h", "socks", "socks5":
			cfg.Protocol = "socks5"
		case "http":
			cfg.Protocol = "http"
		case "https":
			return ChainProxyConfig{}, errors.New("暂不支持 https 协议的链式代理，请使用 socks5 或 http")
		default:
			return ChainProxyConfig{}, fmt.Errorf("不支持的代理协议 %q（仅支持 socks5、http）", u.Scheme)
		}
		cfg.Host = u.Hostname()
		if portStr := u.Port(); portStr != "" {
			p, perr := strconv.Atoi(portStr)
			if perr != nil {
				return ChainProxyConfig{}, fmt.Errorf("代理端口无效: %s", portStr)
			}
			cfg.Port = p
		} else if cfg.Protocol == "socks5" {
			cfg.Port = 1080
		} else {
			cfg.Port = 8080
		}
		if u.User != nil {
			cfg.Username = u.User.Username()
			cfg.Password, _ = u.User.Password()
		}
	case strings.Contains(raw, "@"):
		parts := strings.SplitN(raw, "@", 2)
		if strings.Contains(parts[0], ":") {
			kv := strings.SplitN(parts[0], ":", 2)
			cfg.Username, cfg.Password = kv[0], kv[1]
		} else {
			cfg.Username = parts[0]
		}
		host, portStr, err := net.SplitHostPort(parts[1])
		if err != nil {
			return ChainProxyConfig{}, errors.New("解析代理主机端口失败（格式不正确）")
		}
		p, perr := strconv.Atoi(portStr)
		if perr != nil {
			return ChainProxyConfig{}, fmt.Errorf("代理端口无效: %s", portStr)
		}
		cfg.Host, cfg.Port = host, p
	default:
		parts := strings.Split(raw, ":")
		switch len(parts) {
		case 4:
			if p, err := strconv.Atoi(parts[1]); err == nil && p >= 1 && p <= 65535 {
				cfg.Host, cfg.Port, cfg.Username, cfg.Password = parts[0], p, parts[2], parts[3]
			} else if p, err := strconv.Atoi(parts[3]); err == nil && p >= 1 && p <= 65535 {
				cfg.Username, cfg.Password, cfg.Host, cfg.Port = parts[0], parts[1], parts[2], p
			} else {
				return ChainProxyConfig{}, errors.New("无法识别的代理格式（四段中找不到有效端口号）")
			}
		case 2:
			p, err := strconv.Atoi(parts[1])
			if err != nil {
				return ChainProxyConfig{}, fmt.Errorf("代理端口无效: %s", parts[1])
			}
			cfg.Host, cfg.Port = parts[0], p
		default:
			return ChainProxyConfig{}, errors.New("无法识别的代理字符串格式")
		}
	}

	cfg = cfg.normalized()
	if err := cfg.Validate(); err != nil {
		return ChainProxyConfig{}, err
	}
	return cfg, nil
}

// chainDialer 持有唯一权威链式配置并负责“经隧道拨住宅网关→握手”；失败 fail-closed，绝不回落 VPS 出口。
type chainDialer struct {
	mu           sync.RWMutex
	cfg          ChainProxyConfig
	dialUpstream func(ctx context.Context, addr string) (net.Conn, error)
}

func (d *chainDialer) Get() ChainProxyConfig { d.mu.RLock(); defer d.mu.RUnlock(); return d.cfg }
func (d *chainDialer) Set(cfg ChainProxyConfig) {
	d.mu.Lock()
	d.cfg = cfg.normalized()
	d.mu.Unlock()
}
func (d *chainDialer) Enabled() bool {
	c := d.Get()
	return c.Enabled && c.Validate() == nil
}

func (d *chainDialer) Dial(ctx context.Context, target string) (net.Conn, error) {
	d.mu.RLock()
	cfg, upstream := d.cfg, d.dialUpstream
	d.mu.RUnlock()
	if !cfg.Enabled || cfg.Validate() != nil {
		return nil, errors.New("chain proxy config is invalid or disabled")
	}
	if upstream == nil {
		return nil, errors.New("upstream tunnel dialer is required for chain proxy")
	}
	chainAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := upstream(ctx, chainAddr)
	if err != nil {
		return nil, fmt.Errorf("dial chain proxy %s via tunnel: %w", chainAddr, err)
	}
	if cfg.Protocol == "http" {
		err = httpConnectHandshake(ctx, conn, target, cfg.Username, cfg.Password)
	} else {
		err = socks5ClientHandshake(ctx, conn, target, cfg.Username, cfg.Password)
	}
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%s chain handshake to %s failed: %w", cfg.Protocol, target, err)
	}
	return conn, nil
}

func applyHandshakeDeadline(ctx context.Context, conn net.Conn) (func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dl := time.Now().Add(chainHandshakeTimeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	if err := conn.SetDeadline(dl); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	return func() error {
		stopped := stop()
		_ = conn.SetDeadline(time.Time{})
		if !stopped && ctx.Err() != nil {
			return ctx.Err()
		}
		return nil
	}, nil
}

func socks5ClientHandshake(ctx context.Context, conn net.Conn, target, user, pass string) (retErr error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("invalid target address: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 || len(host) == 0 || len(host) > 255 || len(user) > 255 || len(pass) > 255 {
		return fmt.Errorf("invalid socks5 target or credentials for %s", target)
	}
	cleanup, err := applyHandshakeDeadline(ctx, conn)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := cleanup(); cerr != nil && retErr == nil {
			retErr = cerr
		}
	}()

	greeting := []byte{0x05, 0x01, 0x00}
	if user != "" || pass != "" {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	}
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("write socks5 greeting: %w", err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return fmt.Errorf("read socks5 method resp: %w", err)
	}
	if methodResp[0] != 0x05 {
		return fmt.Errorf("unsupported socks version: 0x%02x", methodResp[0])
	}
	if methodResp[1] == 0x02 {
		authReq := append(append([]byte{0x01, byte(len(user))}, user...), byte(len(pass)))
		authReq = append(authReq, pass...)
		if _, err := conn.Write(authReq); err != nil {
			return fmt.Errorf("write socks5 auth req: %w", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return fmt.Errorf("read socks5 auth resp: %w", err)
		}
		if authResp[0] != 0x01 || authResp[1] != 0x00 {
			return fmt.Errorf("socks5 auth rejected: ver=0x%02x status=0x%02x", authResp[0], authResp[1])
		}
	} else if methodResp[1] != 0x00 {
		return fmt.Errorf("unsupported socks5 auth method: 0x%02x", methodResp[1])
	}

	req := make([]byte, 0, 6+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	ip := net.ParseIP(host)
	if ip4 := ip.To4(); ip4 != nil {
		req = append(append(req, 0x01), ip4...)
	} else if ip6 := ip.To16(); ip6 != nil && !strings.Contains(host, ".") {
		req = append(append(req, 0x04), ip6...)
	} else {
		req = append(append(req, 0x03, byte(len(host))), host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("write socks5 connect req: %w", err)
	}
	var rh [4]byte
	if _, err := io.ReadFull(conn, rh[:]); err != nil {
		return fmt.Errorf("read socks5 connect resp: %w", err)
	}
	if rh[0] != 0x05 || rh[1] != 0x00 {
		return fmt.Errorf("socks5 connect rejected: ver=0x%02x rep=0x%02x", rh[0], rh[1])
	}
	bindLen := map[byte]int{0x01: 6, 0x04: 18}[rh[3]]
	if rh[3] == 0x03 {
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return fmt.Errorf("read socks5 bind len: %w", err)
		}
		bindLen = int(lb[0]) + 2
	} else if bindLen == 0 {
		return fmt.Errorf("unsupported socks5 bind atyp: 0x%02x", rh[3])
	}
	if _, err := io.ReadFull(conn, make([]byte, bindLen)); err != nil {
		return fmt.Errorf("read socks5 bind addr: %w", err)
	}
	return ctx.Err()
}

func httpConnectHandshake(ctx context.Context, conn net.Conn, target, user, pass string) (retErr error) {
	if strings.ContainsAny(target+user+pass, "\r\n") {
		return errors.New("invalid CR/LF in http connect parameters")
	}
	cleanup, err := applyHandshakeDeadline(ctx, conn)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := cleanup(); cerr != nil && retErr == nil {
			retErr = cerr
		}
	}()

	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if user != "" || pass != "" {
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)) + "\r\n"
	}
	req += "Proxy-Connection: Keep-Alive\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return fmt.Errorf("write http connect req: %w", err)
	}
	// 逐字节读到 \r\n\r\n，绝不用 bufio，确保不吞掉代理在 200 后紧接着发回的业务数据。
	var hdr []byte
	var b [1]byte
	for len(hdr) < maxHTTPConnectHeaderBytes {
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return fmt.Errorf("read http connect resp: %w", err)
		}
		hdr = append(hdr, b[0])
		if bytes.HasSuffix(hdr, []byte("\r\n\r\n")) {
			statusLine, _, _ := strings.Cut(string(hdr), "\r\n")
			fields := strings.Fields(statusLine)
			if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/1.") || fields[1] != "200" {
				return fmt.Errorf("http proxy connect %s rejected: %s", target, statusLine)
			}
			return ctx.Err()
		}
	}
	return fmt.Errorf("http connect response header exceeded %d bytes", maxHTTPConnectHeaderBytes)
}
