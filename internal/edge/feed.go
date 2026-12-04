// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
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
	"strconv"
	"time"
)

// C4 拉取器（api/sub-revocation.yaml，ADR-0022）：edge 只读拉取中台签名的账户状态，这是“edge 不调用中台”的
// 唯一例外。协程恒为 1；长轮询请求超时 = wait + 10 秒；错误时指数退避 2s→60s。中台不可达时不改变本地表。

const (
	feedSignPrefix  = "aero-feed1."
	feedWaitSec     = 25
	feedPageLimit   = 500
	feedBodyLimit   = 4 << 20
	feedMaxPages    = 50
	feedBackoffMin  = 2 * time.Second
	feedBackoffMax  = 60 * time.Second
	feedDialTimeout = 10 * time.Second
)

// validFeedURL 只接受 https + 域名（证书按域名严格校验），不带凭据、查询或片段。
func validFeedURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("feed_url must be https://<domain>/<path> without credentials or query")
	}
	if net.ParseIP(u.Hostname()) != nil {
		return fmt.Errorf("feed_url must use a domain name (the certificate is verified by name)")
	}
	return nil
}

// feedNodeID 与中台一致：'fk-' + SHA-256(feed_key) 小写 hex 的前 16 个字符。
func feedNodeID(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "fk-" + hex.EncodeToString(sum[:])[:16]
}

// FeedPuller 拉取并应用 C4。
type FeedPuller struct {
	url    string
	key    string
	nodeID string
	keys   map[string]IssuerKey // token_issuers（只用 iss=sub 的公钥验签）
	table  *AccountTable
	client *http.Client
	wait   int // 长轮询秒数（测试可调小）

	onApplied func() // 每次应用新数据后调用（生产中为 QUICServer.EnforceNow：立即重查并断开；可为 nil）
	rollbacks int    // 因 issued_at 回滚被拒收的次数（排障用，只在 Run 协程内访问）
}

// NewFeedPuller 构建拉取器。TLS 严格校验（系统根证书，TLS ≥ 1.2，不提供跳过校验的开关）。
func NewFeedPuller(feedURL, feedKey string, keys map[string]IssuerKey, table *AccountTable) (*FeedPuller, error) {
	if err := validFeedURL(feedURL); err != nil {
		return nil, err
	}
	if len(feedKey) < minAdminKeyLen {
		return nil, errors.New("feed_key too short")
	}
	if len(keys) == 0 {
		return nil, errors.New("feed requires token_issuers (sub public key) to verify responses")
	}
	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: feedDialTimeout}).DialContext,
		TLSHandshakeTimeout:   feedDialTimeout,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ResponseHeaderTimeout: (feedWaitSec + 10) * time.Second,
		MaxIdleConnsPerHost:   1,
		IdleConnTimeout:       2 * time.Minute,
	}
	return &FeedPuller{url: feedURL, key: feedKey, nodeID: feedNodeID(feedKey), keys: keys, table: table,
		client: &http.Client{Transport: tr, Timeout: (feedWaitSec + 10) * time.Second}, wait: feedWaitSec}, nil
}

// Run 循环拉取直到 ctx 结束。
func (f *FeedPuller) Run(ctx context.Context) {
	backoff := feedBackoffMin
	for ctx.Err() == nil {
		err := f.PollOnce(ctx)
		if err == nil {
			backoff = feedBackoffMin
			continue // 有变化或空页（长轮询本身限速）：立即续拉
		}
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errFeedRollback) {
			f.rollbacks++
			log.Printf("[FEED] [WARN] response rejected: issued_at older than accepted (rollback/replay), %d time(s) so far; check the mid clock", f.rollbacks)
		}
		log.Printf("[FEED] pull failed (keeping last state, retry in %v): %v", backoff, err)
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		backoff = min(backoff*2, feedBackoffMax)
	}
}

// PollOnce 拉取至多 feedMaxPages 页（has_more 时立即取下一页，第一页用长轮询）。
func (f *FeedPuller) PollOnce(ctx context.Context) error {
	for page := 0; page < feedMaxPages; page++ {
		snapshot := f.table.Staging() // 全量快照的后续页：带 snapshot=1、不长轮询
		wait := 0
		if page == 0 && !snapshot {
			wait = f.wait
		}
		p, err := f.fetch(ctx, f.table.Rev(), wait, snapshot)
		if err != nil {
			return err
		}
		if err := f.table.Apply(p); err != nil {
			return err
		}
		if len(p.Entries) > 0 || p.Full {
			if f.onApplied != nil {
				f.onApplied()
			}
		}
		if !p.HasMore {
			return nil
		}
	}
	return nil
}

type feedEnvelope struct {
	Kid     string `json:"kid"`
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

type feedPayloadWire struct {
	V          int             `json:"v"`
	Kid        string          `json:"kid"`
	NodeID     string          `json:"node_id"`
	IssuedAtMs int64           `json:"issued_at_ms"`
	Since      int64           `json:"since"`
	Next       int64           `json:"next"`
	HasMore    bool            `json:"has_more"`
	Full       bool            `json:"full"`
	Entries    []*accountEntry `json:"entries"`
	JTIRevoked []struct {
		JTI string `json:"jti"`
		Exp int64  `json:"exp"`
	} `json:"jti_revoked"`
}

func (f *FeedPuller) fetch(ctx context.Context, since int64, wait int, snapshot bool) (*feedPage, error) {
	u, err := url.Parse(f.url)
	if err != nil {
		return nil, err
	}
	q := url.Values{"since": {strconv.FormatInt(since, 10)}, "limit": {strconv.Itoa(feedPageLimit)}, "wait": {strconv.Itoa(wait)}}
	if snapshot {
		q.Set("snapshot", "1")
	}
	u.RawQuery = q.Encode()
	rctx, cancel := context.WithTimeout(ctx, time.Duration(wait+10)*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+f.key)
	res, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, feedBodyLimit+1))
	if err != nil {
		return nil, err
	}
	if len(body) > feedBodyLimit {
		return nil, errors.New("feed response too large")
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("feed http %d", res.StatusCode)
	}
	return f.verify(body, since)
}

// verify 按契约验签：先验签再解析；kid 必须是已配置的 sub 公钥；node_id 必须是本节点；v=1。
// issued_at 回滚由 AccountTable.Apply 拒绝。
func (f *FeedPuller) verify(body []byte, since int64) (*feedPage, error) {
	var env feedEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("decode feed envelope: %w", err)
	}
	key, ok := f.keys[env.Kid]
	if !ok || key.Issuer != "sub" {
		return nil, fmt.Errorf("feed signed by unknown kid %q", env.Kid)
	}
	sig, err := base64.RawURLEncoding.DecodeString(env.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(key.PublicKey, []byte(feedSignPrefix+env.Payload), sig) {
		return nil, errors.New("feed signature invalid")
	}
	raw, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("decode feed payload: %w", err)
	}
	var p feedPayloadWire
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("decode feed payload: %w", err)
	}
	switch {
	case p.V != 1 || p.Kid != env.Kid:
		return nil, errors.New("feed payload version or kid mismatch")
	case p.NodeID != f.nodeID:
		return nil, errors.New("feed response is for another node")
	case p.Since != since:
		return nil, errors.New("feed response does not answer this request")
	case !p.Full && p.Next < since:
		return nil, errors.New("feed cursor went backwards")
	}
	return &feedPage{IssuedAtMs: p.IssuedAtMs, Next: p.Next, HasMore: p.HasMore, Full: p.Full, Entries: p.Entries, JTIRevoked: p.JTIRevoked}, nil
}
