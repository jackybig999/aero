// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

// 管理员告警（ADR-0034 批次 4）：每轮健康探测后收集现有问题，新出现的合成一条发到 Telegram，
// 持续存在的每天提醒一次，消失的报一次恢复。消息里只放节点名与订单号，不放地址和错误原文。

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	alertRepeat     = 24 * time.Hour
	alertTimeout    = 10 * time.Second
	alertMaxRunes   = 3500             // Telegram 单条上限 4096
	certAlertDays   = 14               // acme.sh 在剩 30 天时续期，剩 14 天还没续上就是出问题了
	backupStale     = 36 * time.Hour   // 备份定时器每天一次
	paymentAlertAge = 15 * time.Minute // 支付事件这么久还没处理完
	paymentAlertMax = 20
	// reviewAlertWindow：转人工的事件只报这么久以内的（没有清除入口，老的不能每次重启都重发）
	reviewAlertWindow = 7 * 24 * time.Hour
)

// Telegram 经 Bot API 发消息。
type Telegram struct {
	token, chat string
	base        string // 测试里指向假接口
	client      *http.Client
}

var (
	telegramTokenPattern = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]{20,}$`)
	telegramChatPattern  = regexp.MustCompile(`^(-?[0-9]+|@[A-Za-z0-9_]+)$`)
)

// NewTelegram 在两项都为空时返回 nil（不告警）；只填一项或格式不对是配置错误。
func NewTelegram(token, chat string) (*Telegram, error) {
	if token == "" && chat == "" {
		return nil, nil
	}
	if !telegramTokenPattern.MatchString(token) {
		return nil, errors.New("telegram: bot token is missing or malformed")
	}
	if !telegramChatPattern.MatchString(chat) {
		return nil, errors.New("telegram: chat id is missing or malformed")
	}
	return &Telegram{token: token, chat: chat, base: "https://api.telegram.org", client: &http.Client{Timeout: alertTimeout}}, nil
}

// Send 发一条消息。返回的错误不含 token（它在请求 URL 里）。
func (t *Telegram) Send(ctx context.Context, text string) error {
	if r := []rune(text); len(r) > alertMaxRunes {
		text = string(r[:alertMaxRunes]) + "\n…"
	}
	form := url.Values{"chat_id": {t.chat}, "text": {text}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.base+"/bot"+t.token+"/sendMessage", strings.NewReader(form.Encode()))
	if err != nil {
		return errors.New("telegram: build request failed")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := t.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("telegram: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var body struct {
			Description string `json:"description"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body) // 读不出说明时只报状态码
		return fmt.Errorf("telegram: http %d %s", resp.StatusCode, body.Description)
	}
	return nil
}

// alert 是一个现存问题。Recovered 非空时，问题消失后发一次；Once 的只发一次、不再每天提醒。
type alert struct {
	Key, Text, Recovered string
	Once                 bool
}

type sentAlert struct {
	at        time.Time
	recovered string
}

// Watcher 在每轮健康探测后迁移故障节点上的账户，并发出告警。只在探测协程里运行。
type Watcher struct {
	Health   *HealthMonitor
	Assigner *NodeAssigner
	VPS      VPSStore
	Pay      *PayWebhookHandler // 可为 nil
	PayDB    *AeroPayDB         // 可为 nil
	Sender   *Telegram          // nil 时只迁移不告警

	BackupDir string // 空或不存在时不检查备份
	CertFile  string // 中台自己的证书；空时不检查

	now     func() time.Time
	started time.Time
	sent    map[string]sentAlert
	unknown []string // 本轮查询失败的告警键前缀：这些的已发记录要保留
}

func (w *Watcher) clock() time.Time {
	if w.now != nil {
		return w.now()
	}
	return time.Now()
}

// Tick 是一轮：迁移、收集、发送。
func (w *Watcher) Tick(ctx context.Context) {
	if w.started.IsZero() {
		w.started = w.clock()
	}
	down, total := w.Health.Down()
	_, stranded, err := w.Assigner.MigrateDown(down, total)
	if err != nil {
		log.Printf("[ASSIGN] migrate accounts off failed nodes: %v", err)
	}
	migrateFailed := err != nil
	if stranded > 0 {
		log.Printf("[ASSIGN] %d accounts are on a failed node and no other node can take them", stranded)
	}
	if w.Sender == nil {
		return
	}
	current := w.collect(down, total, stranded)
	if migrateFailed { // collect 会清空 unknown，之后再补
		w.unknown = append(w.unknown, "stranded")
	}
	w.report(ctx, current)
}

func (w *Watcher) collect(down []DownNode, total, stranded int) []alert {
	now := w.clock()
	var out []alert
	w.unknown = nil
	names := map[uint64]string{}
	hosts, err := w.VPS.List()
	if err != nil {
		log.Printf("[ALERT] list vps: %v", err)
		w.unknown = append(w.unknown, "node-cert:")
	}
	for _, h := range hosts {
		names[h.ID] = h.Name
		if h.Metrics == nil || !h.Metrics.ProbeOK {
			continue
		}
		if days, ok := certDaysLeft(h.Metrics.Cert); ok && days < certAlertDays {
			out = append(out, alert{Key: fmt.Sprintf("node-cert:%d", h.ID), Text: fmt.Sprintf("节点 %s 的证书还剩 %d 天", h.Name, days)})
		}
	}
	for _, d := range down {
		out = append(out, alert{
			Key:       fmt.Sprintf("node-down:%d", d.VPSID),
			Text:      fmt.Sprintf("节点 %s 故障（%s 起）", names[d.VPSID], d.Since.Format("01-02 15:04")),
			Recovered: fmt.Sprintf("节点 %s 已恢复", names[d.VPSID]),
		})
	}
	if len(down)*2 > total {
		out = append(out, alert{Key: "most-down", Text: fmt.Sprintf("%d/%d 节点故障，已暂停自动迁移；请先检查中台自己的网络", len(down), total)})
	}
	if stranded > 0 {
		out = append(out, alert{Key: "stranded", Text: fmt.Sprintf("%d 个账户在故障节点上，没有可迁入的节点", stranded)})
	}
	return append(append(out, w.paymentAlerts(now)...), w.localAlerts(now)...)
}

func (w *Watcher) paymentAlerts(now time.Time) []alert {
	var out []alert
	if w.Pay != nil {
		for _, o := range w.Pay.Unfulfilled() {
			if o.Manual {
				out = append(out, alert{Key: "manual-order:" + o.OrderNo, Once: true, Text: "订单 " + o.OrderNo + " 已收款但无法自动开通，需要人工处理"})
				continue
			}
			out = append(out, alert{Key: "unfulfilled:" + o.OrderNo, Text: "订单 " + o.OrderNo + " 已收款但开通失败（会继续自动重试）"})
		}
	}
	if w.PayDB != nil {
		events, err := w.PayDB.ListEventsNeedingAttention(now.Add(-reviewAlertWindow), now.Add(-paymentAlertAge), paymentAlertMax)
		if err != nil {
			log.Printf("[ALERT] list payment events: %v", err)
			w.unknown = append(w.unknown, "payment-event:")
		}
		for _, e := range events {
			out = append(out, alert{Key: "payment-event:" + e.Channel + "/" + e.EventID, Once: true,
				Text: fmt.Sprintf("支付事件需要人工核对：%s 订单 %q（%s）", e.Channel, e.OrderNo, e.Status)})
		}
	}
	return out
}

func (w *Watcher) localAlerts(now time.Time) []alert {
	var out []alert
	if w.BackupDir != "" {
		latest, exists, err := latestBackup(w.BackupDir)
		switch {
		case err != nil:
			log.Printf("[ALERT] read backups: %v", err)
			w.unknown = append(w.unknown, "backup")
		case !exists:
		case latest.IsZero():
			if now.Sub(w.started) > backupStale {
				out = append(out, alert{Key: "backup", Text: "中台还没有任何数据库备份：检查 aero-mid-backup.timer"})
			}
		case now.Sub(latest) > backupStale:
			out = append(out, alert{Key: "backup", Text: "最近一次数据库备份是 " + latest.Local().Format("01-02 15:04") + "：检查 aero-mid-backup.timer"})
		}
	}
	if w.CertFile != "" {
		if notAfter, err := certNotAfter(w.CertFile); err != nil {
			log.Printf("[ALERT] read own certificate: %v", err)
			w.unknown = append(w.unknown, "mid-cert")
		} else if days := int(notAfter.Sub(now).Hours() / 24); days < certAlertDays {
			out = append(out, alert{Key: "mid-cert", Text: fmt.Sprintf("中台证书还剩 %d 天", days)})
		}
	}
	return out
}

// report 把新问题、该再提醒的问题和已恢复的问题合成一条发出；发送失败下一轮再发。
func (w *Watcher) report(ctx context.Context, current []alert) {
	if w.sent == nil {
		w.sent = map[string]sentAlert{}
	}
	now := w.clock()
	var lines []string
	var fresh []alert
	seen := map[string]bool{}
	for _, a := range current {
		seen[a.Key] = true
		if last, ok := w.sent[a.Key]; !ok || (!a.Once && now.Sub(last.at) >= alertRepeat) {
			lines = append(lines, a.Text)
			fresh = append(fresh, a)
		}
	}
	var gone []string
	for key, s := range w.sent {
		if !seen[key] && !slices.ContainsFunc(w.unknown, func(p string) bool { return strings.HasPrefix(key, p) }) {
			gone = append(gone, key)
			if s.recovered != "" {
				lines = append(lines, s.recovered)
			}
		}
	}
	if len(lines) == 0 {
		for _, key := range gone {
			delete(w.sent, key)
		}
		return
	}
	slices.Sort(lines)
	sendCtx, cancel := context.WithTimeout(ctx, alertTimeout)
	defer cancel()
	if err := w.Sender.Send(sendCtx, "AERO 中台\n"+strings.Join(lines, "\n")); err != nil {
		log.Printf("[ALERT] send failed, will retry: %v", err)
		return
	}
	for _, key := range gone {
		delete(w.sent, key)
	}
	for _, a := range fresh {
		w.sent[a.Key] = sentAlert{at: now, recovered: a.Recovered}
	}
}

// certDaysLeft 取节点指标里的证书剩余天数；指标从文件读回时数字是 float64。
func certDaysLeft(cert map[string]any) (int, bool) {
	if t, _ := cert["not_after"].(string); t == "" || strings.HasPrefix(t, "1970-") {
		return 0, false // 节点没读到证书
	}
	switch v := cert["days_left"].(type) {
	case int:
		return v, true
	case float64:
		return int(v), true
	}
	return 0, false
}

// latestBackup 返回备份目录里最新一份的时间；exists=false 表示目录不存在（不是按脚本部署的中台）。
func latestBackup(dir string) (latest time.Time, exists bool, err error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, true, err
	}
	for _, e := range entries {
		if t, perr := time.Parse(backupStampLayout, e.Name()); perr == nil && e.IsDir() && t.After(latest) {
			latest = t
		}
	}
	return latest, true, nil
}

func certNotAfter(path string) (time.Time, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return time.Time{}, errors.New("no PEM block")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return c.NotAfter, nil
}
