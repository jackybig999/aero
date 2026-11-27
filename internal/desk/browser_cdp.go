// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

// 常驻 CDP 会话（ADR-0020 决定 4）。
//
// 一个浏览器进程对应一条浏览器级 WebSocket 连接，连接与进程同生共死：
//   - 用 Target.setAutoAttach{waitForDebuggerOnStart, flatten} 接管每个新 target；
//   - 每个 target 在恢复运行之前先下发脚本、时区、语言、UA 与 Client Hints（userAgentMetadata），
//     最后一定 Runtime.runIfWaitingForDebugger——配置失败也要恢复，否则页面会永远卡住；
//   - 页面 target 再设一次 setAutoAttach，让 iframe 与 Worker 同样先配置后运行；
//   - 连接断开后退避重连，并对现有 target 重放配置。
// 注入是会话级的（会话关闭即失效），所以会话必须常驻；这是不用扩展的前提。

// browserCDPOrigin 是连接调试端口时使用的 Origin，启动 Chrome 时用 browserCDPAllowOriginFlag 放行它。
const (
	browserCDPOrigin          = "http://aero-desk.invalid" // 不可解析的专用来源：本机 80 端口上的网页拿不到它
	browserCDPAllowOriginFlag = "--remote-allow-origins=" + browserCDPOrigin
)

const (
	browserCDPCmdTimeout   = 5 * time.Second
	browserCDPStartTimeout = 20 * time.Second
	browserCDPDialTimeout  = 10 * time.Second
	browserCDPMaxHandlers  = 64 // 同时处理的接管事件上限
	browserCDPBackoffMin   = 200 * time.Millisecond
	browserCDPBackoffMax   = 3 * time.Second
)

// browserUAMetadata 对应 CDP 的 Emulation.UserAgentMetadata。
type browserUAMetadata struct {
	Brands          []browserUABrand `json:"brands"`
	FullVersionList []browserUABrand `json:"fullVersionList"`
	Platform        string           `json:"platform"`
	PlatformVersion string           `json:"platformVersion"`
	Architecture    string           `json:"architecture"`
	Model           string           `json:"model"`
	Mobile          bool             `json:"mobile"`
	Bitness         string           `json:"bitness"`
	WoW64           bool             `json:"wow64"`
}

type browserUABrand struct {
	Brand   string `json:"brand"`
	Version string `json:"version"`
}

// browserCDPConfig 是一次会话要下发的全部内容。
type browserCDPConfig struct {
	// WSURL 返回浏览器级 WebSocket 地址；重连时会再次调用（浏览器可能还没就绪，返回错误即重试）。
	WSURL          func() (string, error)
	Script         string // 页面与 iframe：Page.addScriptToEvaluateOnNewDocument
	WorkerScript   string // Worker：Runtime.evaluate；空串不处理 Worker 脚本
	Timezone       string
	Locale         string
	AcceptLanguage string
	UserAgent      string
	Platform       string // navigator.platform
	UAMeta         *browserUAMetadata
	StartURL       string // 首个空白页配置完成后导航到这里；空串不导航
	Logf           func(format string, args ...any)

	cmdTimeout   time.Duration // 测试注入，默认 browserCDPCmdTimeout
	startTimeout time.Duration // 测试注入，默认 browserCDPStartTimeout
}

// browserCDPHealth 是注入健康度。
type browserCDPHealth struct {
	Connected  bool
	Injected   int // 成功配置的 target 累计数
	Failed     int // 配置有失败的 target 累计数
	Reconnects int
	LastError  string
}

type browserCDPMsg struct {
	ID        int64           `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

type browserCDPTargetInfo struct {
	TargetID string `json:"targetId"`
	Type     string `json:"type"`
	URL      string `json:"url"`
	Attached bool   `json:"attached"`
}

// browserCDP 是一个运行中的常驻会话。
type browserCDP struct {
	cfg    browserCDPConfig
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	ready  chan struct{} // 首次握手与现有页面配置完成后关闭
	rdyOne sync.Once

	mu        sync.Mutex
	conn      *websocket.Conn // 当前连接；nil 表示断开
	nextID    int64
	pending   map[int64]chan browserCDPMsg
	claimed   map[string]chan struct{} // 当前连接上已被认领配置的 targetId → 完成信号
	health    browserCDPHealth
	navigated bool // 启动地址是否已导航过（跨重连保持）

	wmu sync.Mutex // 串行化写

	handlerSem chan struct{} // 接管事件处理并发上限
}

// startBrowserCDP 建立会话并等待现有页面配置完成；超时或失败返回错误并释放全部资源。
func startBrowserCDP(cfg browserCDPConfig) (*browserCDP, error) {
	if cfg.WSURL == nil {
		return nil, errors.New("缺少 WSURL")
	}
	if cfg.cmdTimeout <= 0 {
		cfg.cmdTimeout = browserCDPCmdTimeout
	}
	if cfg.startTimeout <= 0 {
		cfg.startTimeout = browserCDPStartTimeout
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &browserCDP{
		cfg:        cfg,
		ctx:        ctx,
		cancel:     cancel,
		ready:      make(chan struct{}),
		pending:    make(map[int64]chan browserCDPMsg),
		claimed:    make(map[string]chan struct{}),
		handlerSem: make(chan struct{}, browserCDPMaxHandlers),
	}
	c.wg.Add(1)
	go c.run()
	select {
	case <-c.ready:
		return c, nil
	case <-time.After(cfg.startTimeout):
		last := c.Health().LastError
		c.Close()
		return nil, fmt.Errorf("DESK_CDP_NOT_READY: 常驻 CDP 会话在 %v 内未就绪: %s", cfg.startTimeout, last)
	}
}

// Health 返回注入健康度快照。
func (c *browserCDP) Health() browserCDPHealth {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.health
}

// Close 结束会话并等待内部 goroutine 退出；可重复调用。
func (c *browserCDP) Close() {
	c.cancel()
	c.mu.Lock()
	if c.conn != nil {
		_ = c.conn.Close() // 打断阻塞中的读，关闭失败无可补救
	}
	c.mu.Unlock()
	c.wg.Wait()
}

func (c *browserCDP) logf(format string, args ...any) {
	if c.cfg.Logf != nil {
		c.cfg.Logf(format, args...)
	}
}

func (c *browserCDP) noteErr(err error) {
	c.mu.Lock()
	c.health.LastError = err.Error()
	c.mu.Unlock()
}

// run 维持连接：断开后退避重连，直到 Close。
func (c *browserCDP) run() {
	defer c.wg.Done()
	backoff := browserCDPBackoffMin
	first := true
	for c.ctx.Err() == nil {
		err := c.session(first)
		if c.ctx.Err() != nil {
			return
		}
		first = false
		if err != nil {
			c.noteErr(err)
			c.logf("[BROWSER-CDP] 会话中断，%v 后重连: %v", backoff, err)
		}
		select {
		case <-time.After(backoff):
		case <-c.ctx.Done():
			return
		}
		backoff = min(backoff*2, browserCDPBackoffMax)
		c.mu.Lock()
		c.health.Reconnects++
		c.mu.Unlock()
	}
}

// session 建立一次连接并阻塞到它断开。
func (c *browserCDP) session(first bool) error {
	url, err := c.cfg.WSURL()
	if err != nil {
		return fmt.Errorf("获取调试地址失败: %w", err)
	}
	// x/net/websocket 要求带 Origin；Chrome 111 起只放行 --remote-allow-origins 列出的来源，
	// 启动参数里必须有 browserCDPAllowOriginFlag（页面里的脚本因此连不上调试端口）。
	wcfg, err := websocket.NewConfig(url, browserCDPOrigin)
	if err != nil {
		return err
	}
	conn, err := c.dial(wcfg)
	if err != nil {
		return fmt.Errorf("连接调试端口失败: %w", err)
	}

	c.mu.Lock()
	if c.ctx.Err() != nil { // Close 发生在拨号期间：不要留下没人关的连接
		c.mu.Unlock()
		_ = conn.Close() // 会话已关闭，关闭失败无可补救
		return c.ctx.Err()
	}
	c.conn = conn
	c.claimed = make(map[string]chan struct{})
	c.health.Connected = true
	c.mu.Unlock()

	readDone := make(chan struct{})
	var handlers sync.WaitGroup
	go func() {
		defer close(readDone)
		c.readLoop(conn, &handlers)
	}()

	initErr := c.setup(conn, first)
	if initErr == nil {
		c.rdyOne.Do(func() { close(c.ready) })
	} else if c.ctx.Err() == nil {
		c.noteErr(initErr)
		_ = conn.Close() // 初始化失败，断开后由 run 重试
	}

	<-readDone
	c.mu.Lock()
	c.conn = nil
	c.health.Connected = false
	for id, ch := range c.pending { // 唤醒还在等响应的处理 goroutine
		close(ch)
		delete(c.pending, id)
	}
	c.mu.Unlock()
	handlers.Wait()
	if initErr != nil {
		return initErr
	}
	return errors.New("连接已断开")
}

// setup 在新连接上开启自动接管，并配置已有的页面。
// reload 为 true 时（首次连接）对已有的非空白页面重载一次，让脚本对当前文档生效；重连不重载，避免打断用户。
func (c *browserCDP) setup(conn *websocket.Conn, reload bool) error {
	if _, err := c.call(conn, "", "Target.setAutoAttach", c.autoAttachParams()); err != nil {
		return fmt.Errorf("Target.setAutoAttach 失败: %w", err)
	}
	res, err := c.call(conn, "", "Target.getTargets", nil)
	if err != nil {
		return fmt.Errorf("Target.getTargets 失败: %w", err)
	}
	var tl struct {
		TargetInfos []browserCDPTargetInfo `json:"targetInfos"`
	}
	if err := json.Unmarshal(res, &tl); err != nil {
		return fmt.Errorf("解析 targets 失败: %w", err)
	}
	for _, ti := range tl.TargetInfos {
		if ti.Type != "page" {
			continue
		}
		done, owner := c.claim(ti.TargetID)
		if !owner {
			select { // setAutoAttach 的事件已经在处理它，等它完成
			case <-done:
			case <-c.ctx.Done():
				return c.ctx.Err()
			case <-time.After(c.cfg.startTimeout):
				return fmt.Errorf("等待页面 %s 配置超时", ti.TargetID)
			}
			continue
		}
		ar, err := c.call(conn, "", "Target.attachToTarget", map[string]any{"targetId": ti.TargetID, "flatten": true})
		if err != nil {
			c.release(ti.TargetID)
			return fmt.Errorf("attachToTarget 失败: %w", err)
		}
		var att struct {
			SessionID string `json:"sessionId"`
		}
		if err := json.Unmarshal(ar, &att); err != nil || att.SessionID == "" {
			c.release(ti.TargetID)
			return fmt.Errorf("attachToTarget 返回异常: %v", err)
		}
		c.configure(conn, att.SessionID, ti, false, reload)
		c.finish(ti.TargetID)
	}
	return nil
}

// claim 认领一个 target 的配置权；owner=false 时返回已有认领者的完成信号。
func (c *browserCDP) claim(targetID string) (done chan struct{}, owner bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ch, ok := c.claimed[targetID]; ok {
		return ch, false
	}
	ch := make(chan struct{})
	c.claimed[targetID] = ch
	return ch, true
}

// finish 标记配置完成（保留认领记录，避免同一 target 被重复配置）。
func (c *browserCDP) finish(targetID string) {
	c.mu.Lock()
	ch := c.claimed[targetID]
	c.mu.Unlock()
	if ch != nil {
		select {
		case <-ch:
		default:
			close(ch)
		}
	}
}

// release 放弃认领，让下一次尝试可以重新配置。
func (c *browserCDP) release(targetID string) {
	c.mu.Lock()
	ch := c.claimed[targetID]
	delete(c.claimed, targetID)
	c.mu.Unlock()
	if ch != nil {
		close(ch)
	}
}

func (c *browserCDP) autoAttachParams() map[string]any {
	return map[string]any{
		"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true,
		// 新版 Chrome 有“tab”类 target；排除它，直接接管其下的页面。
		"filter": []map[string]any{{"type": "tab", "exclude": true}, {}},
	}
}

// readLoop 读取消息：响应交给等待者，事件交给处理 goroutine（不在读循环里发命令，避免死锁）。
func (c *browserCDP) readLoop(conn *websocket.Conn, handlers *sync.WaitGroup) {
	for {
		var m browserCDPMsg
		if err := websocket.JSON.Receive(conn, &m); err != nil {
			if c.ctx.Err() == nil && !errors.Is(err, io.EOF) {
				c.noteErr(err)
			}
			return
		}
		if m.ID != 0 {
			c.mu.Lock()
			ch := c.pending[m.ID]
			delete(c.pending, m.ID)
			c.mu.Unlock()
			if ch != nil {
				ch <- m // 容量为 1，不阻塞
			}
			continue
		}
		if m.Method == "Target.attachedToTarget" {
			var p struct {
				SessionID          string               `json:"sessionId"`
				TargetInfo         browserCDPTargetInfo `json:"targetInfo"`
				WaitingForDebugger bool                 `json:"waitingForDebugger"`
			}
			if err := json.Unmarshal(m.Params, &p); err != nil {
				continue
			}
			select { // 限制同时处理的事件数，异常的事件风暴不会无限开 goroutine
			case c.handlerSem <- struct{}{}:
			case <-c.ctx.Done():
				return
			}
			handlers.Add(1)
			go func() {
				defer handlers.Done()
				defer func() { <-c.handlerSem }()
				c.onAttached(conn, p.SessionID, p.TargetInfo, p.WaitingForDebugger)
			}()
		}
		if m.Method == "Target.detachedFromTarget" { // 目标已关闭：释放认领记录，避免只增不减
			var p struct {
				TargetID string `json:"targetId"`
			}
			if json.Unmarshal(m.Params, &p) == nil && p.TargetID != "" {
				c.mu.Lock()
				delete(c.claimed, p.TargetID)
				c.mu.Unlock()
			}
		}
	}
}

// onAttached 处理自动接管事件：配置后恢复。已被 setup 认领的现有页面不重复处理。
func (c *browserCDP) onAttached(conn *websocket.Conn, sid string, ti browserCDPTargetInfo, waiting bool) {
	key := ti.TargetID
	if key == "" {
		key = sid
	}
	if _, owner := c.claim(key); !owner {
		if waiting { // 已被认领但这条会话在等调试器：仍须恢复，避免卡死
			c.resume(conn, sid)
		}
		return
	}
	c.configure(conn, sid, ti, waiting, false)
	c.finish(key)
}

func (c *browserCDP) resume(conn *websocket.Conn, sid string) {
	if _, err := c.call(conn, sid, "Runtime.runIfWaitingForDebugger", nil); err != nil && c.ctx.Err() == nil {
		c.noteErr(fmt.Errorf("恢复 target 失败: %w", err))
	}
}

// configure 配置一个已接管的 target。无论配置是否成功，等待调试器的 target 一律恢复。
func (c *browserCDP) configure(conn *websocket.Conn, sid string, ti browserCDPTargetInfo, waiting, reload bool) {
	cfg := &c.cfg
	var errs []string
	do := func(method string, params any) {
		if _, err := c.call(conn, sid, method, params); err != nil {
			errs = append(errs, method+": "+err.Error())
		}
	}

	switch ti.Type {
	case "page", "iframe":
		if cfg.Script != "" {
			// 必须先 Page.enable：Blink 的 Page 代理没启用时，已注册的脚本不会在新文档上执行（真实 Chromium 156 实测）。
			// 之后也绝不能 Page.disable，它会清空已注册的脚本（ADR-0020 背景 2）。
			do("Page.enable", nil)
			// 不传 runImmediately：重连重放时它会让当前文档被补丁第二次（噪声叠加、包装套包装）；
			// 空白的初始页没有人观察，新文档由注册本身覆盖。
			do("Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": cfg.Script})
		}
		c.emulation(do)
		do("Target.setAutoAttach", c.autoAttachParams()) // iframe 与 Worker 同样先配置后运行
	case "worker", "dedicated_worker", "shared_worker", "service_worker":
		if cfg.WorkerScript != "" {
			do("Runtime.evaluate", map[string]any{"expression": cfg.WorkerScript, "silent": true})
		}
		if cfg.UserAgent != "" {
			do("Emulation.setUserAgentOverride", c.uaParams())
		}
	}
	if waiting {
		c.resume(conn, sid)
	}

	c.mu.Lock()
	if len(errs) == 0 {
		c.health.Injected++
	} else {
		c.health.Failed++
		c.health.LastError = strings.Join(errs, "; ")
	}
	c.mu.Unlock()
	if len(errs) > 0 {
		c.logf("[BROWSER-CDP] target(%s) 配置有失败项: %s", ti.Type, strings.Join(errs, "; "))
	}

	if ti.Type != "page" {
		return
	}
	// 已存在且不是空白页的页面（恢复会话等）：重载一次让脚本对当前文档生效。
	if !waiting && ti.URL != "" && ti.URL != "about:blank" && !strings.HasPrefix(ti.URL, "chrome://newtab") {
		if reload {
			_, _ = c.call(conn, sid, "Page.reload", nil) // 重载失败不影响配置，页面保持原状
		}
		return
	}
	// 首个空白页：导航到启动地址（只做一次，重连后不再导航）。
	if c.cfg.StartURL != "" {
		c.mu.Lock()
		nav := !c.navigated
		c.navigated = true
		c.mu.Unlock()
		if nav {
			if _, err := c.call(conn, sid, "Page.navigate", map[string]any{"url": c.cfg.StartURL}); err != nil {
				c.noteErr(fmt.Errorf("导航到启动地址失败: %w", err))
			}
		}
	}
}

func (c *browserCDP) uaParams() map[string]any {
	p := map[string]any{"userAgent": c.cfg.UserAgent}
	if c.cfg.AcceptLanguage != "" {
		p["acceptLanguage"] = c.cfg.AcceptLanguage
	}
	if c.cfg.Platform != "" {
		p["platform"] = c.cfg.Platform
	}
	if c.cfg.UAMeta != nil {
		p["userAgentMetadata"] = c.cfg.UAMeta
	}
	return p
}

func (c *browserCDP) emulation(do func(method string, params any)) {
	if c.cfg.Timezone != "" {
		do("Emulation.setTimezoneOverride", map[string]any{"timezoneId": c.cfg.Timezone})
	}
	if c.cfg.Locale != "" {
		do("Emulation.setLocaleOverride", map[string]any{"locale": c.cfg.Locale})
	}
	if c.cfg.UserAgent != "" {
		do("Emulation.setUserAgentOverride", c.uaParams())
	}
}

// call 发一条命令并等待响应；超时、连接断开或会话关闭都返回错误。
func (c *browserCDP) call(conn *websocket.Conn, sid, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	ch := make(chan browserCDPMsg, 1)
	c.pending[id] = ch
	c.mu.Unlock()

	req := map[string]any{"id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	if sid != "" {
		req["sessionId"] = sid
	}
	c.wmu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(c.cfg.cmdTimeout)) // 失败时下面的写会报错
	err := websocket.JSON.Send(conn, req)
	c.wmu.Unlock()
	if err != nil {
		c.dropPending(id)
		return nil, err
	}

	t := time.NewTimer(c.cfg.cmdTimeout)
	defer t.Stop()
	select {
	case m, ok := <-ch:
		if !ok {
			return nil, errors.New("连接已断开")
		}
		if m.Error != nil {
			return nil, fmt.Errorf("%s (%d)", m.Error.Message, m.Error.Code)
		}
		return m.Result, nil
	case <-t.C:
		c.dropPending(id)
		return nil, fmt.Errorf("%s 超时", method)
	case <-c.ctx.Done():
		c.dropPending(id)
		return nil, c.ctx.Err()
	}
}

func (c *browserCDP) dropPending(id int64) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
}

// browserFetchWSURL 从 /json/version 取浏览器级 WebSocket 地址。
func browserFetchWSURL(port int) (string, error) {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/json/version", port))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("/json/version 返回 %d", resp.StatusCode)
	}
	var v struct {
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&v); err != nil {
		return "", err
	}
	if v.WebSocketDebuggerURL == "" {
		return "", errors.New("/json/version 没有 webSocketDebuggerUrl")
	}
	return v.WebSocketDebuggerURL, nil
}

// dial 带超时地连接并完成 WebSocket 握手；Close 会通过 ctx 打断它。
func (c *browserCDP) dial(wcfg *websocket.Config) (*websocket.Conn, error) {
	ctx, cancel := context.WithTimeout(c.ctx, browserCDPDialTimeout)
	defer cancel()
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", wcfg.Location.Host)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() }) // 超时或 Close 时打断握手读写
	conn, err := websocket.NewClient(wcfg, raw)
	if !stop() || err != nil { // ctx 已结束，或握手失败
		_ = raw.Close() // 失败路径，关闭失败无可补救
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	return conn, nil
}
