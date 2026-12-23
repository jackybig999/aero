// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSubServer 按路径返回单节点订阅；节点、token、故障可在运行中改。
type fakeSubServer struct {
	mu      sync.Mutex
	nodes   map[string]string // 路径 → 节点地址
	token   string
	down    bool
	fetches int
	hold    chan struct{} // 非 nil 时下一个请求卡到它关闭
	held    chan struct{} // 请求卡住时关闭
}

func (f *fakeSubServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.fetches++
	node, tok, down, hold, held := f.nodes[r.URL.Path], f.token, f.down, f.hold, f.held
	f.hold = nil
	f.mu.Unlock()
	if hold != nil {
		close(held)
		<-hold
	}
	if down {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(subJSONFor(node, tok)))
}

func (f *fakeSubServer) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

const (
	testSubA  = "https://sub.aero.test/sub/a"
	testSubB  = "https://sub.aero.test/sub/b"
	testNode1 = "198.51.100.11:443"
	testNode2 = "198.51.100.12:443"
)

// newRefreshEngine 返回已导入订阅 A（节点 1）的引擎。
func newRefreshEngine(t *testing.T, token string) (*Engine, *fakeSubServer) {
	t.Helper()
	f := &fakeSubServer{nodes: map[string]string{"/sub/a": testNode1, "/sub/b": testNode2}, token: token}
	useSubHTTPS(t, f)
	eng := NewEngine()
	t.Cleanup(func() {
		f.set(func() { f.down = true }) // 刷新协程收尾时不要再往即将删除的临时目录写缓存
		_ = eng.Close()
	})
	if _, err := eng.LoadAndApplySubscription(testSubA); err != nil {
		t.Fatalf("load: %v", err)
	}
	return eng, f
}

func shortSubRefresh(t *testing.T) {
	t.Helper()
	old := subRefreshIntervalNs.Swap(int64(20 * time.Millisecond))
	t.Cleanup(func() { subRefreshIntervalNs.Store(old) })
}

func activeOf(e *Engine) (addr, token string) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.activeAddr, e.activeToken
}

// 定时刷新：节点没变时只换凭证、不动会话；节点换了才切换。
func TestPeriodicRefreshKeepsSessionUntilNodeChanges(t *testing.T) {
	shortSubRefresh(t)
	eng, f := newRefreshEngine(t, "t1")
	sess := &Session{token: "t1", addr: testNode1}
	eng.sessionMgr.SetSession(sess)

	f.set(func() { f.token = "t2" })
	waitFor(t, "the periodic refresh to pick up the new token", func() bool { _, tok := activeOf(eng); return tok == "t2" })
	if eng.sessionMgr.liveSession() != sess {
		t.Fatal("节点没变时定时刷新不应断开会话")
	}

	f.set(func() { f.nodes["/sub/a"] = testNode2 })
	waitFor(t, "the switch to the new node", func() bool { addr, _ := activeOf(eng); return addr == testNode2 })
	if eng.sessionMgr.liveSession() != nil || !sess.IsDraining() {
		t.Fatal("换节点后旧会话应进入排空")
	}
}

// 定时刷新换掉活动 token 后，换会话时刻仍按会话在用的 token 算：到点即换，且不依赖订阅服务可达。
func TestRefreshDoesNotPostponeSessionRotation(t *testing.T) {
	now := time.Now()
	fresh := fakeSignedToken(now, now.Add(24*time.Hour), "fresh")
	soon := fakeSignedToken(now.Add(-28*time.Second), now.Add(12*time.Second), "soon") // 约 2 秒后到 75%
	eng, f := newRefreshEngine(t, fresh)
	f.set(func() { f.down = true })
	sess := &Session{token: soon, addr: testNode1}
	eng.sessionMgr.SetSession(sess)
	eng.kickTokenRefresh()

	time.Sleep(200 * time.Millisecond)
	if eng.sessionMgr.liveSession() != sess {
		t.Fatal("还没到会话 token 的刷新点就换了会话")
	}
	waitFor(t, "the session to rotate at its own refresh point", func() bool { return eng.sessionMgr.liveSession() == nil })
	f.set(func() {
		if f.fetches != 1 {
			t.Errorf("手里已有未到期的新 token，不应再拉订阅: %d 次", f.fetches)
		}
	})
}

// 401 时比较的是会话在用的 token：活动 token 已被定时刷新换掉、订阅里没有再变，也要换会话。
func TestAuthFailureRefreshRotatesSessionWithStaleToken(t *testing.T) {
	eng, _ := newRefreshEngine(t, "new")
	eng.sessionMgr.SetSession(&Session{token: "old", addr: testNode1})
	eng.refreshAfterAuthFailure()
	waitFor(t, "the rejected session to be reset", func() bool { return eng.sessionMgr.liveSession() == nil })
}

// 离线时的后台刷新只拿得到缓存：按失败处理，不落地。
func TestBackgroundRefreshDoesNotApplyCache(t *testing.T) {
	eng, f := newRefreshEngine(t, "t1")
	f.set(func() { f.down = true })
	if _, _, err := eng.loadAndApplySubscription(testSubA, true); !errors.Is(err, errRefreshSkipped) {
		t.Fatalf("err = %v, want errRefreshSkipped", err)
	}
	if _, ok := eng.ReuseAppliedSubscription(testSubA, time.Minute); !ok {
		t.Fatal("缓存不应覆盖上一次成功拉取的状态")
	}
}

// 后台刷新拉取期间用户导入了另一条订阅：旧订阅的结果丢弃；合并进这次拉取的前台导入自己重做。
func TestBackgroundRefreshDoesNotOverrideUserImport(t *testing.T) {
	eng, f := newRefreshEngine(t, "t1")
	for _, rejoin := range []bool{false, true} {
		if _, err := eng.LoadAndApplySubscription(testSubA); err != nil {
			t.Fatalf("load A: %v", err)
		}
		hold, held := make(chan struct{}), make(chan struct{})
		f.set(func() { f.hold, f.held = hold, held })
		bg := make(chan error, 1)
		go func() {
			_, _, err := eng.loadAndApplySubscription(testSubA, true)
			bg <- err
		}()
		<-held
		if _, err := eng.LoadAndApplySubscription(testSubB); err != nil {
			t.Fatalf("load B: %v", err)
		}
		fg := make(chan error, 1)
		if rejoin {
			go func() {
				_, err := eng.LoadAndApplySubscription(testSubA) // 并进在途的后台拉取
				fg <- err
			}()
			time.Sleep(100 * time.Millisecond)
		}
		close(hold)
		bgErr := <-bg
		want := testNode2
		if rejoin {
			want = testNode1
			if err := <-fg; err != nil {
				t.Fatalf("合并进后台刷新的前台导入应成功: %v", err)
			}
		} else if !errors.Is(bgErr, errRefreshSkipped) {
			t.Fatalf("background err = %v, want errRefreshSkipped", bgErr)
		}
		if addr, _ := activeOf(eng); addr != want {
			t.Fatalf("rejoin=%v: active = %s, want %s", rejoin, addr, want)
		}
	}
}

// 哨兵连续 3 次探活失败：先刷新订阅；账户换了节点就直接跟过去，不在旧列表里找候选。
func TestSentinelRefreshesSubscriptionBeforeFailover(t *testing.T) {
	eng, f := newRefreshEngine(t, "t1")
	f.set(func() { f.nodes["/sub/a"] = testNode2 })
	s := newNodeSentinel(eng)
	s.pingFn = nil
	var dialed []string
	s.dialFn = func(_ context.Context, cfg *TransportConfig) (*Client, error) {
		dialed = append(dialed, cfg.Address)
		return nil, errors.New("unreachable")
	}
	for i := 0; i < 2; i++ {
		s.check(context.Background())
	}
	if addr, _ := activeOf(eng); addr != testNode1 {
		t.Fatalf("失败不满 3 次就刷新了订阅: %s", addr)
	}
	s.check(context.Background())
	if addr, _ := activeOf(eng); addr != testNode2 {
		t.Fatalf("active = %s, want %s", addr, testNode2)
	}
	if len(dialed) != 3 || s.failureCount != 0 || s.backoffIdx != 0 {
		t.Fatalf("换节点后不应再探测候选、应清零计数: dialed=%v count=%d backoff=%d", dialed, s.failureCount, s.backoffIdx)
	}

	// 新节点也连不上：一分钟内不再拉订阅
	before := 0
	f.set(func() { before = f.fetches })
	for i := 0; i < 5; i++ {
		s.check(context.Background())
	}
	f.set(func() {
		if f.fetches != before {
			t.Errorf("一分钟内重复拉订阅: %d 次", f.fetches-before)
		}
	})
}

// 点“连接”拨不通节点：后台刷新订阅（启动结束后落地），下次点“连接”不复用旧结果。
func TestConnectFailureRefreshesSubscription(t *testing.T) {
	eng, f := newRefreshEngine(t, "t1")
	hold, held := make(chan struct{}), make(chan struct{})
	f.set(func() { f.nodes["/sub/a"], f.hold, f.held = testNode2, hold, held })
	eng.SetMode("sysproxy")
	eng.mu.Lock()
	eng.packetConnFactory = func(context.Context, string) (net.PacketConn, error) {
		return nil, errors.New("no network")
	}
	eng.mu.Unlock()
	if err := eng.Start(); err == nil {
		t.Fatal("start should fail when the node cannot be dialed")
	}
	<-held // 刷新还没返回：此时点“连接”不能复用上一次的结果
	if _, ok := eng.ReuseAppliedSubscription(testSubA, time.Minute); ok {
		t.Error("连不上之后不应复用旧结果")
	}
	close(hold)
	waitFor(t, "the node from the refreshed subscription", func() bool { addr, _ := activeOf(eng); return addr == testNode2 })
}

// 订阅刷新把地址写回缺省端口后，探活拨号仍要带备用端口，只能走备用端口的节点不能被判故障。
func TestSentinelProbeCarriesAltPorts(t *testing.T) {
	eng, _ := newRefreshEngine(t, "t1")
	s := newNodeSentinel(eng)
	s.pingFn = nil
	var alts []int
	s.dialFn = func(_ context.Context, cfg *TransportConfig) (*Client, error) {
		alts = cfg.AltPorts
		return &Client{}, nil
	}
	if !s.isCurrentNodeHealthy(context.Background()) {
		t.Fatal("probe should succeed")
	}
	if len(alts) == 0 {
		t.Fatal("探活没有带备用端口")
	}
}

// failover 在锁外探测候选期间订阅换了节点：不能切到订阅里已没有的旧候选。
func TestFailoverDropsStaleCandidate(t *testing.T) {
	eng := NewEngine()
	t.Cleanup(func() { _ = eng.Close() })
	if err := eng.Apply(newTestApplied("192.0.2.1:443", "192.0.2.2:443")); err != nil {
		t.Fatal(err)
	}
	s := newNodeSentinel(eng)
	s.dialFn = func(context.Context, *TransportConfig) (*Client, error) {
		if err := eng.Apply(newTestApplied("192.0.2.9:443")); err != nil {
			return nil, err
		}
		return &Client{}, nil
	}
	if !s.failover(context.Background()) {
		t.Fatal("订阅已换节点时应按已处理返回")
	}
	if addr, _ := activeOf(eng); addr != "192.0.2.9:443" {
		t.Fatalf("active = %s, want the node from the new subscription", addr)
	}
}

// 会话被 401 时订阅服务不可达：活动 token 已是新的，照样换会话。
func TestRejectedSessionRotatesToNewerToken(t *testing.T) {
	eng, f := newRefreshEngine(t, "new")
	f.set(func() { f.down = true })
	sess := &Session{token: "old", addr: testNode1}
	eng.sessionMgr.SetSession(sess)
	eng.rotateRejectedSession()
	if eng.sessionMgr.liveSession() != sess {
		t.Fatal("没有被 401 的会话不应换掉")
	}
	sess.authRejected.Store(&EdgeRejectError{Status: http.StatusUnauthorized})
	eng.refreshAfterAuthFailure()
	waitFor(t, "the rejected session to be reset", func() bool { return eng.sessionMgr.liveSession() == nil })
}

// 订阅地址的路径里有订阅标识：token 到期刷新、401 刷新拉取失败时，日志里不能出现订阅地址。
func TestRefreshFailureLogsOmitSubscriptionURL(t *testing.T) {
	cases := []struct {
		name    string
		want    string
		trigger func(e *Engine)
	}{
		{"token-expiry", "[TOKEN] refresh failed: ", func(e *Engine) {
			now := time.Now()
			due := fakeSignedToken(now.Add(-90*time.Minute), now.Add(30*time.Minute), "due") // 已过 75%
			e.sessionMgr.SetSession(&Session{token: due, addr: testNode1})
			e.kickTokenRefresh()
		}},
		{"auth-failure", "[TOKEN] refresh after authentication failure failed: ", (*Engine).refreshAfterAuthFailure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eng, _ := newRefreshEngine(t, "t1")
			// 没有缓存可回落、拨号失败：错误来自 net/http，文本里带完整 URL
			ClearLastBody(testSubA)
			SetPhysicalDialerHook(func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("dial refused by test")
			})
			logs := captureLog(t)
			tc.trigger(eng)
			waitFor(t, "the refresh failure to be logged", func() bool { return strings.Contains(logs.String(), tc.want) })
			if out := logs.String(); strings.Contains(out, "/sub/") {
				t.Errorf("日志带了订阅地址:\n%s", out)
			}
		})
	}
}
