// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
)

// 主备订阅（C5 §1.1，ADR-0035）：备用链接、节点顺序与切回。

const (
	foLink = "https://n1.example.com/sub/alice123456"
	foIP1  = "192.0.2.1"
	foIP2  = "192.0.2.2"
)

func foDoc(failover bool, hosts ...string) string {
	var servers []string
	for _, h := range hosts {
		servers = append(servers, fmt.Sprintf(`{"name":%q,"host":%q,"address":%q,"sni":%q,"token":"t","protocol":"connect-ip"}`, h, h, h, h))
	}
	return fmt.Sprintf(`{"version":"aero/3.0","failover":%v,"expireAt":4102444800,"trafficLimitBytes":1000,"trafficUsedBytes":10,"servers":[%s]}`,
		failover, strings.Join(servers, ","))
}

// foNodes 按主机名应答：状态码或订阅文档。记下访问过的主机。
type foNodes struct {
	mu     sync.Mutex
	status map[string]int // 0 = 回 doc
	doc    map[string]string
	hit    []string
}

func (n *foNodes) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !slices.Contains(n.hit, host) {
		n.hit = append(n.hit, host)
	}
	if code := n.status[host]; code != 0 {
		w.WriteHeader(code)
		return
	}
	if r.URL.Path != "/sub/alice123456" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_, _ = w.Write([]byte(n.doc[host]))
}

func (n *foNodes) set(host string, status int, doc string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.status[host], n.doc[host], n.hit = status, doc, nil
}

func (n *foNodes) visited(host string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Contains(n.hit, host)
}

func newFONodes(t *testing.T) *foNodes {
	n := &foNodes{status: map[string]int{}, doc: map[string]string{}}
	useSubHTTPS(t, n)
	return n
}

func foFetch() (*Subscription, error) {
	return FetchSubscription(context.Background(), foLink, SubFetchOptions{})
}

func TestFetchFromBackupNode(t *testing.T) {
	n := newFONodes(t)
	full := foDoc(true, "n1.example.com", "n2.example.com")
	n.set("n1.example.com", 0, full)
	if _, err := foFetch(); err != nil {
		t.Fatal(err)
	}
	// 主节点换掉了（404）：从备用节点取到新的主备顺序，保存的地址不变。
	n.set("n1.example.com", http.StatusNotFound, "")
	n.set("n2.example.com", 0, foDoc(true, "n2.example.com", "n3.example.com"))
	sub, err := foFetch()
	if err != nil || sub.FromCache || sub.Servers[0].Host != "n2.example.com" {
		t.Fatalf("应从备用取到: %+v %v", sub, err)
	}
	// 下一次只认新订阅里的备用节点。
	n.set("n1.example.com", http.StatusNotFound, "")
	n.set("n2.example.com", http.StatusNotFound, "")
	n.set("n3.example.com", 0, foDoc(true, "n3.example.com"))
	if sub, err = foFetch(); err != nil || sub.Servers[0].Host != "n3.example.com" {
		t.Fatalf("%+v %v", sub, err)
	}
}

func TestFetchBackupVerdicts(t *testing.T) {
	seed := func(t *testing.T, failover bool) *foNodes {
		n := newFONodes(t)
		n.set("n1.example.com", 0, foDoc(failover, "n1.example.com", "n2.example.com"))
		if _, err := foFetch(); err != nil {
			t.Fatal(err)
		}
		return n
	}
	revoked := func(t *testing.T, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "revoked or expired") || LoadLastBody(foLink) != nil {
			t.Fatalf("应按吊销处理并清缓存: %v", err)
		}
	}
	t.Run("所有节点都回404", func(t *testing.T) {
		n := seed(t, true)
		n.set("n1.example.com", http.StatusNotFound, "")
		n.set("n2.example.com", http.StatusNotFound, "")
		_, err := foFetch()
		revoked(t, err)
	})
	t.Run("备用连不上时不下结论", func(t *testing.T) {
		n := seed(t, true)
		n.set("n1.example.com", http.StatusNotFound, "")
		n.set("n2.example.com", http.StatusBadGateway, "")
		sub, err := foFetch()
		if err != nil || !sub.FromCache || LoadLastBody(foLink) == nil {
			t.Fatalf("应保留缓存: %+v %v", sub, err)
		}
	})
	t.Run("备用回403", func(t *testing.T) {
		n := seed(t, true)
		n.set("n1.example.com", http.StatusBadGateway, "")
		n.set("n2.example.com", http.StatusForbidden, "")
		_, err := foFetch()
		revoked(t, err)
	})
	t.Run("主链接403不试备用", func(t *testing.T) {
		n := seed(t, true)
		n.set("n1.example.com", http.StatusForbidden, "")
		n.set("n2.example.com", 0, foDoc(true, "n2.example.com"))
		_, err := foFetch()
		revoked(t, err)
		if n.visited("n2.example.com") {
			t.Fatal("到期或超额不应换节点取")
		}
	})
	t.Run("普通订阅不试别的主机", func(t *testing.T) {
		n := seed(t, false)
		n.set("n1.example.com", http.StatusNotFound, "")
		n.set("n2.example.com", 0, foDoc(true, "n2.example.com"))
		_, err := foFetch()
		revoked(t, err)
		if n.visited("n2.example.com") {
			t.Fatal("订阅路径发给了别的主机")
		}
	})
	t.Run("备用应答不是主备订阅", func(t *testing.T) {
		n := seed(t, true)
		n.set("n1.example.com", http.StatusNotFound, "")
		n.set("n2.example.com", 0, foDoc(false, "evil.example.com"))
		sub, err := foFetch()
		if err != nil || !sub.FromCache {
			t.Fatalf("不应采用: %+v %v", sub, err)
		}
	})
}

// 只有 443 的 404 算节点的回答：候选端口上别的服务回 404 时保留缓存。
func TestFetchLadderNotFoundKeepsCache(t *testing.T) {
	useSubHTTPS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, _ := net.SplitHostPort(r.Host)
		if port == "" || port == "443" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	SaveLastBody(foLink, []byte(foDoc(false, "n1.example.com")))
	sub, err := foFetch()
	if err != nil || !sub.FromCache || LoadLastBody(foLink) == nil {
		t.Fatalf("应保留缓存: %+v %v", sub, err)
	}
}

// 备用订阅地址取节点的 address，不取 sni：订阅标识不能发给伪装用的域名。
func TestFetchBackupIgnoresSNI(t *testing.T) {
	n := newFONodes(t)
	SaveLastBody(foLink, []byte(`{"version":"aero/3.0","failover":true,"servers":[`+
		`{"name":"b","address":"n2.example.com","sni":"decoy.example.net","token":"t","protocol":"connect-ip"}]}`))
	n.set("n1.example.com", http.StatusNotFound, "")
	n.set("n2.example.com", 0, foDoc(true, "n2.example.com"))
	if _, err := foFetch(); err != nil || n.visited("decoy.example.net") || !n.visited("n2.example.com") {
		t.Fatalf("hit=%v err=%v", n.hit, err)
	}
}

// 点取消要能中断启动前的探测。
func TestStartProbeHonorsCancel(t *testing.T) {
	eng, sentinel, _ := foEngine(t)
	dials := 0
	sentinel.dialFn = func(ctx context.Context, _ *TransportConfig) (*Client, error) {
		dials++
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	eng.pickReachableNode(ctx)
	if dials > 1 || foActive(eng) != "n1.example.com" {
		t.Fatalf("dials=%d active=%s", dials, foActive(eng))
	}
}

// foEngine 返回应用了两节点主备订阅的引擎；down 里的 IP 拨不通。
func foEngine(t *testing.T) (*Engine, *nodeSentinel, map[string]bool) {
	t.Helper()
	ClearCachedSubPorts()
	eng := NewEngine()
	t.Cleanup(func() { _ = eng.Close() })
	eng.resolveIPv4 = func(host string) (net.IP, error) {
		switch host {
		case "n1.example.com":
			return net.ParseIP(foIP1), nil
		case "n2.example.com":
			return net.ParseIP(foIP2), nil
		}
		return nil, errors.New("no such host")
	}
	sub, err := ParseSubscriptionBytes([]byte(foDoc(true, "n1.example.com", "n2.example.com")))
	if err != nil {
		t.Fatal(err)
	}
	applied, err := ApplySubscription(sub)
	if err != nil {
		t.Fatal(err)
	}
	eng.resolveNodeIPs(applied)
	if err := eng.Apply(applied); err != nil {
		t.Fatal(err)
	}
	down := map[string]bool{}
	sentinel := newNodeSentinel(eng)
	sentinel.pingFn = nil
	sentinel.failbackEvery = 0
	sentinel.dialFn = func(_ context.Context, cfg *TransportConfig) (*Client, error) {
		if down[cfg.RemoteUDPAddr.IP.String()] {
			return nil, errors.New("timeout")
		}
		return &Client{}, nil
	}
	eng.sentinel = sentinel
	return eng, sentinel, down
}

func foActive(eng *Engine) string {
	host, _, _ := net.SplitHostPort(eng.GetState().ActiveNode)
	return host
}

func TestFailoverAppliedSubscription(t *testing.T) {
	eng, _, _ := foEngine(t)
	// 备用节点也要有 IP（TUN 直连路由按 IP 建）。
	if ips := eng.appliedSub.IPs; ips["n2.example.com:443"] != foIP2 || foActive(eng) != "n1.example.com" {
		t.Fatalf("ips=%v active=%s", ips, foActive(eng))
	}
	st := eng.GetState()
	if st.ExpireAt != 4102444800 || st.TrafficLimit != 1000 || st.TrafficUsed != 10 {
		t.Fatalf("%+v", st)
	}
	nodes := eng.GetNodes()
	if slices.Contains(nodes[0].Badges, "备用") || !slices.Contains(nodes[1].Badges, "备用") {
		t.Fatalf("%+v", nodes)
	}
	if err := eng.SwitchActiveNode("n2.example.com:443"); !errors.Is(err, errStandbyOnly) {
		t.Fatalf("不应能手动切到备用: %v", err)
	}
}

func TestFailbackToPrimary(t *testing.T) {
	eng, sentinel, down := foEngine(t)
	ctx := context.Background()
	down[foIP1] = true
	if !sentinel.failover(ctx) || foActive(eng) != "n2.example.com" {
		t.Fatalf("应切到备用: %s", foActive(eng))
	}
	sentinel.failback(ctx) // 刚切到备用：先记时间，不拨
	sentinel.failback(ctx) // 主节点仍不通
	down[foIP1] = false
	sentinel.failback(ctx)
	if foActive(eng) != "n2.example.com" {
		t.Fatal("连通一次还不应切回")
	}
	sentinel.failback(ctx)
	if foActive(eng) != "n1.example.com" {
		t.Fatalf("连续两次连通后应切回: %s", foActive(eng))
	}
}

func TestStartPicksReachableNode(t *testing.T) {
	eng, _, down := foEngine(t)
	down[foIP1] = true
	eng.RequestStart()
	eng.lifecycleMu.Lock()
	eng.pickReachableNode(context.Background())
	eng.lifecycleMu.Unlock()
	eng.BeginStop()
	if foActive(eng) != "n2.example.com" {
		t.Fatalf("启动前应换到可达节点: %s", foActive(eng))
	}
}

// 停在备用上重新启动：主节点已恢复就直接回主节点，不等哨兵。
func TestStartReturnsToPrimary(t *testing.T) {
	eng, sentinel, down := foEngine(t)
	down[foIP1] = true
	if !sentinel.failover(context.Background()) || foActive(eng) != "n2.example.com" {
		t.Fatalf("应切到备用: %s", foActive(eng))
	}
	down[foIP1] = false
	eng.RequestStart()
	eng.lifecycleMu.Lock()
	eng.pickReachableNode(context.Background())
	eng.lifecycleMu.Unlock()
	eng.BeginStop()
	if foActive(eng) != "n1.example.com" {
		t.Fatalf("启动时应回主节点: %s", foActive(eng))
	}
}

// 主节点域名解析不出来时，导入订阅直接用备用节点，不能整体失败。
func TestApplyUsesStandbyWhenPrimaryUnresolvable(t *testing.T) {
	eng, _, _ := foEngine(t)
	sub, err := ParseSubscriptionBytes([]byte(foDoc(true, "gone.example.com", "n2.example.com")))
	if err != nil {
		t.Fatal(err)
	}
	applied, err := ApplySubscription(sub)
	if err != nil {
		t.Fatal(err)
	}
	eng.resolveNodeIPs(applied)
	if err := eng.Apply(applied); err != nil || foActive(eng) != "n2.example.com" {
		t.Fatalf("err=%v active=%s", err, foActive(eng))
	}
}

// 显示已付到期日；能否使用仍按服务期限。
func TestPaidUntilIsDisplayed(t *testing.T) {
	s := &Subscription{ExpireAt: 4102444800, PaidUntil: 4102185600, Servers: []ServerConfig{{Address: "n1.example.com:443", Token: "t"}}}
	a, err := ApplySubscription(s)
	if err != nil || a.ExpireAt != 4102185600 {
		t.Fatalf("%+v %v", a, err)
	}
	s.PaidUntil = 1 // 宽限期内：已付到期日过了也照常可用
	if _, err := ApplySubscription(s); err != nil {
		t.Fatal(err)
	}
}

// 订阅文档里的字段原样经过解析。
func TestFailoverFieldDecodes(t *testing.T) {
	var s Subscription
	if err := json.Unmarshal([]byte(foDoc(true, "n1.example.com")), &s); err != nil || !s.Failover {
		t.Fatalf("%+v %v", s, err)
	}
}
