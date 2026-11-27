// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeAsyncHost struct {
	mu    sync.Mutex
	bound map[string]interface{}
	evals chan string
}

func newFakeAsyncHost() *fakeAsyncHost {
	return &fakeAsyncHost{bound: map[string]interface{}{}, evals: make(chan string, 8)}
}
func (h *fakeAsyncHost) Bind(name string, f interface{}) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.bound[name] = f
	return nil
}
func (h *fakeAsyncHost) Dispatch(f func()) { f() }
func (h *fakeAsyncHost) Eval(js string)    { h.evals <- js }

func (h *fakeAsyncHost) call(name string, args ...any) {
	h.mu.Lock()
	f := h.bound[name]
	h.mu.Unlock()
	in := make([]reflect.Value, len(args))
	for i, a := range args {
		in[i] = reflect.ValueOf(a)
	}
	reflect.ValueOf(f).Call(in)
}

func (h *fakeAsyncHost) wait(t *testing.T) string {
	t.Helper()
	select {
	case js := <-h.evals:
		return js
	case <-time.After(3 * time.Second):
		t.Fatal("没有等到结果回传")
		return ""
	}
}

// 绑定函数在 goroutine 里执行：包装函数（界面线程里被调用的那个）必须立即返回，结果之后经 Eval 回传。
func TestAsyncBinderReturnsImmediatelyAndDeliversResult(t *testing.T) {
	h := newFakeAsyncHost()
	b := NewAsyncBinder(h)
	release := make(chan struct{})
	if err := b.Bind("goSlow", func(n int) map[string]any { <-release; return map[string]any{"n": n} }); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.bound["__async_goSlow"]; !ok {
		t.Fatal("应以 __async_ 前缀绑定")
	}
	done := make(chan struct{})
	go func() { h.call("__async_goSlow", "7", 42); close(done) }()
	select {
	case <-done: // 函数还卡在 release 上，包装函数已返回
	case <-time.After(2 * time.Second):
		t.Fatal("包装函数被慢函数阻塞（会卡住界面线程）")
	}
	close(release)
	if js := h.wait(t); js != `window.__aeroResolve("7",true,{"n":42})` {
		t.Errorf("回传内容不对: %s", js)
	}
}

func TestAsyncBinderErrorsPanicsAndVoid(t *testing.T) {
	h := newFakeAsyncHost()
	b := NewAsyncBinder(h)
	_ = b.Bind("goErr", func() (string, error) { return "", errors.New("坏了") })
	_ = b.Bind("goPanic", func() string { panic("boom") })
	_ = b.Bind("goVoid", func() {})
	_ = b.Bind("goOnlyErr", func() error { return nil })

	h.call("__async_goErr", "1")
	if js := h.wait(t); js != `window.__aeroResolve("1",false,"坏了")` {
		t.Errorf("error 应回传 reject: %s", js)
	}
	h.call("__async_goPanic", "2")
	if js := h.wait(t); !strings.Contains(js, `"2",false,"内部错误: boom"`) {
		t.Errorf("panic 应回传 reject 而不是丢失: %s", js)
	}
	h.call("__async_goVoid", "3")
	if js := h.wait(t); js != `window.__aeroResolve("3",true,null)` {
		t.Errorf("无返回值应回传 null: %s", js)
	}
	h.call("__async_goOnlyErr", "4")
	if js := h.wait(t); js != `window.__aeroResolve("4",true,null)` {
		t.Errorf("nil error 应成功: %s", js)
	}
}

// 可变参数等不支持的形态原样绑定，不会被吞掉。
func TestAsyncBinderFallsBackForVariadic(t *testing.T) {
	h := newFakeAsyncHost()
	b := NewAsyncBinder(h)
	_ = b.Bind("goVar", func(a ...int) int { return len(a) })
	if _, ok := h.bound["goVar"]; !ok {
		t.Error("可变参数函数应按原名原样绑定")
	}
}

// 回传的 JSON 作为 JS 表达式注入：</script>、U+2028 必须被转义，不能截断或破坏脚本。
func TestAsyncBinderEscapesInjectedPayload(t *testing.T) {
	h := newFakeAsyncHost()
	b := NewAsyncBinder(h)
	_ = b.Bind("goEvil", func() string { return "</script><script>alert(1)</script>  " })
	h.call("__async_goEvil", "1")
	js := h.wait(t)
	for _, bad := range []string{"</script>", " ", " ", "<script>"} {
		if strings.Contains(js, bad) {
			t.Errorf("回传 JS 含未转义的 %q: %s", bad, js)
		}
	}
}

// 在途调用超过上限时新调用被立即拒绝，而不是无限开 goroutine。
func TestAsyncBinderLimitsInflight(t *testing.T) {
	h := newFakeAsyncHost()
	h.evals = make(chan string, asyncMaxInflight+8)
	b := NewAsyncBinder(h)
	release := make(chan struct{})
	started := make(chan struct{}, asyncMaxInflight)
	_ = b.Bind("goBlock", func() { started <- struct{}{}; <-release })
	for i := 0; i < asyncMaxInflight; i++ {
		h.call("__async_goBlock", "ok")
	}
	for i := 0; i < asyncMaxInflight; i++ {
		<-started
	}
	h.call("__async_goBlock", "over")
	if js := h.wait(t); !strings.Contains(js, `"over",false,"后台任务过多`) {
		t.Errorf("超限调用应立即 reject: %s", js)
	}
	close(release)
}
