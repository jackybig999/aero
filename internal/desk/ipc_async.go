// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"encoding/json"
	"fmt"
	"log"
	"reflect"
	"runtime/debug"
)

// 桌面端 WebView（go-webview2）的 Bind 回调是在界面线程里同步执行的：绑定函数里只要有慢操作
// （启动环境、出口探测、联网取内核列表……），整个窗口就卡死转圈。
// 这里把每个绑定改成：界面线程里只登记一个调用并立即返回，真正的函数在 goroutine 里执行，
// 结果经 Dispatch + Eval 回到 JS（bridge.js 里的垫片把 window.goXxx 还原成返回 Promise 的函数）。

// AsyncHost 是异步绑定层需要的窗口能力（webview2.WebView 满足）。
type AsyncHost interface {
	IPCBinder
	Dispatch(f func())
	Eval(js string)
}

// asyncPrefix 是实际绑定的名字前缀：goStartProfile 被绑定为 __async_goStartProfile，第一个参数是调用号。
const asyncPrefix = "__async_"

// asyncMaxInflight 是同时在途的异步绑定调用上限；超过时新调用立即被拒绝（§9.2：goroutine 数量要有上限）。
const asyncMaxInflight = 32

type asyncBinder struct {
	host AsyncHost
	sem  chan struct{}
}

// NewAsyncBinder 包装 host：经它 Bind 的函数都在 goroutine 里执行。
func NewAsyncBinder(host AsyncHost) IPCBinder {
	return &asyncBinder{host: host, sem: make(chan struct{}, asyncMaxInflight)}
}

func (a *asyncBinder) Bind(name string, f interface{}) error {
	v := reflect.ValueOf(f)
	t := v.Type()
	if t.Kind() != reflect.Func || t.IsVariadic() {
		return a.host.Bind(name, f) // 不支持的形态原样绑定
	}
	in := []reflect.Type{reflect.TypeOf("")}
	for i := 0; i < t.NumIn(); i++ {
		in = append(in, t.In(i))
	}
	wrapper := reflect.MakeFunc(reflect.FuncOf(in, nil, false), func(args []reflect.Value) []reflect.Value {
		id := args[0].String()
		select {
		case a.sem <- struct{}{}:
			go func() {
				defer func() { <-a.sem }()
				a.run(id, name, v, args[1:])
			}()
		default:
			a.deliver(id, false, "后台任务过多，请稍后重试") // 在界面线程里只做一次 Dispatch，不会阻塞
		}
		return nil
	})
	return a.host.Bind(asyncPrefix+name, wrapper.Interface())
}

var errorType = reflect.TypeOf((*error)(nil)).Elem()

// call 执行绑定函数并按 go-webview2 同样的规则解释返回值：无返回、单个值或 error、(值, error)。
func asyncCall(name string, f reflect.Value, args []reflect.Value) (val any, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[IPC] %s 发生 panic: %v\n%s", name, r, debug.Stack())
			val, err = nil, fmt.Errorf("内部错误: %v", r)
		}
	}()
	res := f.Call(args)
	asErr := func(v reflect.Value) error {
		if (v.Kind() == reflect.Interface || v.Kind() == reflect.Ptr) && v.IsNil() {
			return nil
		}
		e, _ := v.Interface().(error)
		return e
	}
	switch len(res) {
	case 0:
		return nil, nil
	case 1:
		if res[0].Type().Implements(errorType) {
			return nil, asErr(res[0])
		}
		return res[0].Interface(), nil
	default:
		if !res[1].Type().Implements(errorType) {
			return nil, fmt.Errorf("%s: 第二个返回值必须是 error", name)
		}
		return res[0].Interface(), asErr(res[1])
	}
}

func (a *asyncBinder) run(id, name string, f reflect.Value, args []reflect.Value) {
	val, err := asyncCall(name, f, args)
	ok := err == nil
	var payload any = val
	if err != nil {
		payload = err.Error()
	}
	b, merr := json.Marshal(payload)
	if merr != nil {
		ok, payload = false, merr.Error()
		b, _ = json.Marshal(payload) // 字符串必能序列化
	}
	a.deliverJSON(id, ok, b)
}

func (a *asyncBinder) deliver(id string, ok bool, msg string) {
	b, _ := json.Marshal(msg) // 字符串必能序列化
	a.deliverJSON(id, ok, b)
}

// deliverJSON 把结果交给 JS。encoding/json 默认转义 <、>、&、U+2028/2029，作为 JS 表达式注入是安全的。
func (a *asyncBinder) deliverJSON(id string, ok bool, b []byte) {
	idJSON, _ := json.Marshal(id) // 字符串必能序列化
	js := fmt.Sprintf("window.__aeroResolve(%s,%t,%s)", idJSON, ok, b)
	a.host.Dispatch(func() { a.host.Eval(js) })
}
