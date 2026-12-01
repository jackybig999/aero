// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// uipreview 把五个界面的静态文件挂在本机 127.0.0.1 一个端口上，供肉眼检查统一后的外观（只看颜色、布局、主题）。
// 没有后端：页面里依赖接口的数据区会是空的或报错，这是预期的；登录页、侧栏、卡片、按钮、弹窗骨架、浅/深主题都能看到。
// 用法：go run ./tools/uipreview [-addr 127.0.0.1:19999]，浏览器打开 http://127.0.0.1:19999/ ；在地址后加 ?theme=light 无效，
// 主题请在浏览器控制台执行 localStorage.setItem('aero_theme','light') 后刷新（dark / light / system）。
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:19999", "listen address (loopback only)")
	flag.Parse()
	pages := []struct{ path, dir, title string }{
		{"/desk/", "cmd/desk/ui", "AERO OS 桌面端（参照）"},
		{"/client/", "cmd/client/ui", "AERO 客户端"},
		{"/edge/", "internal/edge/web", "AERO 节点控制台（console.html）"},
		{"/admin/", "cmd/sub/web/admin/dist", "AERO 中台管理端"},
		{"/user/", "cmd/sub/web/user/dist", "AERO 用户中心"},
	}
	mux := http.NewServeMux()
	var list string
	for _, p := range pages {
		if _, err := os.Stat(p.dir); err != nil {
			log.Fatalf("找不到 %s（请在仓库根目录运行）: %v", p.dir, err)
		}
		fs := http.FileServer(http.Dir(p.dir))
		mux.Handle(p.path, http.StripPrefix(p.path, noStore(fs)))
		entry := ""
		if p.path == "/edge/" {
			entry = "console.html"
		}
		list += fmt.Sprintf(`<li><a href="%s%s">%s</a></li>`, p.path, entry, p.title)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><title>AERO UI 预览</title><body style="font:15px system-ui;padding:32px;background:#090d0e;color:#e7f0ed"><h2>AERO UI 预览</h2><ul style="line-height:2">%s</ul><p style="color:#8aa09b">仅看外观；没有后端，数据区为空属正常。主题：浏览器控制台执行 localStorage.setItem('aero_theme','light') 后刷新。</p>`, list)
	})
	log.Printf("UI 预览: http://%s/", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}

func noStore(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}
