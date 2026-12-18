// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeLog(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, logFileName), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestReadLogTailBasics(t *testing.T) {
	// 文件不存在：enabled=false，不是错误
	got, err := readLogTail(filepath.Join(t.TempDir(), logFileName), 50)
	if err != nil || got.Enabled || len(got.Lines) != 0 || got.Lines == nil {
		t.Fatalf("missing file: %+v %v", got, err)
	}
	// 空文件
	dir := writeLog(t, "")
	got, _ = readLogTail(filepath.Join(dir, logFileName), 50)
	if !got.Enabled || len(got.Lines) != 0 || got.Size != 0 {
		t.Fatalf("empty file: %+v", got)
	}
	// 末尾换行不产生空行；CRLF 去掉
	dir = writeLog(t, "a\r\nb\r\nc\n")
	got, _ = readLogTail(filepath.Join(dir, logFileName), 50)
	if strings.Join(got.Lines, "|") != "a|b|c" || got.Truncated {
		t.Fatalf("lines = %q truncated=%v", got.Lines, got.Truncated)
	}
	// 只取最后 N 行，并标记被截断
	var b strings.Builder
	for i := 1; i <= 30; i++ {
		fmt.Fprintf(&b, "line %d\n", i)
	}
	dir = writeLog(t, b.String())
	got, _ = readLogTail(filepath.Join(dir, logFileName), 5)
	if strings.Join(got.Lines, "|") != "line 26|line 27|line 28|line 29|line 30" || !got.Truncated {
		t.Fatalf("tail = %q truncated=%v", got.Lines, got.Truncated)
	}
	// 行数上限夹到 1000
	got, _ = readLogTail(filepath.Join(dir, logFileName), 5000)
	if len(got.Lines) != 30 {
		t.Fatalf("clamp: %d", len(got.Lines))
	}
}

// 大文件只读尾部 256 KiB，被截在中间的第一行丢掉（不显示半行）。
func TestReadLogTailBigFileDropsPartialFirstLine(t *testing.T) {
	line := strings.Repeat("x", 999) + "\n" // 1000 字节一行
	content := strings.Repeat(line, 400)    // 400000 > 256 KiB；尾部约 262 行，不会被 1000 行上限盖住被截断的首行
	dir := writeLog(t, content)
	got, err := readLogTail(filepath.Join(dir, logFileName), 1000)
	if err != nil || !got.Truncated || got.Size != int64(len(content)) {
		t.Fatalf("%+v %v", got, err)
	}
	for _, l := range got.Lines {
		if len(l) != 999 {
			t.Fatalf("partial line leaked: %d bytes", len(l))
		}
	}
	if len(got.Lines) < 250 || len(got.Lines) > 263 {
		t.Fatalf("lines = %d", len(got.Lines))
	}
}

// 读出时再脱敏：旧版本写下的未脱敏日志里的订阅链接（路径含令牌）不能原样展示。
func TestReadLogTailRedactsOldUnredactedLines(t *testing.T) {
	dir := writeLog(t, "2026/12/18 sync https://node.example.com/sub/alice123456?token=SECRETTOKEN failed\nplain line\n")
	got, _ := readLogTail(filepath.Join(dir, logFileName), 10)
	joined := strings.Join(got.Lines, "\n")
	if strings.Contains(joined, "alice123456") || strings.Contains(joined, "SECRETTOKEN") || !strings.Contains(joined, "https://node.example.com/…") {
		t.Fatalf("log tail leaked a subscription path: %q", joined)
	}
}

func TestLogHandler(t *testing.T) {
	dir := writeLog(t, "one\ntwo\nthree\n")
	h := logHandler(func() string { return dir })
	do := func(method, target string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(method, target, nil))
		return rec
	}
	rec := do(http.MethodGet, "/api/v1/log?lines=2")
	var tail logTail
	if err := json.Unmarshal(rec.Body.Bytes(), &tail); err != nil || rec.Code != 200 || strings.Join(tail.Lines, "|") != "two|three" || !tail.Enabled || tail.Path != filepath.Join(dir, logFileName) {
		t.Fatalf("GET: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("headers: %v", rec.Header())
	}
	if rec := do(http.MethodGet, "/api/v1/log"); rec.Code != 200 {
		t.Fatalf("default lines: %d", rec.Code)
	}
	for _, q := range []string{"lines=0", "lines=1001", "lines=abc", "lines=-3", "lines=1.5"} {
		if rec := do(http.MethodGet, "/api/v1/log?"+q); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", q, rec.Code)
		}
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		if rec := do(m, "/api/v1/log"); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
			t.Errorf("%s: %d allow=%q", m, rec.Code, rec.Header().Get("Allow"))
		}
	}
	// 日志目录读不了（路径是个普通文件）→ 500，不泄露路径
	file := filepath.Join(t.TempDir(), "afile")
	_ = os.WriteFile(file, nil, 0o600)
	bad := logHandler(func() string { return file }) // file/client.log：ENOTDIR
	rec = httptest.NewRecorder()
	bad(rec, httptest.NewRequest(http.MethodGet, "/api/v1/log", nil))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), file) {
		t.Fatalf("unreadable dir: %d %s", rec.Code, rec.Body.String())
	}
}

// 路由已在 main.go 注册（防止只写了处理器忘了接线）。
func TestLogRouteIsRegistered(t *testing.T) {
	src, _ := os.ReadFile("main.go")
	if !strings.Contains(string(src), `mux.HandleFunc("/api/v1/log", logHandler(`) {
		t.Fatal("/api/v1/log is not registered in main.go")
	}
}

// 恰好 256 KiB 不算截断；超过 256 KiB 且尾部没有任何换行（一个超长行）时只能显示半行，但必须标记截断。
func TestReadLogTailSizeBoundaries(t *testing.T) {
	exact := strings.Repeat(strings.Repeat("y", 1023)+"\n", 256) // 262144 字节
	dir := writeLog(t, exact)
	got, err := readLogTail(filepath.Join(dir, logFileName), 1000)
	if err != nil || got.Truncated || len(got.Lines) != 256 || got.Size != logTailMaxBytes {
		t.Fatalf("exact 256 KiB: truncated=%v lines=%d size=%d err=%v", got.Truncated, len(got.Lines), got.Size, err)
	}
	huge := strings.Repeat("z", logTailMaxBytes+5000) // 一行超过上限、没有换行
	dir = writeLog(t, huge)
	got, err = readLogTail(filepath.Join(dir, logFileName), 10)
	if err != nil || !got.Truncated || len(got.Lines) != 1 || len(got.Lines[0]) != logTailMaxBytes {
		t.Fatalf("one huge line: truncated=%v lines=%d err=%v", got.Truncated, len(got.Lines), err)
	}
}
