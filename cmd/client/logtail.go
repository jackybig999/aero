// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// 界面“诊断”里查看日志：只读 client.log 的末尾。内容在写入时已脱敏（URL 路径/查询串打码），读出时再脱敏一遍：
// 旧版本写下的日志可能还没脱敏，不能因为多了个“查看”入口就把它们原样展示、复制出去。

const (
	logTailMaxBytes   = 256 << 10 // 最多读文件尾部 256 KiB
	logTailMaxLines   = 1000
	logTailDefaultLns = 200
)

// logTail 是 GET /api/v1/log 的响应。
type logTail struct {
	Enabled   bool     `json:"enabled"`   // 日志文件存在；没有（日志初始化失败）为 false
	Path      string   `json:"path"`      // 日志文件路径（只在本机界面显示，便于用户找到文件）
	Size      int64    `json:"size"`      // 文件总字节数
	Lines     []string `json:"lines"`     // 最后 N 行（已脱敏）
	Truncated bool     `json:"truncated"` // 文件里还有更早的内容没返回
}

// readLogTail 返回 path 的最后 maxLines 行；文件不存在返回 Enabled=false（不是错误）。
func readLogTail(path string, maxLines int) (logTail, error) {
	out := logTail{Path: path, Lines: []string{}}
	if maxLines < 1 {
		maxLines = logTailDefaultLns
	}
	if maxLines > logTailMaxLines {
		maxLines = logTailMaxLines
	}
	// 先 Lstat：不是常规文件（FIFO、设备、符号链接）一律拒绝——对 FIFO 的 os.Open 会一直阻塞，把请求挂住
	if li, lerr := os.Lstat(path); errors.Is(lerr, os.ErrNotExist) {
		return out, nil
	} else if lerr != nil {
		return out, lerr
	} else if !li.Mode().IsRegular() {
		return out, errors.New("log path is not a regular file")
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return out, err
	}
	out.Enabled, out.Size = true, fi.Size()
	start := int64(0)
	if fi.Size() > logTailMaxBytes {
		start = fi.Size() - logTailMaxBytes
		out.Truncated = true
	}
	buf := make([]byte, fi.Size()-start)
	n, err := f.ReadAt(buf, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return out, err
	}
	buf = buf[:n]  // 文件在读取期间被外部截断/轮转时是短读：只用真正读到的部分，不带出尾部的零字节
	if start > 0 { // 从中间开始读：第一行可能被截断，丢掉
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			buf = buf[i+1:]
		}
	}
	text := strings.TrimRight(string(redactLogLine(buf)), "\r\n")
	if text == "" {
		return out, nil
	}
	lines := strings.Split(text, "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
		out.Truncated = true
	}
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	out.Lines = lines
	return out, nil
}

// logHandler 是 GET /api/v1/log：?lines=N（1..1000，缺省 200）。只读；其他方法 405，参数非法 400。
// dataDir 是取日志目录的函数（测试里换成临时目录）。
func logHandler(dataDir func() string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		lines := logTailDefaultLns
		if v := r.URL.Query().Get("lines"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > logTailMaxLines {
				http.Error(w, "lines must be 1..1000", http.StatusBadRequest)
				return
			}
			lines = n
		}
		tail, err := readLogTail(filepath.Join(dataDir(), logFileName), lines)
		if err != nil {
			log.Printf("[CLIENT] read log tail: %v", err)
			http.Error(w, "cannot read log", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(tail)
	}
}
