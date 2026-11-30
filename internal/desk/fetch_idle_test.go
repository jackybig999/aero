package desk

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFetchSingleStreamIdleTimeout(t *testing.T) {
	oldI, oldR := kdlIdleTimeout, singleStreamMaxRetries
	kdlIdleTimeout, singleStreamMaxRetries = 200*time.Millisecond, 1
	zp := filepath.Join(t.TempDir(), "s.zip")
	makeZip(t, zp, map[string][]byte{"chrome": make([]byte, 102*1024), "chrome.exe": make([]byte, 102*1024), "chrome.dll": []byte("x")})
	blob, _ := os.ReadFile(zp)
	enteredCancel := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/drop" {
			w.Header().Set("Content-Length", strconv.Itoa(len(blob)))
			_, _ = w.Write(blob[:len(blob)/4])
			w.(http.Flusher).Flush()
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = conn.Close()
			}
			return
		}
		for off, step := 0, (len(blob)+6)/7; off < len(blob); off += step {
			_, _ = w.Write(blob[off:min(off+step, len(blob))])
			w.(http.Flusher).Flush()
			if r.URL.Path == "/stall" || r.URL.Path == "/cancel" {
				if r.URL.Path == "/cancel" {
					select {
					case enteredCancel <- struct{}{}:
					default:
					}
				}
				<-r.Context().Done()
				return
			}
			time.Sleep(kdlIdleTimeout / 4)
		}
	}))
	t.Cleanup(func() { srv.Close(); kdlIdleTimeout, singleStreamMaxRetries = oldI, oldR })
	withRoutes(t) // 0 条并行线路 -> 确定走单流回退路径
	e1 := DownloadAndExtractKernel(context.Background(), srv.URL+"/stall", filepath.Join(t.TempDir(), "k1"), nil)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-enteredCancel; cancel() }()
	e2 := DownloadAndExtractKernel(ctx, srv.URL+"/cancel", filepath.Join(t.TempDir(), "k2"), nil)
	e3 := DownloadAndExtractKernel(context.Background(), srv.URL+"/ok.zip", filepath.Join(t.TempDir(), "k3"), nil)
	e4 := DownloadAndExtractKernel(context.Background(), srv.URL+"/drop", filepath.Join(t.TempDir(), "k4"), nil)
	if e1 == nil || !strings.Contains(e1.Error(), "空闲超时") || !errors.Is(e2, context.Canceled) || e3 != nil {
		t.Fatalf("e1=%v e2=%v e3=%v", e1, e2, e3)
	}
	if e4 == nil || strings.Contains(e4.Error(), "空闲超时") || !errors.Is(e4, io.ErrUnexpectedEOF) {
		t.Fatalf("e4=%v (want non-idle unexpected EOF)", e4)
	}
}
