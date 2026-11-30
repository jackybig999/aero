package desk

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for off, step := 0, (len(blob)+6)/7; off < len(blob); off += step {
			_, _ = w.Write(blob[off:min(off+step, len(blob))])
			w.(http.Flusher).Flush()
			if r.URL.Path == "/stall" {
				<-r.Context().Done()
				return
			}
			time.Sleep(kdlIdleTimeout / 4)
		}
	}))
	t.Cleanup(func() { srv.Close(); kdlIdleTimeout, singleStreamMaxRetries = oldI, oldR })
	withRoutes(t, &kdlRoute{label: "a", client: srv.Client()})
	e1 := DownloadAndExtractKernel(context.Background(), srv.URL+"/stall", filepath.Join(t.TempDir(), "k1"), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	e2 := DownloadAndExtractKernel(ctx, srv.URL+"/stall", filepath.Join(t.TempDir(), "k2"), nil)
	e3 := DownloadAndExtractKernel(context.Background(), srv.URL+"/ok.zip", filepath.Join(t.TempDir(), "k3"), nil)
	if e1 == nil || !strings.Contains(e1.Error(), "空闲超时") || e2 != context.DeadlineExceeded || e3 != nil {
		t.Fatalf("e1=%v e2=%v e3=%v", e1, e2, e3)
	}
}
