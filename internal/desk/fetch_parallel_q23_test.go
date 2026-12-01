// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestDownloadParallelRejectsMismatchedRouteTotal 复现并验证：
// 多条线路返回的 Content-Range 总大小不一致时，downloadParallelLazy 必须报错，不能静默采信其一。
func TestDownloadParallelRejectsMismatchedRouteTotal(t *testing.T) {
	blobA := kdlTestBlob(t, 2*kdlChunk+100)
	blobB := kdlTestBlob(t, 3*kdlChunk+200)
	srvA := rangeServer(t, blobA)
	srvB := rangeServer(t, blobB)

	oldRatio := kdlSlowRatio
	kdlSlowRatio = 1e12
	t.Cleanup(func() { kdlSlowRatio = oldRatio })

	withRoutes(t,
		&kdlRoute{label: "routeA", client: srvA.Client(), url: srvA.URL},
		&kdlRoute{label: "routeB", client: srvB.Client(), url: srvB.URL},
	)
	dest := filepath.Join(t.TempDir(), "mismatch.zip")
	err := downloadParallelLazy(context.Background(), srvA.URL, dest, nil, nil)
	if err == nil {
		t.Fatalf("各线路 Content-Range 总大小不一致 (%d vs %d)，downloadParallelLazy 却静默返回 nil", len(blobA), len(blobB))
	}
}

// TestDownloadParallelRejectsMidDownloadSizeDrift 覆盖 kdlFetchChunk 中途文件总长漂移校验分支。
func TestDownloadParallelRejectsMidDownloadSizeDrift(t *testing.T) {
	blobA := kdlTestBlob(t, 2*kdlChunk+100)
	blobB := kdlTestBlob(t, 2*kdlChunk+500)
	probeRange := fmt.Sprintf("bytes=0-%d", kdlProbeBytes-1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") == probeRange {
			http.ServeContent(w, r, "k.zip", time.Time{}, bytes.NewReader(blobA))
			return
		}
		http.ServeContent(w, r, "k.zip", time.Time{}, bytes.NewReader(blobB))
	}))
	defer srv.Close()

	withRoutes(t, &kdlRoute{label: "drift", client: srv.Client(), url: srv.URL})
	err := downloadParallelLazy(context.Background(), srv.URL, filepath.Join(t.TempDir(), "drift.zip"), nil, nil)
	if err == nil || !strings.Contains(err.Error(), "下载中途文件大小变化") {
		t.Fatalf("下载中途总长变化应报错，实际 err=%v", err)
	}
}
