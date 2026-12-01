// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"path/filepath"
	"testing"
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
