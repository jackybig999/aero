// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"os"
	"path/filepath"
	"testing"
)

// 3.2 及以前写下的 congestion_control（含 lossy、无效值）一律忽略：检查不报错，改别的配置项照常。
func TestLegacyCongestionControlIgnored(t *testing.T) {
	for _, v := range []string{"bbr", "cubic", "lossy", "bogus"} {
		p := filepath.Join(t.TempDir(), "edge.json")
		if err := os.WriteFile(p, []byte(`{"congestion_control":"`+v+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, it := range CheckNode(p) {
			if it.Name == "congestion_control" || it.Name == "config" && it.Level != "OK" {
				t.Errorf("%s: 不应出现 %+v", v, it)
			}
		}
		if _, err := ConfigSet(p, "bw_total_mbps", "100"); err != nil {
			t.Errorf("%s: %v", v, err)
		}
		if _, err := ConfigSet(p, "congestion_control", "bbr"); err == nil {
			t.Errorf("%s: 该配置项已删除，应拒绝写入", v)
		}
	}
}

// 没有运行时开关，漏装会静默退回 quic-go 自带的 NewReno，所以在这里钉住。
func TestDefaultQUICConfigUsesBBR(t *testing.T) {
	if DefaultQUICConfig().NewCongestionController == nil {
		t.Fatal("节点的 QUIC 配置没有装 BBR")
	}
}
