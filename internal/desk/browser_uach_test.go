// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import "testing"

func TestUAMetadataFromUA(t *testing.T) {
	win := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
	m := browserUAMetadataFromUA(win, "133.0.6943.98", "")
	if m == nil || m.Platform != "Windows" || m.Architecture != "x86" || m.Bitness != "64" || m.Mobile {
		t.Fatalf("Windows = %+v", m)
	}
	if m.Brands[1].Brand != "Google Chrome" || m.Brands[1].Version != "133" || m.FullVersionList[1].Version != "133.0.6943.98" {
		t.Fatalf("品牌 = %+v / %+v", m.Brands, m.FullVersionList)
	}

	mac := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
	if m := browserUAMetadataFromUA(mac, "", "arm"); m == nil || m.Platform != "macOS" || m.Architecture != "arm" {
		t.Fatalf("macOS = %+v", m)
	}
	lin := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
	if m := browserUAMetadataFromUA(lin, "", ""); m == nil || m.Platform != "Linux" || m.FullVersionList[1].Version != "130.0.0.0" {
		t.Fatalf("Linux = %+v", m)
	}
	// 完整版本的主版本与 UA 不一致时，以 UA 为准，避免 Hints 与 UA 自相矛盾。
	if m := browserUAMetadataFromUA(win, "140.0.1.2", ""); m.FullVersionList[1].Version != "133.0.0.0" {
		t.Fatalf("主版本不一致应回退: %+v", m.FullVersionList)
	}
	// 没有 Chrome 版本（如 Firefox UA）：不生成。
	if m := browserUAMetadataFromUA("Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0", "", ""); m != nil {
		t.Fatalf("非 Chrome UA 不应生成元数据: %+v", m)
	}
	and := "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Mobile Safari/537.36"
	if m := browserUAMetadataFromUA(and, "", ""); m == nil || m.Platform != "Android" || !m.Mobile {
		t.Fatalf("Android = %+v", m)
	}
}
