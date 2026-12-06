package client

import "testing"

// 保活间隔必须落在 [10s, 15s) 且不是常量（否则等于没改）。
func TestKeepAlivePeriodJitterRange(t *testing.T) {
	seen := map[int64]bool{}
	for i := 0; i < 200; i++ {
		d := keepAlivePeriod()
		if d < keepAlivePeriodMin || d >= keepAlivePeriodMax {
			t.Fatalf("保活间隔 %v 超出 [%v, %v)", d, keepAlivePeriodMin, keepAlivePeriodMax)
		}
		seen[int64(d)] = true
	}
	if len(seen) < 20 {
		t.Fatalf("200 次只出现 %d 种取值，抖动没有生效", len(seen))
	}
}
