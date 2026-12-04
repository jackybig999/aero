// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
package sub

import (
	"math"
	"testing"
)

// 含税退款额折算到订单金额口径（LemonSqueezy 累计已退额、Creem 退款额共用）。
func TestPayFix_LS_CumulativeRefundScaling(t *testing.T) {
	cases := []struct{ refunded, subtotal, total, want int64 }{
		{0, 999, 1099, 0},
		{-5, 999, 1099, 0},
		{1099, 999, 1099, 999},
		{5000, 999, 1099, 999}, // 超过 total 截断
		{500, 999, 0, 500},     // total 缺失不折算
		{500, 999, 999, 500},   // 无税
		{800, 1000, 800, 1000}, // 折扣单（实付低于金额）全额退款：按金额全额
		{400, 1000, 800, 500},  // 折扣单部分退款按比例放大
		{500, 0, 1099, 500},    // 金额缺失不折算
		{math.MaxInt64 - 1, math.MaxInt64 - 2, math.MaxInt64, math.MaxInt64 - 3}, // 大数不溢出
	}
	for _, c := range cases {
		if got := netRefundCents(c.refunded, c.subtotal, c.total); got != c.want {
			t.Fatalf("netRefundCents(%d,%d,%d)=%d, want %d", c.refunded, c.subtotal, c.total, got, c.want)
		}
	}
}
