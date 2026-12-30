// Package monotime 把内部单调时钟类型公开给外部拥塞控制模块（AERO 补丁）。
package monotime

import "github.com/quic-go/quic-go/internal/monotime"

type Time = monotime.Time

func Now() Time { return monotime.Now() }
