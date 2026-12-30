//go:build !linux && !darwin && !windows

package udp

// IsTransientSendErr：其他平台暂不识别（AERO 补丁）。
func IsTransientSendErr(error) bool { return false }
