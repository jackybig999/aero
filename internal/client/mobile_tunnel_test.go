// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import "testing"

func TestGlobalMobileWebRTCActive(t *testing.T) {
	SetGlobalMobileWebRTCActive(false)
	if GetGlobalMobileWebRTCActive() {
		t.Fatal("expected false")
	}
	SetGlobalMobileWebRTCActive(true)
	if !GetGlobalMobileWebRTCActive() {
		t.Fatal("expected true")
	}
}
