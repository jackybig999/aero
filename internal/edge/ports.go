// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import "slices"

// StandardCandidatePorts defines the authoritative candidate port pool
// for AERO edge multi-port listening, subscription generation, and fallback probing.
//
// Ordering is strictly preserved:
// Tier 1 (standard HTTPS alternate ports): 2083, 2087, 8443, 2053, 2096, 10443
// Tier 2 (autonomous high-range anti-blocking candidates): 24443, 34443, 44443
//
// In accordance with Rule 4 (zero cross-system imports), this slice is defined
// independently in package edge and package client, with parity strictly enforced
// by unit tests.
var StandardCandidatePorts = []int{2083, 2087, 8443, 2053, 2096, 10443, 24443, 34443, 44443}

// isTablePort 报告 p 能否作节点主端口：443 或固定端口表内（ADR-0005、ADR-0034）。
// 订阅不带端口，客户端与中台只在这些端口上找节点。
func isTablePort(p int) bool { return p == 443 || slices.Contains(StandardCandidatePorts, p) }
