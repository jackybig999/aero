// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// checkECH 是 aero-edge check 的 ECH 预检，判定条件与启动（setupECH）一致：预检不报 FAIL，启动就不会因 ECH 失败。
// 只读：不创建密钥文件，不改任何东西。domain 是节点域名（已规范化）。
func checkECH(cfg ServerConfig, domain string, now time.Time) []CheckItem {
	var out []CheckItem
	add := func(level, name, format string, a ...any) {
		out = append(out, CheckItem{level, name, fmt.Sprintf(format, a...)})
	}
	if !cfg.ECHEnabled {
		if strings.TrimSpace(cfg.ECH) != "" {
			add("WARN", "ech", "off, but the config key \"ech\" is set: it is ignored and never published (ECH config comes from the node's own keys; see ech_enabled)")
		} else {
			add("OK", "ech", "off (ech_enabled=false)")
		}
		return out
	}
	if strings.TrimSpace(cfg.ECHPublicName) == "" {
		add("FAIL", "ech", "ech_enabled requires ech_public_name (a domain you hold a valid certificate for)")
		return out
	}
	name, err := normalizeECHPublicName(cfg.ECHPublicName)
	if err != nil {
		add("FAIL", "ech", "%v", err)
		return out
	}
	if inner := normalizeCertDomain(domain); inner != "" && strings.EqualFold(inner, name) {
		add("FAIL", "ech", "ech_public_name %q must differ from the node domain", name)
		return out
	}

	certFile, keyFile := cfg.ECHPublicCertFile, cfg.ECHPublicKeyFile
	if certFile == "" || keyFile == "" {
		dirs := echSystemCertDirs()
		c, ok := findSystemCert(dirs, name, now)
		if !ok {
			add("FAIL", "ech", "no valid certificate found for the ECH public name %q in %s (issue one with acme.sh/certbot, or set ech_public_cert/ech_public_key)", name, strings.Join(dirs, ", "))
			return out
		}
		certFile, keyFile = c.CertFile, c.KeyFile
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		add("FAIL", "ech", "load certificate for ECH public name %q: %v", name, err)
		return out
	}
	if err := validatePublicCert(&pair, name, normalizeCertDomain(domain), now); err != nil {
		add("FAIL", "ech", "certificate %s for ECH public name %q is not usable: %v", certFile, name, err)
		return out
	}
	add("OK", "ech", "on, outer name %q, certificate %s", name, certFile)
	out = append(out, checkECHKeys(cfg, name)...)
	return out
}

// checkECHKeys 只读地检查数据目录里的 ech_keys.json。
func checkECHKeys(cfg ServerConfig, name string) []CheckItem {
	dataDir := cfg.DataDir
	if dataDir == "" {
		dataDir = "/var/lib/aero"
	}
	path := filepath.Join(dataDir, echKeysFileName)
	add := func(level, format string, a ...any) []CheckItem {
		return []CheckItem{{level, "ech_keys", fmt.Sprintf(format, a...)}}
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return add("OK", "%s does not exist yet: a key will be generated at start", path)
	}
	if err != nil {
		return add("FAIL", "read %s: %v", path, err)
	}
	var file echKeyFile
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Keys) == 0 {
		return add("FAIL", "%s is corrupt or empty; edge will refuse to start (fix or remove it; removing it invalidates ECH configs already published in subscriptions)", path)
	}
	seen := map[uint8]bool{}
	for i, r := range file.Keys {
		if _, _, err := r.validate(); err != nil {
			return add("FAIL", "%s: key #%d is invalid: %v", path, i, err)
		}
		if seen[r.ID] {
			return add("FAIL", "%s: key #%d reuses config id %d", path, i, r.ID)
		}
		seen[r.ID] = true
	}
	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
		return add("WARN", "%s has permissions %v, should be 0600 (edge tightens it at start)", path, fi.Mode().Perm())
	}
	if cur := file.Keys[len(file.Keys)-1]; cur.PublicName != name {
		return add("WARN", "current key was made for outer name %q, not %q: a new key will be generated at start; old keys keep decrypting but only clients that refresh the subscription get the new config", cur.PublicName, name)
	}
	return add("OK", "%s: %d key(s), current outer name %q", path, len(file.Keys), name)
}
