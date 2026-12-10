// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// echRuntime 是服务端 ECH 的运行时状态（ech_enabled=true 时才存在）。
//
// 外层名（public_name）必须是本机真有证书、能打开一个正常页面的域名：
//   - ECH 被接受时握手用内层名（节点名）的证书；
//   - 客户端的 ECH 配置过期（被拒）或探测者直接用外层名做 SNI 时，握手用外层名的证书，
//     客户端凭它验证服务端并拿到 retry 配置，探测者看到的是一个普通的、证书有效的站点。
//
// 所以启动时就要求外层名的证书存在且有效；缺证书直接启动失败，不带着半残配置运行（半残本身就是指纹）。
type echRuntime struct {
	keys       *ECHKeys
	publicName string
	publicCert *DynamicCertLoader
	innerName  string // 节点域名（规范化后），重载外层名证书时用来复查
	autoFound  bool   // 外层名证书是在 acme.sh/certbot 目录里自动找到的（续期可能换目录，重载时要重新查找）

	leafMu   sync.Mutex
	leafRaw  []byte
	leafCert *x509.Certificate
}

// echSystemCertDirs 返回查找外层名证书的目录；声明为变量只是为了让测试不依赖宿主机的 acme.sh/certbot 目录。
var echSystemCertDirs = systemCertDirs

// setupECH 按配置准备 ECH；未开启返回 (nil, nil)。成功时把密钥写进 cfg.EncryptedClientHelloKeys，
// 之后 Server.Start 沿用原有的赋值路径；ech_enabled 与显式传入的 EncryptedClientHelloKeys 同时给出时，以 ech_enabled 生成的为准。
// 调用者必须已持有数据目录的实例锁（见 LoadOrCreateECHKeys）。
func setupECH(cfg *ServerConfig, dataDir string, now time.Time) (*echRuntime, error) {
	if !cfg.ECHEnabled {
		return nil, nil
	}
	if strings.TrimSpace(cfg.ECHPublicName) == "" {
		return nil, fmt.Errorf("ech_enabled requires ech_public_name (a domain you hold a valid certificate for, serving as the outer name)")
	}
	name, err := normalizeECHPublicName(cfg.ECHPublicName)
	if err != nil {
		return nil, err
	}
	if inner := normalizeCertDomain(cfg.Domain); inner != "" && strings.EqualFold(inner, name) {
		return nil, fmt.Errorf("ech_public_name %q must differ from the node domain (the outer name is what the network sees, the node domain stays encrypted)", name)
	}

	certFile, keyFile := cfg.ECHPublicCertFile, cfg.ECHPublicKeyFile
	autoFound := false
	if certFile == "" || keyFile == "" {
		dirs := echSystemCertDirs()
		c, ok := findSystemCert(dirs, name, now)
		if !ok {
			return nil, fmt.Errorf("ech_enabled: no valid certificate found for the ECH public name %q in %s; "+
				"issue one with acme.sh/certbot or set ech_public_cert/ech_public_key "+
				"(a wildcard certificate also covers the node name, but then the outer name and the node name share a registered domain, which stays visible to the network)",
				name, strings.Join(dirs, ", "))
		}
		certFile, keyFile = c.CertFile, c.KeyFile
		autoFound = true
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("ech_enabled: load certificate for ECH public name %q: %w", name, err)
	}
	inner := normalizeCertDomain(cfg.Domain)
	if err := validatePublicCert(&pair, name, inner, now); err != nil {
		return nil, fmt.Errorf("ech_enabled: certificate %s for ECH public name %q is not usable: %w", certFile, name, err)
	}

	keys, err := LoadOrCreateECHKeys(dataDir, name, now)
	if err != nil {
		return nil, err
	}
	cfg.EncryptedClientHelloKeys = keys.Keys
	return &echRuntime{keys: keys, publicName: name, publicCert: NewDynamicCertLoader(certFile, keyFile, &pair), innerName: inner, autoFound: autoFound}, nil
}

// leafOf 返回证书的叶子（带一份按原始字节的缓存：证书续期换文件后字节变化，缓存自动失效）。
func (r *echRuntime) leafOf(c *tls.Certificate) *x509.Certificate {
	if c == nil || len(c.Certificate) == 0 {
		return nil
	}
	if c.Leaf != nil { // Go 1.23 起 LoadX509KeyPair 已填好
		return c.Leaf
	}
	r.leafMu.Lock()
	defer r.leafMu.Unlock()
	if r.leafCert != nil && bytes.Equal(r.leafRaw, c.Certificate[0]) {
		return r.leafCert
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return nil
	}
	r.leafRaw, r.leafCert = c.Certificate[0], leaf
	return leaf
}

// reload 重新加载外层名证书；自动查找到的证书先重新查找（续期可能换了目录）。外层名证书过期本身就是指纹，
// 所以它与节点证书一起重载。
func (r *echRuntime) reload(now time.Time) error {
	if r == nil {
		return nil
	}
	certFile, keyFile := r.publicCert.Files()
	if r.autoFound {
		if c, ok := findSystemCert(echSystemCertDirs(), r.publicName, now); ok {
			certFile, keyFile = c.CertFile, c.KeyFile
		}
	}
	// 新证书不合格（过期、不覆盖外层名、明文列出节点名）就保留旧证书并报错，不让它悄悄上线
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	if err := validatePublicCert(&pair, r.publicName, r.innerName, now); err != nil {
		return fmt.Errorf("new certificate %s is not usable, keeping the current one: %w", certFile, err)
	}
	return r.publicCert.Reload(certFile, keyFile)
}

// selectCertificate 在原有的证书选择外加一层，决定握手出示哪张证书：
//   - SNI 等于外层名 → 外层名证书；
//   - SNI 为空（IP 直连）或节点证书不覆盖该 SNI（扫描器随便填的名字）→ 外层名证书：节点证书的 SAN 里有节点名，
//     不能发给任意来访者；
//   - 其余（节点名、节点证书通配符覆盖的名字）→ 节点证书，旧客户端与未开 ECH 时一样。
//
// 因此开启 ECH 时，订阅里的 SNI 必须是节点证书覆盖的名字（默认就是节点域名）；手工改成别的名字会拿到外层名证书而握手失败。
//
// ECH 被接受时 Go 交给 GetCertificate 的 ServerName 是内层名，所以走节点证书。
func (r *echRuntime) selectCertificate(main func(*tls.ClientHelloInfo) (*tls.Certificate, error)) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if r == nil {
		return main
	}
	return func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		sni := strings.TrimSuffix(h.ServerName, ".")
		if sni == "" || strings.EqualFold(sni, r.publicName) {
			return r.publicCert.GetCertificate(h)
		}
		c, err := main(h)
		if err != nil {
			return nil, err
		}
		if leaf := r.leafOf(c); leaf == nil || leaf.VerifyHostname(sni) != nil {
			return r.publicCert.GetCertificate(h)
		}
		return c, nil
	}
}

// validatePublicCert 检查外层名证书：在 now 有效、覆盖外层名；其 SAN 里不得明文列出节点名（非通配），
// 否则任何连外层名的人都能读到节点名，ECH 就白做了。启动与显式重载共用这一组检查。
func validatePublicCert(pair *tls.Certificate, name, inner string, now time.Time) error {
	if err := checkCertCovers(pair, name, now); err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	if inner != "" {
		for _, n := range leaf.DNSNames {
			if strings.EqualFold(n, inner) {
				return fmt.Errorf("it lists the node domain %q explicitly; anyone connecting to the outer name would read it. "+
					"Use a separate certificate, or a wildcard certificate", inner)
			}
		}
	}
	return nil
}

// checkCertCovers 检查证书在 now 有效且覆盖 name（含通配符）。
func checkCertCovers(pair *tls.Certificate, name string, now time.Time) error {
	if len(pair.Certificate) == 0 {
		return errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fmt.Errorf("outside its validity period (%s to %s)", leaf.NotBefore.Format(time.RFC3339), leaf.NotAfter.Format(time.RFC3339))
	}
	return leaf.VerifyHostname(name)
}
