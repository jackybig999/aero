// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"time"
)

// certRecheckInterval 是检查证书文件是否更新的最小间隔：握手热路径上不必每次都 stat。
const certRecheckInterval = 30 * time.Second

// CertReloader 给中台自带的 HTTPS 提供证书，acme.sh 续期换文件后无需重启即可生效。
// 重载失败时继续用旧证书（并在下一个间隔重试），避免续期中途的半写文件让所有握手失败。
type CertReloader struct {
	certFile, keyFile string
	now               func() time.Time

	mu        sync.Mutex
	cert      *tls.Certificate
	certMod   time.Time
	keyMod    time.Time
	checkedAt time.Time
}

// NewCertReloader 立即加载一次证书；证书或私钥无效时返回错误，让服务启动失败而不是带着坏证书运行。
func NewCertReloader(certFile, keyFile string) (*CertReloader, error) {
	if certFile == "" || keyFile == "" {
		return nil, errors.New("tls: certificate and key files are both required")
	}
	r := &CertReloader{certFile: certFile, keyFile: keyFile, now: time.Now}
	if err := r.load(); err != nil {
		return nil, err
	}
	r.checkedAt = r.now()
	return r, nil
}

func modTimeOf(path string) (time.Time, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	return fi.ModTime(), nil
}

// load 读取证书并记录文件修改时间；调用方持有 mu 或尚未共享 r。
func (r *CertReloader) load() error {
	cm, err := modTimeOf(r.certFile)
	if err != nil {
		return fmt.Errorf("tls: stat certificate: %w", err)
	}
	km, err := modTimeOf(r.keyFile)
	if err != nil {
		return fmt.Errorf("tls: stat key: %w", err)
	}
	c, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return fmt.Errorf("tls: load key pair: %w", err)
	}
	r.cert, r.certMod, r.keyMod = &c, cm, km
	return nil
}

// GetCertificate 实现 tls.Config.GetCertificate。
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := r.now(); now.Sub(r.checkedAt) >= certRecheckInterval {
		r.checkedAt = now
		cm, cerr := modTimeOf(r.certFile)
		km, kerr := modTimeOf(r.keyFile)
		// 用 !Equal 而不是 After：用 cp -p 换文件时修改时间可能不比旧的新，照样要重载。
		if cerr == nil && kerr == nil && (!cm.Equal(r.certMod) || !km.Equal(r.keyMod)) {
			// 失败不覆盖旧证书，下一个间隔再试；但要留日志，免得续期失败时无人知晓。
			if err := r.load(); err != nil {
				// 不记录 mtime：写了一半的文件写完后 mtime 可能不再变，记了就永远不会重试。
				// 日志频率由 certRecheckInterval 限制（每 30 秒最多一条）。
				log.Printf("[TLS] certificate reload failed (keeping the previous one, will retry): %v", err)
			} else {
				log.Printf("[TLS] certificate reloaded from %s", r.certFile)
			}
		}
	}
	return r.cert, nil
}

// ServerTLSConfig 返回中台 HTTPS 使用的 TLS 配置。
func (r *CertReloader) ServerTLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: r.GetCertificate}
}
