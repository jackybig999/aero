// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // 只用来核对 Google 在响应头里公布的 MD5（完整性），不作为签名或口令散列
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Chrome 与 Firefox 备用源：npmmirror 镜像 cdn.npmmirror.com（境内线路更稳）。
// 镜像不是官方来源，所以只在“已从官方取到 MD5 与大小”时才启用，下载完整个文件后再核对 MD5，不符则丢弃。
// 取不到官方 MD5（Google 不可达或响应头没有 md5）时不使用镜像，保持原有行为。

const (
	kernelMirrorHost   = "cdn.npmmirror.com"
	kernelMirrorPrefix = "/binaries/chrome-for-testing/"
	kernelOfficialHost = "storage.googleapis.com"
	kernelOfficialPath = "/chrome-for-testing-public/"
	// Firefox（Playwright 构建）：官方在 cdn.playwright.dev（Azure Blob，响应头 Content-MD5 是整个文件的 MD5），镜像在 npmmirror 的 playwright 目录下。
	kernelFirefoxHost         = "cdn.playwright.dev"
	kernelFirefoxPath         = "/builds/firefox/"
	kernelFirefoxMirrorPrefix = "/binaries/playwright/builds/firefox/"
	kernelInfoTimeout         = 6 * time.Second
)

// kernelInfo 是 Google 为某个内核包公布的大小与 MD5。
type kernelInfo struct {
	Size int64
	MD5  []byte
}

// mirrorURLFor 把官方内核地址（Chrome for Testing 或 Playwright 的 Firefox）映射到镜像地址；
// 不是这两类官方地址或映射结果没通过白名单时返回空串。
func mirrorURLFor(official string) string {
	if validateKernelURL(official) != nil {
		return ""
	}
	u, err := url.Parse(official)
	if err != nil || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	var m string
	switch {
	case strings.EqualFold(u.Hostname(), kernelOfficialHost) && strings.HasPrefix(u.Path, kernelOfficialPath):
		m = "https://" + kernelMirrorHost + kernelMirrorPrefix + strings.TrimPrefix(u.Path, kernelOfficialPath)
	case strings.EqualFold(u.Hostname(), kernelFirefoxHost) && strings.HasPrefix(u.Path, kernelFirefoxPath):
		m = "https://" + kernelMirrorHost + kernelFirefoxMirrorPrefix + strings.TrimPrefix(u.Path, kernelFirefoxPath)
	default:
		return ""
	}
	if validateMirrorURL(m) != nil {
		return ""
	}
	return m
}

// parseContentMD5 解析 Content-MD5 响应头（base64 编码的 16 字节）。
func parseContentMD5(v string) ([]byte, error) {
	sum, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
	if err != nil || len(sum) != md5.Size {
		return nil, errors.New("Content-MD5 格式无效")
	}
	return sum, nil
}

// parseGoogHash 从 X-Goog-Hash 响应头的各个值里取 md5（形如 "crc32c=…" 与 "md5=…"，可能分成多个头或逗号拼接）。
func parseGoogHash(vals []string) ([]byte, error) {
	var found []byte
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if !strings.HasPrefix(part, "md5=") {
				continue
			}
			sum, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(part, "md5="))
			if err != nil || len(sum) != md5.Size {
				return nil, errors.New("X-Goog-Hash 里的 md5 格式无效")
			}
			if found != nil && !bytes.Equal(found, sum) {
				return nil, errors.New("X-Goog-Hash 里有多个不同的 md5")
			}
			found = sum
		}
	}
	if found == nil {
		return nil, errors.New("响应头没有 md5")
	}
	return found, nil
}

// headKernelInfo 用 HEAD 向 rawURL 取大小与 MD5；不校验白名单（调用方已校验）。
func headKernelInfo(ctx context.Context, c *http.Client, rawURL string) (*kernelInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, kernelInfoTimeout)
	defer cancel()
	// 官方 MD5 只能来自请求的那个地址本身：不跟随重定向（否则最终响应可能来自别的主机，如镜像）。
	nc := *c
	nc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c = &nc
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HEAD 状态 %d", resp.StatusCode)
	}
	if resp.ContentLength <= 0 {
		return nil, errors.New("响应没有 Content-Length")
	}
	var sum []byte
	if u, perr := url.Parse(rawURL); perr == nil && strings.EqualFold(u.Hostname(), kernelFirefoxHost) {
		sum, err = parseContentMD5(resp.Header.Get("Content-MD5"))
	} else {
		sum, err = parseGoogHash(resp.Header.Values("X-Goog-Hash"))
	}
	if err != nil {
		return nil, err
	}
	return &kernelInfo{Size: resp.ContentLength, MD5: sum}, nil
}

// officialKernelInfo 向官方地址（Google 或 Playwright）取大小与 MD5，各条线路（直连、本机代理）同时试，第一个成功的为准。
func officialKernelInfo(ctx context.Context, rawURL string, clients []*http.Client) (*kernelInfo, error) {
	if err := validateKernelURL(rawURL); err != nil {
		return nil, err
	}
	u, err := url.Parse(rawURL)
	if err != nil || !(strings.EqualFold(u.Hostname(), kernelOfficialHost) || strings.EqualFold(u.Hostname(), kernelFirefoxHost)) {
		return nil, errors.New("不是官方内核地址（Google 或 Playwright）")
	}
	if len(clients) == 0 {
		return nil, errors.New("没有可用线路")
	}
	type result struct {
		info *kernelInfo
		err  error
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan result, len(clients)) // 带缓冲：提前返回后其余协程也能退出
	for _, c := range clients {
		go func() {
			info, err := headKernelInfo(ctx, c, rawURL)
			ch <- result{info, err}
		}()
	}
	var last error
	for range clients {
		r := <-ch
		if r.err == nil {
			return r.info, nil
		}
		last = r.err
	}
	return nil, last
}

// verifyFileMD5 计算文件 MD5 并与 want 比较。
func verifyFileMD5(path string, want []byte) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := md5.New() //nolint:gosec // 同 import 处说明
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("读取安装包失败: %w", err)
	}
	if !bytes.Equal(h.Sum(nil), want) {
		return errors.New("安装包 MD5 与官方公布值不符")
	}
	return nil
}
