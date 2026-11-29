// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestMirrorURLFor(t *testing.T) {
	official := "https://storage.googleapis.com/chrome-for-testing-public/158.0.8127.88/win64/chrome-win64.zip"
	want := "https://cdn.npmmirror.com/binaries/chrome-for-testing/158.0.8127.88/win64/chrome-win64.zip"
	if got := mirrorURLFor(official); got != want {
		t.Fatalf("mirrorURLFor = %q, 期望 %q", got, want)
	}
	if got := mirrorURLFor(getChromeCfTDownloadURL("158.0.8127.88")); got == "" {
		t.Error("代码生成的官方地址应能映射")
	}
	for _, bad := range []string{
		"", "https://evil.example.com/chrome-for-testing-public/1/a.zip",
		"https://cdn.npmmirror.com/binaries/chrome-for-testing/1/a.zip",          // 已经是镜像
		"https://cdn.playwright.dev/builds/chromium/1549/chromium-win64.zip",     // 官方主机但不是 Firefox 路径
		"https://playwright.azureedge.net/builds/firefox/1549/firefox-win64.zip", // 已退役的旧主机不映射
		"https://cdn.playwright.dev/builds/firefox/1549/firefox-win64.zip?x=1",
		"http://storage.googleapis.com/chrome-for-testing-public/1/a.zip",
		official + "?x=1", official + "#f",
		"https://storage.googleapis.com/chrome-for-testing-public/../evil/a.zip",
	} {
		if got := mirrorURLFor(bad); got != "" {
			t.Errorf("mirrorURLFor(%q) = %q, 应为空", bad, got)
		}
	}
	ffOfficial := "https://cdn.playwright.dev/builds/firefox/1549/firefox-win64.zip"
	ffWant := "https://cdn.npmmirror.com/binaries/playwright/builds/firefox/1549/firefox-win64.zip"
	if got := mirrorURLFor(ffOfficial); got != ffWant {
		t.Errorf("Firefox mirrorURLFor = %q, 期望 %q", got, ffWant)
	}
	if err := validateMirrorURL(ffWant); err != nil || validateKernelURL(ffWant) == nil {
		t.Errorf("Firefox 镜像地址应只通过镜像白名单: %v", err)
	}
	if err := validateMirrorURL(want); err != nil {
		t.Errorf("镜像地址应通过镜像白名单: %v", err)
	}
	// 镜像不在入口白名单里：前端传入的下载地址与官方源的重定向都不能指向镜像（否则可绕过官方 MD5 门槛）。
	if validateKernelURL(want) == nil {
		t.Error("入口白名单不应放行镜像地址")
	}
	mk := func(u string) *http.Request { r, _ := http.NewRequest(http.MethodGet, u, nil); return r }
	if checkKernelRedirect(mk(want), nil) == nil {
		t.Error("官方源的重定向不应能跳到镜像")
	}
	if checkMirrorRedirect(mk(want), nil) != nil {
		t.Error("镜像线路内部的重定向应放行")
	}
	if checkMirrorRedirect(mk("https://evil.example.com/binaries/chrome-for-testing/1/a.zip"), nil) == nil {
		t.Error("镜像线路重定向到其他主机应被拒绝")
	}
	for _, bad := range []string{
		"https://cdn.npmmirror.com/other/a.zip",
		"https://cdn.npmmirror.com/binaries/chrome-for-testing/../x/a.zip",
		"https://cdn.npmmirror.com:8443/binaries/chrome-for-testing/1/a.zip",
		"https://npmmirror.com/binaries/chrome-for-testing/1/a.zip",
	} {
		if validateMirrorURL(bad) == nil {
			t.Errorf("%s 应被白名单拒绝", bad)
		}
	}
}

func TestParseGoogHash(t *testing.T) {
	sum := md5.Sum([]byte("hello"))
	b64 := base64.StdEncoding.EncodeToString(sum[:])
	for name, vals := range map[string][]string{
		"分成两个头": {"crc32c=jvwbzQ==", "md5=" + b64},
		"逗号拼接":  {"crc32c=jvwbzQ==, md5=" + b64},
	} {
		got, err := parseGoogHash(vals)
		if err != nil || string(got) != string(sum[:]) {
			t.Errorf("%s: got %x err %v", name, got, err)
		}
	}
	other := md5.Sum([]byte("world"))
	for name, vals := range map[string][]string{
		"多个不同 md5": {"md5=" + b64, "md5=" + base64.StdEncoding.EncodeToString(other[:])},
		"没有头":      nil, "只有 crc": {"crc32c=jvwbzQ=="}, "base64 无效": {"md5=!!!"}, "长度不对": {"md5=" + base64.StdEncoding.EncodeToString([]byte("short"))},
	} {
		if _, err := parseGoogHash(vals); err == nil {
			t.Errorf("%s 应报错", name)
		}
	}
}

func TestHeadKernelInfoAndOfficial(t *testing.T) {
	body := []byte("0123456789")
	sum := md5.Sum(body)
	b64 := base64.StdEncoding.EncodeToString(sum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("应为 HEAD，得到 %s", r.Method)
		}
		if r.URL.Path == "/nohash" {
			w.Header().Set("Content-Length", "10")
			return
		}
		w.Header().Add("X-Goog-Hash", "crc32c=jvwbzQ==")
		w.Header().Add("X-Goog-Hash", "md5="+b64)
		w.Header().Set("Content-Length", "10")
	}))
	defer srv.Close()
	info, err := headKernelInfo(context.Background(), srv.Client(), srv.URL+"/x")
	if err != nil || info.Size != 10 || string(info.MD5) != string(sum[:]) {
		t.Fatalf("info=%+v err=%v", info, err)
	}
	if _, err := headKernelInfo(context.Background(), srv.Client(), srv.URL+"/nohash"); err == nil {
		t.Error("没有 md5 应报错")
	}
	// HEAD 不跟随重定向：重定向到别处（如镜像）时取不到 MD5，而不是采用目标的响应头。
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("X-Goog-Hash", "md5="+b64)
		w.Header().Set("Content-Length", "10")
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
	defer redir.Close()
	if _, err := headKernelInfo(context.Background(), redir.Client(), redir.URL+"/x"); err == nil {
		t.Error("重定向响应不应被当作官方 MD5 来源")
	}
	// 非官方地址不发请求。
	if _, err := officialKernelInfo(context.Background(), srv.URL+"/x", []*http.Client{srv.Client()}); err == nil {
		t.Error("非官方地址应被拒绝")
	}
	if _, err := officialKernelInfo(context.Background(), "https://cdn.npmmirror.com/binaries/chrome-for-testing/1/a.zip", nil); err == nil {
		t.Error("镜像地址不能当作官方 MD5 来源")
	}
}

func TestVerifyFileMD5(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.zip")
	if err := os.WriteFile(p, []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := md5.Sum([]byte("abc"))
	if err := verifyFileMD5(p, sum[:]); err != nil {
		t.Errorf("相符应通过: %v", err)
	}
	bad := md5.Sum([]byte("abd"))
	if err := verifyFileMD5(p, bad[:]); err == nil {
		t.Error("不符应报错")
	}
	if err := verifyFileMD5(p+".none", sum[:]); err == nil {
		t.Error("文件不存在应报错")
	}
}

func TestParseContentMD5(t *testing.T) {
	// Playwright CDN 实测响应头：Content-MD5: NiJVPPvr7As5C0Yz1esCLQ==
	sum, err := parseContentMD5("NiJVPPvr7As5C0Yz1esCLQ==")
	if err != nil || len(sum) != 16 {
		t.Fatalf("解析失败: %v %x", err, sum)
	}
	for _, bad := range []string{"", "!!!", "AAAA"} {
		if _, err := parseContentMD5(bad); err == nil {
			t.Errorf("%q 应报错", bad)
		}
	}
}
