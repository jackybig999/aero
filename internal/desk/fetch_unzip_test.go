// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func makeZip(t *testing.T, path string, files map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestUnzipArchiveProgressParallel(t *testing.T) {
	files := map[string][]byte{}
	for i := 0; i < 60; i++ {
		files[fmt.Sprintf("chrome-win64/d%d/f%d.bin", i%7, i)] = bytes.Repeat([]byte{byte(i)}, 1000+i)
	}
	files["chrome-win64/chrome.exe"] = []byte("exe")
	src := filepath.Join(t.TempDir(), "k.zip")
	makeZip(t, src, files)
	dest := t.TempDir()

	var mu sync.Mutex
	last, calls := 0, 0
	err := unzipArchiveProgress(src, dest, func(done, total int) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if total != len(files) {
			t.Errorf("total = %d", total)
		}
		last = max(last, done)
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != len(files) || last != len(files) {
		t.Errorf("进度回调 %d 次、最大 %d，期望都是 %d", calls, last, len(files))
	}
	for name, want := range files {
		got, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(name)))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s 内容不符: %v", name, err)
		}
	}
}

func TestUnzipArchiveRejectsZipSlipBeforeWritingAnything(t *testing.T) {
	src := filepath.Join(t.TempDir(), "evil.zip")
	makeZip(t, src, map[string][]byte{"ok/a.txt": []byte("a"), "../escape.txt": []byte("x")})
	parent := t.TempDir()
	dest := filepath.Join(parent, "out")
	if err := os.Mkdir(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unzipArchiveProgress(src, dest, nil); err == nil {
		t.Fatal("路径越界的条目应被拒绝")
	}
	if _, err := os.Stat(filepath.Join(parent, "escape.txt")); err == nil {
		t.Fatal("不应写出目标目录之外")
	}
}

func TestUnzipArchiveRejectsDuplicateEntries(t *testing.T) {
	src := filepath.Join(t.TempDir(), "dup.zip")
	f, err := os.Create(src)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for i := 0; i < 2; i++ {
		w, _ := zw.Create("a/same.bin")
		_, _ = w.Write([]byte{byte(i)})
	}
	_ = zw.Close()
	_ = f.Close()
	if err := unzipArchiveProgress(src, t.TempDir(), nil); err == nil {
		t.Fatal("重名条目应被拒绝")
	}
}
