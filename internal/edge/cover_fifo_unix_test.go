//go:build unix

package edge

import (
	"syscall"
	"testing"
)

// mkfifo 在 path 建一个没有写端的命名管道。
func mkfifo(t *testing.T, path string) string {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
