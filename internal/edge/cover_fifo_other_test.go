//go:build !unix

package edge

import "testing"

// mkfifo 在没有命名管道的平台上返回一个不存在的路径（同样应报错）。
func mkfifo(_ *testing.T, path string) string { return path }
