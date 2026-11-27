// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

//go:build windows

package desk

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows：用 DPAPI（当前用户）保护密钥文件内容，换用户或换机器无法解开。
func browserProtect(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("空数据")
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data))) // 释放失败无可补救
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

func browserUnprotect(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("空数据")
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data))) // 释放失败无可补救
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}
