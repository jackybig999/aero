//go:build windows

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Windows：给浏览器窗口加“AERO · 环境名”标题前缀与按环境着色的图标。
// 只改窗口本身（标题栏与任务栏），不改网页内容，网页读不到。浏览器每次更新标题后，下一个轮询周期会重新加上前缀。

var (
	brandUser32               = syscall.NewLazyDLL("user32.dll")
	procEnumWindows           = brandUser32.NewProc("EnumWindows")
	procGetWindowThreadProcID = brandUser32.NewProc("GetWindowThreadProcessId")
	procIsWindowVisible       = brandUser32.NewProc("IsWindowVisible")
	procGetWindow             = brandUser32.NewProc("GetWindow")
	procGetClassNameW         = brandUser32.NewProc("GetClassNameW")
	procGetWindowTextLengthW  = brandUser32.NewProc("GetWindowTextLengthW")
	procGetWindowTextW        = brandUser32.NewProc("GetWindowTextW")
	procSetWindowTextW        = brandUser32.NewProc("SetWindowTextW")
	procSendMessageW          = brandUser32.NewProc("SendMessageW")
	procCreateIconFromRes     = brandUser32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon           = brandUser32.NewProc("DestroyIcon")
)

const (
	wmSetIcon   = 0x0080
	iconSmall   = 0
	iconBig     = 1
	gwOwner     = 4
	titleSuffix = " - Google Chrome for Testing"
)

// browserDescendantPIDs 返回 root 及其所有后代进程的 PID（Chrome / Firefox 的窗口属于它们的子进程树）。
func browserDescendantPIDs(root uint32) map[uint32]bool {
	set := map[uint32]bool{root: true}
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return set
	}
	defer syscall.CloseHandle(snap)
	parents := map[uint32]uint32{}
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	if syscall.Process32First(snap, &e) != nil {
		return set
	}
	for {
		parents[e.ProcessID] = e.ParentProcessID
		if syscall.Process32Next(snap, &e) != nil {
			break
		}
	}
	for changed := true; changed; {
		changed = false
		for pid, ppid := range parents {
			if !set[pid] && set[ppid] {
				set[pid] = true
				changed = true
			}
		}
	}
	return set
}

func brandWindowText(hwnd uintptr) string {
	n, _, _ := procGetWindowTextLengthW.Call(hwnd)
	if n == 0 {
		return ""
	}
	buf := make([]uint16, n+1)
	procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), n+1)
	return syscall.UTF16ToString(buf)
}

func brandMakeIcon(pngBytes []byte, size int) uintptr {
	h, _, _ := procCreateIconFromRes.Call(uintptr(unsafe.Pointer(&pngBytes[0])), uintptr(len(pngBytes)), 1, 0x00030000, uintptr(size), uintptr(size), 0)
	return h
}

// browserBrandWindows 在 done 关闭前周期性地给 rootPID 进程树里的浏览器顶层窗口加标题前缀与图标。
func browserBrandWindows(rootPID int, b BrowserBrand, done <-chan struct{}) {
	if rootPID <= 0 {
		return
	}
	prefix := "AERO · " + b.Name + " | "
	big, small := brandMakeIcon(browserBrandIconPNG(32, b.Accent), 32), brandMakeIcon(browserBrandIconPNG(16, b.Accent), 16)
	defer func() {
		for _, h := range []uintptr{big, small} {
			if h != 0 {
				procDestroyIcon.Call(h) // 窗口随浏览器退出，句柄由我们负责释放
			}
		}
	}()
	st := &brandEnumState{prefix: prefix, big: big, small: small, iconed: map[uintptr]bool{}}
	ticker := time.NewTicker(700 * time.Millisecond)
	defer ticker.Stop()
	for {
		st.pids = browserDescendantPIDs(uint32(rootPID))
		brandEnumOnce(st)
		select {
		case <-done:
			return
		case <-ticker.C:
		}
	}
}

// brandEnumState 是一轮 EnumWindows 要读写的状态；回调只通过包级指针拿到它。
type brandEnumState struct {
	prefix     string
	big, small uintptr
	pids       map[uint32]bool
	iconed     map[uintptr]bool
}

var (
	brandEnumMu  sync.Mutex      // 同一时刻只让一个环境的轮询占用回调
	brandEnumCur *brandEnumState // 持有 brandEnumMu 时才可读写
	// syscall.NewCallback 创建的回调不会被回收（总数有上限）：整个进程只建一次，每个环境共用。
	brandEnumCB = syscall.NewCallback(brandEnumProc)
)

// brandEnumOnce 对 st 做一轮窗口枚举。
func brandEnumOnce(st *brandEnumState) {
	brandEnumMu.Lock()
	brandEnumCur = st
	procEnumWindows.Call(brandEnumCB, 0)
	brandEnumCur = nil
	brandEnumMu.Unlock()
}

func brandEnumProc(hwnd uintptr, _ uintptr) uintptr {
	st := brandEnumCur
	if st == nil {
		return 0
	}
	var pid uint32
	procGetWindowThreadProcID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if !st.pids[pid] {
		return 1
	}
	if vis, _, _ := procIsWindowVisible.Call(hwnd); vis == 0 {
		return 1
	}
	if owner, _, _ := procGetWindow.Call(hwnd, gwOwner); owner != 0 {
		return 1
	}
	cls := make([]uint16, 64)
	procGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&cls[0])), 64)
	if c := syscall.UTF16ToString(cls); c != "Chrome_WidgetWin_1" && c != "MozillaWindowClass" {
		return 1
	}
	if !st.iconed[hwnd] {
		if st.small != 0 {
			procSendMessageW.Call(hwnd, wmSetIcon, iconSmall, st.small)
		}
		if st.big != 0 {
			procSendMessageW.Call(hwnd, wmSetIcon, iconBig, st.big)
		}
		st.iconed[hwnd] = true
	}
	text := brandWindowText(hwnd)
	if text == "" || strings.HasPrefix(text, st.prefix) {
		return 1
	}
	text = strings.TrimSuffix(text, titleSuffix)
	text = strings.TrimSuffix(text, " - Chromium")
	if p, err := syscall.UTF16PtrFromString(st.prefix + text); err == nil {
		procSetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(p)))
	}
	return 1
}
