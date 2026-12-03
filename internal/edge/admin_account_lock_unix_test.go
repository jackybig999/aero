//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// 子进程辅助：由 TestAdminAccountLock* 以环境变量启动，模拟命令行 `aero-edge admin passwd` 这一独立进程。
const (
	adminLockHelperModeEnv = "AERO_TEST_ADMIN_LOCK_MODE" // hold：持锁直到 stdin 关闭；write：改密码 N 次
	adminLockHelperDirEnv  = "AERO_TEST_ADMIN_LOCK_DIR"
	adminLockHelperNEnv    = "AERO_TEST_ADMIN_LOCK_N"
)

func TestAdminAccountLockHelperProcess(t *testing.T) {
	mode, dir := os.Getenv(adminLockHelperModeEnv), os.Getenv(adminLockHelperDirEnv)
	if mode == "" || dir == "" {
		t.Skip("仅作为子进程辅助运行")
	}
	switch mode {
	case "hold":
		unlock, err := lockAdminAccountFile(filepath.Join(dir, adminAccountLockFile), 5*time.Second)
		if err != nil {
			fmt.Println("ERR", err)
			os.Exit(3)
		}
		fmt.Println("LOCKED")
		_, _ = io.Copy(io.Discard, os.Stdin) // 父进程关闭 stdin 后释放
		unlock()
	case "write":
		n, _ := strconv.Atoi(os.Getenv(adminLockHelperNEnv))
		st := OpenAdminAccountStore(dir)
		for i := 0; i < n; i++ {
			if _, err := st.SetPassword(fmt.Sprintf("ChildProcessPass#%02d", i)); err != nil {
				fmt.Println("ERR", err)
				os.Exit(3)
			}
		}
		fmt.Println("DONE")
	}
	os.Exit(0)
}

func adminLockHelperCmd(t *testing.T, mode, dir string, n int) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestAdminAccountLockHelperProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(),
		adminLockHelperModeEnv+"="+mode,
		adminLockHelperDirEnv+"="+dir,
		adminLockHelperNEnv+"="+strconv.Itoa(n),
	)
	return cmd
}

// 另一个进程持有账号锁时，本进程改密码必须等待，超时返回 ErrAdminAccountLockTimeout 且不改动账号；
// 对方释放后能正常写入。证明锁是跨进程的，而不只是进程内互斥。
func TestAdminAccountLockCrossProcessExclusion(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := OpenAdminAccountStore(dir).Init(); err != nil {
		t.Fatal(err)
	}
	cmd := adminLockHelperCmd(t, "hold", dir, 0)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close(); _ = cmd.Wait() }()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "LOCKED\n" {
		t.Fatalf("子进程未拿到锁: %q %v", line, err)
	}

	st := &fileAdminAccountStore{dir: dir, lockTimeout: 200 * time.Millisecond}
	if _, err := st.SetPassword("BlockedPassword#1"); !errors.Is(err, ErrAdminAccountLockTimeout) {
		t.Fatalf("对方持锁时 SetPassword 应超时，got %v", err)
	}
	if acct, err := st.Load(); err != nil || acct.Epoch != 1 {
		t.Fatalf("超时后账号不应被改动: %+v %v", acct, err)
	}

	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("子进程退出异常: %v", err)
	}
	st.lockTimeout = 5 * time.Second
	if ep, err := st.SetPassword("UnblockedPassword#2"); err != nil || ep != 2 {
		t.Fatalf("释放后 SetPassword = (%d, %v), want (2, nil)", ep, err)
	}
}

// 子进程（模拟命令行）与本进程里两个独立实例（模拟服务）同时改密码：全部成功、epoch 互不相同、
// 最终 epoch 等于写入总次数 + 1（不丢更新），且最终密码属于拿到最大 epoch 的那次写入。
func TestAdminAccountLockConcurrentWritersNoLostUpdate(t *testing.T) {
	dir := t.TempDir()
	a, b := OpenAdminAccountStore(dir), OpenAdminAccountStore(dir)
	if _, _, err := a.Init(); err != nil {
		t.Fatal(err)
	}
	const childN, localN = 3, 4
	child := adminLockHelperCmd(t, "write", dir, childN)
	out := make(chan string, 1)
	go func() {
		raw, err := child.CombinedOutput()
		if err != nil {
			out <- fmt.Sprintf("child error %v: %s", err, raw)
			return
		}
		out <- string(raw)
	}()

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		seen = map[int64]string{}
	)
	for i := 0; i < localN; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st := a
			if i%2 == 1 {
				st = b
			}
			pass := fmt.Sprintf("LocalProcessPass#%02d", i)
			ep, err := st.SetPassword(pass)
			if err != nil {
				t.Errorf("SetPassword: %v", err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if prev, dup := seen[ep]; dup {
				t.Errorf("epoch %d 被 %q 与 %q 同时拿到：并发写互相覆盖", ep, prev, pass)
			}
			seen[ep] = pass
		}(i)
	}
	wg.Wait()
	if res := <-out; res == "" || !strings.Contains(res, "DONE\n") {
		t.Fatalf("子进程未完成: %s", res)
	}

	acct, err := a.Load()
	if err != nil {
		t.Fatal(err)
	}
	if want := int64(1 + childN + localN); acct.Epoch != want {
		t.Fatalf("最终 epoch = %d, want %d：有写入丢失", acct.Epoch, want)
	}
	if pass, ok := seen[acct.Epoch]; ok {
		if ok2, _, err := a.Verify(acct.Username, pass); err != nil || !ok2 {
			t.Fatalf("最终密码应为最后一次写入 %q", pass)
		}
	}
}
