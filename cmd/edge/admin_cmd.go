// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/aero-protocol/aero/internal/edge"
)

func adminCmd(args []string) int { return runAdminCmd(args, os.Stdin, os.Stdout, os.Stderr) }

func runAdminCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: aero-edge admin <init|passwd|rename 新用户名|show> [-data-dir DIR] [-config FILE]")
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("admin "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", "", "edge data directory")
	configPath := fs.String("config", "", "edge config file")
	useStdin := false
	if sub == "passwd" {
		fs.BoolVar(&useStdin, "stdin", false, "read new password from stdin")
	}
	want := 0
	if sub == "rename" {
		want = 1
	}
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != want {
		if fs.NArg() != want {
			fmt.Fprintln(stderr, "admin: wrong number of arguments")
		}
		return 2
	}
	dir, err := resolveDataDir(*dataDir, *configPath)
	if err != nil {
		fmt.Fprintf(stderr, "admin %s: %v\n", sub, err)
		return 1
	}
	store := edge.OpenAdminAccountStore(dir)
	switch sub {
	case "init":
		if err = os.MkdirAll(dir, 0o755); err == nil {
			var u, p string
			if u, p, err = store.Init(); err == nil {
				fmt.Fprintf(stdout, "ADMIN_USERNAME=%s\nADMIN_PASSWORD=%s\n", u, p)
				return 0
			}
		}
		if errors.Is(err, edge.ErrAdminAccountExists) {
			err = errors.New("已初始化；改密码用 passwd，查看用户名用 show")
		}
	case "passwd":
		var pass string
		if _, err = store.Load(); err == nil {
			if useStdin {
				var line string
				if line, err = bufio.NewReader(io.LimitReader(stdin, 4096)).ReadString('\n'); err == nil || errors.Is(err, io.EOF) {
					pass = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
					err = nil
				}
			} else {
				pass, err = edge.GenerateAdminPassword()
			}
			if err == nil {
				if _, err = store.SetPassword(pass); err == nil && !useStdin {
					fmt.Fprintf(stdout, "ADMIN_PASSWORD=%s\n", pass)
				}
			}
		} else if errors.Is(err, edge.ErrAdminAccountNotFound) {
			err = errors.New("账号尚未初始化，请先执行 init")
		}
	case "rename":
		if _, err = store.SetUsername(fs.Arg(0)); err == nil {
			fmt.Fprintf(stdout, "ADMIN_USERNAME=%s\n管理员订阅链接已随用户名更换，在 Web 控制台查看。\n", fs.Arg(0))
			return 0
		}
		if errors.Is(err, edge.ErrAdminAccountNotFound) {
			err = errors.New("账号尚未初始化，请先执行 init")
		}
	case "show":
		var acct edge.AdminAccount
		if acct, err = store.Load(); err == nil {
			fmt.Fprintf(stdout, "ADMIN_USERNAME=%s\n", acct.Username)
		}
	default:
		fmt.Fprintf(stderr, "admin: unknown subcommand %q\n", sub)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "admin %s: %v\n", sub, err)
		return 1
	}
	return 0
}
