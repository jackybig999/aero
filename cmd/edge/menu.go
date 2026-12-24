// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

// 节点的功能菜单与常用设置命令（直接输入 aero 进入）。项目与编号沿用 3.0.0 的运维脚本。
// 每个菜单项都以子进程执行本程序的同名命令，语义与命令行一致；失败只提示，不退出菜单。

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
)

// configure 写一项配置后重启（检查通过才启动）。
func (m *manager) configure(key, value string) error {
	if err := m.needRoot(); err != nil {
		return err
	}
	if _, err := m.config("set", key, value); err != nil {
		return err
	}
	return m.restart()
}

func arg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

func (m *manager) domain(args []string) error {
	d := arg(args)
	if d == "" {
		if d = m.ask("节点域名（DNS 已指向本机，Cloudflare 须灰云）: ", "AERO_DOMAIN"); d == "" {
			return fmt.Errorf("%w: aero domain <域名>", errUsage)
		}
	}
	return m.configure("domain", d)
}

func (m *manager) listenPort(args []string) error {
	p := arg(args)
	if p == "" {
		p = m.ask("主端口（443/2083/2087/8443/2053/2096/10443/24443/34443/44443，回车取消）: ", "")
	}
	if p == "" {
		return nil
	}
	return m.configure("listen", p)
}

func (m *manager) tunnel(args []string) error {
	if err := m.needRoot(); err != nil {
		return err
	}
	v, ok := map[string]string{"on": "true", "off": "false"}[arg(args)]
	if !ok {
		if arg(args) != "" {
			return fmt.Errorf("%w: aero tunnel on|off", errUsage)
		}
		state := "开启"
		if m.get("connect_ip") == "false" {
			state = "关闭"
		}
		m.say("全局隧道: %s（aero tunnel on|off）", state)
		return nil
	}
	return m.configure("connect_ip", v)
}

func (m *manager) congestion(args []string) error {
	if err := m.needRoot(); err != nil {
		return err
	}
	switch v := arg(args); v {
	case "lossy", "cubic":
		return m.configure("congestion_control", v)
	case "", "status":
		m.say("拥塞控制: %s（aero cc lossy|cubic）", m.get("congestion_control"))
		return nil
	}
	return fmt.Errorf("%w: aero cc lossy|cubic", errUsage)
}

func (m *manager) bandwidth(args []string) error {
	if err := m.needRoot(); err != nil {
		return err
	}
	switch v := arg(args); v {
	case "", "status":
		m.say("带宽共享: %s Mbit/s（0 为关闭；aero bw measure | off | <Mbit/s>）", m.get("bw_total_mbps"))
		return nil
	case "off":
		return m.configure("bw_total_mbps", "0")
	case "measure":
		if err := m.attach(nil, m.path(binPath), "bw", "measure", "-config", m.path(configPath), "-write"); err != nil {
			return fmt.Errorf("测速未完成，配置未改动（可手动设置: aero bw <Mbit/s>）: %w", err)
		}
		return m.restart()
	default:
		if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 1000000 {
			return fmt.Errorf("%w: aero bw status|off|measure|<1..1000000>", errUsage)
		}
		return m.configure("bw_total_mbps", v)
	}
}

// newKey 换管理密钥；新密钥没能生效则放回旧密钥。
func (m *manager) newKey() error {
	if err := m.needRoot(); err != nil {
		return err
	}
	old, err := m.config("get", "admin_key")
	if err != nil {
		return fmt.Errorf("读不出现有密钥，未做任何改动: %w", err)
	}
	key, err := m.config("set", "admin_key", "random")
	if err != nil {
		return err
	}
	if err := m.restart(); err != nil {
		if old == "" {
			m.say("新管理密钥（只显示这一次）:\n  %s", key)
			return fmt.Errorf("新密钥已写入配置，但服务没有启动: %w", err)
		}
		// 在进程内写回：旧密钥仍然有效，不能出现在命令行里
		if rerr := m.writeConfig("admin_key", old); rerr != nil {
			return errors.Join(err, fmt.Errorf("旧密钥没能放回: %w", rerr))
		}
		// 上一次重启可能已让进程读到新密钥：按旧密钥再启动一次
		if rerr := m.restart(); rerr != nil {
			return errors.Join(err, fmt.Errorf("已放回旧密钥，但服务仍未启动: %w", rerr))
		}
		return fmt.Errorf("新密钥未生效，已放回旧密钥: %w", err)
	}
	m.say("新管理密钥（只显示这一次，请保存）:\n  %s\n已登记该节点的中台需要重新执行一次“安装/升级”。", key)
	return nil
}

func (m *manager) info() error {
	if err := m.needRoot(); err != nil {
		return err
	}
	domain, port := m.get("domain"), strings.TrimPrefix(m.get("listen"), ":")
	if domain == "" {
		domain = "<未设置域名>"
	}
	if port != "" && port != "443" {
		domain += ":" + port
	}
	m.say("节点: https://%s", domain)
	if url, err := m.edge("console-url", "-config", m.path(configPath)); err == nil {
		m.say("Web 控制台: %s", url)
	}
	if user, err := m.edge("admin", "show", "-config", m.path(configPath)); err == nil {
		m.say("控制台用户名: %s（忘记密码: aero admin passwd）", strings.TrimPrefix(user, "ADMIN_USERNAME="))
	} else {
		m.say("尚未创建控制台管理员账号: aero admin init")
	}
	m.say("订阅链接: 在 Web 控制台查看")
	return nil
}

func (m *manager) net() error {
	if out, err := m.run(nil, "ip", "-br", "addr", "show", "aero-tun0"); err == nil {
		m.say("%s", strings.TrimSpace(out))
	} else {
		m.say("aero-tun0 不存在（服务未运行或全局隧道关闭）")
	}
	if b, err := os.ReadFile(m.path("/proc/sys/net/ipv4/ip_forward")); err == nil {
		m.say("ip_forward: %s", strings.TrimSpace(string(b)))
	}
	if _, err := m.run(nil, "nft", "list", "table", "inet", "aero_edge"); err == nil {
		m.say("规则: nft 表 inet aero_edge")
	} else {
		m.say("规则: 没有 nft 表 inet aero_edge（iptables 主机用 iptables-save | grep aero_edge 查看）")
	}
	return nil
}

const menuText = `
【快速开始】
   1. 配置向导（域名、证书、管理密钥、控制台账号，检查通过后启动）
【运行】
   2. 服务状态与检查
   3. 启动 / 重启（先检查）
   4. 停止服务
   5. 实时日志（Ctrl+C 返回菜单）
【基础配置】
   6. 设置域名
   7. 证书（检查 / 签发）
   8. 修改主端口
   9. 重置管理密钥（中台与脚本调用用）
  10. 控制台管理员账号（查看 / 改用户名 / 重置密码）
【网络与性能】
  11. 全局隧道开关（CONNECT-IP）
  12. 拥塞控制（lossy / cubic）
  13. 节点出口带宽（测速 / 设置 / 关闭）
  14. WARP 出站开关
【信息】
  15. 节点地址与 Web 控制台链接
  16. TUN 与转发规则状态
【维护】
  17. 升级服务端
  18. 卸载 AERO 节点
   0. 退出
`

// 菜单配色沿用 3.0.0 的脚本：分类青色，项目绿色，卸载红色。菜单只在终端里显示。
const (
	cRed    = "\033[31m"
	cGreen  = "\033[32m"
	cYellow = "\033[33m"
	cCyan   = "\033[36m"
	cOff    = "\033[0m"
)

func paint(color, s string) string { return color + s + cOff }

func colorMenu(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		switch item := strings.TrimSpace(line); {
		case item == "":
		case strings.HasPrefix(item, "【"):
			lines[i] = paint(cCyan, line)
		case strings.HasPrefix(item, "18."):
			lines[i] = paint(cRed, line)
		default:
			lines[i] = paint(cGreen, line)
		}
	}
	return strings.Join(lines, "\n")
}

// menuCommand 把菜单选择换成命令参数；返回 nil 表示取消。
func (m *manager) menuCommand(choice string) []string {
	confirmed := func(q string, cmd ...string) []string {
		if m.confirm(q) {
			return cmd
		}
		return nil
	}
	switch choice {
	case "1":
		return []string{"setup"}
	case "2":
		return []string{"status"}
	case "3":
		return []string{"restart"}
	case "4":
		return confirmed("停止服务（客户端将断开）?", "stop")
	case "5":
		return []string{"logs"}
	case "6":
		return []string{"domain"}
	case "7":
		return []string{"cert"}
	case "8":
		return []string{"port"}
	case "9":
		return confirmed("重置管理密钥（旧密钥立即失效）?", "key")
	case "10":
		if v := m.ask("新用户名（3-32 位小写字母或数字，回车不改）: ", ""); v != "" {
			return []string{"admin", "rename", "-config", m.path(configPath), v}
		}
		if m.confirm("重置控制台管理员密码（旧登录会话全部失效；选否只查看用户名）?") {
			return []string{"admin", "passwd", "-config", m.path(configPath)}
		}
		return []string{"admin", "show", "-config", m.path(configPath)}
	case "11":
		if m.get("connect_ip") == "false" {
			return confirmed("开启全局隧道（创建 TUN 并设置宿主转发规则）?", "tunnel", "on")
		}
		return confirmed("关闭全局隧道（只保留 TCP/UDP 代理与 DoH）?", "tunnel", "off")
	case "12":
		next := "lossy"
		if m.get("congestion_control") == "lossy" {
			next = "cubic"
		}
		return confirmed("切换为 "+next+"（重启服务，客户端短暂断开）?", "cc", next)
	case "13":
		m.say("当前: %s Mbit/s（0 为关闭）", m.get("bw_total_mbps"))
		if v := m.ask("输入 Mbit/s、measure（测速）、off（关闭），回车取消: ", ""); v != "" {
			return []string{"bw", v}
		}
	case "14":
		m.say("当前 WARP 出站: %s（需自行按 Cloudflare 官方文档安装客户端，代理模式 127.0.0.1:40000）", m.get("warp"))
		if v := m.ask("输入 on（全部走 WARP）或 off（直连），回车取消: ", ""); v != "" {
			return []string{"warp", v}
		}
	case "15":
		return []string{"info"}
	case "16":
		return []string{"net"}
	case "17":
		return []string{"update"}
	case "18":
		return []string{"uninstall"}
	default:
		m.say("无效选择: %s", choice)
	}
	return nil
}

func (m *manager) menu() error {
	if !m.tty {
		_, err := fmt.Fprint(m.out, helpText)
		return err
	}
	if err := m.needRoot(); err != nil {
		return err
	}
	// Ctrl+C 只中断当前子命令（如实时日志），菜单本身继续。
	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, os.Interrupt)
	defer signal.Stop(interrupted)
	for {
		state := paint(cRed, "未运行")
		if m.active() {
			state = paint(cGreen, "运行中")
		}
		domain := m.get("domain")
		if domain == "" {
			domain = paint(cYellow, "未设置")
		}
		title := paint(cGreen, fmt.Sprintf("==== AERO 节点管理  v%s ====", m.version()))
		m.say("\n%s\n 服务: %s   域名: %s%s", title, state, domain, colorMenu(strings.TrimRight(menuText, "\n")))
		fmt.Fprint(m.out, "请选择 [0-18]: ")
		line, err := m.in.ReadString('\n')
		choice := strings.TrimSpace(line)
		if choice == "0" || choice == "q" || (err != nil && choice == "") {
			return nil
		}
		if choice == "" {
			continue
		}
		cmd := m.menuCommand(choice)
		if cmd == nil {
			continue
		}
		rerr := m.attach(nil, m.self, cmd...)
		if rerr != nil {
			m.say("命令未成功: %v", rerr)
		}
		// 程序已被替换或删除：退出，避免旧菜单继续操作
		if rerr == nil && (cmd[0] == "update" || !m.exists(binPath)) {
			return nil
		}
		fmt.Fprint(m.out, "\n按回车返回菜单...")
		if _, err := m.in.ReadString('\n'); err != nil {
			return nil
		}
	}
}

// version 是磁盘上已安装程序的版本。
func (m *manager) version() string {
	out, err := m.edge("-version")
	if f := strings.Fields(out); err == nil && len(f) > 1 {
		return f[1]
	}
	return "?"
}
