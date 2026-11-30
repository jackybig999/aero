//go:build linux

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// 宿主状态（ADR-0012，PROJECT_RULES“宿主全局状态”）。edge 对宿主的修改只有三类，且都可还原：
//   - 防火墙规则：宿主有 iptables 时一律带 aero_edge_default 标记、限定在自身 TUN 或自身地址池；
//     没有 iptables 而只有 nft 时（如 Debian 13 默认），只使用自有表 inet aero_edge，还原时整表删除；
//   - net.ipv4.ip_forward：修改前把原值写入数据目录下的状态日志；
//   - TUN 网卡：非持久，进程退出即由内核删除。
// 还原（RestoreHost）按标记扫描删除规则、按日志还原 ip_forward，不依赖进程内存，因此同时用于
// 正常退出、崩溃后的 systemd ExecStopPost（aero-edge cleanup-host）与下次启动前的残留回收。

const (
	edgeFirewallTag  = "aero_edge_default"
	edgeIPv4PoolCIDR = "10.88.0.0/16"
	edgeIPv6PoolCIDR = "fd88:ae80::/64"
	hostStateFile    = "host-state.json"
	edgeNftTable     = "aero_edge" // nft 后端的自有表（family inet）
)

// edgeRuleChains 是 edge 可能写入规则的全部 (工具, 表, 链)；还原时只扫描这些链。
var edgeRuleChains = []struct{ tool, table, chain string }{
	{"iptables", "filter", "FORWARD"},
	{"iptables", "mangle", "FORWARD"},
	{"iptables", "nat", "POSTROUTING"},
	{"ip6tables", "filter", "FORWARD"},
	{"ip6tables", "nat", "POSTROUTING"},
}

var (
	// 以下入口可在测试中替换。
	hostCmd = func(name string, args ...string) (string, error) {
		cmd := exec.Command(name, args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			return stdout.String(), fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
		}
		return stdout.String(), nil
	}
	defaultOutInterfaceFn = detectDefaultOutInterface
	ipForwardPath         = "/proc/sys/net/ipv4/ip_forward"
	bootIDPath            = "/proc/sys/kernel/random/boot_id"
	lookPath              = exec.LookPath
	// nftApply 以 `nft -f -` 执行规则脚本。
	nftApply = func(script string) error {
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("nft -f: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
)

// firewallBackend 选择规则工具：有 iptables 用 iptables（与宿主现有防火墙同处一套链，例如 ufw 的
// FORWARD 策略），否则用 nft 自有表；两者都没有时返回错误（edge 不安装系统软件）。
func firewallBackend() (string, error) {
	if _, err := lookPath("iptables"); err == nil {
		return "iptables", nil
	}
	if _, err := lookPath("nft"); err == nil {
		return "nft", nil
	}
	return "", errors.New("neither iptables nor nft is installed; CONNECT-IP egress needs one of them")
}

// validIfName 限定写入 nft 脚本的网卡名（Linux IFNAMSIZ 15）。
func validIfName(n string) bool {
	if n == "" || len(n) > 15 {
		return false
	}
	for _, c := range n {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// nftRuleset 生成自有表：与 iptables 后端等价的放行、MSS 钳制、NAT 与（isolate 时）隔离规则。
func nftRuleset(devName, outIf string, isolate bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", edgeNftTable)
	b.WriteString("  chain forward {\n    type filter hook forward priority filter; policy accept;\n")
	fmt.Fprintf(&b, "    iifname %q tcp flags syn / syn,rst tcp option maxseg size set 1200\n", devName)
	fmt.Fprintf(&b, "    oifname %q tcp flags syn / syn,rst tcp option maxseg size set 1200\n", devName)
	fmt.Fprintf(&b, "    iifname %q oifname %q accept\n", devName, outIf)
	fmt.Fprintf(&b, "    iifname %q oifname %q ct state established,related accept\n", outIf, devName)
	if isolate {
		fmt.Fprintf(&b, "    iifname != %q oifname != %q drop\n", devName, devName)
	}
	b.WriteString("  }\n  chain postrouting {\n    type nat hook postrouting priority srcnat; policy accept;\n")
	fmt.Fprintf(&b, "    ip saddr %s oifname %q masquerade\n", edgeIPv4PoolCIDR, outIf)
	fmt.Fprintf(&b, "    ip6 saddr %s oifname %q masquerade\n", edgeIPv6PoolCIDR, outIf)
	b.WriteString("  }\n}\n")
	return b.String()
}

// removeNftTable 删除自有表（不存在时无操作），返回是否删除。
func removeNftTable() (bool, error) {
	if _, err := lookPath("nft"); err != nil {
		return false, nil
	}
	if _, err := hostCmd("nft", "list", "table", "inet", edgeNftTable); err != nil {
		return false, nil // 表不存在
	}
	if err := runHostCmd("nft", "delete", "table", "inet", edgeNftTable); err != nil {
		return false, err
	}
	return true, nil
}

// xtablesWaitArgs 返回 iptables/ip6tables 等待 xtables 锁的参数。宿主上 fail2ban/docker/ufw 也会持锁，
// 不带 -w 时撞锁立即以退出码 4 失败，规则下发或还原因此中断。iptables 1.6.0 起支持 `-w <秒>`；
// 1.4.20～1.5.x 只有不带秒数的 `-w`；更老的版本没有该选项。结果按工具缓存。
var (
	xtWaitMu    sync.Mutex
	xtWaitCache = map[string][]string{}
)

func xtablesWaitArgs(tool string) []string {
	xtWaitMu.Lock()
	defer xtWaitMu.Unlock()
	if a, ok := xtWaitCache[tool]; ok {
		return a
	}
	var a []string
	if out, err := hostCmd(tool, "--version"); err == nil {
		a = waitArgsForVersion(out)
	} else {
		return []string{"-w", "5"} // 取不到版本：按现代版本处理，且不缓存失败结果
	}
	xtWaitCache[tool] = a
	return a
}

// waitArgsForVersion 解析 `iptables v1.8.11 (nf_tables)` 形式的版本输出。
func waitArgsForVersion(out string) []string {
	f := strings.Fields(out)
	if len(f) < 2 || !strings.HasPrefix(f[1], "v") {
		return []string{"-w", "5"}
	}
	var major, minor, patch int
	n, _ := fmt.Sscanf(strings.TrimPrefix(f[1], "v"), "%d.%d.%d", &major, &minor, &patch)
	if n < 2 {
		return []string{"-w", "5"}
	}
	switch {
	case major > 1 || (major == 1 && minor >= 6):
		return []string{"-w", "5"}
	case major == 1 && minor == 4 && patch >= 20, major == 1 && minor == 5:
		return []string{"-w"}
	}
	return nil
}

// xtablesCmd 以等待 xtables 锁的方式执行 iptables/ip6tables。
func xtablesCmd(tool string, args ...string) (string, error) {
	return hostCmd(tool, append(append([]string{}, xtablesWaitArgs(tool)...), args...)...)
}

// currentBootID 返回内核本次启动的标识；读取失败返回空串。
func currentBootID() string {
	b, err := os.ReadFile(bootIDPath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func runHostCmd(name string, args ...string) error {
	_, err := hostCmd(name, args...)
	return err
}

// hostStateJournal 是修改前的宿主值。
type hostStateJournal struct {
	IPv4Forward string `json:"ipv4_forward"`
	// BootID 是写入日志时的内核启动标识。重启后 ip_forward 已被宿主的 sysctl/docker 重新设置，
	// 日志里的原值不再适用，RestoreHost 不得把它写回。旧版本日志没有该字段（空串），保持原行为。
	BootID string `json:"boot_id,omitempty"`
}

// PrepareHostForTunnel 为 CONNECT-IP 准备宿主：先回收上次运行（含崩溃）的残留，再记录 ip_forward 原值、
// 开启 IPv4 转发并下发规则。原值为 0 时额外添加一条只放行本 TUN 的规则，宿主其余接口之间的转发
// 保持原来的“不转发”语义。不开启 IPv6 转发：net.ipv6.conf.all.forwarding=1 会使宿主忽略路由器
// 通告，依赖 SLAAC 的主机可能失去整机 IPv6（内层 IPv6 默认关闭，ADR-0007）。
func PrepareHostForTunnel(dataDir, devName string) error {
	if devName == "" {
		return errors.New("prepare host: empty device name")
	}
	outIf := defaultOutInterfaceFn()
	if outIf == "" || outIf == devName {
		return fmt.Errorf("prepare host: no physical outbound interface detected (outIf=%q)", outIf)
	}
	if err := RestoreHost(dataDir); err != nil {
		return fmt.Errorf("prepare host: reclaim previous state: %w", err)
	}
	orig, err := readIPForward()
	if err != nil {
		return fmt.Errorf("prepare host: %w", err)
	}
	if err := writeHostState(dataDir, hostStateJournal{IPv4Forward: orig, BootID: currentBootID()}); err != nil {
		return fmt.Errorf("prepare host: %w", err)
	}
	if orig != "1" {
		if err := os.WriteFile(ipForwardPath, []byte("1\n"), 0o644); err != nil {
			return errors.Join(fmt.Errorf("enable ipv4 forwarding: %w", err), RestoreHost(dataDir))
		}
	}
	if err := applyEdgeRules(devName, outIf, orig != "1"); err != nil {
		return errors.Join(err, RestoreHost(dataDir))
	}
	log.Printf("[EDGE-NET] Host prepared for %s -> %s (ip_forward was %s; %s)", devName, outIf, orig, ruleOwnerDesc())
	return nil
}

// applyEdgeRules 下发转发放行、NAT 与 MSS 钳制，全部限定在 devName 或 edge 地址池。
// isolate 为真时追加：非本 TUN 的转发一律丢弃（宿主原本未开启转发）。IPv6 规则失败只记录。
func applyEdgeRules(devName, outIf string, isolate bool) error {
	backend, err := firewallBackend()
	if err != nil {
		return err
	}
	if backend == "nft" {
		if !validIfName(devName) || !validIfName(outIf) {
			return fmt.Errorf("invalid interface name %q/%q", devName, outIf)
		}
		return nftApply(nftRuleset(devName, outIf, isolate))
	}
	tagged := func(spec ...string) []string {
		return append(spec, "-m", "comment", "--comment", edgeFirewallTag)
	}
	mss := func(dir string) []string {
		return tagged(dir, devName, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", "1200")
	}
	type rule struct {
		tool, table, op, chain string
		spec                   []string
	}
	v4 := []rule{
		{"iptables", "mangle", "-I", "FORWARD", mss("-i")},
		{"iptables", "mangle", "-I", "FORWARD", mss("-o")},
		{"iptables", "filter", "-I", "FORWARD", tagged("-i", devName, "-o", outIf, "-j", "ACCEPT")},
		{"iptables", "filter", "-I", "FORWARD", tagged("-i", outIf, "-o", devName, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")},
		{"iptables", "nat", "-A", "POSTROUTING", tagged("-s", edgeIPv4PoolCIDR, "-o", outIf, "-j", "MASQUERADE")},
	}
	if isolate {
		v4 = append(v4, rule{"iptables", "filter", "-A", "FORWARD", tagged("!", "-i", devName, "!", "-o", devName, "-j", "DROP")})
	}
	v6 := []rule{
		{"ip6tables", "filter", "-I", "FORWARD", tagged("-i", devName, "-o", outIf, "-j", "ACCEPT")},
		{"ip6tables", "filter", "-I", "FORWARD", tagged("-i", outIf, "-o", devName, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")},
		{"ip6tables", "nat", "-A", "POSTROUTING", tagged("-s", edgeIPv6PoolCIDR, "-o", outIf, "-j", "MASQUERADE")},
	}
	add := func(r rule) error {
		_, err := xtablesCmd(r.tool, append([]string{"-t", r.table, r.op, r.chain}, r.spec...)...)
		return err
	}
	var errs []error
	for _, r := range v4 {
		if err := add(r); err != nil {
			errs = append(errs, err)
		}
	}
	for _, r := range v6 {
		if err := add(r); err != nil {
			log.Printf("[EDGE-NET] [WARN] IPv6 rule not applied (inner IPv6 stays disabled): %v", err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("apply edge rules for %s: %w", devName, errors.Join(errs...))
	}
	return nil
}

// RestoreHost 删除全部带本标记的规则，按状态日志还原 ip_forward 并删除日志。幂等；没有日志也没有
// 本标记规则时不修改宿主。ip6tables 未安装时跳过（宿主无 IPv6 防火墙即无本标记规则）。
// 日志的 boot_id 非空且与当前启动不同：宿主已重启，ip_forward 由宿主自己重新设置，不再还原
// （否则会把宿主其他服务依赖的转发关掉）；规则与日志照常清理。
func RestoreHost(dataDir string) error {
	var errs []error
	removed := 0
	for _, c := range edgeRuleChains {
		if _, err := lookPath(c.tool); err != nil {
			continue // 未安装该工具：不可能有本标记规则
		}
		n, listErr, delErr := removeTaggedRules(c.tool, c.table, c.chain)
		removed += n
		// 工具已安装：失败（含 ip6tables）如实报告，不留静默残留。唯一例外：内核禁用 IPv6 时
		// ip6tables 无法列出规则（没有 ip6 规则可清理），不应使 edge 启动或 cleanup 失败。
		if listErr != nil && !(c.tool == "ip6tables" && !ipv6Available()) {
			errs = append(errs, listErr)
		}
		if delErr != nil {
			errs = append(errs, delErr)
		}
	}
	nftGone, err := removeNftTable()
	if err != nil {
		errs = append(errs, err)
	}
	j, ok, err := readHostState(dataDir)
	restoredForward := ok
	switch {
	case err != nil:
		errs = append(errs, err)
	case ok:
		if boot := currentBootID(); j.BootID != "" && boot != "" && j.BootID != boot {
			// 宿主已重启：edge 当时的修改早已被重置，当前值由宿主自己设置，不动它。
			log.Printf("[EDGE-NET] Host rebooted since edge changed ip_forward; leaving ip_forward untouched")
			restoredForward = false
		} else if cur, rerr := readIPForward(); rerr != nil || cur != j.IPv4Forward {
			if werr := os.WriteFile(ipForwardPath, []byte(j.IPv4Forward+"\n"), 0o644); werr != nil {
				errs = append(errs, fmt.Errorf("restore ipv4 forwarding to %s: %w", j.IPv4Forward, werr))
			}
		}
		if len(errs) == 0 {
			if rerr := os.Remove(filepath.Join(dataDir, hostStateFile)); rerr != nil && !os.IsNotExist(rerr) {
				errs = append(errs, rerr)
			}
		}
	}
	if removed > 0 || nftGone || ok {
		log.Printf("[EDGE-NET] Host restored: %d tagged iptables rule(s) removed, nft table %s removed=%v, ip_forward restored=%v", removed, edgeNftTable, nftGone, restoredForward)
	}
	return errors.Join(errs...)
}

// ipv6ProcPaths 是判断本机 IPv6 是否可用的 /proc 路径；任一不存在即视为不可用（内核禁用 IPv6）。可在测试中替换。
var ipv6ProcPaths = []string{"/proc/net/if_inet6", "/proc/sys/net/ipv6"}

func ipv6Available() bool {
	for _, p := range ipv6ProcPaths {
		if _, err := os.Stat(p); err != nil {
			return false
		}
	}
	return true
}

// removeTaggedRules 按 `-S` 输出删除链中所有带本标记的规则，返回删除条数。
// 列出失败（listErr）与删除失败（delErr）分开返回，调用方对前者可按场景放宽。
func removeTaggedRules(tool, table, chain string) (n int, listErr, delErr error) {
	out, err := xtablesCmd(tool, "-t", table, "-S", chain)
	if err != nil {
		return 0, err, nil
	}
	var errs []error
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "-A" || !hasTag(f) {
			continue
		}
		args := append([]string{"-t", table, "-D"}, f[1:]...)
		if _, err := xtablesCmd(tool, args...); err != nil {
			errs = append(errs, err)
			continue
		}
		n++
	}
	return n, nil, errors.Join(errs...)
}

func hasTag(fields []string) bool {
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "--comment" && strings.Trim(fields[i+1], `"`) == edgeFirewallTag {
			return true
		}
	}
	return false
}

func readIPForward() (string, error) {
	b, err := os.ReadFile(ipForwardPath)
	if err != nil {
		return "", fmt.Errorf("read ipv4 forwarding: %w", err)
	}
	v := strings.TrimSpace(string(b))
	if v != "0" && v != "1" {
		return "", fmt.Errorf("unexpected ip_forward value %q", v)
	}
	return v, nil
}

// writeHostState 原子写入状态日志（0600）。日志已存在时保留原值：那是上次运行修改前的真实原值，
// 当前读到的可能正是上次运行写入的 1。
func writeHostState(dataDir string, j hostStateJournal) error {
	if prev, ok, err := readHostState(dataDir); err != nil {
		return err
	} else if ok {
		j = prev
	}
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dataDir, hostStateFile+".tmp-*")
	if err != nil {
		return fmt.Errorf("write host state: %w", err)
	}
	_, werr := tmp.Write(b)
	if werr == nil {
		werr = tmp.Chmod(0o600)
	}
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), filepath.Join(dataDir, hostStateFile))
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("write host state: %w", werr)
	}
	return nil
}

func readHostState(dataDir string) (hostStateJournal, bool, error) {
	var j hostStateJournal
	b, err := os.ReadFile(filepath.Join(dataDir, hostStateFile))
	if os.IsNotExist(err) {
		return j, false, nil
	}
	if err != nil {
		return j, false, fmt.Errorf("read host state: %w", err)
	}
	if err := json.Unmarshal(b, &j); err != nil || (j.IPv4Forward != "0" && j.IPv4Forward != "1") {
		return j, false, fmt.Errorf("corrupt host state %s: %q", hostStateFile, b)
	}
	return j, true, nil
}

// ConfigureGlobalTunnelDevice 为服务端全局 TUN 网卡配置双栈 IP 地址、MTU 并将其置为 UP 状态
func ConfigureGlobalTunnelDevice(devName string, ipv4CIDR, ipv6CIDR string, mtu int) error {
	if devName == "" {
		return fmt.Errorf("device name is empty")
	}
	if mtu <= 0 {
		mtu = 1360
	}

	// IPv4 地址是 CONNECT-IP 数据面的必要条件：配不上就必须报错，否则服务照样“就绪”，数据面却静默不通。
	if ipv4CIDR != "" {
		if err := runHostCmd("ip", "addr", "replace", ipv4CIDR, "dev", devName); err != nil {
			return fmt.Errorf("set IPv4 address %s on %s: %w", ipv4CIDR, devName, err)
		}
	}
	// IPv6 允许失败：宿主可能禁用了 IPv6，此时只是不提供 IPv6，不应让节点起不来。
	if ipv6CIDR != "" {
		if err := runHostCmd("ip", "-6", "addr", "replace", ipv6CIDR, "dev", devName); err != nil {
			log.Printf("[EDGE-NET] WARN: set IPv6 address %s on %s failed (IPv6 unavailable on host?): %v", ipv6CIDR, devName, err)
		}
	}
	if err := runHostCmd("ip", "link", "set", "dev", devName, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		return fmt.Errorf("set dev %s mtu and up: %w", devName, err)
	}
	// 关闭 offload 优化，确保大包分片透明处理
	_ = runHostCmd("ethtool", "-K", devName, "gro", "off", "gso", "off", "tso", "off")

	log.Printf("[EDGE-NET] Configured %s (IPv4=%s, IPv6=%s, MTU=%d)", devName, ipv4CIDR, ipv6CIDR, mtu)
	return nil
}

// detectDefaultOutInterface 自动探测宿主机物理默认出站网卡
func detectDefaultOutInterface() string {
	out, err := exec.Command("ip", "route", "show", "default").CombinedOutput()
	if err == nil {
		fields := strings.Fields(string(out))
		for i, f := range fields {
			if f == "dev" && i+1 < len(fields) {
				return fields[i+1]
			}
		}
	}
	out4, err4 := exec.Command("ip", "-4", "route", "get", "8.8.8.8").CombinedOutput()
	if err4 == nil {
		fields := strings.Fields(string(out4))
		for i, f := range fields {
			if f == "dev" && i+1 < len(fields) {
				return fields[i+1]
			}
		}
	}
	return ""
}

// ruleOwnerDesc 描述规则归属（日志）。
func ruleOwnerDesc() string {
	if b, _ := firewallBackend(); b == "nft" {
		return "nft table inet " + edgeNftTable
	}
	return "rules tagged " + edgeFirewallTag
}
