// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// 节点安装的检查与验收步骤（ADR-0034 批次 3）。安装本身见 probe.go 的 RunInstallTask。

// resolveDomain 解析节点域名（测试里替换，避免联网）。
var resolveDomain = resolveDomainAuthoritative

// checkDomainPointsTo 要求域名解析结果就是所填 IP：节点证书、C13 与客户端连接都按域名进行。
func checkDomainPointsTo(ctx context.Context, domain, ip string) error {
	want := net.ParseIP(strings.TrimSpace(ip))
	if want == nil {
		return fmt.Errorf("VPS 的 IP 无效: %q", ip)
	}
	var got []string
	var err error
	if want.To4() != nil {
		var all []string
		all, err = resolveDomain(ctx, domain)
		for _, a := range all { // 备用解析器会连 AAAA 一起返回：只按 A 记录比对
			if ip := net.ParseIP(a); ip != nil && ip.To4() != nil {
				got = append(got, a)
			}
		}
	} else {
		var ips []net.IP
		ips, err = net.DefaultResolver.LookupIP(ctx, "ip6", domain)
		for _, a := range ips {
			got = append(got, a.String())
		}
	}
	if err != nil || len(got) == 0 {
		return fmt.Errorf("域名 %s 还解析不到任何公网地址：请把它指向 %s（Cloudflare 须灰云），生效后重试", domain, ip)
	}
	for _, a := range got {
		if isCloudflareIP(a) {
			return fmt.Errorf("域名 %s 开着 Cloudflare 代理（橙云）：请改为灰云直连 %s 后重试", domain, ip)
		}
		if !want.Equal(net.ParseIP(a)) {
			return fmt.Errorf("域名 %s 解析到 %s，与所填 IP %s 不一致", domain, strings.Join(got, "、"), ip)
		}
	}
	return nil
}

// nodePreflightScript 只读查看节点：能否用现有证书，或能否由节点的 aero cert 用 80 端口签发。
const nodePreflightScript = `echo "UID=$(id -u)"
for c in socat crontab ss; do command -v $c >/dev/null 2>&1 && echo "HAS_$c=yes" || echo "HAS_$c=no"; done
[ -x /root/.acme.sh/acme.sh ] && echo ACME=yes || echo ACME=no
for f in /root/.acme.sh/*/fullchain.cer /etc/letsencrypt/live/*/fullchain.pem; do [ -s "$f" ] && { echo CERT_FILES=yes; break; }; done
if [ -x /usr/local/bin/aero-edge ] && [ -f /etc/aero/edge.json ]; then
  echo EDGE=yes
  v=$(/usr/local/bin/aero-edge -version 2>/dev/null | awk '{print $2}'); echo "EDGE_VERSION=$v"
  # 1.5.0 之前没有 config 子命令，会被当成启动参数：版本够新才执行
  case "$v" in ""|0.*|1.[0-4].*) ;; *) c=$(/usr/local/bin/aero-edge config get cert_file 2>/dev/null) && [ -n "$c" ] && echo CERT_FILES=yes ;; esac
fi
ss -lnt 2>/dev/null | awk '{print $4}' | grep -qE '[:.]80$' && echo PORT80=busy || echo PORT80=free
`

// tooOldToManage 匹配没有 config 子命令的节点版本（含读不出版本）。
var tooOldToManage = regexp.MustCompile(`^$|^0\.|^1\.[0-4]\.`)

// preflightVerdict 依据节点事实判断能否继续安装。节点上已有证书文件时放行，是否覆盖域名由节点的
// aero-edge check-cert 判断（通配符证书只有它认得准）；没有任何证书时，一次列出签发所缺的全部条件。
// 中台不在节点上安装系统软件（PROJECT_RULES 组件边界），缺依赖只报原因。
func preflightVerdict(kv map[string]string, email string) (string, error) {
	if kv["UID"] != "0" {
		return "", errors.New("SSH 用户不是 root：安装与签发证书都需要 root")
	}
	if kv["EDGE"] == "yes" && tooOldToManage.MatchString(kv["EDGE_VERSION"]) {
		return "", fmt.Errorf("节点上已装的 aero-edge 版本过旧（%q）：请先在节点上执行 aero update 升到 1.5.0 以上，再重试", kv["EDGE_VERSION"])
	}
	if kv["CERT_FILES"] == "yes" {
		return "节点上已有证书，安装后由节点核对是否覆盖域名", nil
	}
	var missing []string
	if email == "" {
		missing = append(missing, "中台没有配置证书邮箱（在中台执行 aero-midctl setup --email <邮箱>）")
	}
	if kv["PORT80"] == "busy" {
		missing = append(missing, "节点的 80 端口被其他程序占用（请释放，或在节点上用 DNS 方式自行签发）")
	}
	if kv["HAS_socat"] == "no" {
		missing = append(missing, "节点缺少 socat（Debian/Ubuntu: apt install socat）")
	}
	if kv["ACME"] != "yes" && kv["HAS_crontab"] == "no" {
		missing = append(missing, "节点缺少 crontab（acme.sh 自动续期要用；Debian/Ubuntu: apt install cron）")
	}
	if len(missing) > 0 {
		return "", fmt.Errorf("节点还没有证书，且无法自动签发：%s", strings.Join(missing, "；"))
	}
	return "节点还没有证书，安装后用 80 端口签发", nil
}

// preflightNode 是安装前检查：任何一项不过都不改节点。installed 表示节点上已有程序和配置。
func (s *VPSService) preflightNode(client *ssh.Client, domain, ip string) (detail string, installed bool, err error) {
	if s.feedURL == "" {
		return "", false, errors.New("中台没有配置账户下发地址（-feed-url）：节点拉不到账户数据。请先执行 aero-midctl setup --domain <中台域名>")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := checkDomainPointsTo(ctx, domain, ip); err != nil {
		return "", false, err
	}
	out, err := runSSH(client, nodePreflightScript, 30*time.Second)
	if err != nil {
		return "", false, fmt.Errorf("读取节点环境失败: %w", err)
	}
	kv := parseKV(out)
	detail, err = preflightVerdict(kv, s.acmeEmail)
	return detail, kv["EDGE"] == "yes", err
}

// acmeEmailPattern 比节点 aero 的 EMAIL_RE 更严：邮箱会进远程命令行与中台环境文件。
var acmeEmailPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._%+-]*@[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$`)

// SetACMEEmail 设置节点签发证书用的 Let's Encrypt 账户邮箱（空 = 不代签）。
func (s *VPSService) SetACMEEmail(email string) error {
	if email != "" && !acmeEmailPattern.MatchString(email) {
		return fmt.Errorf("invalid acme email %q", email)
	}
	s.acmeEmail = email
	return nil
}

// ensureNodeCert 确认节点有覆盖 domain 的有效证书，没有就经节点的 aero cert 非交互签发（acme.sh standalone），
// 再用同一检查复核。节点配置了显式 cert_file 时以它为准（edge 优先用它），不代签，由 aero-edge check 核对。
// domain 须已通过 nodeDomainPattern。
func (s *VPSService) ensureNodeCert(client *ssh.Client, domain string) (string, error) {
	// 先写域名：aero cert 按它签发，安装脚本的检查也按它找证书；节点会顺带清掉系统 ACME 目录下属于旧域名、
	// 或旧版本自动写入的 cert_file，剩下的才是管理员自定义的证书
	if err := setEdgeConfig(client, "domain", domain); err != nil {
		return "", fmt.Errorf("写入节点域名失败: %w", err)
	}
	if out, err := runSSH(client, "/usr/local/bin/aero-edge config get cert_file 2>/dev/null", 15*time.Second); err == nil && strings.TrimSpace(out) != "" {
		return "节点配置了自定义证书（cert_file），由节点检查核对", nil
	}
	found := func() (bool, error) {
		out, err := runSSH(client, "/usr/local/bin/aero-edge check-cert -domain "+domain, 30*time.Second)
		if err != nil {
			return false, fmt.Errorf("节点证书检查失败: %w %s", err, lastLines(out, 3))
		}
		return parseKV(out)["CERT_FOUND"] == "yes", nil
	}
	if ok, err := found(); err != nil || ok {
		return "节点已有覆盖域名的证书", err
	}
	if s.acmeEmail == "" {
		return "", errors.New("节点没有覆盖该域名的证书，且中台没有配置证书邮箱（在中台执行 aero-midctl setup --email <邮箱>）")
	}
	out, err := runSSH(client, "AERO_YES=1 AERO_EMAIL='"+s.acmeEmail+"' /usr/local/bin/aero cert 2>&1", 4*time.Minute)
	if err != nil {
		return "", fmt.Errorf("签发证书失败: %s（%w）", lastLines(out, 6), err)
	}
	if ok, err := found(); err != nil || !ok {
		return "", errors.Join(fmt.Errorf("签发命令结束但节点仍找不到覆盖 %s 的证书: %s", domain, lastLines(out, 6)), err)
	}
	return "已用 80 端口签发证书", nil
}

var ansiColor = regexp.MustCompile("\x1b\\[[0-9;]*m")

// lastLines 取远程输出的最后 n 个非空行（去掉颜色码），用作给管理员看的失败原因。
func lastLines(out string, n int) string {
	var lines []string
	for _, l := range strings.Split(ansiColor.ReplaceAllString(out, ""), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	return strings.Join(lines[max(0, len(lines)-n):], " / ")
}

// failedChecks 取 aero-edge check 输出里的 FAIL 项。
func failedChecks(out string) string {
	var fails []string
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "FAIL" {
			fails = append(fails, strings.Join(f[1:], " "))
		}
	}
	if len(fails) == 0 {
		return lastLines(out, 4)
	}
	return strings.Join(fails, "；")
}

// 验收等待节点拉到账户数据的时长与查询间隔。节点拉取失败按 2～60 秒退避，长轮询最长 25 秒返回一次；
// 间隔不低于 5 秒，避免打到节点控制台的限流。
var (
	accountsWait = 90 * time.Second
	accountsPoll = 5 * time.Second
)

// waitNodeAccounts 是安装验收（步骤 3.5）：节点在本次启动之后至少一次从中台拉到并校验通过账户数据。
// since 与节点 status.feed_last_ok 都取节点时钟，不受两台机器时钟偏差影响；节点重启后会读回旧的
// feed_last_ok，所以只认不早于 since 的值。
func (s *VPSService) waitNodeAccounts(client *ssh.Client, vpsID uint64) error {
	out, err := runSSH(client, "date +%s", 15*time.Second)
	if err != nil {
		return fmt.Errorf("读取节点时间失败: %w", err)
	}
	since, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil {
		return fmt.Errorf("节点时间无法识别: %q", lastLines(out, 2))
	}
	ctx, cancel := context.WithTimeout(context.Background(), accountsWait)
	defer cancel()
	tick := time.NewTicker(accountsPoll)
	defer tick.Stop()
	reason := "节点还没有回应状态查询"
	for {
		ep, err := s.endpointFor(vpsID)
		if err != nil {
			return err
		}
		var st edgeRemoteStatus
		switch err := s.eps.call(ctx, &ep, http.MethodGet, "/admin/v1/status", nil, &st); {
		case err != nil:
			if ctx.Err() == nil { // 到期时被取消的那次查询不能盖掉之前看到的真实原因
				reason = "查询节点状态失败: " + err.Error()
			}
		case !st.FeedEnabled:
			reason = "节点没有开启账户拉取（feed_url、feed_key 未生效）"
		case st.FeedLastOK >= since:
			return nil
		default:
			reason = "节点启动后还没有从中台成功拉到账户数据（检查节点能否访问中台的 -feed-url，以及中台证书是否有效）"
		}
		select {
		case <-ctx.Done():
			return errors.New(reason)
		case <-tick.C:
		}
	}
}

var errVPSBusy = errors.New("该主机已有安装/卸载任务在进行")

// SetAutoInstall 开启“添加 VPS 后自动安装”（步骤 3.4）。
func (s *VPSService) SetAutoInstall(on bool) {
	s.autoInstall = on
}

// prepareInstall 占住主机并建安装任务；run 执行流水线并释放主机，调用方必须调用它一次。
func (s *VPSService) prepareInstall(vpsID uint64, port int, name string) (task *DeployTask, run func(), err error) {
	if !tryLockVPS(vpsID) {
		return nil, nil, errVPSBusy
	}
	t := globalTaskManager.CreateTask("install", vpsID, name, DefaultInstallSteps())
	snapshot, _ := globalTaskManager.Get(t.ID)
	return snapshot, func() {
		defer unlockVPS(vpsID)
		RunInstallTask(t.ID, vpsID, port, s)
	}, nil
}

// StartInstall 建安装任务并在后台执行，手动与自动安装共用。同一主机同时只有一个任务，
// 所以后台协程数不超过主机数；流水线每一步都有超时。
func (s *VPSService) StartInstall(vpsID uint64, port int, name string) (*DeployTask, error) {
	task, run, err := s.prepareInstall(vpsID, port, name)
	if err != nil {
		return nil, err
	}
	go run()
	return task, nil
}

// rotateNodeFeed 给节点换一把 C4 密钥并登记哈希；一并记下本次指定的端口。
func (s *VPSService) rotateNodeFeed(client *ssh.Client, vpsID uint64, customPort int) error {
	key, err := randomHex(32)
	if err != nil {
		return err
	}
	if err := setEdgeConfig(client, "feed_url", s.feedURL); err != nil {
		return err
	}
	if err := setEdgeConfig(client, "feed_key", key); err != nil {
		return err
	}
	if s.eps == nil {
		return errors.New("no endpoint store")
	}
	_, _, err = s.eps.Modify(vpsID, func(ep *EndpointInfo) {
		ep.FeedKeyHash = sha256Hex(key)
		if customPort > 0 {
			ep.Port = customPort
		}
	})
	return err
}

// refreshAfterStart 刚启动的节点可能还没开始监听管理接口：连不上时在限时内再试。密钥被拒等应答类错误不重试。
func (s *VPSService) refreshAfterStart(ctx context.Context, vpsID uint64) (*EndpointInfo, error) {
	for attempt := 1; ; attempt++ {
		ep, err := s.RefreshEndpoint(ctx, vpsID)
		if err == nil || !errors.Is(err, errEdgeUnreachable) || attempt == 3 {
			return ep, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(accountsPoll):
		}
	}
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand: %w", err)
	}
	return hex.EncodeToString(b), nil
}
