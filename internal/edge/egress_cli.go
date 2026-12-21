// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// 运维命令侧的出站管理（`aero-edge egress ...`、`aero-edge config set warp ...`）：不依赖运行中的 edge，
// 直接在 edge.json 文件锁内读写 egress.json 并镜像旧键；运行中的 edge 在 ≤5 秒内热加载。

// egressMirror 是兼容期镜像到 edge.json 的旧键：接管 → warp_proxy=<地址>、warp_all=true；其余 → 关闭。
func egressMirror(c *EgressConfig) map[string]any {
	fin, _ := c.Outbound(c.Route.Final)
	if fin.Type == egressTypeSocks {
		return map[string]any{"warp_proxy": socksAddr(fin), "warp_all": true}
	}
	return map[string]any{"warp_proxy": "", "warp_all": false}
}

// effectiveEgressFromFiles 读取当前生效的出站配置：egress.json 存在则必须有效（无效时报错，不悄悄忽略运维写坏的文件）；
// 不存在则由 edge.json 里的旧键推导。
func effectiveEgressFromFiles(edgePath string, m map[string]any) (*EgressConfig, string, error) {
	c, _, err := ReadEgressFile(egressConfigPath(edgePath))
	if err == nil {
		return c, "file", nil
	}
	if !os.IsNotExist(err) {
		return nil, "", fmt.Errorf("%s is invalid, fix or remove it first: %w", egressFileName, err)
	}
	proxy, _ := m["warp_proxy"].(string)
	all, _ := m["warp_all"].(bool)
	c, _ = LegacyEgress(proxy, all)
	return c, "legacy", nil
}

// applyEgressMutationLocked 在调用方已持有 edge.json 文件锁时：读取当前配置 → mut → 校验 → 镜像旧键写进 m 并写回 edge.json → 写 egress.json
// （同时已把镜像后的 m 写回 edge.json）。
func applyEgressMutationLocked(edgePath string, m map[string]any, mut func(*EgressConfig) error) (*EgressConfig, error) {
	cur, _, err := effectiveEgressFromFiles(edgePath, m)
	if err != nil {
		return nil, err
	}
	next := cloneEgress(cur)
	if err := mut(next); err != nil {
		return nil, err
	}
	data, err := next.Marshal()
	if err != nil {
		return nil, err
	}
	// 先镜像旧键、再写 egress.json（与 SaveEgressConfig 同序）：两步之间崩溃时，切到接管不会出现“旧键关闭、文件接管”以外的静默关闭
	// （旧键已是接管、文件仍是旧值，降级后是接管）；切到关闭则相反，重试即可收敛。
	for k, v := range egressMirror(next) {
		m[k] = v
	}
	if err := mergeAndWriteConfig(edgePath, m, nil); err != nil {
		return nil, fmt.Errorf("mirror legacy keys: %w", err)
	}
	if err := writeFileAtomic(egressConfigPath(edgePath), data, 0o600); err != nil {
		return nil, err
	}
	return next, nil
}

// withEgressMutation 是独立运维命令用的“加锁 → 改 → 写回”。
func withEgressMutation(edgePath string, mut func(*EgressConfig) error) (*EgressConfig, error) {
	if err := os.MkdirAll(filepath.Dir(edgePath), 0o755); err != nil {
		return nil, fmt.Errorf("create config dir: %w", err)
	}
	unlock, err := lockConfigFile(edgePath)
	if err != nil {
		return nil, err
	}
	defer unlock()
	m, err := readConfigMap(edgePath)
	if err != nil {
		return nil, err
	}
	return applyEgressMutationLocked(edgePath, m, mut)
}

// setFinalMutation 把 final 设为 tag；tag 为 "" 表示回到 direct。
func setFinalMutation(tag string) func(*EgressConfig) error {
	return func(c *EgressConfig) error {
		if tag == "" {
			tag = c.DirectTag()
		}
		if _, ok := c.Outbound(tag); !ok {
			return fmt.Errorf("%w %q", errEgressUnknownTag, tag)
		}
		c.Route.Final = tag
		return nil
	}
}

// takeoverMutation：接管 = final 指向 takeoverTarget（优先 tag 为 warp 的 socks 出站，其次第一个 socks 出站，没有就按官方默认新增）。
func takeoverMutation(c *EgressConfig) error {
	ob, exists := takeoverTarget(c)
	if !exists {
		c.Outbounds = append(c.Outbounds, ob)
	}
	c.Route.Final = ob.Tag
	return nil
}

// configSetWarp 实现 `aero-edge config set warp <off|on|all|ai>`（调用方持有 edge.json 文件锁）。
// ai 已取消（ADR-0033）：按 off 处理。返回规范化后的值（off 或 all）。
func configSetWarp(edgePath string, m map[string]any, value string) (string, error) {
	switch value {
	case "off", "ai":
		_, err := applyEgressMutationLocked(edgePath, m, setFinalMutation(""))
		return "off", err
	case "all", "on":
		_, err := applyEgressMutationLocked(edgePath, m, takeoverMutation)
		return "all", err
	}
	return "", errors.New("warp must be off or all (on); the old \"ai\" mode was removed and is treated as off")
}

// configGetWarp 返回 off 或 all（由当前生效的出站配置决定）。
func configGetWarp(edgePath string, m map[string]any) string {
	c, _, err := effectiveEgressFromFiles(edgePath, m)
	if err != nil {
		return "off"
	}
	if fin, ok := c.Outbound(c.Route.Final); ok && fin.Type == egressTypeSocks {
		return "all"
	}
	return "off"
}

// EgressShow 返回给运维看的出站配置摘要（不含凭据；当前没有凭据字段）。
func EgressShow(edgePath string) (string, error) {
	m, err := readConfigMap(edgePath)
	if err != nil {
		return "", err
	}
	c, src, err := effectiveEgressFromFiles(edgePath, m)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "source: %s (%s)\n", src, map[string]string{"file": egressConfigPath(edgePath), "legacy": "derived from warp_proxy/warp_all; no egress.json yet"}[src])
	fmt.Fprintf(&b, "final:  %s\n", c.Route.Final)
	for _, ob := range c.Outbounds {
		if ob.Type == egressTypeSocks {
			fmt.Fprintf(&b, "outbound %-12s socks  %s\n", ob.Tag, socksAddr(ob))
		} else {
			fmt.Fprintf(&b, "outbound %-12s %s\n", ob.Tag, ob.Type)
		}
	}
	return b.String(), nil
}

// EgressSetFinal 设置默认出站（`aero-edge egress set-final <tag>`）。
func EgressSetFinal(edgePath, tag string) error {
	if strings.TrimSpace(tag) == "" {
		return errors.New("tag is required")
	}
	_, err := withEgressMutation(edgePath, setFinalMutation(tag))
	return err
}

// EgressImport 把一段代理描述导入为 socks 出站（`aero-edge egress import`）：新增或按 tag 覆盖，可选同时设为默认出站。
// 2.2.0 只支持本机回环 SOCKS5 插件，且不带凭据；远端或带凭据的出站（住宅等）报错说明，不做半吊子支持。
func EgressImport(edgePath, spec, tag string, setFinal bool) (EgressOutbound, error) {
	ob, hasCreds, err := ParseEgressImport(spec)
	if err != nil {
		return EgressOutbound{}, err
	}
	if tag != "" {
		ob.Tag = tag
	}
	if ob.Tag == "" {
		ob.Tag = "proxy"
	}
	if hasCreds {
		return EgressOutbound{}, errors.New("credentials in the proxy are not supported yet (2.2.0 supports local loopback SOCKS5 plugins only; remote/residential outbounds are planned)")
	}
	if ob.Tag == "direct" {
		return EgressOutbound{}, errors.New(`tag "direct" is reserved`)
	}
	_, err = withEgressMutation(edgePath, func(c *EgressConfig) error {
		replaced := false
		for i := range c.Outbounds {
			if c.Outbounds[i].Tag == ob.Tag {
				if c.Outbounds[i].Type != egressTypeSocks {
					return fmt.Errorf("tag %q is a %s outbound, not replaceable by import", ob.Tag, c.Outbounds[i].Type)
				}
				c.Outbounds[i], replaced = ob, true
			}
		}
		if !replaced {
			c.Outbounds = append(c.Outbounds, ob)
		}
		if setFinal {
			c.Route.Final = ob.Tag
		}
		return nil // 合法性（回环、端口、tag 字符集）由 Marshal→Validate 统一检查
	})
	return ob, err
}

var clashFlowRe = regexp.MustCompile(`(\w+)\s*:\s*("[^"]*"|'[^']*'|[^,}]+)`)

// ParseEgressImport 解析一段代理描述，返回出站与“是否带凭据”。支持：
//
//	socks5://[user:pass@]host:port
//	host:port 与 host:port:user:pass
//	sing-box 出站 JSON：{"type":"socks","tag":"x","server":"127.0.0.1","server_port":1080[,"username":..,"password":..]}
//	Clash 代理（JSON 或单行流式 YAML）：{name: x, type: socks5, server: 127.0.0.1, port: 1080[, username: .., password: ..]}
//
// 这里只做语法解析；回环/端口/tag 的合法性在写入前统一校验。
func ParseEgressImport(spec string) (ob EgressOutbound, hasCreds bool, err error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return ob, false, errors.New("empty proxy description")
	}
	ob.Type = egressTypeSocks
	switch {
	case strings.HasPrefix(spec, "socks5://") || strings.HasPrefix(spec, "socks://"):
		u, perr := url.Parse(spec)
		if perr != nil || u.Hostname() == "" {
			return ob, false, errors.New("bad socks5 URL")
		}
		port, perr := strconv.Atoi(u.Port())
		if perr != nil {
			return ob, false, errors.New("bad port in socks5 URL")
		}
		ob.Server, ob.ServerPort = u.Hostname(), port
		return ob, u.User != nil, nil
	case strings.HasPrefix(spec, "{"):
		fields := map[string]string{}
		var raw map[string]any
		if json.Unmarshal([]byte(spec), &raw) == nil {
			for k, v := range raw {
				switch x := v.(type) {
				case string:
					fields[k] = x
				case float64:
					fields[k] = strconv.Itoa(int(x))
				default: // 对象/数组/布尔：值无关紧要，键要参与白名单与凭据判断
					fields[k] = ""
				}
			}
		} else { // Clash 单行流式 YAML
			for _, mm := range clashFlowRe.FindAllStringSubmatch(strings.Trim(spec, "{} "), -1) {
				fields[mm[1]] = strings.Trim(strings.TrimSpace(mm[2]), `"'`)
			}
		}
		if t := fields["type"]; t != "socks" && t != "socks5" {
			return ob, false, fmt.Errorf("proxy type %q is not supported (only socks/socks5)", t)
		}
		for k := range fields {
			switch k {
			case "type", "tag", "name", "server", "server_port", "port", "udp":
			case "username", "password", "user", "pass", "uuid", "auth", "token":
				hasCreds = true
			default:
				return ob, false, fmt.Errorf("unsupported field %q in the proxy description (only type/tag|name/server/port are understood)", k)
			}
		}
		ob.Tag = firstNonEmpty(fields["tag"], fields["name"])
		ob.Server = fields["server"]
		port, perr := strconv.Atoi(firstNonEmpty(fields["server_port"], fields["port"]))
		if perr != nil {
			return ob, false, errors.New("missing or bad port")
		}
		ob.ServerPort = port
		return ob, hasCreds, nil
	}
	// host:port 或 host:port:user:pass（IPv6 请用 socks5:// 写法）
	parts := strings.Split(spec, ":")
	if len(parts) != 2 && len(parts) != 4 {
		return ob, false, errors.New("unrecognised proxy description (use socks5://host:port, host:port, a sing-box outbound or a Clash proxy)")
	}
	port, perr := strconv.Atoi(parts[1])
	if perr != nil {
		return ob, false, errors.New("bad port")
	}
	ob.Server, ob.ServerPort = parts[0], port
	return ob, len(parts) == 4, nil
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
