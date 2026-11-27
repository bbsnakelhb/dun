package main

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// SocksInbound 表示本机作为「落地机」对外提供的 SOCKS5 入站（强制来源 IP 白名单防扫爆）
type SocksInbound struct {
	Port         int      `json:"port"`
	PubPort      int      `json:"pub_port"`
	Username     string   `json:"username"`
	Password     string   `json:"password"`
	AllowIPs     []string `json:"allow_ips"`
	AllowDomains []string `json:"allow_domains,omitempty"`
}

// ProtoRoute 表示八合一风格的「按入站协议绑定出站」规则
// 例如让 AnyTLS 单独走家宽落地出站，而 Reality 保持默认直连或细分规则
type ProtoRoute struct {
	Inbound string `json:"inbound"`          // reality | anytls | ws | hy2
	Out     string `json:"out"`              // 出站名称 或 direct / block
	Before  bool   `json:"before,omitempty"` // true=高于域名规则强制接管该协议全部流量；false=作为该协议兜底出站
}

// — 包装上游核心函数（无配置时 100% 保持原样，确保所有单元测试原样通过） ————

func sbConfig(st *State) (map[string]any, int) {
	cfg, n := sbConfigOrig(st)
	if st.SocksIn == nil && len(st.ProtoRoutes) == 0 {
		return cfg, n
	}
	return ldAugmentConfig(st, cfg, n)
}

func (s *State) usedPorts(skip string) map[int]string {
	m := s.usedPortsOrig(skip)
	if s.SocksIn != nil && skip != "socks-in" {
		m[s.SocksIn.Port] = "socks-in"
	}
	return m
}

func curPorts(st *State, key string) (int, int) {
	if key == "socks-in" && st.SocksIn != nil {
		return st.SocksIn.Port, st.SocksIn.PubPort
	}
	return curPortsOrig(st, key)
}

func statusLine(st *State) {
	statusLineOrig(st)
	if st.SocksIn != nil {
		fmt.Printf(" 本机落地入站: SOCKS5 端口 %d (外网 %d, 白名单 %d 个 IP)\n",
			st.SocksIn.Port, st.SocksIn.PubPort, len(st.SocksIn.AllowIPs))
	}
	if len(st.ProtoRoutes) > 0 {
		var ps []string
		for _, pr := range st.ProtoRoutes {
			ps = append(ps, fmt.Sprintf("%s→%s", protoLabel(pr.Inbound), outLabel(pr.Out)))
		}
		fmt.Printf(" 协议独立分流: %s\n", strings.Join(ps, "、"))
	}
}

func ldProtoInstalled(st *State, k string) bool {
	switch k {
	case "reality":
		return st.Reality != nil
	case "anytls":
		return st.AnyTLS != nil
	case "ws":
		return st.WS != nil
	case "hy2":
		return st.Hy2 != nil
	}
	return false
}

func ldAugmentConfig(st *State, cfg map[string]any, n int) (map[string]any, int) {
	if s := st.SocksIn; s != nil {
		var inb []any
		if existing, ok := cfg["inbounds"].([]any); ok {
			inb = existing
		}
		in := map[string]any{
			"type":        "socks",
			"tag":         "socks-in",
			"listen":      listenAll(),
			"listen_port": s.Port,
		}
		if s.Username != "" || s.Password != "" {
			in["users"] = []any{map[string]any{
				"username": s.Username,
				"password": s.Password,
			}}
		}
		cfg["inbounds"] = append(inb, in)
		n++
	}

	routeMap, ok := cfg["route"].(map[string]any)
	if !ok {
		routeMap = map[string]any{}
		cfg["route"] = routeMap
	}
	var rules []any
	if existing, ok := routeMap["rules"].([]any); ok {
		rules = existing
	}

	// 找到基础安全规则 (sniff / bittorrent / ip_is_private + testTag) 之后的插入点
	insertAt := min(3, len(rules))
	for insertAt < len(rules) {
		m, ok := rules[insertAt].(map[string]any)
		if !ok {
			break
		}
		inbs, ok := m["inbound"].([]string)
		if ok && len(inbs) == 1 && inbs[0] == testTag {
			insertAt++
			continue
		}
		break
	}

	var headRules []any
	var tailRules []any

	if s := st.SocksIn; s != nil {
		if len(s.AllowIPs) > 0 {
			headRules = append(headRules, map[string]any{
				"type": "logical",
				"mode": "and",
				"rules": []any{
					map[string]any{"inbound": []string{"socks-in"}},
					map[string]any{"source_ip_cidr": s.AllowIPs, "invert": true},
				},
				"action": "reject",
			})
		}
		if len(s.AllowDomains) > 0 {
			headRules = append(headRules, map[string]any{
				"type": "logical",
				"mode": "and",
				"rules": []any{
					map[string]any{"inbound": []string{"socks-in"}},
					map[string]any{"domain_suffix": s.AllowDomains, "invert": true},
				},
				"action": "reject",
			})
		}
		// 落地机入站直接出网，避免与本机中转出站规则产生回环
		headRules = append(headRules, map[string]any{
			"inbound":  []string{"socks-in"},
			"outbound": "direct",
		})
	}

	hasProto := false
	for _, pr := range st.ProtoRoutes {
		if !ldProtoInstalled(st, pr.Inbound) {
			continue
		}
		t := ruleTarget(st, pr.Out)
		if t == nil {
			continue
		}
		hasProto = true
		r := withTarget(map[string]any{"inbound": []string{pr.Inbound}}, t)
		if pr.Before {
			headRules = append(headRules, r)
		} else {
			tailRules = append(tailRules, r)
		}
	}

	if len(headRules) > 0 || len(tailRules) > 0 {
		merged := make([]any, 0, len(rules)+len(headRules)+len(tailRules))
		merged = append(merged, rules[:insertAt]...)
		merged = append(merged, headRules...)
		merged = append(merged, rules[insertAt:]...)
		merged = append(merged, tailRules...)
		routeMap["rules"] = merged
	}
	if hasProto {
		if _, has := routeMap["final"]; !has {
			routeMap["final"] = finalOut(st)
		}
	}
	return cfg, n
}

// — 搭建本机为 SOCKS5 落地机（对齐八合一脚本落地机流程） ————————————

func ldParseAllowIPs(raw string) []string {
	var res []string
	seen := map[string]bool{}
	for _, tok := range splitRule.Split(raw, -1) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if cidr, ok := parseCIDR(tok); ok && !seen[cidr] {
			seen[cidr] = true
			res = append(res, cidr)
		}
	}
	return res
}

func ldParseAllowDomains(raw string) []string {
	var res []string
	seen := map[string]bool{}
	for _, tok := range splitRule.Split(raw, -1) {
		s := strings.TrimSpace(strings.ToLower(tok))
		s = strings.TrimPrefix(s, "https://")
		s = strings.TrimPrefix(s, "http://")
		if i := strings.IndexByte(s, '/'); i >= 0 {
			s = s[:i]
		}
		s = strings.TrimLeft(strings.TrimPrefix(strings.TrimPrefix(s, "*."), "+."), ".")
		if s != "" && strings.Contains(s, ".") && reDomain.MatchString(s) && !seen[s] {
			seen[s] = true
			res = append(res, s)
		}
	}
	return res
}

func ldPrintSocksIn(st *State) {
	s := st.SocksIn
	if s == nil {
		return
	}
	if st.IP4 == "" && st.IP6 == "" {
		detectIP(st)
	}
	addr := strings.Trim(st.srvAddr(), "[]")
	var uri string
	if strings.Contains(addr, ":") {
		uri = fmt.Sprintf("socks5://%s:%s@[%s]:%d#%s",
			url.QueryEscape(s.Username), url.QueryEscape(s.Password),
			addr, s.PubPort, url.PathEscape("落地-"+nodeName()))
	} else {
		uri = fmt.Sprintf("socks5://%s:%s@%s:%d#%s",
			url.QueryEscape(s.Username), url.QueryEscape(s.Password),
			addr, s.PubPort, url.PathEscape("落地-"+nodeName()))
	}
	hr()
	fmt.Printf("【本机 SOCKS5 落地入站配置】\n")
	fmt.Printf("  公网地址: %s    外网端口: %d (监听 %d)\n", addr, s.PubPort, s.Port)
	fmt.Printf("  用户名  : %s\n", s.Username)
	fmt.Printf("  密码    : %s\n", s.Password)
	fmt.Printf("  白名单IP: %s\n", strings.Join(s.AllowIPs, ", "))
	if len(s.AllowDomains) > 0 {
		fmt.Printf("  允许域名: %s\n", strings.Join(s.AllowDomains, ", "))
	} else {
		fmt.Printf("  允许目标: 全部网站\n")
	}
	fmt.Printf("\n【中转机一键导入链接（复制到中转机 21 -> 2 粘贴即可）】\n%s\n", uri)
	hr()
	info("安全提示：SOCKS5 不加密，仅限海外中转机连接本落地机，请勿在国内直接连接！")
	info("若云平台开启了安全组防火墙，请放行 TCP %d（建议来源限制为中转机 IP）", s.PubPort)
}

func ldCommitSocksIn(st *State) bool {
	if err := tryConfig(st); err != nil {
		warn("%v", err)
		*st = *loadState()
		return false
	}
	applyAll(st)
	return true
}

func ldSocksInMenu(st *State) {
	if st.SocksIn == nil {
		hr()
		info("将本机设为「落地机」：开启带来源 IP 白名单的 SOCKS5 入站，供中转 VPS 连接")
		port := askPort(st, "SOCKS5 监听端口（回车随机高位端口）", randPort(st), "socks-in")
		pub := askPubPort(st, port)
		defCred := randLabel(16)
		user := ask("SOCKS5 用户名（回车随机生成）", defCred)
		pass := ask("SOCKS5 密码（回车与用户名相同）", defCred)

		var allowIPs []string
		for {
			raw := ask("允许连接的中转机公网 IP/CIDR（必填防扫爆，多台用逗号隔开）", "")
			allowIPs = ldParseAllowIPs(raw)
			if len(allowIPs) > 0 {
				break
			}
			warn("不能为空！必须填写至少一个有效的中转机 IP 或 CIDR")
		}

		var allowDomains []string
		if !confirm("是否允许通过本落地机访问所有网站？（填 n 可限制仅放行指定域名）", true) {
			rawD := ask("允许访问的域名后缀（逗号分隔，如 netflix.com,openai.com）", "")
			allowDomains = ldParseAllowDomains(rawD)
		}

		st.SocksIn = &SocksInbound{
			Port:         port,
			PubPort:      pub,
			Username:     user,
			Password:     pass,
			AllowIPs:     allowIPs,
			AllowDomains: allowDomains,
		}
		fwOpen(port)
		if ldCommitSocksIn(st) {
			ok("SOCKS5 落地入站开启成功")
			ldPrintSocksIn(st)
		}
		return
	}

	for {
		ldPrintSocksIn(st)
		switch choose([]string{
			"修改允许的中转机来源 IP 白名单",
			"修改允许访问的目标域名限制",
			"更换端口并重置随机账密",
			"关闭并卸载本机 SOCKS5 落地入站",
		}, 1) {
		case -1:
			return
		case 0:
			raw := ask("新的中转机 IP/CIDR（逗号分隔）", strings.Join(st.SocksIn.AllowIPs, ","))
			if ips := ldParseAllowIPs(raw); len(ips) > 0 {
				st.SocksIn.AllowIPs = ips
				if ldCommitSocksIn(st) {
					ok("来源 IP 白名单已更新")
				}
			} else {
				warn("IP 格式无效，未修改")
			}
		case 1:
			if confirm("允许访问所有网站？", len(st.SocksIn.AllowDomains) == 0) {
				st.SocksIn.AllowDomains = nil
			} else {
				rawD := ask("允许访问的域名后缀（逗号分隔）", strings.Join(st.SocksIn.AllowDomains, ","))
				st.SocksIn.AllowDomains = ldParseAllowDomains(rawD)
			}
			if ldCommitSocksIn(st) {
				ok("目标域名限制已更新")
			}
		case 2:
			port := askPort(st, "新监听端口", st.SocksIn.Port, "socks-in")
			pub := askPubPort(st, port)
			cred := randLabel(16)
			st.SocksIn.Port, st.SocksIn.PubPort = port, pub
			st.SocksIn.Username = ask("新用户名", cred)
			st.SocksIn.Password = ask("新密码", cred)
			fwOpen(port)
			if ldCommitSocksIn(st) {
				ok("端口与账密已更新")
			}
		case 3:
			if confirm("确定关闭本机 SOCKS5 落地入站？", false) {
				st.SocksIn = nil
				if ldCommitSocksIn(st) {
					ok("已卸载本机 SOCKS5 落地入站")
				}
				return
			}
		}
	}
}

// — 按入站协议独立绑定出站（八合一多协议独立落地玩法） ————————————————

func ldProtoRouteMenu(st *State) {
	for {
		hr()
		if len(st.ProtoRoutes) == 0 {
			fmt.Fprintln(os.Stderr, "  当前未设置按入站协议独立分流（所有入站共用菜单 21 的分流规则）")
		} else {
			fmt.Fprintln(os.Stderr, "  已绑定的入站协议分流：")
			for i, pr := range st.ProtoRoutes {
				mode := "协议兜底（先走菜单 21 细分规则，其余走此出站）"
				if pr.Before {
					mode = "全局强制（该协议全部流量直接走此出站）"
				}
				fmt.Fprintf(os.Stderr, "    %d. %s → %s  [%s]\n", i+1, protoLabel(pr.Inbound), outLabel(pr.Out), mode)
			}
		}
		switch choose([]string{
			"添加 / 修改某入站协议的绑定出站",
			"删除一条协议绑定规则",
			"清空所有协议绑定规则",
		}, 1) {
		case -1:
			return
		case 0:
			if !st.installed() {
				warn("还没安装任何入站协议（Reality / AnyTLS / CF WS / Hy2）")
				continue
			}
			if len(st.Outbounds) == 0 {
				warn("还没有任何出站节点，请先在主菜单「21. 出站分流」里添加落地代理或 WARP")
				continue
			}
			info("选择要绑定的本机入站协议（可多选，逗号分隔，如 1,2）：")
			var ks []string
			for _, k := range []string{"reality", "anytls", "ws", "hy2"} {
				if ldProtoInstalled(st, k) {
					ks = append(ks, k)
				}
			}
			for i, k := range ks {
				fmt.Fprintf(os.Stderr, "  %d. %s\n", i+1, protoLabel(k))
			}
			raw := ask("选哪个 (0 返回)", "1")
			if strings.TrimSpace(raw) == "0" || strings.TrimSpace(raw) == "" {
				continue
			}
			var picked []string
			for _, part := range splitRule.Split(raw, -1) {
				n, err := strconv.Atoi(part)
				if err == nil && n >= 1 && n <= len(ks) {
					picked = append(picked, ks[n-1])
				}
			}
			if len(picked) == 0 {
				warn("未选择有效序号")
				continue
			}
			out := pickTarget(st)
			if out == "" {
				continue
			}
			modeIdx := choose([]string{
				"全局强制：该协议的所有流量一律走 " + outLabel(out) + "（最高优先级）",
				"协议兜底：先匹配菜单 21 的域名分流规则，其余流量走 " + outLabel(out),
			}, 1)
			if modeIdx < 0 {
				continue
			}
			before := modeIdx == 0
			for _, k := range picked {
				replaced := false
				for i := range st.ProtoRoutes {
					if st.ProtoRoutes[i].Inbound == k {
						st.ProtoRoutes[i].Out = out
						st.ProtoRoutes[i].Before = before
						replaced = true
						break
					}
				}
				if !replaced {
					st.ProtoRoutes = append(st.ProtoRoutes, ProtoRoute{Inbound: k, Out: out, Before: before})
				}
			}
			if commit(st) {
				ok("协议分流绑定已生效")
			}
		case 1:
			if len(st.ProtoRoutes) == 0 {
				warn("没有可删除的绑定")
				continue
			}
			var ls []string
			for _, pr := range st.ProtoRoutes {
				ls = append(ls, fmt.Sprintf("%s → %s", protoLabel(pr.Inbound), outLabel(pr.Out)))
			}
			if idx := choose(ls, 1); idx >= 0 {
				st.ProtoRoutes = append(st.ProtoRoutes[:idx], st.ProtoRoutes[idx+1:]...)
				if commit(st) {
					ok("已删除")
				}
			}
		case 2:
			st.ProtoRoutes = nil
			if commit(st) {
				ok("已清空所有协议绑定")
			}
		}
	}
}

func landingMenu(st *State) {
	for {
		hr()
		sDesc := "未开启"
		if st.SocksIn != nil {
			sDesc = fmt.Sprintf("已开启 (端口 %d, 白名单 %d 个 IP)", st.SocksIn.PubPort, len(st.SocksIn.AllowIPs))
		}
		fmt.Fprintf(os.Stderr, "  [本机作为落地机] SOCKS5 入站: %s\n", sDesc)
		fmt.Fprintf(os.Stderr, "  [按入站协议分流] 已绑定协议数: %d 个\n", len(st.ProtoRoutes))
		switch choose([]string{
			"搭建 / 管理本机 SOCKS5 落地入站（含中转机 IP 白名单 + 导出连接串）",
			"按入站协议独立绑定落地出站（例如 AnyTLS 走家宽、Reality 保持直连）",
			"打开出站节点与域名分流管理（WARP / 粘贴落地链接 / AI 与流媒体规则）",
		}, 1) {
		case -1:
			return
		case 0:
			ldSocksInMenu(st)
		case 1:
			ldProtoRouteMenu(st)
		case 2:
			routeMenu(st)
		}
	}
}
