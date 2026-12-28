package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
	"golang.org/x/net/idna"
)

type subscription struct{ ID, Action, Name, Sealed string }

type profile struct {
	ID       string `yaml:"id"`
	Name     string `yaml:"name"`
	URL      string `yaml:"url"`
	Path     string `yaml:"path"`
	Selected string `yaml:"selected,omitempty"`
}

type panelSettings struct {
	Active    string     `yaml:"active"`
	Gateway   string     `yaml:"gateway,omitempty"`
	Profiles  []profile  `yaml:"profiles"`
	Overrides []override `yaml:"overrides"`
	OtherURL  string     `yaml:"other-url,omitempty"`
	OtherPath string     `yaml:"other-path,omitempty"`
}

func cleanGateway(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" || len(v) > 64 || strings.IndexFunc(v, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return ""
	}
	if _, err := netip.ParseAddr(v); err == nil {
		return v
	}
	if domainOK(strings.ToLower(v)) {
		return v
	}
	return ""
}

func (cfg *config) find(id string) *profile {
	for i := range cfg.Control.Profiles {
		if cfg.Control.Profiles[i].ID == id {
			return &cfg.Control.Profiles[i]
		}
	}
	return nil
}

func sourceName(raw string) string {
	return hostName(raw)
}

func (cfg *config) initProfiles() error {
	m := &cfg.Control
	p := cfg.Providers["subscription"]
	if len(m.Profiles) == 0 {
		if m.Active != "" && m.Active != "primary" && m.Active != "backup" {
			return errFormat
		}
		active := profile{ID: "p0", Name: sourceName(p.URL), URL: p.URL, Path: p.Path}
		inactive := profile{ID: "p1", Name: sourceName(m.OtherURL), URL: m.OtherURL, Path: m.OtherPath}
		if m.Active == "backup" {
			active.ID, inactive.ID = "p1", "p0"
		}
		m.Active = active.ID
		m.Profiles = []profile{active}
		if inactive.URL != "" {
			m.Profiles = append(m.Profiles, inactive)
			if m.Active == "p1" {
				slices.Reverse(m.Profiles)
			}
		}
		m.OtherURL, m.OtherPath = "", ""
		cfg.legacy = true
	}
	seen := map[string]bool{}
	for _, item := range m.Profiles {
		if item.ID == "" || seen[item.ID] || item.URL == "" || item.Path == "" {
			return errFormat
		}
		seen[item.ID] = true
	}
	active := cfg.find(m.Active)
	if active == nil || active.URL != p.URL || active.Path != p.Path {
		return errFormat
	}
	if m.Overrides == nil {
		m.Overrides = []override{}
	}
	return nil
}

func (cfg *config) describe(s map[string]any) {
	list := make([]map[string]string, 0, len(cfg.Control.Profiles))
	for _, p := range cfg.Control.Profiles {
		selected := p.Selected
		if p.ID == cfg.Control.Active {
			selected, _ = s["selected"].(string)
		}
		item := map[string]string{"id": p.ID, "name": p.Name, "host": hostName(p.URL), "selected": selected}
		if scheme, _, ok := strings.Cut(p.URL, ":"); ok && strings.EqualFold(scheme, "http") {
			item["transport"] = "http"
		}
		list = append(list, item)
	}
	s["profiles"] = list
	s["active"] = cfg.Control.Active
	s["overrides"] = cfg.Control.Overrides
	s["selector"] = cfg.selector
	s["needsMigration"] = cfg.legacy
	s["publicKey"] = publicKey()
}

func (cfg *config) migrate(selected string) error {
	if !cfg.legacy || selected == "" {
		return errors.New("请先确认原配置有可用的节点。")
	}
	old := cfg.Other["proxy-groups"]
	var groups []struct{ Name, Type string }
	if old.Decode(&groups) != nil || len(groups) != 3 {
		return errFormat
	}
	expected := map[string]bool{cfg.selector: true, "新加坡": true, "美国": true}
	for _, g := range groups {
		if !expected[g.Name] || g.Type != "select" {
			return errFormat
		}
		delete(expected, g.Name)
	}
	var flat yaml.Node
	if err := flat.Encode([]map[string]any{{"name": cfg.selector, "type": "select", "use": []string{"subscription"}, "empty-fallback": "REJECT"}}); err != nil {
		return errFormat
	}
	p := cfg.Providers["subscription"]
	if p.Other == nil {
		p.Other = make(map[string]yaml.Node)
	}
	for _, key := range []string{"filter", "exclude-filter"} {
		delete(p.Other, key)
	}
	var guard yaml.Node
	if err := guard.Encode("direct|reject|compatible|pass"); err != nil {
		return errFormat
	}
	p.Other["exclude-type"] = guard
	cfg.Other["proxy-groups"] = flat
	cfg.find(cfg.Control.Active).Selected = selected
	cfg.legacy = false
	cfg.migrating = true
	return nil
}

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func isPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	ip := addr.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func hasPortSpec(host string) bool {
	if strings.HasPrefix(host, "[") {
		end := strings.LastIndexByte(host, ']')
		return end >= 0 && strings.Contains(host[end+1:], ":")
	}
	return strings.Contains(host, ":")
}

func isLocalDomain(name string) bool {
	if name == "localhost" {
		return true
	}
	ext := name[strings.LastIndexByte(name, '.')+1:]
	switch ext {
	case "local", "lan", "internal", "localhost", "arpa":
		return true
	}
	return false
}

func validateSource(raw string, allowed func(string) bool) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("请输入订阅链接。")
	}
	if len(raw) > 4096 {
		return "", errors.New("订阅链接过长，请控制在 4096 字节以内。")
	}
	if strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return "", errors.New("订阅链接包含非法控制字符，请检查是否误粘贴了多余内容。")
	}
	base, _, _ := strings.Cut(raw, "#")
	if base == "" {
		return "", errors.New("请输入订阅链接。")
	}
	if strings.IndexFunc(base, unicode.IsSpace) >= 0 {
		return "", errors.New("订阅链接不能包含空格或换行，请检查是否误粘贴了多余内容。")
	}
	u, err := url.Parse(base)
	if err != nil {
		return "", errors.New("订阅链接格式无法解析，请检查链接是否完整或包含未编码的特殊字符。")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("仅支持 http:// 或 https:// 开头的订阅链接。")
	}
	if u.Opaque != "" || u.Host == "" {
		return "", errors.New("订阅链接缺少主机地址，请填写完整的 http:// 或 https:// 链接。")
	}
	if u.User != nil {
		return "", errors.New("订阅链接不支持包含用户名或密码（@），请移除后重试。")
	}
	if hasPortSpec(u.Host) {
		if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
			return "", errors.New("订阅链接的端口应在 1 到 65535 之间。")
		}
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("订阅链接缺少域名或 IP 地址，请检查链接是否完整。")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if strings.HasPrefix(u.Host, "[") && !ip.Is6() {
			return "", errors.New("订阅链接中的 IP 地址格式不正确，请使用标准公网 IP。")
		}
		if !isPublicIP(ip) {
			return "", errors.New("订阅链接不能使用内网、回环或保留 IP 地址，请使用公网域名或公网 IP。")
		}
		if ip.Is4In6() {
			unmapped := ip.Unmap().String()
			if port := u.Port(); port != "" {
				u.Host = net.JoinHostPort(unmapped, port)
			} else {
				u.Host = unmapped
			}
		}
		u.Fragment, u.RawFragment = "", ""
		return u.String(), nil
	}
	trimmed := strings.TrimSuffix(host, ".")
	asciiHost, err := idna.Lookup.ToASCII(trimmed)
	if err != nil {
		return "", errors.New("订阅链接中的域名格式不正确，请检查公网域名或公网 IP。")
	}
	asciiHost = strings.ToLower(asciiHost)
	if ip, err := netip.ParseAddr(asciiHost); err == nil {
		if !isPublicIP(ip) {
			return "", errors.New("订阅链接不能使用内网、回环或保留 IP 地址，请使用公网域名或公网 IP。")
		}
		return "", errors.New("订阅链接中的 IP 地址格式不正确，请使用标准公网 IP。")
	}
	if isLocalDomain(asciiHost) {
		return "", errors.New("订阅链接不能使用局域网或本地域名，请使用公网域名或公网 IP。")
	}
	if !domainOK(asciiHost) {
		return "", errors.New("订阅链接中的域名格式不正确，请检查公网域名或公网 IP。")
	}
	if asciiHost != host {
		if port := u.Port(); port != "" {
			u.Host = net.JoinHostPort(asciiHost, port)
		} else {
			u.Host = asciiHost
		}
	}
	if allowed != nil && !allowed(asciiHost) {
		return "", errors.New("订阅域名无法解析到公网地址，请检查域名和飞牛的 DNS 设置。")
	}
	u.Fragment, u.RawFragment = "", ""
	return u.String(), nil
}

func (cfg *config) subscription(s subscription, selected string, allowed func(string) bool) (bool, error) {
	if cfg.legacy {
		return false, errFormat
	}
	m := &cfg.Control
	p := cfg.find(s.ID)
	if s.Action != "add" && p == nil {
		return false, errors.New("配置不存在，请刷新后再试。")
	}
	switch s.Action {
	case "activate":
		if p.ID == m.Active {
			return false, nil
		}
		cfg.find(m.Active).Selected = selected
		m.Active = p.ID
		cfg.Providers["subscription"].URL = p.URL
		cfg.Providers["subscription"].Path = p.Path
		return true, nil
	case "delete":
		if p.ID == m.Active {
			return false, errors.New("请先切换到其他配置，再删除使用中的配置。")
		}
		m.Profiles = slices.DeleteFunc(m.Profiles, func(v profile) bool { return v.ID == s.ID })
		return false, nil
	case "edit", "add":
		if s.Action == "add" && (s.ID != "" || s.Sealed == "") {
			return false, errors.New("请输入订阅地址。")
		}
		name := strings.TrimSpace(s.Name)
		if utf8.RuneCountInString(name) > 80 || strings.Contains(name, "://") || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return false, errors.New("请填写不超过 80 个字的配置名称。")
		}
		var raw string
		if s.Sealed != "" {
			var err error
			raw, err = openURL(s.Sealed)
			if err != nil {
				return false, err
			}
			raw, err = validateSource(raw, allowed)
			if err != nil {
				return false, err
			}
		}
		if s.Action == "add" {
			m.Profiles = append(m.Profiles, profile{ID: rand.Text()})
			p = &m.Profiles[len(m.Profiles)-1]
		}
		changed := raw != "" && raw != p.URL
		if changed {
			p.URL = raw
			p.Path = fmt.Sprintf("./providers/lan31-%x.yaml", sha256.Sum256([]byte(p.ID+"\x00"+raw)))
			p.Selected = ""
		}
		if name == "" {
			name = hostName(p.URL)
		}
		p.Name = name
		if changed && p.ID == m.Active {
			cfg.Providers["subscription"].URL = p.URL
			cfg.Providers["subscription"].Path = p.Path
			return true, nil
		}
		return false, nil
	default:
		return false, errors.New("未知配置操作。")
	}
}

func publicHost(name string) bool {
	if ip, err := netip.ParseAddr(name); err == nil {
		return isPublicIP(ip)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	if err != nil || len(addrs) == 0 {
		return false
	}
	for _, addr := range addrs {
		if !isPublicIP(addr) {
			return false
		}
	}
	return true
}
