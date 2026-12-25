package main

import (
	"bytes"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

type override struct {
	Domain string `json:"domain" yaml:"domain"`
	Policy string `json:"policy" yaml:"policy"`
}

func (o override) line() string { return "DOMAIN-SUFFIX," + o.Domain + "," + o.Policy }

type provider struct {
	URL   string               `yaml:"url"`
	Path  string               `yaml:"path"`
	Other map[string]yaml.Node `yaml:",inline"`
}
type config struct {
	Providers map[string]*provider `yaml:"proxy-providers"`
	Rules     []string             `yaml:"rules"`
	Control   panelSettings        `yaml:"x-lan31"`
	selector  string
	legacy    bool
	migrating bool
	Other     map[string]yaml.Node `yaml:",inline"`
	original  []byte
}

var errFormat = errors.New("配置已发生变化，请先检查原始配置。")

func isReservedPolicy(name string) bool {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "", "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL":
		return true
	}
	return false
}

func (cfg *config) detectSelector() string {
	var groups []struct {
		Name string `yaml:"name"`
		Type string `yaml:"type"`
	}
	if node, ok := cfg.Other["proxy-groups"]; ok && node.Decode(&groups) == nil {
		for _, g := range groups {
			name := strings.TrimSpace(g.Name)
			if g.Type == "select" && !isReservedPolicy(name) {
				return name
			}
		}
	}
	for _, r := range cfg.Rules {
		if strings.HasPrefix(strings.ToUpper(r), "GEOSITE,GEOLOCATION-!CN,") {
			parts := strings.Split(r, ",")
			if len(parts) >= 3 {
				name := strings.TrimSpace(parts[2])
				if !isReservedPolicy(name) {
					return name
				}
			}
		}
	}
	return ""
}

func loadConfig(dir string) (*config, error) {
	data, err := os.ReadFile(filepath.Join(dir, "config.yaml"))
	if err != nil {
		return nil, err
	}
	var cfg config
	if len(data) > 2<<20 || yaml.Unmarshal(data, &cfg) != nil {
		return nil, errFormat
	}
	p := cfg.Providers["subscription"]
	if p == nil || p.URL == "" || p.Path == "" || len(cfg.Rules) == 0 || cfg.Rules[len(cfg.Rules)-1] != "MATCH,DIRECT" {
		return nil, errFormat
	}
	cfg.selector = cfg.detectSelector()
	if cfg.selector == "" {
		return nil, errFormat
	}
	if err := cfg.initProfiles(); err != nil {
		return nil, err
	}
	cfg.original = data
	return &cfg, nil
}

func hostName(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return u.Hostname()
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func domainOK(name string) bool {
	if len(name) > 253 || net.ParseIP(name) != nil || !strings.Contains(name, ".") {
		return false
	}
	for _, part := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(part) {
			return false
		}
	}
	ext := name[strings.LastIndexByte(name, '.')+1:]
	return len(ext) > 1 && ext[0] >= 'a' && ext[0] <= 'z' && ext != "local" && ext != "lan" && ext != "internal" && ext != "localhost" && ext != "arpa"
}

func (cfg *config) updateRules(next []override) error {
	if len(next) > 64 {
		return errors.New("最多支持 64 条自定义规则。")
	}
	seen := map[string]bool{}
	for _, o := range next {
		if !domainOK(o.Domain) || seen[o.Domain] || (o.Policy != "DIRECT" && o.Policy != cfg.selector) {
			return errors.New("请检查域名格式、重复项和分流方式。")
		}
		if strings.HasSuffix(o.Domain, ".cn") && o.Policy != "DIRECT" {
			return errors.New("国内域名保留直连。")
		}
		seen[o.Domain] = true
	}
	start := slices.IndexFunc(cfg.Rules, func(r string) bool { return strings.HasPrefix(strings.ToUpper(r), "GEOSITE,GEOLOCATION-!CN,") })
	end := start - len(cfg.Control.Overrides)
	if end < 1 || !slices.ContainsFunc(cfg.Rules[:end], func(r string) bool { return strings.HasPrefix(strings.ToUpper(r), "GEOIP,CN,DIRECT") }) {
		return errFormat
	}
	for i, v := range cfg.Control.Overrides {
		if cfg.Rules[end+i] != v.line() {
			return errFormat
		}
	}
	rules := slices.Clone(cfg.Rules[:end])
	for _, o := range next {
		rules = append(rules, o.line())
	}
	cfg.Rules = append(rules, cfg.Rules[start:]...)
	cfg.Control.Overrides = next
	return nil
}

func replaceFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".lan31-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func (a *panel) commit(cfg *config, reload bool) error {
	path := filepath.Join(a.dir, "config.yaml")
	if cfg.legacy {
		return errors.New("请先启用全部节点。")
	}
	data, err := yaml.Marshal(cfg)
	if err != nil || len(data) > 2<<20 {
		return errFormat
	}
	current, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(current, cfg.original) {
		return errFormat
	}
	var previous string
	if reload {
		previous, _, _, err = a.core.selections(cfg.selector)
		if err != nil {
			return errCoreUnavailable
		}
	}
	if cfg.migrating {
		backup := path + ".before-profiles"
		saved, e := os.ReadFile(backup)
		if errors.Is(e, os.ErrNotExist) {
			e = replaceFile(backup, current)
			if e == nil {
				saved, e = os.ReadFile(backup)
			}
		}
		if e != nil || !bytes.Equal(saved, current) {
			return errors.New("无法确认原配置备份，未执行迁移。")
		}
	}
	if replaceFile(path+".last-good", current) != nil || replaceFile(path, data) != nil {
		return errors.New("写入失败，请检查旁路由专用目录权限和空间。")
	}
	if !reload {
		return nil
	}
	if a.core.reload() == nil && a.restoreSelection(cfg.selector, cfg.find(cfg.Control.Active).Selected, cfg.migrating) {
		return nil
	}
	if replaceFile(path, current) != nil || a.core.reload() != nil || previous != "" && a.core.selectNode(cfg.selector, previous) != nil {
		return errors.New("重载异常，请立即检查旁路由并核对 last-good 备份。")
	}
	return errors.New("未能加载配置或没有可用节点，已恢复原配置。")
}

func (a *panel) restoreSelection(selector, preferred string, required bool) bool {
	for i := 0; i < 6; i++ {
		if flat, err := a.core.groupsFlat(selector); err == nil && flat {
			active, groups, _, err := a.core.selections(selector)
			if err == nil {
				if _, ok := findCoreGroup(groups, preferred); ok && preferred != "" {
					return a.core.selectNode(selector, preferred) == nil
				}
				if !required {
					if active != "" {
						return true
					}
					if len(groups) > 0 && len(groups[0].Nodes) > 0 {
						return a.core.selectNode(selector, groups[0].Nodes[0].Name) == nil
					}
				}
			}
		}
		time.Sleep(350 * time.Millisecond)
	}
	return false
}
