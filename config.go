package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"go.yaml.in/yaml/v3"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

type override struct {
	Domain string `json:"domain" yaml:"domain"`
	Policy string `json:"policy" yaml:"policy"`
}

func (o override) line() string { return "DOMAIN-SUFFIX," + o.Domain + "," + o.Policy }

type subscription struct{ Slot, Action, URL string }
type provider struct {
	URL   string               `yaml:"url"`
	Path  string               `yaml:"path"`
	Other map[string]yaml.Node `yaml:",inline"`
}
type config struct {
	Providers map[string]*provider `yaml:"proxy-providers"`
	Rules     []string             `yaml:"rules"`
	Control   struct {
		Active    string     `yaml:"active"`
		OtherURL  string     `yaml:"other-url,omitempty"`
		OtherPath string     `yaml:"other-path,omitempty"`
		Overrides []override `yaml:"overrides"`
	} `yaml:"x-lan31"`
	Other    map[string]yaml.Node `yaml:",inline"`
	original []byte
}

var errFormat = errors.New("配置已发生变化，请先检查原始配置。")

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
	if cfg.Control.Active == "" {
		cfg.Control.Active = "primary"
	}
	if cfg.Control.Active != "primary" && cfg.Control.Active != "backup" {
		return nil, errFormat
	}
	if cfg.Control.Overrides == nil {
		cfg.Control.Overrides = []override{}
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
func (cfg *config) describe(s map[string]any) {
	primary, backup := hostName(cfg.Providers["subscription"].URL), hostName(cfg.Control.OtherURL)
	if cfg.Control.Active == "backup" {
		primary, backup = backup, primary
	}
	s["active"] = cfg.Control.Active
	s["primary"] = primary
	s["backup"] = backup
	s["overrides"] = cfg.Control.Overrides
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
func (cfg *config) subscription(s subscription) (bool, error) {
	meta := &cfg.Control
	p := cfg.Providers["subscription"]
	if s.Slot != "primary" && s.Slot != "backup" {
		return false, errors.New("请选择主订阅或备用订阅。")
	}
	isActive := s.Slot == meta.Active
	switch s.Action {
	case "delete":
		if s.Slot != "backup" || isActive {
			return false, errors.New("只能删除未启用的备用订阅。")
		}
		meta.OtherURL, meta.OtherPath = "", ""
		return false, nil
	case "activate":
		if isActive || meta.OtherURL == "" || meta.OtherPath == "" {
			return false, errors.New("该订阅未配置或已在使用。")
		}
		p.URL, meta.OtherURL = meta.OtherURL, p.URL
		p.Path, meta.OtherPath = meta.OtherPath, p.Path
		meta.Active = s.Slot
		return true, nil
	case "save":
		u, err := url.Parse(s.URL)
		if err != nil || len(s.URL) > 4096 || u.Scheme != "https" || u.User != nil || u.Fragment != "" || !domainOK(strings.ToLower(u.Hostname())) || !publicHost(u.Hostname()) {
			return false, errors.New("请填写可解析的公网 HTTPS 订阅地址。")
		}
		cache := fmt.Sprintf("./providers/lan31-%x.yaml", sha256.Sum256([]byte(s.URL)))
		if isActive {
			p.URL, p.Path = s.URL, cache
		} else {
			meta.OtherURL, meta.OtherPath = s.URL, cache
		}
		return isActive, nil
	default:
		return false, errors.New("未知订阅操作。")
	}
}
func (cfg *config) updateRules(next []override) error {
	if len(next) > 64 {
		return errors.New("最多支持 64 条自定义规则。")
	}
	seen := map[string]bool{}
	for _, o := range next {
		if !domainOK(o.Domain) || seen[o.Domain] || (o.Policy != "DIRECT" && o.Policy != mainSelector) {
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
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return errFormat
	}
	current, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(current, cfg.original) {
		return errFormat
	}
	if replaceFile(path+".last-good", current) != nil || replaceFile(path, data) != nil {
		return errors.New("写入失败，请检查旁路由专用目录权限和空间。")
	}
	if !reload {
		return nil
	}
	if a.core.reload() == nil {
		for i := 0; i < 5; i++ {
			region, groups, _, err := a.core.selections()
			if err == nil && slices.ContainsFunc(groups, func(g coreGroup) bool { return g.Name == region && g.Selected != "" }) {
				return nil
			}
			time.Sleep(400 * time.Millisecond)
		}
	}
	if replaceFile(path, current) != nil || a.core.reload() != nil {
		return errors.New("重载异常，请立即检查旁路由并核对 last-good 备份。")
	}
	return errors.New("新配置未生效或当前地区没有可用节点，已恢复原配置。")
}
