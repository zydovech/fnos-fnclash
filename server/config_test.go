package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const original = `mode: rule
external-controller-unix: panel/core.sock
proxy-providers:
  subscription:
    type: http
    url: "https://example.test/get?token=secret-value"
    path: ./providers/old.yaml
    interval: 21600
    health-check:
      enable: false
    header:
      User-Agent: ["Clash.Meta/1"]
proxy-groups:
  - {name: Proxy, type: select, use: [subscription]}
x-lan31:
  active: p0
  profiles:
    - id: p0
      name: Alpha
      url: "https://example.test/get?token=secret-value"
      path: ./providers/old.yaml
rules:
  - DOMAIN-SUFFIX,cn,DIRECT
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT,no-resolve
  - GEOSITE,geolocation-!cn,Proxy
  - MATCH,DIRECT
`

func testPanel(t *testing.T) *panel {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	return &panel{dir: dir, core: newCore(dir)}
}

func TestRulePersistence(t *testing.T) {
	a := testPanel(t)
	cfg, err := loadConfig(a.dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.selector != "Proxy" {
		t.Fatalf("Unexpected selector %q", cfg.selector)
	}
	next := []override{{"remote.example", "Proxy"}, {"private.example", "DIRECT"}}
	if err = cfg.updateRules(next); err != nil {
		t.Fatal(err)
	}
	if err = a.commit(cfg, false); err != nil {
		t.Fatal(err)
	}
	after, err := loadConfig(a.dir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(after.Rules[2:6], []string{"GEOIP,CN,DIRECT,no-resolve", next[0].line(), next[1].line(), "GEOSITE,geolocation-!cn,Proxy"}) {
		t.Fatal("protected domestic rules must have priority")
	}
	if err = after.updateRules(nil); err != nil || len(after.Rules) != 5 || after.Rules[4] != "MATCH,DIRECT" {
		t.Fatal("failed to remove custom rules")
	}
	if err = a.commit(cfg, false); err == nil {
		t.Fatal("stale config must not overwrite current rules")
	}
}

func TestDynamicSelectorAndGateway(t *testing.T) {
	dir := t.TempDir()
	custom := `mode: rule
proxy-providers:
  subscription:
    type: http
    url: "https://example.test/get?token=secret-value"
    path: ./providers/old.yaml
proxy-groups:
  - {name: CustomGroup, type: select, use: [subscription]}
x-lan31:
  active: p0
  gateway: 192.0.2.10
  profiles:
    - id: p0
      name: Alpha
      url: "https://example.test/get?token=secret-value"
      path: ./providers/old.yaml
rules:
  - GEOIP,CN,DIRECT
  - GEOSITE,geolocation-!cn,CustomGroup
  - MATCH,DIRECT
`
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(custom), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.selector != "CustomGroup" {
		t.Fatalf("Got selector %q, want CustomGroup", cfg.selector)
	}
	if err := cfg.updateRules([]override{{"example.org", "CustomGroup"}}); err != nil {
		t.Fatal(err)
	}
	if err := cfg.updateRules([]override{{"example.org", "WrongGroup"}}); err == nil {
		t.Fatal("Accepted rule targeting unknown selector")
	}
	a := &panel{dir: dir, gateway: "198.51.100.2"}
	if got := a.effectiveGateway(cfg); got != "192.0.2.10" {
		t.Fatalf("Config gateway should override flag, got %q", got)
	}
	cfg.Control.Gateway = "bad gateway\n"
	if got := a.effectiveGateway(cfg); got != "198.51.100.2" {
		t.Fatalf("Invalid config gateway should fall back to flag, got %q", got)
	}
}
