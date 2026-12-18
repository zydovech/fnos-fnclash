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
  - {name: IKUUU, type: select, use: [subscription]}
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
  - GEOSITE,geolocation-!cn,IKUUU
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
	next := []override{{"remote.example", "IKUUU"}, {"private.example", "DIRECT"}}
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
	if !slices.Equal(after.Rules[2:6], []string{"GEOIP,CN,DIRECT,no-resolve", next[0].line(), next[1].line(), "GEOSITE,geolocation-!cn,IKUUU"}) {
		t.Fatal("protected domestic rules must have priority")
	}
	if err = after.updateRules(nil); err != nil || len(after.Rules) != 5 || after.Rules[4] != "MATCH,DIRECT" {
		t.Fatal("failed to remove custom rules")
	}
	if err = a.commit(cfg, false); err == nil {
		t.Fatal("stale config must not overwrite current rules")
	}
}
