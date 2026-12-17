package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
  - name: IKUUU
    type: select
    proxies: [新加坡, 美国]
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
func TestGatewayPolicy(t *testing.T) {
	a := testPanel(t)
	for _, test := range []struct {
		path, method, admin, origin, token, body string
		peer                                     bool
		want                                     int
	}{
		{"", "GET", "true", "", "", "", true, 200},
		{"/", "GET", "false", "", "", "", true, 403},
		{"/", "GET", "true", "", "", "", false, 403},
		{"/api/state", "GET", "true", "", "", "", true, 403},
		{"/api/state", "GET", "true", "", "1", "", true, 503},
		{"/api/refresh", "POST", "true", "https://evil.test", "1", "{}", true, 403},
		{"/api/refresh", "POST", "true", "https://nas.test", "", "{}", true, 403},
		{"/api/subscription", "POST", "true", "http://nas.test", "1", `{"action":"save","slot":"primary","url":"https://evil.test"}`, true, 403},
		{"/api/subscription", "POST", "true", "https://nas.test", "1", `{"action":"save","slot":"primary","url":"https://127.0.0.1/x"}`, true, 400},
		{"/api/overrides", "POST", "true", "https://nas.test", "1", `{"rules":[{"domain":"some.cn","policy":"IKUUU"}]}`, true, 400},
		{"/api/overrides", "POST", "true", "https://nas.test", "1", `{"rules":[{"domain":"x.com,REJECT","policy":"DIRECT"}]}`, true, 400},
		{"/api/overrides", "POST", "true", "https://nas.test", "1", `{"rules":[]}{}`, true, 400},
		{"/api/configs", "POST", "true", "https://nas.test", "1", "{}", true, 404},
		{"/config.yaml", "GET", "true", "", "", "", true, 404},
	} {
		rq := httptest.NewRequest(test.method, "https://nas.test"+prefix+test.path, strings.NewReader(test.body))
		rq = rq.WithContext(context.WithValue(rq.Context(), trusted{}, test.peer))
		for k, v := range map[string]string{"X-Trim-Userid": "1000", "X-Trim-Isadmin": test.admin, "Origin": test.origin, "X-Lan31": test.token, "Content-Type": "application/json"} {
			rq.Header.Set(k, v)
		}
		rq.Header.Set("Referer", "https://nas.test/app/lan31/")
		if strings.HasPrefix(test.origin, "http://") {
			rq.Header.Set("Referer", "http://nas.test/app/lan31/")
		}
		rq.Header.Set("X-Lan31-CSRF", csrfToken("1000"))
		res := httptest.NewRecorder()
		a.ServeHTTP(res, rq)
		if res.Code != test.want || strings.Contains(res.Body.String(), "secret-value") {
			t.Errorf("%s: got %d, want %d", test.path, res.Code, test.want)
		}
	}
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
func TestSubscriptionSwap(t *testing.T) {
	a := testPanel(t)
	cfg, err := loadConfig(a.dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Control.OtherURL = "https://backup.test/path?a=secret"
	cfg.Control.OtherPath = "./providers/other.yaml"
	if reload, err := cfg.subscription(subscription{Slot: "backup", Action: "activate"}); !reload || err != nil {
		t.Fatal("backup was not activated")
	}
	if _, err = cfg.subscription(subscription{Slot: "backup", Action: "delete"}); err == nil {
		t.Fatal("active backup removed")
	}
	if err = a.commit(cfg, false); err != nil {
		t.Fatal(err)
	}
	fresh, err := loadConfig(a.dir)
	if err != nil {
		t.Fatal(err)
	}
	view := map[string]any{}
	fresh.describe(view)
	if view["primary"] != "example.test" || view["backup"] != "backup.test" || view["active"] != "backup" {
		t.Fatal("incorrect display or secret disclosed")
	}
	if _, err = fresh.subscription(subscription{Slot: "primary", Action: "activate"}); err != nil {
		t.Fatal(err)
	}
	if fresh.Providers["subscription"].Path != "./providers/old.yaml" || !strings.HasSuffix(fresh.Providers["subscription"].URL, "secret-value") {
		t.Fatal("original source lost")
	}
	if err = a.commit(fresh, true); err == nil {
		t.Fatal("unreachable controller accepted the new config")
	}
	data, err := os.ReadFile(filepath.Join(a.dir, "config.yaml"))
	if err != nil || !bytes.Equal(data, fresh.original) {
		t.Fatal("failed to restore original disk state")
	}
}

var _ http.Handler = (*panel)(nil)

func TestWriteBehindGateway(t *testing.T) {
	app := testPanel(t)
	for _, tc := range []struct {
		csrf, origin, site string
		want               int
	}{
		{"", "https://nas.test:5667", "", 403},
		{csrfToken("2000"), "https://nas.test:5667", "", 403},
		{csrfToken("1000"), "https://nas.test:5667", "cross-site", 403},
		{csrfToken("1000"), "null", "", 403},
		{csrfToken("1000"), "https://nas.test:5667", "same-origin", 502},
		{csrfToken("1000"), "", "", 502},
	} {
		rq := httptest.NewRequest("POST", "http://gateway.local/app/lan31/api/refresh", strings.NewReader("{}"))
		rq = rq.WithContext(context.WithValue(rq.Context(), trusted{}, true))
		for k, v := range map[string]string{"X-Trim-Userid": "1000", "X-Trim-Isadmin": "true", "X-Lan31-CSRF": tc.csrf, "Origin": tc.origin, "Sec-Fetch-Site": tc.site, "Referer": "https://nas.test:5667/app/lan31/", "X-Lan31": "1", "Content-Type": "application/json"} {
			rq.Header.Set(k, v)
		}
		res := httptest.NewRecorder()
		app.ServeHTTP(res, rq)
		if res.Code != tc.want {
			t.Errorf("Request through gateway got %d, want %d", res.Code, tc.want)
		}
	}
}
