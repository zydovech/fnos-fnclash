package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"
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

func TestGatewayPolicy(t *testing.T) {
	a := testPanel(t)
	for _, test := range []struct {
		path, method, admin, origin, token, body string
		peer                                     bool
		want                                     int
	}{
		{"", "GET", "true", "", "", "", true, 403},
		{"/", "GET", "false", "", "", "", true, 403},
		{"/", "GET", "true", "", "", "", false, 403},
		{"/icon.svg", "GET", "false", "", "", "", true, 403},
		{"/api/state", "GET", "true", "", "", "", true, 403},
		{"/api/state", "GET", "true", "", "1", "", true, 503},
		{"/api/refresh", "POST", "true", "https://evil.test", "1", "{}", true, 403},
		{"/api/refresh", "POST", "true", "https://nas.test", "", "{}", true, 403},
		{"/api/subscription", "POST", "true", "http://nas.test", "1", `{"action":"save","slot":"primary","url":"https://evil.test"}`, true, 400},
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

func encryptTestSource(t *testing.T, raw string) string {
	t.Helper()
	public, private, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	payload := append(public[:], nonce[:]...)
	return base64.StdEncoding.EncodeToString(box.Seal(payload, []byte(raw), &nonce, sealPublic, private))
}

func TestFreeProfiles(t *testing.T) {
	a := testPanel(t)
	load := func() *config {
		t.Helper()
		cfg, err := loadConfig(a.dir)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	cfg := load()
	allow := func(host string) bool { return host == "feeds.example" }
	for _, name := range []string{"Beta", "Gamma", "Delta", "Epsilon"} {
		raw := "https://feeds.example/file?token=secret-" + name
		reload, err := cfg.subscription(subscription{Action: "add", Name: name, Sealed: encryptTestSource(t, raw)}, "SG A", allow)
		if err != nil || reload {
			t.Fatal("Failed to save inactive subscription")
		}
	}
	if err := a.commit(cfg, false); err != nil {
		t.Fatal(err)
	}
	cfg = load()
	if len(cfg.Control.Profiles) != 5 || cfg.Control.Active != "p0" {
		t.Fatal("Inactive profiles replaced the current subscription")
	}
	id := cfg.Control.Profiles[3].ID
	if reload, err := cfg.subscription(subscription{Action: "activate", ID: id}, "SG A", allow); err != nil || !reload {
		t.Fatal("Cannot switch to fourth profile")
	}
	if cfg.find("p0").Selected != "SG A" || !strings.HasSuffix(cfg.Providers["subscription"].URL, "-Delta") {
		t.Fatal("Lost selector or chose the wrong source")
	}
	if _, err := cfg.subscription(subscription{Action: "delete", ID: id}, "", allow); err == nil {
		t.Fatal("Deleted the active profile")
	}
	if err := a.commit(cfg, false); err != nil {
		t.Fatal(err)
	}
	cfg = load()
	view := map[string]any{}
	cfg.describe(view)
	display, _ := json.Marshal(view)
	if bytes.Contains(display, []byte("secret-")) || bytes.Contains(display, []byte("https://")) || view["active"] != id {
		t.Fatal("Incorrect display or secret disclosed")
	}
	if reload, err := cfg.subscription(subscription{Action: "edit", ID: id, Name: "updated"}, "", allow); err != nil || reload || cfg.find(id).Name != "updated" {
		t.Fatal("Rename should not reload the gateway")
	}
	if _, err := cfg.subscription(subscription{Action: "activate", ID: "p0"}, "Japan", allow); err != nil {
		t.Fatal(err)
	}
	if cfg.Providers["subscription"].Path != "./providers/old.yaml" || !strings.HasSuffix(cfg.Providers["subscription"].URL, "secret-value") {
		t.Fatal("Original source lost")
	}
	if reload, err := cfg.subscription(subscription{Action: "delete", ID: id}, "", allow); err != nil || reload || cfg.find(id) != nil {
		t.Fatal("Failed to delete inactive profile")
	}
	if err := a.commit(cfg, true); err == nil {
		t.Fatal("Unreachable controller accepted new config")
	}
	data, err := os.ReadFile(filepath.Join(a.dir, "config.yaml"))
	if err != nil || !bytes.Equal(data, cfg.original) {
		t.Fatal("Failed to restore original disk state")
	}
}

func TestHTTPSubscriptionRoundTrip(t *testing.T) {
	app := testPanel(t)
	cfg, err := loadConfig(app.dir)
	if err != nil {
		t.Fatal(err)
	}
	allowed := func(host string) bool { return host == "feeds.example" }
	original := cfg.Control.Active
	raw := "http://feeds.example:8080/sub?token=private-key&key=a%2Bb%3D"
	reload, err := cfg.subscription(subscription{Action: "add", Sealed: encryptTestSource(t, raw)}, "", allowed)
	if err != nil || reload || cfg.Control.Active != original {
		t.Fatalf("Adding HTTP must keep the active profile, reload=%t error=%v", reload, err)
	}
	if err := app.commit(cfg, false); err != nil {
		t.Fatal(err)
	}
	cfg, err = loadConfig(app.dir)
	if err != nil {
		t.Fatal(err)
	}
	id := cfg.Control.Profiles[len(cfg.Control.Profiles)-1].ID
	reload, err = cfg.subscription(subscription{Action: "activate", ID: id}, "Sample node", allowed)
	if err != nil || !reload || cfg.Providers["subscription"].URL != raw {
		t.Fatal("Activating a saved HTTP profile lost its scheme, port or query")
	}
	view := map[string]any{}
	cfg.describe(view)
	display, err := json.Marshal(view)
	if err != nil || bytes.Contains(display, []byte("private-key")) || bytes.Contains(display, []byte("http://")) {
		t.Fatal("Profile display exposed the HTTP subscription URL")
	}
	type summary struct{ ID, Host, Transport string }
	var response struct{ Profiles []summary }
	if err = json.Unmarshal(display, &response); err != nil || !slices.ContainsFunc(response.Profiles, func(p summary) bool {
		return p.ID == id && p.Host == "feeds.example" && p.Transport == "http"
	}) {
		t.Fatal("The saved HTTP profile cannot be identified for the activation warning")
	}
	for _, url := range []string{"https://feeds.example/sub", "http://feeds.example/other?token=second"} {
		reload, err := cfg.subscription(subscription{Action: "edit", ID: id, Sealed: encryptTestSource(t, url)}, "", allowed)
		if err != nil || !reload || cfg.Providers["subscription"].URL != url {
			t.Fatal("Editing a subscription failed to preserve its new URL")
		}
	}
}

func TestBlockInvalidSource(t *testing.T) {
	app := testPanel(t)
	cfg, err := loadConfig(app.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		"https://127.0.0.1/private", "https://private.test/path", "file:///etc/passwd",
		"http://private.test/feed", "http://127.0.0.1/feed", "http://[::1]/feed", "http://192.168.1.1/sub",
		"https://user:secret@feeds.example/files", "http://user:secret@feeds.example/files",
		"http://feeds.example/feed#fragment", "ftp://feeds.example/feed", "http://feeds.example:65536/sub",
		"http://feeds.example:0/sub", "http://feeds.example:/sub", "http://feeds.example/bad path",
	} {
		if _, e := cfg.subscription(subscription{Action: "add", Sealed: encryptTestSource(t, raw)}, "", func(host string) bool { return host == "feeds.example" }); e == nil {
			t.Fatal("Unsafe URL accepted")
		}
	}
	if len(cfg.Control.Profiles) != 1 {
		t.Fatal("Invalid profile mutated the profile list")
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
		rq := httptest.NewRequest("POST", "http://gateway.local/app/lan31/api/refresh", strings.NewReader(`{"id":"p0"}`))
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

func TestMigrateWhileSecondSubscriptionIsInUse(t *testing.T) {
	a := testPanel(t)
	old := strings.Split(original, "proxy-groups:")[0] + `proxy-groups:
  - {name: IKUUU, type: select, proxies: [新加坡, 美国]}
  - {name: 新加坡, type: select, use: [subscription], filter: ^SG}
  - {name: 美国, type: select, use: [subscription], filter: ^US}
x-lan31:
  active: backup
  other-url: https://first.example/feed
  other-path: ./providers/first.yaml
  overrides: [{domain: custom.example, policy: IKUUU}]
rules:
  - GEOIP,CN,DIRECT
  - DOMAIN-SUFFIX,custom.example,IKUUU
  - GEOSITE,geolocation-!cn,IKUUU
  - MATCH,DIRECT
`
	path := filepath.Join(a.dir, "config.yaml")
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(a.dir)
	if err != nil {
		t.Fatal(err)
	}
	before := slices.Clone(cfg.Rules)
	if err := cfg.migrate("US West"); err != nil {
		t.Fatal(err)
	}
	if err := a.commit(cfg, false); err != nil {
		t.Fatal(err)
	}
	current, err := loadConfig(a.dir)
	if err != nil {
		t.Fatal(err)
	}
	profiles := current.Control.Profiles
	if len(profiles) != 2 || profiles[0].URL != "https://first.example/feed" || profiles[1].ID != current.Control.Active || profiles[1].Selected != "US West" || profiles[1].Path != "./providers/old.yaml" {
		t.Fatal("Migration changed the source order or lost the active subscription")
	}
	if current.legacy || !slices.Equal(current.Rules, before) || len(current.Control.Overrides) != 1 || current.Control.Overrides[0].line() != before[1] {
		t.Fatal("Migration changed the routing policy")
	}
	if ok, err := current.subscription(subscription{Action: "activate", ID: profiles[0].ID}, "US West", nil); !ok || err != nil || current.Providers["subscription"].Path != "./providers/first.yaml" {
		t.Fatal("The original first subscription cannot be restored")
	}
}

func windowRequest(app *panel, path, uid, ref, dest, site, token string) *httptest.ResponseRecorder {
	rq := httptest.NewRequest("GET", "http://nas.test:5666"+prefix+path, nil)
	rq = rq.WithContext(context.WithValue(rq.Context(), trusted{}, true))
	rq.Header.Set("X-Trim-Userid", uid)
	rq.Header.Set("X-Trim-Isadmin", "true")
	rq.Header.Set("X-Lan31", "1")
	for k, v := range map[string]string{"Referer": ref, "Sec-Fetch-Dest": dest, "Sec-Fetch-Site": site, "X-Lan31-CSRF": token} {
		if v != "" {
			rq.Header.Set(k, v)
		}
	}
	res := httptest.NewRecorder()
	app.ServeHTTP(res, rq)
	return res
}

func launchFromDesktop(t *testing.T, app *panel, dest, site string) string {
	t.Helper()
	res := windowRequest(app, "/", "1000", "http://nas.test:5666/", dest, site, "")
	_, tail, found := strings.Cut(res.Body.String(), `name="lan31-session" content="`)
	token, _, closed := strings.Cut(tail, `"`)
	if res.Code != 200 || !found || !closed || token == "" {
		t.Fatalf("Desktop launch failed with status %d", res.Code)
	}
	return token
}

func TestDashboardIcon(t *testing.T) {
	res := windowRequest(testPanel(t), "/icon.svg", "1000", "http://nas.test:5666/app/lan31/", "image", "same-origin", "")
	mediaType, _, err := mime.ParseMediaType(res.Header().Get("Content-Type"))
	if res.Code != http.StatusOK || err != nil || mediaType != "image/svg+xml" {
		t.Fatalf("Dashboard icon unavailable: %d %q", res.Code, res.Header().Get("Content-Type"))
	}
	var icon struct {
		XMLName xml.Name `xml:"http://www.w3.org/2000/svg svg"`
	}
	if err := xml.Unmarshal(res.Body.Bytes(), &icon); err != nil {
		t.Fatal(err)
	}
}

func TestStandaloneBrowserDenied(t *testing.T) {
	app := testPanel(t)
	for _, test := range []struct{ path, ref, dest, site string }{
		{"", "", "", ""},
		{"/", "", "", ""},
		{"/index.html", "", "", ""},
		{"/?standalone=1", "", "document", "none"},
		{"/", "http://nas.test:5666/", "document", "same-origin"},
		{"/", "https://unrelated.test/", "iframe", "cross-site"},
		{"/", "http://nas.test:5666/app/lan31/", "", ""},
		{"/", "http://nas.test:5666/app/other/", "iframe", "same-origin"},
	} {
		res := windowRequest(app, test.path, "1000", test.ref, test.dest, test.site, "")
		if res.Code != 403 || strings.Contains(res.Body.String(), "lan31-session") || strings.Contains(res.Body.String(), "app.js") {
			t.Errorf("A non-desktop launch %q with destination %q got %d", test.path, test.dest, res.Code)
		}
	}
	for _, path := range []string{"/api/state", "/api/rules", "/api/connections"} {
		res := windowRequest(app, path, "1000", "http://nas.test:5666/app/lan31/", "", "", "")
		if res.Code != 403 {
			t.Errorf("Old standalone tab reached %s, got %d", path, res.Code)
		}
	}
}

func TestDesktopTokenBoundToAdministrator(t *testing.T) {
	app := testPanel(t)
	for _, ctx := range []struct{ dest, site string }{{"", ""}, {"iframe", "same-origin"}} {
		token := launchFromDesktop(t, app, ctx.dest, ctx.site)
		for _, test := range []struct {
			uid, token, dest, site string
			want                   int
		}{
			{"1000", token, "", "", 503},
			{"1000", token, "empty", "same-origin", 503},
			{"1000", token, "document", "same-origin", 403},
			{"1000", token, "empty", "cross-site", 403},
			{"1001", token, "", "", 403},
			{"1000", token + "x", "", "", 403},
		} {
			res := windowRequest(app, "/api/state", test.uid, "http://nas.test:5666/app/lan31/", test.dest, test.site, test.token)
			if res.Code != test.want {
				t.Errorf("Unexpected state status for UID %s, got %d want %d", test.uid, res.Code, test.want)
			}
		}
	}
}

func TestMobileLaunch(t *testing.T) {
	app := testPanel(t)
	const ua = "Mozilla/5.0 (Linux; Android) FNAppType/Android FNAppVer/1.36.0"
	const origin = "https://nas.test"
	run := func(method, path string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, origin+prefix+path, nil)
		req = req.WithContext(context.WithValue(req.Context(), trusted{}, true))
		req.Header.Set("X-Trim-Userid", "1000")
		req.Header.Set("X-Trim-Isadmin", "true")
		req.Header.Set("User-Agent", ua)
		for key, value := range headers {
			req.Header.Set(key, value)
		}
		res := httptest.NewRecorder()
		app.ServeHTTP(res, req)
		return res
	}
	for _, headers := range []map[string]string{
		{"User-Agent": "Mozilla/5.0 (iPhone) Mobile Safari"},
		{"Sec-Fetch-Site": "cross-site"},
		{"Sec-Fetch-Dest": "object"},
		{"X-Trim-Isadmin": "false"},
	} {
		if res := run("GET", "/", headers); res.Code != 403 {
			t.Errorf("Invalid mobile launch accepted, got %d", res.Code)
		}
	}
	for _, headers := range []map[string]string{
		{}, {"Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "none"},
	} {
		res := run("GET", "/", headers)
		_, tail, found := strings.Cut(res.Body.String(), `name="lan31-start" content="`)
		start, _, closed := strings.Cut(tail, `"`)
		if res.Code != 200 || !found || !closed || start == "" || strings.Contains(res.Body.String(), "lan31-session") {
			t.Fatalf("Expected a mobile launch without an API session, got status %d", res.Code)
		}
		if res := windowRequest(app, "/api/state", "1000", "", "", "", start); res.Code != 403 {
			t.Fatalf("The launch credential allowed API access, got %d", res.Code)
		}
		exchange := func(overrides map[string]string) *httptest.ResponseRecorder {
			h := map[string]string{
				"Origin": origin, "Referer": origin + prefix + "/", "X-Lan31-Start": start,
				"Sec-Fetch-Dest": "empty", "Sec-Fetch-Site": "same-origin",
			}
			for key, value := range overrides {
				h[key] = value
			}
			return run("POST", "/mobile-session", h)
		}
		for _, invalid := range []map[string]string{
			{"User-Agent": "Mobile Safari"},
			{"User-Agent": "FNAppVer/9.99.9"},
			{"Origin": "https://unrelated.test", "Referer": origin + "/"},
			{"Origin": "", "Referer": origin + "/"},
			{"X-Trim-Userid": "1001"},
			{"X-Trim-Isadmin": "false"},
			{"X-Lan31-Start": start + "x"},
			{"Sec-Fetch-Site": "cross-site"},
			{"Sec-Fetch-Dest": "document"},
			{"Origin": "https://unrelated.test"},
			{"Referer": origin + "/app/other/"},
			{"Origin": "", "Referer": ""},
		} {
			if got := exchange(invalid); got.Code != 403 {
				t.Errorf("Invalid session exchange got %d", got.Code)
			}
		}
		for _, compatible := range []map[string]string{
			{"User-Agent": ua + " Mobile"},
			{"Referer": origin + "/"},
			{"Referer": ""},
			{"Origin": "", "Sec-Fetch-Dest": "", "Sec-Fetch-Site": ""},
		} {
			if got := exchange(compatible); got.Code != 200 {
				t.Errorf("Mobile exchange failed behind the gateway, got %d", got.Code)
			}
		}
		got := exchange(nil)
		var result struct{ Session string }
		if got.Code != 200 || json.Unmarshal(got.Body.Bytes(), &result) != nil || result.Session == "" {
			t.Fatalf("Mobile session unavailable, got %d", got.Code)
		}
		for user, want := range map[string]int{"1000": 503, "1001": 403} {
			if res := windowRequest(app, "/api/state", user, "", "", "", result.Session); res.Code != want {
				t.Errorf("Mobile session for user %s got %d, want %d", user, res.Code, want)
			}
		}
	}
}
