package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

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

func TestFlexibleSubscriptionURLs(t *testing.T) {
	app := testPanel(t)
	cfg, err := loadConfig(app.dir)
	if err != nil {
		t.Fatal(err)
	}
	var resolved []string
	allowed := func(host string) bool {
		resolved = append(resolved, host)
		return host == "feeds.example" || strings.HasPrefix(host, "xn--") && strings.HasSuffix(host, ".net")
	}
	cases := []struct {
		name, raw, wantURL, wantHost, wantTransport string
	}{
		{
			name:     "魔戒IP",
			raw:      "https://43.129.207.58:8000/api/v1/client/subscribe?token=secret-ip#魔戒",
			wantURL:  "https://43.129.207.58:8000/api/v1/client/subscribe?token=secret-ip",
			wantHost: "43.129.207.58",
		},
		{
			name:          "魔戒HTTP",
			raw:           "http://43.129.207.58:8000/sub?token=secret-http#魔戒 备注",
			wantURL:       "http://43.129.207.58:8000/sub?token=secret-http",
			wantHost:      "43.129.207.58",
			wantTransport: "http",
		},
		{
			name:     "IPv6无端口",
			raw:      "https://[2606:4700:4700::1111]/sub?token=secret-v6#tag",
			wantURL:  "https://[2606:4700:4700::1111]/sub?token=secret-v6",
			wantHost: "2606:4700:4700::1111",
		},
		{
			name:     "IPv6带端口",
			raw:      "https://[2606:4700:4700::1111]:8443/sub?token=secret-v6p#tag",
			wantURL:  "https://[2606:4700:4700::1111]:8443/sub?token=secret-v6p",
			wantHost: "2606:4700:4700::1111",
		},
		{
			name:     "魔戒中文域名",
			raw:      "https://魔戒.net:8443/api/v1/client/subscribe?token=secret-idn#魔戒",
			wantURL:  "https://xn--xnun88j.net:8443/api/v1/client/subscribe?token=secret-idn",
			wantHost: "xn--xnun88j.net",
		},
		{
			name:     "规范化域名",
			raw:      "HTTPS://Feeds.Example./sub?token=secret-norm&k=a%2Bb%3D#备注",
			wantURL:  "https://feeds.example/sub?token=secret-norm&k=a%2Bb%3D",
			wantHost: "feeds.example",
		},
	}
	for _, tc := range cases {
		reload, err := cfg.subscription(subscription{Action: "add", Name: tc.name, Sealed: encryptTestSource(t, tc.raw)}, "", allowed)
		if err != nil || reload {
			t.Fatalf("%s: unexpected reload=%t err=%v", tc.name, reload, err)
		}
		got := cfg.Control.Profiles[len(cfg.Control.Profiles)-1]
		if got.URL != tc.wantURL {
			t.Fatalf("%s: got URL %q, want %q", tc.name, got.URL, tc.wantURL)
		}
		if hostName(got.URL) != tc.wantHost {
			t.Fatalf("%s: got host %q, want %q", tc.name, hostName(got.URL), tc.wantHost)
		}
	}
	if !slices.Equal(resolved, []string{"xn--xnun88j.net", "feeds.example"}) {
		t.Fatalf("Unexpected DNS resolution list: %v", resolved)
	}
	view := map[string]any{}
	cfg.describe(view)
	display, err := json.Marshal(view)
	if err != nil || bytes.Contains(display, []byte("secret-")) {
		t.Fatal("Profile display leaked subscription secrets")
	}
	type summary struct{ Name, Host, Transport string }
	var response struct{ Profiles []summary }
	if err = json.Unmarshal(display, &response); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		if !slices.ContainsFunc(response.Profiles, func(p summary) bool {
			return p.Name == tc.name && p.Host == tc.wantHost && p.Transport == tc.wantTransport
		}) {
			t.Fatalf("Missing expected profile summary for %s in %+v", tc.name, response.Profiles)
		}
	}
}

func TestBlockInvalidSource(t *testing.T) {
	app := testPanel(t)
	cfg, err := loadConfig(app.dir)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		raw, wantSubstr string
	}{
		{"https://127.0.0.1/private", "内网、回环或保留 IP"},
		{"http://127.0.0.1/feed", "内网、回环或保留 IP"},
		{"http://[::1]/feed", "内网、回环或保留 IP"},
		{"http://192.168.1.1/sub", "内网、回环或保留 IP"},
		{"http://10.0.0.1/sub", "内网、回环或保留 IP"},
		{"http://172.16.0.1/sub", "内网、回环或保留 IP"},
		{"http://100.64.0.1/sub", "内网、回环或保留 IP"},
		{"http://198.18.0.1/sub", "内网、回环或保留 IP"},
		{"http://0.1.2.3/sub", "内网、回环或保留 IP"},
		{"http://169.254.169.254/latest", "内网、回环或保留 IP"},
		{"http://240.0.0.1/sub", "内网、回环或保留 IP"},
		{"http://[::ffff:127.0.0.1]/sub", "内网、回环或保留 IP"},
		{"http://[::ffff:192.168.1.1]/sub", "内网、回环或保留 IP"},
		{"http://[fe80::1]/sub", "内网、回环或保留 IP"},
		{"http://[fc00::1]/sub", "内网、回环或保留 IP"},
		{"http://[64:ff9b::127.0.0.1]/sub", "内网、回环或保留 IP"},
		{"http://[2606:4700:4700::1111%25eth0]/sub", "内网、回环或保留 IP"},
		{"http://１２７.０.０.１/sub", "内网、回环或保留 IP"},
		{"http://[43.129.207.58]/sub", "IP 地址格式"},
		{"http://2130706433/sub", "域名格式"},
		{"http://0x7f000001/sub", "域名格式"},
		{"http://127.1/sub", "域名格式"},
		{"https://localhost/sub", "局域网或本地域名"},
		{"https://nas.local/sub", "局域网或本地域名"},
		{"https://router.lan/sub", "局域网或本地域名"},
		{"https://svc.internal/sub", "局域网或本地域名"},
		{"https://private.test/path", "无法解析到公网地址"},
		{"http://private.test/feed", "无法解析到公网地址"},
		{"file:///etc/passwd", "仅支持 http:// 或 https://"},
		{"ftp://feeds.example/feed", "仅支持 http:// 或 https://"},
		{"https:feeds.example/sub", "缺少主机地址"},
		{"https://user:secret@feeds.example/files", "用户名或密码"},
		{"http://user:secret@feeds.example/files", "用户名或密码"},
		{"http://feeds.example:65536/sub", "端口"},
		{"http://feeds.example:0/sub", "端口"},
		{"http://feeds.example:/sub", "端口"},
		{"https://[2606:4700:4700::1111]:0/sub", "端口"},
		{"https://[2606:4700:4700::1111]:/sub", "端口"},
		{"http://feeds.example/bad path", "空格"},
		{"https://feeds.example/sub\n#x", "控制字符"},
	}
	for _, tc := range cases {
		_, e := cfg.subscription(subscription{Action: "add", Sealed: encryptTestSource(t, tc.raw)}, "", func(host string) bool { return host == "feeds.example" })
		if e == nil {
			t.Fatalf("Unsafe URL accepted: %q", tc.raw)
		}
		if !strings.Contains(e.Error(), tc.wantSubstr) {
			t.Fatalf("URL %q error %q does not contain %q", tc.raw, e.Error(), tc.wantSubstr)
		}
	}
	if len(cfg.Control.Profiles) != 1 {
		t.Fatal("Invalid profile mutated the profile list")
	}
}

func TestMigrateWhileSecondSubscriptionIsInUse(t *testing.T) {
	a := testPanel(t)
	old := strings.Split(original, "proxy-groups:")[0] + `proxy-groups:
  - {name: Proxy, type: select, proxies: [新加坡, 美国]}
  - {name: 新加坡, type: select, use: [subscription], filter: ^SG}
  - {name: 美国, type: select, use: [subscription], filter: ^US}
x-lan31:
  active: backup
  other-url: https://first.example/feed
  other-path: ./providers/first.yaml
  overrides: [{domain: custom.example, policy: Proxy}]
rules:
  - GEOIP,CN,DIRECT
  - DOMAIN-SUFFIX,custom.example,Proxy
  - GEOSITE,geolocation-!cn,Proxy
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
