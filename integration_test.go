package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const isolatedCoreConfig = `
mode: rule
allow-lan: false
ipv6: false
log-level: warning
external-controller-unix: ./panel/core.sock
tun:
  enable: false
dns:
  enable: false
profile:
  store-selected: true
proxy-providers:
  subscription:
    type: http
    proxy: DIRECT
    interval: 21600
    url: %s/primary
    path: ./providers/primary.yaml
    health-check: {enable: false}
proxy-groups:
  - {name: IKUUU, type: select, proxies: [新加坡, 美国]}
  - {name: 新加坡, type: select, use: [subscription], filter: ^SG, empty-fallback: REJECT}
  - {name: 美国, type: select, use: [subscription], filter: ^US, empty-fallback: REJECT}
rules:
  - MATCH,DIRECT
`

func TestMihomoIntegration(t *testing.T) {
	bin := os.Getenv("MIHOMO_BIN")
	if bin == "" {
		t.Skip("Set MIHOMO_BIN to a locally installed Mihomo binary")
	}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		label := "Main"
		switch r.URL.Path {
		case "/backup":
			label = "Backup"
		case "/broken":
			io.WriteString(w, "proxies: []\n")
			return
		case "/unsupported":
			io.WriteString(w, "proxies:\n  - {name: JP, type: socks5, server: 127.0.0.1, port: 1}\n")
			return
		case "/primary":
		default:
			http.Error(w, "not found", 404)
			return
		}
		w.Header().Set("Subscription-Userinfo", "upload=50; download=200; total=4096; expire=2147483647")
		io.WriteString(w, "proxies:\n")
		for _, name := range []string{"JP1", "SG1", "US1", "US2", "London / UK 02"} {
			fmt.Fprintf(w, "  - {name: %s %s, type: socks5, server: 127.0.0.1, port: 1}\n", name, label)
		}
	}))
	defer server.Close()
	home, err := os.MkdirTemp("", "lan-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(home)
	dir := filepath.Join(home, "panel")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(fmt.Sprintf(isolatedCoreConfig, server.URL)), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-d", home, "-f", path)
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		cmd.Wait()
		if t.Failed() {
			t.Log(output.String())
		}
	}()
	app := &panel{dir: dir, core: newCore(dir)}
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, groups, _, err := app.core.selections()
		if err == nil && len(groups) > 0 && groups[0].Selected == "SG1 Main" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Local controller not ready: %v, groups %v", err, groups)
		}
		time.Sleep(40 * time.Millisecond)
	}
	state, err := app.core.state()
	if err != nil || state["selected"] != "SG1 Main" || state["mode"] != "rule" {
		t.Fatalf("Unexpected state %v, error %v", state, err)
	}
	checkCoreJSON(t, state["usage"], `{"used":250,"total":4096,"expire":2147483647}`)
	var auth struct{ CSRF string }
	api := func(method, endpoint, body string, code int) {
		t.Helper()
		rq := httptest.NewRequest(method, "https://nas.test/app/lan31/api/"+endpoint, strings.NewReader(body))
		rq = rq.WithContext(context.WithValue(rq.Context(), trusted{}, true))
		rq.Header.Set("X-Trim-Userid", "1000")
		rq.Header.Set("X-Trim-Isadmin", "true")
		rq.Header.Set("X-Lan31", "1")
		rq.Header.Set("Content-Type", "application/json")
		rq.Header.Set("Origin", "https://nas.test:5667")
		rq.Header.Set("Referer", "https://nas.test:5667/app/lan31/")
		rq.Header.Set("X-Lan31-CSRF", auth.CSRF)
		res := httptest.NewRecorder()
		app.ServeHTTP(res, rq)
		if endpoint == "state" && (json.Unmarshal(res.Body.Bytes(), &auth) != nil || auth.CSRF == "") {
			t.Fatal("Missing anti-forgery token")
		}
		if res.Code != code || strings.Contains(res.Body.String(), server.URL) {
			t.Fatalf("Unexpected %s API response %d", endpoint, res.Code)
		}
	}
	api("GET", "state", "", 200)
	api("GET", "connections", "", 200)
	api("GET", "rules", "", 200)
	api("POST", "select", `{"id":"p0","node":"JP1 Main"}`, 409)
	api("POST", "migrate", "{}", 200)
	api("POST", "migrate", "{}", 409)
	saved, err := os.ReadFile(path + ".before-profiles")
	if err != nil || string(saved) != fmt.Sprintf(isolatedCoreConfig, server.URL) {
		t.Fatal("Missing original backup")
	}
	checkSelection := func(selection string) {
		t.Helper()
		current, groups, _, err := app.core.selections()
		if err != nil || current != selection || len(groups) != 1 {
			t.Fatalf("Unexpected selection %q, want %q, error %v", current, selection, err)
		}
	}
	checkSelection("SG1 Main")
	api("POST", "select", `{"id":"p0","node":"JP1 Main"}`, 200)
	checkSelection("JP1 Main")
	api("POST", "select", `{"id":"p0","node":"London / UK 02 Main"}`, 200)
	checkSelection("London / UK 02 Main")
	api("POST", "select", `{"id":"p0","node":"DIRECT"}`, 409)
	api("POST", "select", `{"id":"other","node":"US2 Main"}`, 409)
	for _, mode := range []string{"global", "direct", "rule"} {
		api("POST", "mode", fmt.Sprintf(`{"mode":"%s"}`, mode), 200)
		state, err := app.core.state()
		if err != nil || state["mode"] != mode {
			t.Fatalf("Mode switch failed: %s", mode)
		}
	}
	api("POST", "select", `{"id":"p0","node":"US2 Main"}`, 200)
	checkSelection("US2 Main")
	before := requests.Load()
	if err := app.core.refresh(); err != nil || requests.Load() <= before {
		t.Fatalf("Provider refresh failed: %v", err)
	}
	load := func() *config {
		t.Helper()
		cfg, err := loadConfig(dir)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	cfg := load()
	cfg.Rules = []string{"DOMAIN-SUFFIX,example.org,IKUUU", "MATCH,DIRECT"}
	cfg.find("p0").Selected = "US2 Main"
	if err := app.commit(cfg, true); err != nil {
		t.Fatal(err)
	}
	rules, err := app.core.rules()
	if err != nil || !strings.Contains(fmt.Sprint(rules), "example.org") {
		t.Fatalf("Reload failed: %v %v", rules, err)
	}
	checkSelection("US2 Main")
	cfg = load()
	cfg.Rules = []string{"UNSUPPORTED-RULE,invalid,DIRECT", "MATCH,DIRECT"}
	if err := app.commit(cfg, true); err == nil {
		t.Fatal("Invalid config was accepted")
	}
	if !bytes.Equal(load().original, cfg.original) {
		t.Fatal("Failed reload changed the file")
	}
	checkSelection("US2 Main")
	cfg = load()
	for _, source := range []string{"unsupported", "backup", "broken"} {
		cfg.Control.Profiles = append(cfg.Control.Profiles, profile{ID: source, Name: source, URL: server.URL + "/" + source, Path: "./providers/" + source + ".yaml"})
	}
	if err := app.commit(cfg, false); err != nil {
		t.Fatal(err)
	}
	activate := func(id string, code int) {
		t.Helper()
		api("POST", "subscription", fmt.Sprintf(`{"action":"activate","id":"%s"}`, id), code)
	}
	activate("unsupported", 200)
	checkSelection("JP")
	activate("p0", 200)
	checkSelection("US2 Main")
	current := load()
	activate("broken", 502)
	if !bytes.Equal(load().original, current.original) {
		t.Fatal("An empty source changed the original configuration")
	}
	checkSelection("US2 Main")
	activate("backup", 200)
	api("POST", "select", `{"id":"backup","node":"JP1 Backup"}`, 200)
	activate("p0", 200)
	checkSelection("US2 Main")
	activate("backup", 200)
	checkSelection("JP1 Backup")
	activate("p0", 200)
	checkSelection("US2 Main")
}
