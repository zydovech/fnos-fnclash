package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

var _ http.Handler = (*panel)(nil)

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
		{"/api/overrides", "POST", "true", "https://nas.test", "1", `{"rules":[{"domain":"some.cn","policy":"Proxy"}]}`, true, 400},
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

func TestDashboardResources(t *testing.T) {
	app := testPanel(t)
	for _, path := range []string{"/app.js", "/launch.js", "/trim.js", "/nacl.min.js", "/seal.js", "/style.css"} {
		dest, want := "script", "text/javascript"
		if path == "/style.css" {
			dest, want = "style", "text/css"
		}
		res := windowRequest(app, path, "1000", "https://nas.test/app/lan31/", dest, "same-origin", "")
		got, _, err := mime.ParseMediaType(res.Header().Get("Content-Type"))
		if res.Code != http.StatusOK || err != nil || got != want || res.Body.Len() == 0 {
			t.Errorf("%s returned HTTP %d, type %q, %d bytes", path, res.Code, got, res.Body.Len())
		}
	}
	for _, path := range []string{"/package.json", "/tests/mobile.test.cjs", "/assets.go"} {
		res := windowRequest(app, path, "1000", "https://nas.test/app/lan31/", "empty", "same-origin", "")
		if res.Code != http.StatusNotFound {
			t.Errorf("Development file %s returned HTTP %d", path, res.Code)
		}
	}
}

func TestDelayDoesNotBlockSelect(t *testing.T) {
	app := testPanel(t)
	var mu sync.Mutex
	selected := "SG"
	probeStarted := make(chan struct{}, 1)
	releaseProbe := make(chan struct{}, 1)
	app.core = testCoreSocket(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/proxies":
			mu.Lock()
			now := selected
			mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{
				"proxies": map[string]coreSelector{
					"Proxy": {Type: "Selector", Now: now, All: []string{"SG", "JP"}},
				},
			})
		case r.Method == "GET" && r.URL.Path == "/providers/proxies/subscription":
			io.WriteString(w, `{"proxies":[{"name":"SG","type":"Shadowsocks"},{"name":"JP","type":"Vmess"}]}`)
		case r.Method == "PUT" && r.URL.Path == "/proxies/Proxy":
			var body struct{ Name string }
			json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			selected = body.Name
			mu.Unlock()
			w.WriteHeader(204)
		case r.Method == "GET" && (strings.HasSuffix(r.URL.Path, "/healthcheck") || r.URL.Path == "/group/Proxy/delay"):
			probeStarted <- struct{}{}
			select {
			case <-releaseProbe:
				if r.URL.Path == "/group/Proxy/delay" {
					io.WriteString(w, `{"SG":95,"JP":140}`)
				} else {
					io.WriteString(w, `{"delay":95}`)
				}
			case <-r.Context().Done():
			}
		default:
			w.WriteHeader(404)
		}
	})
	post := func(endpoint, body string) *httptest.ResponseRecorder {
		rq := httptest.NewRequest("POST", "https://nas.test"+prefix+"/api/"+endpoint, strings.NewReader(body))
		rq = rq.WithContext(context.WithValue(rq.Context(), trusted{}, true))
		rq.Header.Set("X-Trim-Userid", "1000")
		rq.Header.Set("X-Trim-Isadmin", "true")
		rq.Header.Set("X-Lan31", "1")
		rq.Header.Set("X-Lan31-CSRF", csrfToken("1000"))
		rq.Header.Set("Origin", "https://nas.test")
		rq.Header.Set("Referer", "https://nas.test/app/lan31/")
		rq.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		app.ServeHTTP(res, rq)
		return res
	}
	for _, tc := range []struct {
		body, target string
		wantContains string
	}{
		{`{"id":"p0","node":"SG"}`, "JP", `"delay":95`},
		{`{"id":"p0","all":true}`, "SG", `"JP":140`},
	} {
		delayDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			delayDone <- post("delay", tc.body)
		}()
		select {
		case <-probeStarted:
		case <-time.After(time.Second):
			t.Fatal("Delay request did not start probing")
		}
		selectDone := make(chan int, 1)
		go func() {
			selectDone <- post("select", `{"id":"p0","node":"`+tc.target+`"}`).Code
		}()
		select {
		case code := <-selectDone:
			if code != 200 {
				t.Fatalf("Select failed during delay probe: HTTP %d", code)
			}
		case <-time.After(time.Second):
			releaseProbe <- struct{}{}
			t.Fatal("Select was blocked by in-flight delay probe")
		}
		releaseProbe <- struct{}{}
		res := <-delayDone
		if res.Code != 200 || !strings.Contains(res.Body.String(), tc.wantContains) {
			t.Fatalf("Delay request %s failed: HTTP %d %s", tc.body, res.Code, res.Body.String())
		}
	}
}
