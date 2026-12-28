package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func testCoreSocket(t *testing.T, handler http.HandlerFunc) *core {
	t.Helper()
	dir, err := os.MkdirTemp("", "lan31-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "core.sock"))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	t.Cleanup(func() { server.Close() })
	go server.Serve(ln)
	return newCore(dir)
}

const testSelector = "Proxy"

const testSelectors = `{"proxies":{"Proxy":{"type":"Selector","now":"SG","all":["SG","US1","US2","JP","普通线路 / A?+ # %","missing","DIRECT","REJECT","alias"]}}}`

const legacySelectors = `{"proxies":{
    "Proxy":{"type":"Selector","now":"新加坡","all":["新加坡","美国"]},
    "新加坡":{"type":"Selector","now":"SG","all":["SG","missing","DIRECT","REJECT","alias"]},
    "美国":{"type":"Selector","now":"US1","all":["US1","US2"]}
}}`

const testProvider = `{"proxies":[
    {"name":"SG","type":"Shadowsocks","password":"private"},
    {"name":"US1","type":"Trojan"},{"name":"US2","type":"Trojan"},{"name":"JP","type":"Vmess"},
    {"name":"普通线路 / A?+ # %","type":"Socks5"},
    {"name":"DIRECT","type":"Vmess"},{"name":"REJECT","type":"Vmess"},{"name":"alias","type":"Direct"}
],"updatedAt":"2026-01-01T01:02:03Z","subscriptionInfo":{"Upload":8,"Download":20,"Total":200,"Expire":100}}`

func TestCoreDashboardProjection(t *testing.T) {
	data := map[string]string{
		"/version": `{"version":"test"}`,
		"/configs": `{"mode":"rule","tun":{"enable":true},"secret":"private"}`,
		"/connections": `{"downloadTotal":150,"uploadTotal":51,"memory":128,"connections":[
            {"metadata":{"network":"tcp","host":"example.org","sourceIP":"192.0.2.1","processPath":"private"},
             "start":"2026-01-01T01:02:03Z","upload":1,"download":2,"chains":["SG","Proxy"],"rule":"Domain"},
            {"metadata":{"destinationIP":"192.0.2.2","network":"udp"},"chains":["DIRECT"]}]}`,
		"/proxies":                        testSelectors,
		"/providers/proxies/subscription": testProvider,
		"/rules":                          `{"rules":[{"type":"Domain","payload":"example.org","proxy":"Proxy","extra":"private"}]}`,
	}
	client := testCoreSocket(t, func(w http.ResponseWriter, r *http.Request) {
		response, ok := data[r.RequestURI]
		if r.Method != "GET" || !ok {
			t.Errorf("Unexpected request %s %s", r.Method, r.RequestURI)
			w.WriteHeader(404)
			return
		}
		io.WriteString(w, response)
	})
	state, err := client.state(testSelector)
	if err != nil {
		t.Fatal(err)
	}
	checkCoreJSON(t, state, `{
        "version":"test","mode":"rule","tun":true,"selected":"SG","download":150,"upload":51,"memory":128,"connections":2,
        "updated":"2026-01-01T01:02:03Z","usage":{"used":28,"total":200,"expire":100},
        "nodes":[{"name":"SG","type":"Shadowsocks"},{"name":"US1","type":"Trojan"},{"name":"US2","type":"Trojan"},
                 {"name":"JP","type":"Vmess"},{"name":"普通线路 / A?+ # %","type":"Socks5"}]}`)
	flows, err := client.connections()
	if err != nil {
		t.Fatal(err)
	}
	checkCoreJSON(t, flows, `[
        {"host":"example.org","source":"192.0.2.1","network":"tcp","chain":"SG / Proxy","rule":"Domain",
         "upload":1,"download":2,"start":"2026-01-01T01:02:03Z"},
        {"host":"192.0.2.2","source":"","network":"udp","chain":"DIRECT","rule":"","upload":0,"download":0,"start":""}]`)
	rules, err := client.rules()
	if err != nil {
		t.Fatal(err)
	}
	checkCoreJSON(t, rules, `[{"type":"Domain","payload":"example.org","proxy":"Proxy"}]`)
}

func checkCoreJSON(t *testing.T, data any, expected string) {
	t.Helper()
	bytes, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	var got, want any
	if err = json.Unmarshal(bytes, &got); err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal([]byte(expected), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Got %s, want %s", bytes, expected)
	}
}

func TestCoreSelection(t *testing.T) {
	for _, tt := range []struct {
		name, node, selectors, fail string
		expected                    []string
		success                     bool
	}{
		{"other region", "JP", testSelectors, "", []string{"Proxy JP"}, true},
		{"unlabelled proxy", "普通线路 / A?+ # %", testSelectors, "", []string{"Proxy 普通线路 / A?+ # %"}, true},
		{"unchanged", "SG", testSelectors, "", nil, true},
		{"no silent success", "JP", testSelectors, "ignore", []string{"Proxy JP", "Proxy SG"}, false},
		{"legacy activation", "US2", legacySelectors, "", []string{"美国 US2", "Proxy 美国"}, true},
		{"legacy child selected", "US1", legacySelectors, "", []string{"Proxy 美国"}, true},
		{"legacy rollback", "US2", legacySelectors, "parent", []string{"美国 US2", "Proxy 美国", "美国 US1"}, false},
		{"not in current selector", "JP", legacySelectors, "", nil, false},
		{"empty", "", testSelectors, "", nil, false},
		{"reject", "REJECT", testSelectors, "", nil, false},
		{"direct", "DIRECT", testSelectors, "", nil, false},
		{"direct alias", "alias", testSelectors, "", nil, false},
		{"missing provider member", "missing", testSelectors, "", nil, false},
		{"automatic selector", "US1", strings.ReplaceAll(testSelectors, "Selector", "URLTest"), "", nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var writes []string
			var mu sync.Mutex
			var state struct {
				Proxies map[string]coreSelector `json:"proxies"`
			}
			if err := json.Unmarshal([]byte(tt.selectors), &state); err != nil {
				t.Fatal(err)
			}
			client := testCoreSocket(t, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case r.Method == "GET" && r.URL.Path == "/proxies":
					json.NewEncoder(w).Encode(state)
				case r.Method == "GET" && r.URL.Path == "/providers/proxies/subscription":
					io.WriteString(w, testProvider)
				case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/proxies/"):
					var body struct{ Name string }
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					group := strings.TrimPrefix(r.URL.Path, "/proxies/")
					writes = append(writes, group+" "+body.Name)
					if tt.fail == "parent" && group == testSelector {
						w.WriteHeader(400)
						return
					}
					if tt.fail != "ignore" {
						selector := state.Proxies[group]
						selector.Now = body.Name
						state.Proxies[group] = selector
					}
					w.WriteHeader(204)
				default:
					t.Errorf("Unexpected request %s %s", r.Method, r.RequestURI)
					w.WriteHeader(404)
				}
			})
			err := client.selectNode(testSelector, tt.node)
			mu.Lock()
			defer mu.Unlock()
			if (err == nil) != tt.success || !slices.Equal(writes, tt.expected) {
				t.Fatalf("Unexpected result %v, writes %v", err, writes)
			}
		})
	}
}

func TestCoreMigration(t *testing.T) {
	for _, tc := range []struct {
		name, selectors, selected string
		flat                      bool
	}{
		{"flat", testSelectors, "SG", true},
		{"filtered", strings.Replace(testSelectors, `"JP",`, "", 1), "SG", false},
		{"legacy", legacySelectors, "SG", false},
		{"empty", `{"proxies":{"Proxy":{"type":"Selector","now":"REJECT","all":["REJECT"]}}}`, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := testCoreSocket(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.RequestURI {
				case "/proxies":
					io.WriteString(w, tc.selectors)
				case "/providers/proxies/subscription":
					io.WriteString(w, testProvider)
				default:
					t.Errorf("Unexpected request %s", r.RequestURI)
				}
			})
			flat, err := client.groupsFlat(testSelector)
			if err != nil || flat != tc.flat {
				t.Fatalf("Unexpected migration check %t, error %v", flat, err)
			}
			selected, _, _, err := client.selections(testSelector)
			if err != nil || selected != tc.selected {
				t.Fatalf("Unexpected active proxy %q, error %v", selected, err)
			}
		})
	}
}

func TestCoreManualDelay(t *testing.T) {
	for _, name := range []string{"普通线路 / A?+ # %", "%2F", "..", "a%20b", "text/../../x?url=malicious", "無地區", "DIRECT"} {
		t.Run(name, func(t *testing.T) {
			client := testCoreSocket(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					t.Errorf("Unexpected method %s", r.Method)
				}
				switch r.URL.Path {
				case "/proxies":
					json.NewEncoder(w).Encode(map[string]any{"proxies": map[string]coreSelector{testSelector: {Type: "Selector", All: []string{name}}}})
				case "/providers/proxies/subscription":
					json.NewEncoder(w).Encode(coreProvider{Proxies: []coreProviderNode{{Name: name, Type: "Shadowsocks"}}})
				default:
					path := r.URL.RawPath
					if path == "" {
						path = r.URL.Path
					}
					segments := strings.Split(path, "/")
					if len(segments) != 6 || strings.Join(segments[:4], "/") != "/providers/proxies/subscription" || segments[5] != "healthcheck" {
						t.Errorf("Unexpected path %s", path)
						return
					}
					got, err := url.PathUnescape(segments[4])
					if err != nil || got != name || name == "DIRECT" || r.URL.RawQuery != "url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=3000" {
						t.Errorf("Unexpected request %s", r.RequestURI)
					}
					io.WriteString(w, `{"delay":123}`)
				}
			})
			d, err := client.delay(testSelector, name)
			if name == "DIRECT" {
				if err == nil {
					t.Fatal("A built-in policy was tested")
				}
				return
			}
			if err != nil || d != 123 {
				t.Fatalf("Unexpected delay %d, error %v", d, err)
			}
		})
	}
}

func TestCoreGroupBatchDelay(t *testing.T) {
	var mode string
	started := make(chan struct{}, 1)
	canceled := make(chan struct{}, 1)
	client := testCoreSocket(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/group/节点选择/delay" || r.URL.RawQuery != "url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=3000" {
			t.Errorf("Unexpected batch delay request %s %s", r.Method, r.RequestURI)
			w.WriteHeader(404)
			return
		}
		switch mode {
		case "ok":
			io.WriteString(w, `{"SG":85,"US1":260,"DIRECT":1,"DEAD":0,"MAX":65535,"OVER":3500}`)
		case "timeout":
			w.WriteHeader(http.StatusGatewayTimeout)
			io.WriteString(w, `{"message":"get delay: all proxies timeout"}`)
		case "cancel":
			started <- struct{}{}
			<-r.Context().Done()
			canceled <- struct{}{}
		}
	})
	mode = "ok"
	got, err := client.groupDelayContext(context.Background(), "节点选择")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"SG": 85, "US1": 260}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Got batch delays %v, want %v", got, want)
	}
	mode = "timeout"
	got, err = client.groupDelayContext(context.Background(), "节点选择")
	if err != nil || len(got) != 0 {
		t.Fatalf("Expected empty map on Mihomo 504 all-timeout, got %v err=%v", got, err)
	}
	mode = "cancel"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := client.groupDelayContext(ctx, "节点选择")
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("Group delay did not start")
	}
	cancel()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("Group delay did not propagate cancellation")
	}
	if err := <-done; err == nil {
		t.Fatal("Expected cancellation error")
	}
}

func TestCoreCachedDelayAndCancellation(t *testing.T) {
	providerWithHistory := `{"proxies":[
		{"name":"SG","type":"Shadowsocks","history":[{"time":"2026-01-01T00:00:01Z","delay":180}],"extra":{"http://www.gstatic.com/generate_204":{"history":[{"time":"2026-01-01T00:00:05Z","delay":92}]}}},
		{"name":"US1","type":"Trojan","history":[{"time":"2026-01-01T00:00:05Z","delay":240}],"extra":{"http://www.gstatic.com/generate_204":{"history":[{"time":"2026-01-01T00:00:09Z","delay":0}]}}},
		{"name":"US2","type":"Trojan","history":[{"time":"2026-01-01T00:00:01Z","delay":65535}]},
		{"name":"JP","type":"Vmess","history":[{"time":"invalid","delay":310}]}
	],"updatedAt":"2026-01-01T01:02:03Z","subscriptionInfo":{"Upload":0,"Download":0,"Total":0,"Expire":0}}`
	selectorsWithExtra := `{"proxies":{
		"Proxy":{"type":"Selector","now":"SG","all":["SG","US1","US2","JP"]},
		"US2":{"type":"Trojan","history":[{"time":"2026-01-01T00:00:08Z","delay":412}]}
	}}`
	probeStarted := make(chan struct{})
	probeCanceled := make(chan struct{})
	client := testCoreSocket(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			io.WriteString(w, `{"version":"test"}`)
		case "/configs":
			io.WriteString(w, `{"mode":"rule","tun":{"enable":true}}`)
		case "/connections":
			io.WriteString(w, `{"downloadTotal":0,"uploadTotal":0,"memory":128,"connections":[]}`)
		case "/proxies":
			io.WriteString(w, selectorsWithExtra)
		case "/providers/proxies/subscription":
			io.WriteString(w, providerWithHistory)
		default:
			if strings.HasSuffix(r.URL.Path, "/healthcheck") {
				close(probeStarted)
				<-r.Context().Done()
				close(probeCanceled)
				return
			}
			w.WriteHeader(404)
		}
	})
	state, err := client.state(testSelector)
	if err != nil {
		t.Fatal(err)
	}
	checkCoreJSON(t, state["nodes"], `[
		{"name":"SG","type":"Shadowsocks","delay":92},
		{"name":"US1","type":"Trojan"},
		{"name":"US2","type":"Trojan","delay":412},
		{"name":"JP","type":"Vmess","delay":310}
	]`)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := client.delayContext(ctx, testSelector, "SG")
		done <- err
	}()
	select {
	case <-probeStarted:
	case <-time.After(time.Second):
		t.Fatal("Delay probe did not start")
	}
	// State queries remain responsive while delay probe is in flight on delayClient.
	if _, err := client.state(testSelector); err != nil {
		t.Fatalf("State query failed while delay probe was running: %v", err)
	}
	cancel()
	select {
	case <-probeCanceled:
	case <-time.After(time.Second):
		t.Fatal("Delay probe was not cancelled on context cancel")
	}
	if err := <-done; err == nil {
		t.Fatal("Expected error for cancelled delay probe")
	}
}

func TestCoreRefreshAndReload(t *testing.T) {
	client := testCoreSocket(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != "PUT" {
			t.Errorf("Unexpected method %s", r.Method)
		}
		switch r.RequestURI {
		case "/configs?force=true":
			if string(body) != "{}" || r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("Invalid reload request %q", body)
			}
			w.WriteHeader(204)
		case "/providers/proxies/subscription":
			http.Redirect(w, r, "/private", 307)
		default:
			t.Errorf("Unexpected request %s", r.RequestURI)
		}
	})
	if err := client.refresh(); err == nil || strings.Contains(err.Error(), "private") {
		t.Fatalf("Unexpected redirect result %v", err)
	}
	if err := client.reload(); err != nil {
		t.Fatal(err)
	}
}

func TestCoreRejectsMalformedLargeAndSensitiveResponses(t *testing.T) {
	client := testCoreSocket(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rules":
			io.WriteString(w, `{"rules":[]}`+strings.Repeat(" ", 8<<20))
		case "/connections":
			io.WriteString(w, `{"private":`)
		case "/providers/proxies/subscription":
			http.Error(w, "private", 502)
		}
	})
	_, rulesErr := client.rules()
	_, connErr := client.connections()
	for _, err := range []error{rulesErr, connErr, client.refresh()} {
		if err == nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("Unexpected error %v", err)
		}
	}
}

func TestCoreMode(t *testing.T) {
	for _, tc := range []struct {
		name, mode, initial                         string
		available, changeGroup, changeMode, success bool
		expected                                    []string
	}{
		{"rule", "rule", "DIRECT", false, false, true, true, []string{"PATCH rule"}},
		{"direct", "direct", "DIRECT", false, false, true, true, []string{"PATCH direct"}},
		{"unsupported", "random", "DIRECT", true, true, true, false, nil},
		{"global", "global", "DIRECT", true, true, true, true, []string{"PUT Proxy", "PATCH global"}},
		{"global already wired", "global", "Proxy", true, false, true, true, []string{"PATCH global"}},
		{"unavailable group", "global", "DIRECT", false, false, true, false, nil},
		{"silent selector failure", "global", "DIRECT", true, false, true, false, []string{"PUT Proxy"}},
		{"silent mode failure", "direct", "DIRECT", true, false, false, false, []string{"PATCH direct"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var writes []string
			selected := tc.initial
			mode := "rule"
			client := testCoreSocket(t, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch r.Method + " " + r.RequestURI {
				case "GET /proxies/GLOBAL":
					groups := []string{"DIRECT"}
					if tc.available {
						groups = append(groups, testSelector)
					}
					json.NewEncoder(w).Encode(coreSelector{Type: "Selector", Now: selected, All: groups})
				case "PUT /proxies/GLOBAL":
					var body struct{ Name string }
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					if tc.changeGroup {
						selected = body.Name
					}
					writes = append(writes, "PUT "+body.Name)
					w.WriteHeader(204)
				case "PATCH /configs":
					var body map[string]string
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body) != 1 {
						t.Error("Unexpected patch body")
					}
					if tc.changeMode {
						mode = body["mode"]
					}
					writes = append(writes, "PATCH "+body["mode"])
					w.WriteHeader(204)
				case "GET /configs":
					json.NewEncoder(w).Encode(map[string]string{"mode": mode})
				default:
					t.Errorf("Unexpected request %s %s", r.Method, r.RequestURI)
				}
			})
			err := client.setMode(testSelector, tc.mode)
			mu.Lock()
			defer mu.Unlock()
			if (err == nil) != tc.success || !slices.Equal(writes, tc.expected) {
				t.Fatalf("Unexpected mode result %v and writes %v", err, writes)
			}
		})
	}
}

func TestDashboardReadsFirstNonzeroMemorySampleWithoutBlocking(t *testing.T) {
	ready := make(chan struct{})
	released := make(chan struct{})
	stop := make(chan struct{})
	data := map[string]string{
		"/version":                        `{}`,
		"/configs":                        `{}`,
		"/connections":                    `{"memory":0}`,
		"/proxies":                        testSelectors,
		"/providers/proxies/subscription": testProvider,
	}
	client := testCoreSocket(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/memory" {
			io.WriteString(w, data[r.URL.Path])
			return
		}
		io.WriteString(w, "{\"inuse\":0}\n")
		w.(http.Flusher).Flush()
		select {
		case <-ready:
		case <-r.Context().Done():
			return
		case <-stop:
			return
		}
		io.WriteString(w, "{\"inuse\":3456789,\"oslimit\":0}\n")
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
			close(released)
		case <-stop:
		}
	})
	defer close(stop)
	state, err := client.state(testSelector)
	if err != nil || state["memory"] != uint64(0) {
		t.Fatal("Expected initial dashboard while waiting for memory")
	}
	close(ready)
	select {
	case <-released:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("Dashboard did not read and close the memory stream")
	}
	next, err := client.state(testSelector)
	if err != nil || next["memory"] != uint64(3456789) {
		t.Fatalf("Unexpected memory sample %v, error %v", next["memory"], err)
	}
}
