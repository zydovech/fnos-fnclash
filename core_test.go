package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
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

const testSelectors = `{"proxies":{
    "IKUUU":{"type":"Selector","now":"新加坡","all":["新加坡","美国","日本"]},
    "新加坡":{"type":"Selector","now":"SG","all":["SG","missing","DIRECT","REJECT","alias"]},
    "美国":{"type":"Selector","now":"US1","all":["US1","US2"]},
    "日本":{"type":"Selector","now":"JP","all":["JP"]}
}}`

const testProvider = `{"proxies":[
    {"name":"SG","type":"Shadowsocks","password":"private"},
    {"name":"US1","type":"Trojan"},{"name":"US2","type":"Trojan"},{"name":"JP","type":"Vmess"},
    {"name":"DIRECT","type":"Vmess"},{"name":"REJECT","type":"Vmess"},{"name":"alias","type":"Direct"}
],"updatedAt":"2026-01-01T01:02:03Z","subscriptionInfo":{"Upload":8,"Download":20,"Total":200,"Expire":100}}`

func TestCoreDashboardProjection(t *testing.T) {
	data := map[string]string{
		"/version": `{"version":"test"}`,
		"/configs": `{"mode":"rule","secret":"private"}`,
		"/connections": `{"downloadTotal":150,"uploadTotal":51,"memory":128,"connections":[
            {"metadata":{"network":"tcp","host":"example.org","sourceIP":"192.0.2.1","processPath":"private"},
             "start":"2026-01-01T01:02:03Z","upload":1,"download":2,"chains":["SG","IKUUU"],"rule":"Domain"},
            {"metadata":{"destinationIP":"192.0.2.2","network":"udp"},"chains":["DIRECT"]}]}`,
		"/proxies":                        testSelectors,
		"/providers/proxies/subscription": testProvider,
		"/rules":                          `{"rules":[{"type":"Domain","payload":"example.org","proxy":"IKUUU","extra":"private"}]}`,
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
	state, err := client.state()
	if err != nil {
		t.Fatal(err)
	}
	checkCoreJSON(t, state, `{
        "version":"test","mode":"rule","region":"新加坡","download":150,"upload":51,"memory":128,"connections":2,
        "updated":"2026-01-01T01:02:03Z","usage":{"used":28,"total":200,"expire":100},
        "groups":[{"name":"新加坡","selected":"SG","nodes":[{"name":"SG","type":"Shadowsocks"}]},
                  {"name":"美国","selected":"US1","nodes":[{"name":"US1","type":"Trojan"},{"name":"US2","type":"Trojan"}]}]}`)
	flows, err := client.connections()
	if err != nil {
		t.Fatal(err)
	}
	checkCoreJSON(t, flows, `[
        {"host":"example.org","source":"192.0.2.1","network":"tcp","chain":"SG / IKUUU","rule":"Domain",
         "upload":1,"download":2,"start":"2026-01-01T01:02:03Z"},
        {"host":"192.0.2.2","source":"","network":"udp","chain":"DIRECT","rule":"","upload":0,"download":0,"start":""}]`)
	rules, err := client.rules()
	if err != nil {
		t.Fatal(err)
	}
	checkCoreJSON(t, rules, `[{"type":"Domain","payload":"example.org","proxy":"IKUUU"}]`)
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
		name, region, node string
		selectors          string
		failParent         bool
		expected           []string
		success            bool
	}{
		{"node before region", "美国", "US2", testSelectors, false, []string{"美国 US2", "IKUUU 美国"}, true},
		{"reuse selected node", "美国", "", testSelectors, false, []string{"IKUUU 美国"}, true},
		{"restore on failed activation", "美国", "US2", testSelectors, true, []string{"美国 US2", "IKUUU 美国", "美国 US1"}, false},
		{"forbidden region", "日本", "JP", testSelectors, false, nil, false},
		{"cross region", "新加坡", "US1", testSelectors, false, nil, false},
		{"reject", "新加坡", "REJECT", testSelectors, false, nil, false},
		{"direct", "新加坡", "DIRECT", testSelectors, false, nil, false},
		{"direct alias", "新加坡", "alias", testSelectors, false, nil, false},
		{"missing provider member", "新加坡", "missing", testSelectors, false, nil, false},
		{"unlisted selector", "美国", "US1", strings.Replace(testSelectors, `"美国",`, "", 1), false, nil, false},
		{"empty group", "美国", "", strings.Replace(testSelectors, `["US1","US2"]`, `["REJECT"]`, 1), false, nil, false},
		{"automatic selector", "美国", "US1", strings.ReplaceAll(testSelectors, "Selector", "URLTest"), false, nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var writes []string
			var mu sync.Mutex
			client := testCoreSocket(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == "GET" && r.URL.Path == "/proxies":
					io.WriteString(w, tt.selectors)
				case r.Method == "GET" && r.URL.Path == "/providers/proxies/subscription":
					io.WriteString(w, testProvider)
				case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/proxies/"):
					var body struct{ Name string }
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					group := strings.TrimPrefix(r.URL.Path, "/proxies/")
					mu.Lock()
					writes = append(writes, group+" "+body.Name)
					mu.Unlock()
					if tt.failParent && group == "IKUUU" {
						w.WriteHeader(400)
						return
					}
					w.WriteHeader(204)
				default:
					t.Errorf("Unexpected request %s %s", r.Method, r.RequestURI)
					w.WriteHeader(404)
				}
			})
			err := client.selectNode(tt.region, tt.node)
			mu.Lock()
			defer mu.Unlock()
			if (err == nil) != tt.success || !slices.Equal(writes, tt.expected) {
				t.Fatalf("Unexpected result %v, writes %v", err, writes)
			}
		})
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
