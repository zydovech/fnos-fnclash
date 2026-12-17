package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed web/index.html web/icon.svg web/launch.js web/trim.js web/app.js web/style.css web/nacl.min.js web/seal.js
var ui embed.FS

const prefix = "/app/lan31"

type panel struct {
	dir  string
	core *core
	mu   sync.RWMutex
}

func main() {
	path := flag.String("listen", "", "fnOS gateway socket")
	dir := flag.String("dir", "", "Mihomo control directory")
	flag.Parse()
	if !filepath.IsAbs(*dir) || !filepath.IsAbs(*path) {
		log.Fatal("absolute paths required")
	}
	listener, err := net.Listen("unix", *path)
	if err != nil {
		log.Fatal("cannot listen on gateway socket")
	}
	defer listener.Close()
	if err := os.Chmod(*path, 0666); err != nil {
		log.Fatal("cannot set gateway permissions")
	}
	app := &panel{dir: *dir, core: newCore(*dir)}
	server := http.Server{Handler: app, ConnContext: gatewayPeer, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 100 * time.Second, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 32768}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	go func() { <-ctx.Done(); listener.Close() }()
	if err := server.Serve(listener); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Fatal("gateway service failed")
	}
	end, done := context.WithTimeout(context.Background(), 8*time.Second)
	defer done()
	server.Shutdown(end)
}

type trusted struct{}

var startedAt = time.Now()
var csrfKey = []byte(rand.Text())

func panelMemory() uint64 {
	samples := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	metrics.Read(samples)
	return samples[0].Value.Uint64() - samples[1].Value.Uint64()
}

func csrfToken(uid string) string {
	mac := hmac.New(sha256.New, csrfKey)
	mac.Write([]byte(uid))
	return hex.EncodeToString(mac.Sum(nil))
}

func desktopLaunch(r *http.Request) bool {
	h := r.Header
	dest, site := h.Get("Sec-Fetch-Dest"), h.Get("Sec-Fetch-Site")
	if (dest != "" && dest != "iframe") || (site != "" && site != "same-origin") {
		return false
	}
	if r.Referer() == "" {
		return dest == "iframe" && site == "same-origin"
	}
	ref, err := url.Parse(r.Referer())
	return err == nil && (ref.Scheme == "http" || ref.Scheme == "https") &&
		ref.User == nil && ref.Host != "" && ref.Path == "/" && ref.Fragment == ""
}

var mobileVersion = regexp.MustCompile(`FNAppVer/[0-9]+(\.[0-9]+)+`)

func mobileLaunch(r *http.Request) bool {
	dest, site := r.Header.Get("Sec-Fetch-Dest"), r.Header.Get("Sec-Fetch-Site")
	return mobileVersion.MatchString(r.UserAgent()) && (dest == "" || dest == "document") &&
		(site == "" || site == "none" || site == "same-origin")
}

func mobileStart(r *http.Request) string {
	return csrfToken("mobile:" + r.Header.Get("X-Trim-Userid") + ":" + mobileVersion.FindString(r.UserAgent()))
}

func mobileExchange(r *http.Request) bool {
	h := r.Header
	if r.Method != "POST" || !mobileVersion.MatchString(r.UserAgent()) || !sameOriginRequest(h) ||
		len(h.Values("X-Lan31-Start")) != 1 || !hmac.Equal([]byte(h.Get("X-Lan31-Start")), []byte(mobileStart(r))) {
		return false
	}
	origin, err := url.Parse(h.Get("Origin"))
	if err != nil || !permittedWrite(h, origin) {
		return false
	}
	if r.Referer() == "" {
		return h.Get("Origin") != ""
	}
	ref, err := url.Parse(r.Referer())
	return err == nil && (ref.Path == prefix+"/" || (ref.Path == "/" && h.Get("Origin") != ""))
}

func sameOriginRequest(h http.Header) bool {
	if dest := h.Get("Sec-Fetch-Dest"); dest != "" && dest != "empty" {
		return false
	}
	if site := h.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	return true
}

func windowAccess(h http.Header) bool {
	return sameOriginRequest(h) && h.Get("X-Lan31") == "1" && len(h.Values("X-Lan31-CSRF")) == 1 &&
		hmac.Equal([]byte(h.Get("X-Lan31-CSRF")), []byte(csrfToken(h.Get("X-Trim-Userid"))))
}

func (a *panel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'self'; object-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Cache-Control", "private, no-store")
	h := r.Header
	uid, err := strconv.ParseUint(h.Get("X-Trim-Userid"), 10, 32)
	if r.Context().Value(trusted{}) != true || err != nil || uid == 0 || len(h.Values("X-Trim-Userid")) != 1 || len(h.Values("X-Trim-Isadmin")) != 1 || h.Get("X-Trim-Isadmin") != "true" {
		http.Error(w, "仅允许通过飞牛管理员会话访问", 403)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, prefix)
	switch path {
	case "/mobile-session":
		if !mobileExchange(r) {
			http.Error(w, "请从飞牛 App 重新打开应用。", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		json.NewEncoder(w).Encode(map[string]string{"session": csrfToken(h.Get("X-Trim-Userid"))})
		return
	case "", "/", "/index.html", "/icon.svg", "/style.css", "/launch.js", "/trim.js", "/app.js", "/nacl.min.js", "/seal.js":
		if r.Method != "GET" && r.Method != "HEAD" {
			w.WriteHeader(405)
			return
		}
		if path == "" || path == "/" || path == "/index.html" {
			if path != "/" || (!desktopLaunch(r) && !mobileLaunch(r)) {
				http.Error(w, "请登录飞牛，在桌面或手机 App 内打开「FnClash」。", http.StatusForbidden)
				return
			}
			path = "/index.html"
		}
		data, _ := ui.ReadFile("web" + path)
		if path == "/index.html" {
			token := csrfToken(h.Get("X-Trim-Userid"))
			if mobileLaunch(r) {
				data = bytes.Replace(data, []byte("lan31-session"), []byte("lan31-start"), 1)
				token = mobileStart(r)
			}
			data = bytes.Replace(data, []byte("{{session}}"), []byte(token), 1)
		}
		typ := map[string]string{
			".css": "text/css", ".html": "text/html", ".js": "text/javascript", ".svg": "image/svg+xml",
		}[filepath.Ext(path)]
		w.Header().Set("Content-Type", typ+"; charset=utf-8")
		if r.Method == "GET" {
			w.Write(data)
		}
		return
	}
	if !strings.HasPrefix(path, "/api/") {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	respond := func(code int, v any) { w.WriteHeader(code); json.NewEncoder(w).Encode(v) }
	fail := func(code int, msg string) { respond(code, map[string]string{"error": msg}) }
	if !windowAccess(h) {
		fail(403, "请登录飞牛，在桌面或手机 App 内重新打开「FnClash」。")
		return
	}
	if r.Method == "GET" {
		a.mu.RLock()
		defer a.mu.RUnlock()
		var data any
		switch path {
		case "/api/state":
			cfg, e := loadConfig(a.dir)
			if e != nil {
				fail(503, configStatus(e))
				return
			}
			s, e := a.core.state()
			if e == nil {
				cfg.describe(s)
				s["appMemory"] = panelMemory()
				s["uptime"] = int64(time.Since(startedAt).Seconds())
			}
			data, err = s, e
		case "/api/connections":
			data, err = a.core.connections()
		case "/api/rules":
			data, err = a.core.rules()
		default:
			fail(404, "接口不存在")
			return
		}
		if err != nil {
			fail(503, "暂时无法连接 Mihomo，请检查旁路由容器和本地管理接口。")
			return
		}
		respond(200, data)
		return
	}
	if r.Method != "POST" {
		fail(405, "不支持此请求方式")
		return
	}
	typ, _, _ := mime.ParseMediaType(h.Get("Content-Type"))
	origin, e := url.Parse(h.Get("Origin"))
	if typ != "application/json" || e != nil || !permittedWrite(h, origin) {
		fail(403, "请从飞牛应用内提交操作")
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768))
	dec.DisallowUnknownFields()
	parse := func(v any) bool { return dec.Decode(v) == nil && dec.Decode(new(json.RawMessage)) == io.EOF }
	if path == "/api/delay" {
		var input struct{ ID, Node string }
		if !parse(&input) {
			fail(400, "请选择节点。")
			return
		}
		a.mu.RLock()
		defer a.mu.RUnlock()
		cfg, err := loadConfig(a.dir)
		if err != nil || cfg.legacy || input.ID != cfg.Control.Active {
			fail(409, "请刷新配置。")
			return
		}
		ms, err := a.core.delay(input.Node)
		if err != nil {
			fail(502, "延迟测试失败。")
			return
		}
		respond(200, map[string]int{"delay": ms})
		return
	}
	if !slices.Contains([]string{"/api/select", "/api/refresh", "/api/migrate", "/api/subscription", "/api/overrides", "/api/mode"}, path) {
		fail(404, "接口不存在")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	cfg, err := loadConfig(a.dir)
	if err != nil {
		fail(503, configStatus(err))
		return
	}
	if cfg.legacy && path != "/api/migrate" {
		fail(409, "请先启用全部节点。")
		return
	}
	switch path {
	case "/api/select":
		var input struct{ ID, Node string }
		if !parse(&input) || input.ID != cfg.Control.Active {
			fail(409, "请刷新配置后重新选择。")
			return
		}
		if a.core.selectNode(input.Node) != nil {
			fail(409, "节点不可用，请刷新后重新选择。")
			return
		}
	case "/api/mode":
		var input struct{ Mode string }
		if !parse(&input) || a.core.setMode(input.Mode) != nil {
			fail(409, "切换模式失败，请刷新后检查。")
			return
		}
	case "/api/refresh":
		var input struct{ ID string }
		if !parse(&input) || input.ID != cfg.Control.Active {
			fail(409, "当前配置已发生变化，请刷新后重试。")
			return
		}
		if a.core.refresh() != nil {
			fail(502, "订阅刷新失败，请检查订阅状态和网络。")
			return
		}
	case "/api/migrate", "/api/subscription", "/api/overrides":
		reload := true
		switch path {
		case "/api/migrate":
			if !parse(&struct{}{}) || !cfg.legacy {
				fail(409, "配置已发生变化，请刷新。")
				return
			}
			selected, _, _, e := a.core.selections()
			if e != nil {
				fail(503, "内核暂不可用。")
				return
			}
			err = cfg.migrate(selected)
		case "/api/subscription":
			var input subscription
			if !parse(&input) {
				fail(400, "订阅参数无效")
				return
			}
			var selected string
			if input.Action == "activate" {
				selected, _, _, err = a.core.selections()
				if err != nil {
					fail(503, "内核暂不可用。")
					return
				}
			}
			reload, err = cfg.subscription(input, selected, publicHost)
		case "/api/overrides":
			var input struct{ Rules []override }
			if !parse(&input) || input.Rules == nil {
				fail(400, "规则参数无效")
				return
			}
			err = cfg.updateRules(input.Rules)
			if err == nil {
				selected, _, _, e := a.core.selections()
				if e != nil {
					fail(503, "内核暂不可用。")
					return
				}
				cfg.find(cfg.Control.Active).Selected = selected
			}
		}
		if err != nil {
			fail(400, err.Error())
			return
		}
		if err = a.commit(cfg, reload); err != nil {
			fail(502, err.Error())
			return
		}
	default:
		fail(404, "接口不存在")
		return
	}
	respond(200, map[string]bool{"ok": true})
}
func permittedWrite(h http.Header, origin *url.URL) bool {
	if h.Get("Origin") == "" {
		return true
	}
	if (origin.Scheme != "https" && origin.Scheme != "http") || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return false
	}
	if h.Get("Referer") == "" {
		return true
	}
	ref, err := url.Parse(h.Get("Referer"))
	return err == nil && ref.Scheme == origin.Scheme && strings.EqualFold(ref.Host, origin.Host)
}

func configStatus(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return fmt.Sprintf("等待接入旁路由。应用用户 %d，用户组 %d。", os.Getuid(), os.Getgid())
	case errors.Is(err, os.ErrPermission):
		return fmt.Sprintf("请检查旁路由专用目录权限。应用用户 %d，用户组 %d。", os.Getuid(), os.Getgid())
	default:
		return "现有配置格式不兼容，已暂停管理操作。"
	}
}
func publicHost(name string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	if err != nil || len(addrs) == 0 {
		return false
	}
	for _, addr := range addrs {
		ip := addr.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) || netip.MustParsePrefix("198.18.0.0/15").Contains(ip) {
			return false
		}
	}
	return true
}
