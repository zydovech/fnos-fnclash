package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"lan31/web"
)

const prefix = "/app/lan31"

type trusted struct{}

var csrfKey = []byte(rand.Text())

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
		data, err := web.Assets.ReadFile(strings.TrimPrefix(path, "/"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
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
	a.serveAPI(w, r, path)
}
