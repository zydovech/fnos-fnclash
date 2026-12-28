package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime/metrics"
	"slices"
	"time"
)

var startedAt = time.Now()

func panelMemory() uint64 {
	samples := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	metrics.Read(samples)
	return samples[0].Value.Uint64() - samples[1].Value.Uint64()
}

func (a *panel) getUpdater() *updater {
	if a.updater == nil {
		a.updater = newUpdater()
	}
	return a.updater
}

func (a *panel) canSelfUpdate() bool {
	return a.updateDir != "" && filepath.IsAbs(a.updateDir)
}

func (a *panel) effectiveGateway(cfg *config) string {
	if cfg != nil {
		if g := cleanGateway(cfg.Control.Gateway); g != "" {
			return g
		}
	}
	return cleanGateway(a.gateway)
}

func (a *panel) serveAPI(w http.ResponseWriter, r *http.Request, path string) {
	h := r.Header
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	respond := func(code int, v any) { w.WriteHeader(code); json.NewEncoder(w).Encode(v) }
	fail := func(code int, msg string) { respond(code, map[string]string{"error": msg}) }
	if !windowAccess(h) {
		fail(403, "请登录飞牛，在桌面或手机 App 内重新打开「FnClash」。")
		return
	}
	if r.Method == "GET" {
		if path == "/api/update" {
			info, err := a.getUpdater().check(r.Context(), a.canSelfUpdate())
			if err != nil {
				fail(502, err.Error())
				return
			}
			respond(200, info)
			return
		}
		a.mu.RLock()
		defer a.mu.RUnlock()
		var data any
		var err error
		switch path {
		case "/api/state":
			cfg, e := loadConfig(a.dir)
			if e != nil {
				fail(503, configStatus(e))
				return
			}
			s, e := a.core.state(cfg.selector)
			if e == nil {
				cfg.describe(s)
				s["appVersion"] = a.getUpdater().currentVersion()
				s["canSelfUpdate"] = a.canSelfUpdate()
				if gw := a.effectiveGateway(cfg); gw != "" {
					s["gateway"] = gw
				}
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
	if path == "/api/update" {
		var input struct{ Version string }
		if !parse(&input) || input.Version == "" {
			fail(400, "缺少目标版本号。")
			return
		}
		a.mu.Lock()
		target, err := a.getUpdater().apply(r.Context(), a.updateDir, input.Version)
		a.mu.Unlock()
		if err != nil {
			fail(502, err.Error())
			return
		}
		respond(200, map[string]any{"ok": true, "version": input.Version, "restarting": true})
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		if a.restartFn != nil {
			go func() {
				time.Sleep(150 * time.Millisecond)
				_ = a.restartFn(target)
			}()
		}
		return
	}
	if path == "/api/delay" {
		var input struct {
			ID   string
			Node string
			All  bool
		}
		if !parse(&input) || (input.All && input.Node != "") || (!input.All && input.Node == "") {
			fail(400, "请选择节点。")
			return
		}
		a.mu.RLock()
		cfg, err := loadConfig(a.dir)
		a.mu.RUnlock()
		if err != nil || cfg.legacy || input.ID != cfg.Control.Active {
			fail(409, "请刷新配置。")
			return
		}
		if input.All {
			results, err := a.core.groupDelayContext(r.Context(), cfg.selector)
			if err != nil {
				fail(502, "批量测速失败。")
				return
			}
			respond(200, map[string]any{"delays": results})
			return
		}
		ms, err := a.core.delayContext(r.Context(), cfg.selector, input.Node)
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
		if a.core.selectNode(cfg.selector, input.Node) != nil {
			fail(409, "节点不可用，请刷新后重新选择。")
			return
		}
	case "/api/mode":
		var input struct{ Mode string }
		if !parse(&input) || a.core.setMode(cfg.selector, input.Mode) != nil {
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
			selected, _, _, e := a.core.selections(cfg.selector)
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
				selected, _, _, err = a.core.selections(cfg.selector)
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
				selected, _, _, e := a.core.selections(cfg.selector)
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
