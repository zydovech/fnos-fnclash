package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	coreProviderPath = "/providers/proxies/subscription"
	coreReloadPath   = "/configs?force=true"
	delayTestURL     = "http://www.gstatic.com/generate_204"
	delayTimeoutMS   = 3000
	coreLimit        = 8 << 20
)

var (
	errCoreUnavailable = errors.New("无法连接旁路由，请检查内核及应用目录权限。")
	errCoreResponse    = errors.New("旁路由返回的数据异常，请检查内核运行状态。")
	errCoreSelection   = errors.New("该节点不可用，请刷新后重新选择。")
)

type core struct {
	client      *http.Client
	delayClient *http.Client
	writes      sync.Mutex
	memory      struct {
		sync.Mutex
		requested time.Time
		used      uint64
	}
}

func newCoreClient(socket string, maxConns int) *http.Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", socket)
		},
		DisableCompression:     true,
		MaxConnsPerHost:        maxConns,
		MaxResponseHeaderBytes: 64 << 10,
		IdleConnTimeout:        10 * time.Second,
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func newCore(dir string) *core {
	socket := filepath.Join(dir, "core.sock")
	return &core{
		client:      newCoreClient(socket, 8),
		delayClient: newCoreClient(socket, 16),
	}
}

func (c *core) request(method, path string, body []byte, result any) error {
	timeout := 2 * time.Second
	if method == http.MethodGet && strings.HasPrefix(path, coreProviderPath+"/") {
		timeout = 7 * time.Second
	}
	if method == http.MethodPut && (path == coreProviderPath || path == coreReloadPath) {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return c.requestWith(ctx, c.client, method, path, body, result)
}

func (c *core) requestWith(ctx context.Context, client *http.Client, method, path string, body []byte, result any) error {
	if client == nil {
		client = c.client
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, bytes.NewReader(body))
	if err != nil {
		return errCoreResponse
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return errCoreUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errors.New("旁路由未接受本次操作，请检查订阅或配置。")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, coreLimit+1))
	if err != nil || len(data) > coreLimit {
		return errCoreResponse
	}
	if result != nil && json.Unmarshal(data, result) != nil {
		return errCoreResponse
	}
	return nil
}

type coreDelayEntry struct {
	Time  string `json:"time"`
	Delay int    `json:"delay"`
}

type coreDelayExtra struct {
	History []coreDelayEntry `json:"history"`
}

type coreProviderNode struct {
	Name    string                    `json:"name"`
	Type    string                    `json:"type"`
	History []coreDelayEntry          `json:"history"`
	Extra   map[string]coreDelayExtra `json:"extra"`
}

type coreNode struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Delay int    `json:"delay,omitempty"`
}

type coreGroup struct {
	active   bool
	Name     string     `json:"name"`
	Selected string     `json:"selected"`
	Nodes    []coreNode `json:"nodes"`
}

type coreProvider struct {
	UpdatedAt        time.Time
	Proxies          []coreProviderNode
	SubscriptionInfo struct{ Upload, Download, Expire, Total int64 }
}

type coreSelector struct {
	Type, Now string
	All       []string
	History   []coreDelayEntry          `json:"history"`
	Extra     map[string]coreDelayExtra `json:"extra"`
}

func parseDelayTime(raw string) time.Time {
	if raw == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t
	}
	return time.Time{}
}

func latestDelay(histories [][]coreDelayEntry, extras ...map[string]coreDelayExtra) int {
	var bestDelay int
	var bestTime time.Time
	var found bool
	consider := func(list []coreDelayEntry, prefer bool) {
		if len(list) == 0 {
			return
		}
		last := list[len(list)-1]
		t := parseDelayTime(last.Time)
		if !found || t.After(bestTime) || (t.Equal(bestTime) && (prefer || (bestDelay <= 0 && last.Delay > 0))) {
			bestDelay = last.Delay
			bestTime = t
			found = true
		}
	}
	for _, list := range histories {
		consider(list, false)
	}
	for _, extra := range extras {
		if len(extra) == 0 {
			continue
		}
		urls := make([]string, 0, len(extra))
		for u := range extra {
			if u != delayTestURL {
				urls = append(urls, u)
			}
		}
		slices.Sort(urls)
		for _, u := range urls {
			consider(extra[u].History, false)
		}
		if ex, ok := extra[delayTestURL]; ok {
			consider(ex.History, true)
		}
	}
	if !found || bestDelay <= 0 || bestDelay >= 65535 {
		return 0
	}
	return bestDelay
}

func (c *core) selections(selector string) (string, []coreGroup, coreProvider, error) {
	var proxies struct{ Proxies map[string]coreSelector }
	var provider coreProvider
	if selector == "" {
		return "", nil, provider, errCoreResponse
	}
	if err := c.request(http.MethodGet, "/proxies", nil, &proxies); err != nil {
		return "", nil, provider, err
	}
	if err := c.request(http.MethodGet, coreProviderPath, nil, &provider); err != nil {
		return "", nil, provider, err
	}
	parent := proxies.Proxies[selector]
	if parent.Type != "Selector" {
		return "", nil, provider, errCoreResponse
	}
	known := provider.nodes(proxies.Proxies)
	groups := make([]coreGroup, 0, 2)
	selected := ""
	for _, name := range parent.All {
		child := proxies.Proxies[name]
		if child.Type != "Selector" || name == selector || name == "GLOBAL" {
			continue
		}
		group := child.group(name, known, parent.Now == name)
		groups = append(groups, group)
		if group.active {
			selected = group.Selected
		}
	}
	if len(groups) == 0 {
		group := parent.group(selector, known, true)
		groups = append(groups, group)
		selected = group.Selected
	}
	return selected, groups, provider, nil
}

func (p coreProvider) nodes(proxies map[string]coreSelector) map[string]coreNode {
	nodes := make(map[string]coreNode, len(p.Proxies))
	for _, n := range p.Proxies {
		switch strings.ToUpper(strings.TrimSpace(n.Name)) {
		case "", "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL":
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(n.Type)) {
		case "", "DIRECT", "REJECT", "REJECT-DROP", "REJECTDROP", "PASS", "COMPATIBLE", "SELECTOR", "FALLBACK", "URLTEST", "LOADBALANCE", "RELAY":
			continue
		}
		extra := proxies[n.Name]
		nodes[n.Name] = coreNode{
			Name:  n.Name,
			Type:  n.Type,
			Delay: latestDelay([][]coreDelayEntry{n.History, extra.History}, n.Extra, extra.Extra),
		}
	}
	return nodes
}

func (s coreSelector) group(name string, known map[string]coreNode, active bool) coreGroup {
	group := coreGroup{Name: name, Nodes: []coreNode{}, active: active}
	for _, n := range s.All {
		if node, ok := known[n]; ok {
			group.Nodes = append(group.Nodes, node)
			if s.Now == n {
				group.Selected = n
			}
		}
	}
	return group
}

func (c *core) groupsFlat(selector string) (bool, error) {
	_, groups, p, err := c.selections(selector)
	if err != nil {
		return false, err
	}
	if len(groups) != 1 || groups[0].Name != selector || len(groups[0].Nodes) == 0 {
		return false, nil
	}
	remaining := p.nodes(nil)
	for _, n := range groups[0].Nodes {
		delete(remaining, n.Name)
	}
	return len(remaining) == 0, nil
}

type coreSettings struct {
	Mode string
	Tun  struct{ Enable bool }
}

func (c *core) attachGlobalSelector(selector string) error {
	if selector == "" {
		return errCoreSelection
	}
	var group coreSelector
	if err := c.request(http.MethodGet, "/proxies/GLOBAL", nil, &group); err != nil {
		return err
	}
	if group.Type != "Selector" || !slices.Contains(group.All, selector) {
		return errCoreSelection
	}
	if group.Now == selector {
		return nil
	}
	if err := c.setCoreSelector("GLOBAL", selector); err != nil {
		return err
	}
	var selected coreSelector
	if err := c.request(http.MethodGet, "/proxies/GLOBAL", nil, &selected); err != nil {
		return err
	}
	if selected.Now != selector {
		return errCoreSelection
	}
	return nil
}

func (c *core) setMode(selector, mode string) error {
	c.writes.Lock()
	defer c.writes.Unlock()
	switch mode {
	case "global":
		if err := c.attachGlobalSelector(selector); err != nil {
			return err
		}
	case "rule", "direct":
	default:
		return errors.New("不支持的运行模式。")
	}
	body, err := json.Marshal(map[string]string{"mode": mode})
	if err != nil {
		return errCoreResponse
	}
	if err := c.request(http.MethodPatch, "/configs", body, nil); err != nil {
		return err
	}
	var config coreSettings
	if err := c.request(http.MethodGet, "/configs", nil, &config); err != nil {
		return err
	}
	if config.Mode != mode {
		return errors.New("无法确认模式切换，请刷新后检查。")
	}
	return nil
}

func (c *core) cachedMemory() uint64 {
	c.memory.Lock()
	defer c.memory.Unlock()
	if time.Since(c.memory.requested) >= 5*time.Second {
		c.memory.requested = time.Now()
		go c.sampleMemory()
	}
	return c.memory.used
}

func (c *core) sampleMemory() {
	ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/memory", nil)
	if err != nil {
		return
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	var sample struct{ Inuse uint64 }
	if resp.StatusCode == http.StatusOK {
		stream := json.NewDecoder(io.LimitReader(resp.Body, 4096))
		for sample.Inuse == 0 {
			if err := stream.Decode(&sample); err != nil {
				sample.Inuse = 0
				break
			}
		}
	}
	c.memory.Lock()
	c.memory.used = sample.Inuse
	c.memory.Unlock()
}

func (c *core) state(selector string) (map[string]any, error) {
	var version struct{ Version string }
	var config coreSettings
	var stats struct {
		DownloadTotal, UploadTotal int64
		Memory                     uint64
		Connections                []struct{}
	}
	if err := c.request(http.MethodGet, "/version", nil, &version); err != nil {
		return nil, err
	}
	if err := c.request(http.MethodGet, "/configs", nil, &config); err != nil {
		return nil, err
	}
	if err := c.request(http.MethodGet, "/connections", nil, &stats); err != nil {
		return nil, err
	}
	if stats.Memory == 0 {
		stats.Memory = c.cachedMemory()
	}
	selected, groups, provider, err := c.selections(selector)
	if err != nil {
		return nil, err
	}
	nodes := []coreNode{}
	for _, group := range groups {
		nodes = append(nodes, group.Nodes...)
	}
	updated := ""
	if !provider.UpdatedAt.IsZero() {
		updated = provider.UpdatedAt.Format(time.RFC3339)
	}
	info := provider.SubscriptionInfo
	return map[string]any{
		"version": version.Version, "mode": config.Mode, "tun": config.Tun.Enable, "selected": selected, "nodes": nodes,
		"download": stats.DownloadTotal, "upload": stats.UploadTotal, "connections": len(stats.Connections),
		"memory": stats.Memory, "updated": updated,
		"usage": map[string]int64{"used": info.Upload + info.Download, "total": info.Total, "expire": info.Expire},
	}, nil
}

func (c *core) connections() (any, error) {
	var response struct {
		Connections []struct {
			Metadata         struct{ Host, SourceIP, DestinationIP, Network string }
			Chains           []string
			Rule, Start      string
			Upload, Download int64
		}
	}
	if err := c.request(http.MethodGet, "/connections", nil, &response); err != nil {
		return nil, err
	}
	flows := make([]map[string]any, 0, len(response.Connections))
	for _, flow := range response.Connections {
		meta := flow.Metadata
		host := meta.Host
		if host == "" {
			host = meta.DestinationIP
		}
		flows = append(flows, map[string]any{
			"host": host, "source": meta.SourceIP, "network": meta.Network,
			"chain": strings.Join(flow.Chains, " / "), "rule": flow.Rule, "start": flow.Start,
			"upload": flow.Upload, "download": flow.Download,
		})
	}
	return flows, nil
}

func (c *core) rules() (any, error) {
	var response struct {
		Rules []struct {
			Type    string `json:"type"`
			Payload string `json:"payload"`
			Proxy   string `json:"proxy"`
		}
	}
	if err := c.request(http.MethodGet, "/rules", nil, &response); err != nil {
		return nil, err
	}
	if response.Rules == nil {
		return []any{}, nil
	}
	return response.Rules, nil
}

func (c *core) setCoreSelector(group, name string) error {
	body, err := json.Marshal(map[string]string{"name": name})
	if err != nil {
		return errCoreSelection
	}
	return c.request(http.MethodPut, "/proxies/"+escapedCoreName(group), body, nil)
}

func findCoreGroup(groups []coreGroup, node string) (coreGroup, bool) {
	for _, g := range groups {
		if slices.ContainsFunc(g.Nodes, func(n coreNode) bool { return n.Name == node }) {
			return g, true
		}
	}
	return coreGroup{}, false
}

func (c *core) selectNode(selector, node string) error {
	c.writes.Lock()
	defer c.writes.Unlock()
	selected, groups, _, err := c.selections(selector)
	if err != nil {
		return err
	}
	target, ok := findCoreGroup(groups, node)
	if !ok {
		return errCoreSelection
	}
	if selected == node {
		return nil
	}
	changed := target.Selected != node
	if changed {
		if err := c.setCoreSelector(target.Name, node); err != nil {
			return err
		}
	}
	if !target.active {
		err = c.setCoreSelector(selector, target.Name)
	}
	if err == nil {
		now, _, _, verifyErr := c.selections(selector)
		if verifyErr == nil && now == node {
			return nil
		}
		err = errors.New("无法确认节点切换，请刷新后检查。")
		if !target.active {
			for _, group := range groups {
				if group.active && group.Selected != "" {
					if undo := c.setCoreSelector(selector, group.Name); undo != nil {
						return err
					}
				}
			}
		}
	}
	if changed && target.Selected != "" {
		if undo := c.setCoreSelector(target.Name, target.Selected); undo != nil {
			return errors.New("无法恢复原节点，请刷新后检查。")
		}
	}
	return err
}

func escapedCoreName(name string) string {
	if name == "." || name == ".." {
		return strings.Repeat("%2E", len(name))
	}
	// chi needs a raw path to preserve literal percent escapes until Mihomo decodes them.
	for i := 0; i+2 < len(name); i++ {
		if name[i] != '%' {
			continue
		}
		if _, err := url.PathUnescape(name[i : i+3]); err == nil {
			return url.PathEscape(name[:i+1]) + fmt.Sprintf("%%%02X", name[i+1]) + url.PathEscape(name[i+2:])
		}
	}
	return url.PathEscape(name)
}

func (c *core) delay(selector, node string) (int, error) {
	return c.delayContext(context.Background(), selector, node)
}

func (c *core) delayContext(ctx context.Context, selector, node string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	_, groups, _, err := c.selections(selector)
	if err != nil {
		return 0, err
	}
	if _, ok := findCoreGroup(groups, node); !ok {
		return 0, errCoreSelection
	}
	path := fmt.Sprintf("%s/%s/healthcheck?url=%s&timeout=%d", coreProviderPath, escapedCoreName(node), url.QueryEscape(delayTestURL), delayTimeoutMS)
	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(delayTimeoutMS)*time.Millisecond+2*time.Second)
	defer cancel()
	var result struct{ Delay int }
	if err := c.requestWith(reqCtx, c.delayClient, http.MethodGet, path, nil, &result); err != nil || result.Delay <= 0 || result.Delay > delayTimeoutMS {
		return 0, errors.New("节点测速未成功，请稍后重试。")
	}
	return result.Delay, nil
}

func (c *core) groupDelayContext(ctx context.Context, selector string) (map[string]int, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if selector == "" {
		return nil, errCoreResponse
	}
	client := c.delayClient
	if client == nil {
		client = c.client
	}
	path := fmt.Sprintf("/group/%s/delay?url=%s&timeout=%d", escapedCoreName(selector), url.QueryEscape(delayTestURL), delayTimeoutMS)
	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(delayTimeoutMS)*time.Millisecond+3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://localhost"+path, nil)
	if err != nil {
		return nil, errCoreResponse
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errCoreUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusGatewayTimeout {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return map[string]int{}, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, errors.New("批量测速未成功，请稍后重试。")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, coreLimit+1))
	if err != nil || len(data) > coreLimit {
		return nil, errCoreResponse
	}
	var raw map[string]int
	if json.Unmarshal(data, &raw) != nil {
		return nil, errCoreResponse
	}
	clean := make(map[string]int, len(raw))
	for name, ms := range raw {
		if !isReservedPolicy(name) && ms > 0 && ms <= delayTimeoutMS && ms < 65535 {
			clean[name] = ms
		}
	}
	return clean, nil
}

func (c *core) refresh() error {
	c.writes.Lock()
	defer c.writes.Unlock()
	return c.request(http.MethodPut, coreProviderPath, nil, nil)
}

func (c *core) reload() error {
	c.writes.Lock()
	defer c.writes.Unlock()
	return c.request(http.MethodPut, coreReloadPath, []byte("{}"), nil)
}
