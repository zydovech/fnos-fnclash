package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	coreLimit        = 8 << 20
	mainSelector     = "IKUUU"
)

var (
	errCoreUnavailable = errors.New("无法连接旁路由，请检查内核及应用目录权限。")
	errCoreResponse    = errors.New("旁路由返回的数据异常，请检查内核运行状态。")
	errCoreSelection   = errors.New("该地区或节点不可用，请刷新后重新选择。")
)

type core struct {
	client *http.Client
	writes sync.Mutex
}

func newCore(dir string) *core {
	socket := filepath.Join(dir, "core.sock")
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", socket)
		},
		DisableCompression:     true,
		MaxConnsPerHost:        4,
		MaxResponseHeaderBytes: 64 << 10,
		IdleConnTimeout:        10 * time.Second,
	}
	return &core{client: &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *core) request(method, path string, body []byte, result any) error {
	timeout := 2 * time.Second
	if method == http.MethodPut && (path == coreProviderPath || path == coreReloadPath) {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, bytes.NewReader(body))
	if err != nil {
		return errCoreResponse
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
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

type coreNode struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type coreGroup struct {
	Name     string     `json:"name"`
	Selected string     `json:"selected"`
	Nodes    []coreNode `json:"nodes"`
}

type coreProvider struct {
	UpdatedAt        time.Time
	Proxies          []coreNode
	SubscriptionInfo struct{ Upload, Download, Expire, Total int64 }
}

type coreSelector struct {
	Type, Now string
	All       []string
}

func (c *core) selections() (string, []coreGroup, coreProvider, error) {
	var proxies struct{ Proxies map[string]coreSelector }
	var provider coreProvider
	if err := c.request(http.MethodGet, "/proxies", nil, &proxies); err != nil {
		return "", nil, provider, err
	}
	if err := c.request(http.MethodGet, coreProviderPath, nil, &provider); err != nil {
		return "", nil, provider, err
	}
	parent := proxies.Proxies[mainSelector]
	if parent.Type != "Selector" {
		return "", nil, provider, errCoreResponse
	}
	known := make(map[string]coreNode, len(provider.Proxies))
	for _, node := range provider.Proxies {
		if blockedCoreNode(node.Name) || blockedCoreNode(node.Type) {
			continue
		}
		known[node.Name] = node
	}
	groups := make([]coreGroup, 0, 2)
	for _, region := range []string{"新加坡", "美国"} {
		selector := proxies.Proxies[region]
		group := coreGroup{Name: region, Nodes: []coreNode{}}
		if selector.Type == "Selector" && slices.Contains(parent.All, region) {
			for _, name := range selector.All {
				if node, ok := known[name]; ok {
					group.Nodes = append(group.Nodes, node)
					if name == selector.Now {
						group.Selected = name
					}
				}
			}
		}
		groups = append(groups, group)
	}
	return parent.Now, groups, provider, nil
}

func blockedCoreNode(value string) bool {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "", "DIRECT", "REJECT", "REJECT-DROP", "REJECTDROP", "PASS", "COMPATIBLE", "GLOBAL", "SELECTOR", "FALLBACK", "URLTEST", "LOADBALANCE":
		return true
	}
	return false
}

func (c *core) state() (map[string]any, error) {
	var version struct{ Version string }
	var config struct{ Mode string }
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
	region, groups, provider, err := c.selections()
	if err != nil {
		return nil, err
	}
	updated := ""
	if !provider.UpdatedAt.IsZero() {
		updated = provider.UpdatedAt.Format(time.RFC3339)
	}
	info := provider.SubscriptionInfo
	return map[string]any{
		"version": version.Version, "mode": config.Mode, "region": region, "groups": groups,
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
	return c.request(http.MethodPut, "/proxies/"+url.PathEscape(group), body, nil)
}

func (c *core) selectNode(region, node string) error {
	c.writes.Lock()
	defer c.writes.Unlock()
	current, groups, _, err := c.selections()
	if err != nil {
		return err
	}
	for _, group := range groups {
		if group.Name != region {
			continue
		}
		if node == "" {
			node = group.Selected
		}
		if !slices.ContainsFunc(group.Nodes, func(n coreNode) bool { return n.Name == node }) {
			return errCoreSelection
		}
		changed := node != group.Selected
		if changed {
			if err := c.setCoreSelector(region, node); err != nil {
				return err
			}
		}
		if region == current {
			return nil
		}
		if err := c.setCoreSelector(mainSelector, region); err != nil {
			if changed && group.Selected != "" {
				if undo := c.setCoreSelector(region, group.Selected); undo != nil {
					return errors.New("地区切换失败，请刷新并检查该地区的节点选择。")
				}
			}
			return err
		}
		return nil
	}
	return errCoreSelection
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
