package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	appVersion = "dev"
	updateRepo = "zydovech/fnos-fnclash"
)

const (
	maxReleaseMetaBytes = 1 << 20
	maxChecksumBytes    = 64 << 10
	maxPackageBytes     = 32 << 20
	maxBinaryBytes      = 32 << 20
	maxNotesRunes       = 1200
)

type updateInfo struct {
	Current     string `json:"current"`
	Latest      string `json:"latest"`
	Available   bool   `json:"available"`
	CanApply    bool   `json:"canApply"`
	PublishedAt string `json:"publishedAt,omitempty"`
	Notes       string `json:"notes,omitempty"`
	ReleaseURL  string `json:"releaseURL,omitempty"`
	Asset       string `json:"asset,omitempty"`
}

type releaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

type githubRelease struct {
	TagName     string         `json:"tag_name"`
	HTMLURL     string         `json:"html_url"`
	PublishedAt string         `json:"published_at"`
	Body        string         `json:"body"`
	Draft       bool           `json:"draft"`
	Prerelease  bool           `json:"prerelease"`
	Assets      []releaseAsset `json:"assets"`
}

type updater struct {
	apiURL         string
	client         *http.Client
	allowedHosts   map[string]bool
	currentVersion func() string
	goos           string
	goarch         string
	verifyBinary   func(ctx context.Context, binPath, expectedVersion string) error
}

func newUpdater() *updater {
	hosts := map[string]bool{
		"api.github.com":                       true,
		"github.com":                           true,
		"objects.githubusercontent.com":        true,
		"release-assets.githubusercontent.com": true,
	}
	u := &updater{
		apiURL:         "https://api.github.com/repos/" + updateRepo + "/releases/latest",
		allowedHosts:   hosts,
		currentVersion: func() string { return appVersion },
		goos:           runtime.GOOS,
		goarch:         runtime.GOARCH,
		verifyBinary:   verifyELFAndVersion,
	}
	u.client = &http.Client{
		Transport: &http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			MaxIdleConns:           2,
			IdleConnTimeout:        30 * time.Second,
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  15 * time.Second,
			MaxResponseHeaderBytes: 64 << 10,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if !u.allowedURL(req.URL) {
				return errors.New("untrusted redirect")
			}
			return nil
		},
	}
	return u
}

func (u *updater) allowedURL(parsed *url.URL) bool {
	if parsed == nil || parsed.Scheme != "https" || parsed.User != nil {
		return false
	}
	return u.allowedHosts[strings.ToLower(parsed.Hostname())]
}

func (u *updater) fetchBytes(ctx context.Context, rawURL string, limit int64, accept string) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || !u.allowedURL(parsed) {
		return nil, errors.New("更新源地址不受信任。")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, errors.New("无法构造更新请求。")
	}
	req.Header.Set("User-Agent", "FnClash/"+u.currentVersion())
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, errors.New("暂时无法连接 GitHub 检查更新，请检查网络。")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("GitHub 未返回有效的发布信息，请稍后重试。")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("更新文件体积异常或读取中断。")
	}
	return data, nil
}

func parseSemver(raw string) ([3]int, string, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return [3]int{}, "", false
	}
	var out [3]int
	for i, part := range parts {
		if part == "" || len(part) > 6 {
			return [3]int{}, "", false
		}
		for j := 0; j < len(part); j++ {
			if part[j] < '0' || part[j] > '9' {
				return [3]int{}, "", false
			}
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return [3]int{}, "", false
		}
		out[i] = n
	}
	return out, fmt.Sprintf("%d.%d.%d", out[0], out[1], out[2]), true
}

func compareSemver(a, b [3]int) int {
	for i := range 3 {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func isNewerVersion(latest, current string) bool {
	lv, _, lok := parseSemver(latest)
	cv, _, cok := parseSemver(current)
	return lok && cok && compareSemver(lv, cv) > 0
}

func expectedAssetName(version, goos, goarch string) string {
	if goos == "linux" && goarch == "amd64" {
		return "FnClash-" + version + "-x86_64.fpk"
	}
	return ""
}

func normalizeNoteHeading(line string) string {
	s := strings.TrimSpace(line)
	if !strings.HasPrefix(s, "#") {
		return ""
	}
	s = strings.TrimSpace(strings.TrimLeft(s, "#"))
	s = strings.TrimRight(s, ":：")
	return strings.ToLower(strings.TrimSpace(s))
}

func isReleaseBoilerplateLine(line string) bool {
	s := strings.TrimSpace(line)
	if s == "" {
		return false
	}
	trimmedRule := strings.Trim(s, "-*_ ")
	if trimmedRule == "" && len(s) >= 3 {
		return true
	}
	lower := strings.ToLower(strings.ReplaceAll(s, "*", ""))
	lower = strings.TrimLeft(lower, "_ ")
	if strings.HasPrefix(lower, "full changelog:") || strings.HasPrefix(lower, "full changelog：") {
		return true
	}
	return false
}

func trimNotes(body string) string {
	raw := strings.ReplaceAll(body, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	lines := strings.Split(raw, "\n")
	kept := make([]string, 0, len(lines))
	prevBlank := true
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if heading := normalizeNoteHeading(trimmed); heading != "" {
			switch heading {
			case "下载", "download", "downloads", "assets", "校验", "checksum", "checksums", "new contributors":
				goto done
			case "更新内容", "更新日志", "what's changed", "whats changed", "changelog":
				continue
			}
		}
		if isReleaseBoilerplateLine(trimmed) {
			continue
		}
		if trimmed == "" {
			if !prevBlank {
				kept = append(kept, "")
				prevBlank = true
			}
			continue
		}
		kept = append(kept, strings.TrimRight(line, " \t"))
		prevBlank = false
	}
done:
	s := strings.TrimSpace(strings.Join(kept, "\n"))
	if utf8.RuneCountInString(s) <= maxNotesRunes {
		return s
	}
	runes := []rune(s)
	return strings.TrimSpace(string(runes[:maxNotesRunes])) + "…"
}

func (u *updater) fetchLatest(ctx context.Context) (*githubRelease, string, *releaseAsset, *releaseAsset, error) {
	data, err := u.fetchBytes(ctx, u.apiURL, maxReleaseMetaBytes, "application/vnd.github+json")
	if err != nil {
		return nil, "", nil, nil, err
	}
	var rel githubRelease
	if err := json.Unmarshal(data, &rel); err != nil || rel.Draft || rel.Prerelease {
		return nil, "", nil, nil, errors.New("未找到正式发布版本。")
	}
	_, latest, ok := parseSemver(rel.TagName)
	if !ok {
		return nil, "", nil, nil, errors.New("发布版本号格式无效。")
	}
	wantAsset := expectedAssetName(latest, u.goos, u.goarch)
	var fpkAsset, sumAsset *releaseAsset
	for i := range rel.Assets {
		a := &rel.Assets[i]
		if wantAsset != "" && a.Name == wantAsset {
			fpkAsset = a
		}
		if a.Name == "SHA256SUMS.txt" {
			sumAsset = a
		}
	}
	return &rel, latest, fpkAsset, sumAsset, nil
}

func (u *updater) check(ctx context.Context, hasUpdateDir bool) (updateInfo, error) {
	checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	rel, latest, fpkAsset, sumAsset, err := u.fetchLatest(checkCtx)
	if err != nil {
		return updateInfo{}, err
	}
	cur := strings.TrimSpace(u.currentVersion())
	available := isNewerVersion(latest, cur)
	canApply := available && hasUpdateDir && fpkAsset != nil && sumAsset != nil
	info := updateInfo{
		Current:     cur,
		Latest:      latest,
		Available:   available,
		CanApply:    canApply,
		PublishedAt: rel.PublishedAt,
		Notes:       trimNotes(rel.Body),
	}
	if parsed, err := url.Parse(rel.HTMLURL); err == nil && parsed.Scheme == "https" && strings.EqualFold(parsed.Hostname(), "github.com") {
		info.ReleaseURL = rel.HTMLURL
	}
	if fpkAsset != nil {
		info.Asset = fpkAsset.Name
	}
	return info, nil
}

func parseSHA256Sums(data []byte, filename string) (string, bool) {
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		if name != filename || len(sum) != 64 {
			continue
		}
		if _, err := hex.DecodeString(sum); err != nil {
			continue
		}
		return sum, true
	}
	return "", false
}

func parseManifest(data []byte) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}

func cleanTarPath(name string) string {
	clean := path.Clean(strings.ReplaceAll(name, "\\", "/"))
	return strings.TrimPrefix(clean, "./")
}

func extractFromTarGz(raw []byte, targets map[string]int64) (map[string][]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("更新包压缩格式无效。")
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	found := make(map[string][]byte, len(targets))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, errors.New("更新包归档已损坏。")
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name := cleanTarPath(hdr.Name)
		limit, wanted := targets[name]
		if !wanted {
			continue
		}
		if _, dup := found[name]; dup {
			return nil, errors.New("更新包包含重复条目。")
		}
		buf, err := io.ReadAll(io.LimitReader(tr, limit+1))
		if err != nil || int64(len(buf)) > limit {
			return nil, errors.New("更新包内容体积超出限制。")
		}
		found[name] = buf
	}
	return found, nil
}

func extractVerifiedBinary(fpkBytes []byte, expectedVersion string) ([]byte, error) {
	outer, err := extractFromTarGz(fpkBytes, map[string]int64{
		"manifest": 64 << 10,
		"app.tgz":  maxPackageBytes,
	})
	if err != nil {
		return nil, err
	}
	manifestBytes, okM := outer["manifest"]
	appTgzBytes, okA := outer["app.tgz"]
	if !okM || !okA {
		return nil, errors.New("更新包缺少 manifest 或应用载荷。")
	}
	m := parseManifest(manifestBytes)
	if m["appname"] != "lan31" || m["platform"] != "x86" || m["version"] != expectedVersion {
		return nil, errors.New("更新包清单与应用标识或版本不匹配。")
	}
	appMD5 := md5.Sum(appTgzBytes)
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(m["checksum"])), []byte(hex.EncodeToString(appMD5[:]))) != 1 {
		return nil, errors.New("更新包内部校验值不匹配。")
	}
	inner, err := extractFromTarGz(appTgzBytes, map[string]int64{
		"lan31": maxBinaryBytes,
	})
	if err != nil {
		return nil, err
	}
	bin, ok := inner["lan31"]
	if !ok || len(bin) < 64 {
		return nil, errors.New("更新包缺少可执行程序。")
	}
	return bin, nil
}

func verifyELFAndVersion(ctx context.Context, binPath, expectedVersion string) error {
	f, err := os.Open(binPath)
	if err != nil {
		return errors.New("无法读取待安装程序。")
	}
	var hdr [20]byte
	_, err = io.ReadFull(f, hdr[:])
	f.Close()
	if err != nil || string(hdr[:4]) != "\x7fELF" || hdr[4] != 2 || hdr[5] != 1 || binary.LittleEndian.Uint16(hdr[18:20]) != 62 {
		return errors.New("更新程序架构不是有效的 x86-64 Linux 可执行文件。")
	}
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, binPath, "-version")
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	out, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(out)) != expectedVersion {
		return errors.New("新版本自检未通过，已取消更新。")
	}
	return nil
}

func (u *updater) apply(ctx context.Context, updateDir, requestedVersion string) (string, error) {
	if updateDir == "" || !filepath.IsAbs(updateDir) {
		return "", errors.New("当前运行环境未启用应用内自更新，请通过飞牛应用中心手动升级。")
	}
	_, wantVer, ok := parseSemver(requestedVersion)
	if !ok {
		return "", errors.New("目标版本号无效。")
	}
	applyCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	_, latest, fpkAsset, sumAsset, err := u.fetchLatest(applyCtx)
	if err != nil {
		return "", err
	}
	if latest != wantVer {
		return "", errors.New("远端最新版本已变化，请重新检查更新。")
	}
	if !isNewerVersion(latest, u.currentVersion()) {
		return "", errors.New("当前已是最新版本。")
	}
	if fpkAsset == nil || sumAsset == nil {
		return "", errors.New("发布页缺少当前架构的安装包或校验文件。")
	}
	sumBytes, err := u.fetchBytes(applyCtx, sumAsset.BrowserDownloadURL, maxChecksumBytes, "")
	if err != nil {
		return "", err
	}
	wantSHA, ok := parseSHA256Sums(sumBytes, fpkAsset.Name)
	if !ok {
		return "", errors.New("校验文件中未找到安装包的 SHA-256。")
	}
	fpkBytes, err := u.fetchBytes(applyCtx, fpkAsset.BrowserDownloadURL, maxPackageBytes, "")
	if err != nil {
		return "", err
	}
	gotSHA := sha256.Sum256(fpkBytes)
	if subtle.ConstantTimeCompare([]byte(wantSHA), []byte(hex.EncodeToString(gotSHA[:]))) != 1 {
		return "", errors.New("安装包 SHA-256 校验失败，已拒绝更新。")
	}
	binBytes, err := extractVerifiedBinary(fpkBytes, latest)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(updateDir, 0700); err != nil {
		return "", errors.New("无法创建更新目录，请检查应用权限。")
	}
	tmp, err := os.CreateTemp(updateDir, ".lan31-update-*")
	if err != nil {
		return "", errors.New("无法写入临时更新文件。")
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0700); err != nil {
		tmp.Close()
		return "", errors.New("无法设置新程序执行权限。")
	}
	if _, err := tmp.Write(binBytes); err != nil {
		tmp.Close()
		return "", errors.New("写入新版本失败，请检查磁盘空间。")
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", errors.New("保存新版本失败，请检查磁盘空间。")
	}
	if err := tmp.Close(); err != nil {
		return "", errors.New("保存新版本失败。")
	}
	if err := u.verifyBinary(applyCtx, tmpPath, latest); err != nil {
		return "", err
	}
	target := filepath.Join(updateDir, "lan31")
	if prev, err := os.ReadFile(target); err == nil && len(prev) > 0 {
		_ = replaceFile(filepath.Join(updateDir, "lan31.prev"), prev)
		_ = os.Chmod(filepath.Join(updateDir, "lan31.prev"), 0700)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return "", errors.New("替换新版本失败，请检查目录权限。")
	}
	cleanup = false
	return target, nil
}
