package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildTestTarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name: name,
			Mode: 0755,
			Size: int64(len(content)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildTestFPK(t *testing.T, version, appname, platform string, bin []byte, corruptManifestMD5 bool) []byte {
	t.Helper()
	appTgz := buildTestTarGz(t, map[string][]byte{
		"lan31": bin,
	})
	sum := md5.Sum(appTgz)
	checksum := hex.EncodeToString(sum[:])
	if corruptManifestMD5 {
		checksum = strings.Repeat("0", 32)
	}
	manifest := fmt.Sprintf("appname = %s\nversion = %s\nplatform = %s\nchecksum = %s\n", appname, version, platform, checksum)
	return buildTestTarGz(t, map[string][]byte{
		"manifest": []byte(manifest),
		"app.tgz":  appTgz,
	})
}

func fakeELF(payload string) []byte {
	hdr := make([]byte, 64)
	copy(hdr[0:4], "\x7fELF")
	hdr[4] = 2  // ELF64
	hdr[5] = 1  // Little-endian
	hdr[18] = 62 // EM_X86_64
	return append(hdr, []byte(payload)...)
}

func TestSemverComparison(t *testing.T) {
	if !isNewerVersion("1.3.1", "1.3.0") || !isNewerVersion("v2.0.0", "1.9.9") || !isNewerVersion("1.10.0", "1.9.9") {
		t.Fatal("Expected newer version to be detected")
	}
	for _, pair := range [][2]string{
		{"1.3.0", "1.3.0"},
		{"1.2.9", "1.3.0"},
		{"1.3.1", "dev"},
		{"1.3.1-rc1", "1.3.0"},
		{"invalid", "1.3.0"},
	} {
		if isNewerVersion(pair[0], pair[1]) {
			t.Fatalf("Unexpected newer match for %v", pair)
		}
	}
}

func TestTrimNotes(t *testing.T) {
	if got := trimNotes("**Full Changelog**: https://github.com/zydovech/fnos-fnclash/compare/v1.3.2...v1.3.3"); got != "" {
		t.Fatalf("Expected empty notes for Full Changelog boilerplate, got %q", got)
	}
	rich := "FnClash 1.3.3 支持更多订阅格式。\n\n### 更新内容\n\n- **公网 IP 与备注**：自动忽略 `#` 备注。\n- **链接开关**：支持查看已填链接。\n\n### 下载\n\n- FnClash-1.3.3-x86_64.fpk\n"
	got := trimNotes(rich)
	if !strings.Contains(got, "公网 IP 与备注") || !strings.Contains(got, "链接开关") {
		t.Fatalf("Expected core notes preserved, got %q", got)
	}
	if strings.Contains(got, "### 更新内容") || strings.Contains(got, "### 下载") || strings.Contains(got, ".fpk") {
		t.Fatalf("Expected heading/download boilerplate stripped, got %q", got)
	}
	ghAuto := "## What's Changed\n* fix: issue by @alice in https://github.com/o/r/pull/2\n\n## New Contributors\n* @alice made their first contribution\n\n**Full Changelog**: https://github.com/o/r/compare/v1...v2"
	gotAuto := trimNotes(ghAuto)
	if gotAuto != "* fix: issue by @alice in https://github.com/o/r/pull/2" {
		t.Fatalf("Unexpected auto notes result: %q", gotAuto)
	}
}

func TestUpdaterCheckAndApply(t *testing.T) {
	binData := fakeELF("version-1.3.1")
	fpkData := buildTestFPK(t, "1.3.1", "lan31", "x86", binData, false)
	fpkHash := sha256.Sum256(fpkData)
	sumsData := fmt.Sprintf("%x  FnClash-1.3.1-x86_64.fpk\n", fpkHash)

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			json.NewEncoder(w).Encode(githubRelease{
				TagName:     "v1.3.1",
				HTMLURL:     "https://github.com/zydovech/fnos-fnclash/releases/tag/v1.3.1",
				PublishedAt: "2026-12-25T12:00:00Z",
				Body:        "Bug fixes and improvements",
				Assets: []releaseAsset{
					{Name: "FnClash-1.3.1-x86_64.fpk", BrowserDownloadURL: srv.URL + "/download/fpk", Size: int64(len(fpkData))},
					{Name: "SHA256SUMS.txt", BrowserDownloadURL: srv.URL + "/download/sums", Size: int64(len(sumsData))},
				},
			})
		case "/download/sums":
			w.Write([]byte(sumsData))
		case "/download/fpk":
			w.Write(fpkData)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	u := &updater{
		apiURL:         srv.URL + "/releases/latest",
		client:         srv.Client(),
		allowedHosts:   map[string]bool{strings.ToLower(parsed.Hostname()): true},
		currentVersion: func() string { return "1.3.0" },
		goos:           "linux",
		goarch:         "amd64",
		verifyBinary: func(_ context.Context, binPath, expected string) error {
			got, err := os.ReadFile(binPath)
			if err != nil || !bytes.Equal(got, binData) || expected != "1.3.1" {
				return fmt.Errorf("unexpected staged binary")
			}
			return nil
		},
	}

	info, err := u.check(context.Background(), true)
	if err != nil || !info.Available || !info.CanApply || info.Latest != "1.3.1" || info.Current != "1.3.0" {
		t.Fatalf("Unexpected check info: %+v, err=%v", info, err)
	}

	updateDir := t.TempDir()
	// Pre-populate an older override to verify .prev backup is created
	oldTarget := filepath.Join(updateDir, "lan31")
	if err := os.WriteFile(oldTarget, []byte("previous-binary"), 0700); err != nil {
		t.Fatal(err)
	}

	target, err := u.apply(context.Background(), updateDir, "1.3.1")
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if target != oldTarget {
		t.Fatalf("Unexpected target path %q", target)
	}
	installed, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(installed, binData) {
		t.Fatal("Installed binary does not match verified FPK payload")
	}
	prev, err := os.ReadFile(filepath.Join(updateDir, "lan31.prev"))
	if err != nil || string(prev) != "previous-binary" {
		t.Fatal("Previous binary backup was not preserved")
	}
}

func TestUpdaterRejectsTamperedArtifacts(t *testing.T) {
	validBin := fakeELF("ok")
	for _, tc := range []struct {
		name       string
		fpk        []byte
		wrongSHA   bool
		badHost    bool
		badVersion string
	}{
		{"wrong sha256", buildTestFPK(t, "1.3.1", "lan31", "x86", validBin, false), true, false, "1.3.1"},
		{"bad manifest md5", buildTestFPK(t, "1.3.1", "lan31", "x86", validBin, true), false, false, "1.3.1"},
		{"wrong appname", buildTestFPK(t, "1.3.1", "other", "x86", validBin, false), false, false, "1.3.1"},
		{"wrong platform", buildTestFPK(t, "1.3.1", "lan31", "arm", validBin, false), false, false, "1.3.1"},
		{"version mismatch in manifest", buildTestFPK(t, "1.3.2", "lan31", "x86", validBin, false), false, false, "1.3.1"},
		{"untrusted download host", buildTestFPK(t, "1.3.1", "lan31", "x86", validBin, false), false, true, "1.3.1"},
		{"requested version mismatch", buildTestFPK(t, "1.3.1", "lan31", "x86", validBin, false), false, false, "1.3.9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hash := sha256.Sum256(tc.fpk)
			sumHex := hex.EncodeToString(hash[:])
			if tc.wrongSHA {
				sumHex = strings.Repeat("a", 64)
			}
			sumsData := sumHex + "  FnClash-1.3.1-x86_64.fpk\n"
			var srv *httptest.Server
			srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/releases/latest":
					dlURL := srv.URL + "/download/fpk"
					if tc.badHost {
						dlURL = "https://evil.invalid/FnClash-1.3.1-x86_64.fpk"
					}
					json.NewEncoder(w).Encode(githubRelease{
						TagName: "v1.3.1",
						Assets: []releaseAsset{
							{Name: "FnClash-1.3.1-x86_64.fpk", BrowserDownloadURL: dlURL},
							{Name: "SHA256SUMS.txt", BrowserDownloadURL: srv.URL + "/download/sums"},
						},
					})
				case "/download/sums":
					w.Write([]byte(sumsData))
				case "/download/fpk":
					w.Write(tc.fpk)
				}
			}))
			defer srv.Close()
			parsed, _ := url.Parse(srv.URL)
			u := &updater{
				apiURL:         srv.URL + "/releases/latest",
				client:         srv.Client(),
				allowedHosts:   map[string]bool{strings.ToLower(parsed.Hostname()): true},
				currentVersion: func() string { return "1.3.0" },
				goos:           "linux",
				goarch:         "amd64",
				verifyBinary:   func(context.Context, string, string) error { return nil },
			}
			if _, err := u.apply(context.Background(), t.TempDir(), tc.badVersion); err == nil {
				t.Fatalf("Expected rejection for %s", tc.name)
			}
		})
	}
}

func TestVerifyELFRejectsNonELF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fake")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho 1.3.1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := verifyELFAndVersion(context.Background(), path, "1.3.1"); err == nil {
		t.Fatal("Shell script must not pass ELF verification")
	}
}

func TestUpdateAPIEndpointsRequireAdminAndCSRF(t *testing.T) {
	binData := fakeELF("ok")
	fpkData := buildTestFPK(t, "1.3.1", "lan31", "x86", binData, false)
	fpkHash := sha256.Sum256(fpkData)
	sumsData := fmt.Sprintf("%x  FnClash-1.3.1-x86_64.fpk\n", fpkHash)

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			json.NewEncoder(w).Encode(githubRelease{
				TagName: "v1.3.1",
				HTMLURL: "https://github.com/zydovech/fnos-fnclash/releases/tag/v1.3.1",
				Assets: []releaseAsset{
					{Name: "FnClash-1.3.1-x86_64.fpk", BrowserDownloadURL: srv.URL + "/download/fpk"},
					{Name: "SHA256SUMS.txt", BrowserDownloadURL: srv.URL + "/download/sums"},
				},
			})
		case "/download/sums":
			w.Write([]byte(sumsData))
		case "/download/fpk":
			w.Write(fpkData)
		}
	}))
	defer srv.Close()
	parsed, _ := url.Parse(srv.URL)

	restarted := make(chan string, 1)
	app := testPanel(t)
	app.updateDir = t.TempDir()
	app.updater = &updater{
		apiURL:         srv.URL + "/releases/latest",
		client:         srv.Client(),
		allowedHosts:   map[string]bool{strings.ToLower(parsed.Hostname()): true},
		currentVersion: func() string { return "1.3.0" },
		goos:           "linux",
		goarch:         "amd64",
		verifyBinary:   func(context.Context, string, string) error { return nil },
	}
	app.restartFn = func(target string) error {
		restarted <- target
		return nil
	}

	// Unauthenticated / missing CSRF must be denied
	if res := windowRequest(app, "/api/update", "1000", "https://nas.test/app/lan31/", "empty", "same-origin", ""); res.Code != 403 {
		t.Fatalf("Unauthenticated update check got %d", res.Code)
	}
	token := launchFromDesktop(t, app, "iframe", "same-origin")
	res := windowRequest(app, "/api/update", "1000", "https://nas.test/app/lan31/", "empty", "same-origin", token)
	if res.Code != 200 {
		t.Fatalf("Authenticated update check got %d: %s", res.Code, res.Body.String())
	}
	var info updateInfo
	if err := json.Unmarshal(res.Body.Bytes(), &info); err != nil || !info.Available || !info.CanApply || info.Latest != "1.3.1" {
		t.Fatalf("Unexpected update info %+v", info)
	}

	// POST apply
	rq := httptest.NewRequest("POST", "https://nas.test/app/lan31/api/update", strings.NewReader(`{"version":"1.3.1"}`))
	rq = rq.WithContext(context.WithValue(rq.Context(), trusted{}, true))
	rq.Header.Set("X-Trim-Userid", "1000")
	rq.Header.Set("X-Trim-Isadmin", "true")
	rq.Header.Set("X-Lan31", "1")
	rq.Header.Set("X-Lan31-CSRF", token)
	rq.Header.Set("Content-Type", "application/json")
	rq.Header.Set("Origin", "https://nas.test")
	rq.Header.Set("Referer", "https://nas.test/app/lan31/")
	postRes := httptest.NewRecorder()
	app.ServeHTTP(postRes, rq)
	if postRes.Code != 200 {
		t.Fatalf("Update apply got %d: %s", postRes.Code, postRes.Body.String())
	}
	target := <-restarted
	if target != filepath.Join(app.updateDir, "lan31") {
		t.Fatalf("Unexpected restart binary %q", target)
	}
}
