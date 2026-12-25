package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"relay-download/internal/protocol"
)

func TestUpdaterRejectsUntrustedDownloadURLs(t *testing.T) {
	var hits atomic.Int32
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilSrv.Close()

	u := New(Options{
		Component:   "relay-agent-b",
		NodeID:      "b-test",
		CenterURL:   "https://127.0.0.1:8440",
		CenterToken: "super-secret-node-token",
		HTTPClient:  evilSrv.Client(),
		ExePath:     t.TempDir() + "/relay-agent-b",
	})

	badURLs := []string{
		"",
		evilSrv.URL + "/api/v1/releases/rel-1/download",
		"https://evil.example.com/api/v1/releases/rel-1/download",
		"//evil.example.com/api/v1/releases/rel-1/download",
		"/api/v1/releases/../../admin/overview",
		"/api/v1/releases/rel-1/download\r\nX-Injected: 1",
		"/api/v1/releases/rel-1\\..\\secret",
		"/api/v1/releases/rel-1?redirect=https://evil.example.com",
		"/api/v1/releases/@evil.example.com/bin",
		"/api/v1/releases/",
	}

	for _, raw := range badURLs {
		err := u.apply(context.Background(), protocol.UpgradeDirective{
			Version:     "v9.9.9",
			DownloadURL: raw,
			SHA256:      "0000000000000000000000000000000000000000000000000000000000000000",
		})
		if err == nil {
			t.Fatalf("expected untrusted download_url %q to be rejected", raw)
		}
	}

	if hits.Load() != 0 {
		t.Fatalf("expected 0 outbound requests to evil server, got %d", hits.Load())
	}

	if !isSafeReleaseDownloadPath("/api/v1/releases/rel_12345/download") {
		t.Fatalf("expected normal release path to be accepted")
	}
}

func TestUpdaterBlocksCrossHostRedirectAndVerifiesExactVersion(t *testing.T) {
	var evilHits atomic.Int32
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilSrv.Close()

	// 1. Cross-host redirect must be refused so CenterToken is never leaked.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evilSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirSrv.Close()

	dir := t.TempDir()
	exePath := filepath.Join(dir, "relay-agent-b")
	orig := []byte("#!/bin/sh\necho 'relay-agent-b v1.0.0'\n")
	if err := os.WriteFile(exePath, orig, 0o755); err != nil {
		t.Fatal(err)
	}

	u := New(Options{
		Component:   "relay-agent-b",
		NodeID:      "b-test",
		CenterURL:   redirSrv.URL,
		CenterToken: "secret-tok",
		HTTPClient:  redirSrv.Client(),
		ExePath:     exePath,
	})
	err := u.apply(context.Background(), protocol.UpgradeDirective{
		Version:     "v2.0.0",
		DownloadURL: "/api/v1/releases/rel-1/download",
		SHA256:      strings.Repeat("0", 64),
	})
	if err == nil || !strings.Contains(err.Error(), "cross-host") {
		t.Fatalf("expected cross-host redirect error, got %v", err)
	}
	if evilHits.Load() != 0 {
		t.Fatalf("expected 0 requests to redirect target, got %d", evilHits.Load())
	}

	// 2. Binary whose -version matches component (and even prefix "v1.2.1" inside "v1.2.10")
	//    but mismatches exact token d.Version MUST be rejected!
	wrongVerBin := []byte("#!/bin/sh\necho 'relay-agent-b v1.2.10 (darwin/arm64)'\n")
	sum := sha256.Sum256(wrongVerBin)
	wrongVerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(wrongVerBin)
	}))
	defer wrongVerSrv.Close()

	u2 := New(Options{
		Component:   "relay-agent-b",
		NodeID:      "b-test",
		CenterURL:   wrongVerSrv.URL,
		CenterToken: "secret-tok",
		HTTPClient:  wrongVerSrv.Client(),
		ExePath:     exePath,
	})
	err2 := u2.apply(context.Background(), protocol.UpgradeDirective{
		Version:     "v1.2.1",
		DownloadURL: "/api/v1/releases/rel-2/download",
		SHA256:      hex.EncodeToString(sum[:]),
	})
	if err2 == nil || !strings.Contains(err2.Error(), "version mismatch") {
		t.Fatalf("expected version mismatch error, got %v", err2)
	}
	after, _ := os.ReadFile(exePath)
	if string(after) != string(orig) {
		t.Fatalf("original binary must remain untouched after version mismatch")
	}
}
