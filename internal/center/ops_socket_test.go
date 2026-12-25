package center

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"relay-download/internal/protocol"
)

func TestValidateOpsSocketConfig_FailClosed(t *testing.T) {
	// Disabled when both empty.
	enabled, err := ValidateOpsSocketConfig(OpsSocketConfig{})
	if err != nil || enabled {
		t.Fatalf("empty config: enabled=%v err=%v, want false/nil", enabled, err)
	}

	// Missing token or missing path fails closed.
	if _, err := ValidateOpsSocketConfig(OpsSocketConfig{SocketPath: "/run/relay-center/ops.sock"}); err == nil {
		t.Fatalf("expected error when socket set without token")
	}
	if _, err := ValidateOpsSocketConfig(OpsSocketConfig{Token: "0123456789abcdef"}); err == nil {
		t.Fatalf("expected error when token set without socket")
	}

	// Short token fails.
	if _, err := ValidateOpsSocketConfig(OpsSocketConfig{
		SocketPath: "/run/relay-center/ops.sock",
		Token:      "too-short",
	}); err == nil {
		t.Fatalf("expected error on short token")
	}

	// Relative path or forbidden shared parent dirs fail.
	for _, bad := range []string{
		"relative/ops.sock",
		"/tmp/ops.sock",
		"/private/tmp/ops.sock",
		"/var/tmp/ops.sock",
		"/dev/shm/ops.sock",
		"/run/ops.sock",
		"/var/run/ops.sock",
		"/etc/ops.sock",
		"/root/ops.sock",
		"/home/ops.sock",
		"/usr/ops.sock",
		"/opt/ops.sock",
		"/ops.sock",
	} {
		if _, err := ValidateOpsSocketConfig(OpsSocketConfig{
			SocketPath: bad,
			Token:      "0123456789abcdef",
		}); err == nil {
			t.Fatalf("expected error for forbidden/relative socket path %q", bad)
		}
	}

	// Reusing any other secret fails closed.
	for _, name := range []string{"admin_token", "internal_token", "center_secret", "jwt_secret", "sso_proxy_secret"} {
		if _, err := ValidateOpsSocketConfig(OpsSocketConfig{
			SocketPath: "/run/relay-center/ops.sock",
			Token:      "0123456789abcdef",
			ForbiddenReuseTokens: map[string]string{
				name: "0123456789abcdef",
			},
		}); err == nil {
			t.Fatalf("expected error when ops_token reuses %s", name)
		}
	}

	// Valid dedicated dir + distinct strong token succeeds.
	enabled, err = ValidateOpsSocketConfig(OpsSocketConfig{
		SocketPath: "/run/relay-center/ops.sock",
		Token:      "0123456789abcdef",
		ForbiddenReuseTokens: map[string]string{
			"admin_token": "different-admin-secret",
		},
	})
	if err != nil || !enabled {
		t.Fatalf("valid config failed: enabled=%v err=%v", enabled, err)
	}
}

func TestConfigApplyEnvDefaults(t *testing.T) {
	t.Setenv("RELAY_OPS_SOCKET_PATH", "/run/relay-center/ops.sock")
	t.Setenv("RELAY_OPS_INTERNAL_TOKEN", "ops-secret-token-123456")

	cfg := &Config{}
	cfg.ApplyEnvDefaults()
	if cfg.OpsSocketPath != "/run/relay-center/ops.sock" || cfg.OpsToken != "ops-secret-token-123456" {
		t.Fatalf("ApplyEnvDefaults did not populate empty fields: %+v", cfg)
	}

	// Explicit YAML fields take precedence over env vars.
	cfg2 := &Config{
		OpsSocketPath: "/var/lib/relay-center/custom.sock",
		OpsToken:      "yaml-explicit-token-9999",
	}
	cfg2.ApplyEnvDefaults()
	if cfg2.OpsSocketPath != "/var/lib/relay-center/custom.sock" || cfg2.OpsToken != "yaml-explicit-token-9999" {
		t.Fatalf("ApplyEnvDefaults overwrote explicit fields: %+v", cfg2)
	}
}

func shortSocketDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "ro-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func TestStartOpsUnixSocketServer_HardeningAndSameFileShutdown(t *testing.T) {
	baseDir := shortSocketDir(t)

	// 1. Refuse symlink parent dir.
	realSub := filepath.Join(baseDir, "real")
	if err := os.Mkdir(realSub, 0o700); err != nil {
		t.Fatal(err)
	}
	linkSub := filepath.Join(baseDir, "link")
	if err := os.Symlink(realSub, linkSub); err != nil {
		t.Fatal(err)
	}
	if _, err := StartOpsUnixSocketServer(OpsSocketConfig{
		SocketPath: filepath.Join(linkSub, "ops.sock"),
		Token:      "ops-secret-token-0123456789",
	}, http.NotFoundHandler()); err == nil {
		t.Fatalf("expected error for symlink parent dir")
	}

	// 2. Refuse overwriting a regular file at socket path.
	subDir := filepath.Join(baseDir, "run")
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	regFile := filepath.Join(subDir, "not-a-sock")
	if err := os.WriteFile(regFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := StartOpsUnixSocketServer(OpsSocketConfig{
		SocketPath: regFile,
		Token:      "ops-secret-token-0123456789",
	}, http.NotFoundHandler()); err == nil {
		t.Fatalf("expected error refusing to overwrite regular file")
	}

	// 3. Bind fresh socket, enforce 0700 dir + 0600 socket, refuse live duplicate bind.
	sockPath := filepath.Join(subDir, "ops.sock")
	opsSrv, err := StartOpsUnixSocketServer(OpsSocketConfig{
		SocketPath: sockPath,
		Token:      "ops-secret-token-0123456789",
	}, http.NotFoundHandler())
	if err != nil {
		t.Fatalf("StartOpsUnixSocketServer: %v", err)
	}
	go func() { _ = opsSrv.Serve() }()

	dirFI, err := os.Lstat(subDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := dirFI.Mode().Perm(); got != 0o700 {
		t.Fatalf("parent dir perm = %o, want 0700", got)
	}
	sockFI, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := sockFI.Mode().Perm(); got != 0o600 {
		t.Fatalf("socket perm = %o, want 0600", got)
	}

	if _, err := StartOpsUnixSocketServer(OpsSocketConfig{
		SocketPath: sockPath,
		Token:      "ops-secret-token-0123456789",
	}, http.NotFoundHandler()); err == nil {
		t.Fatalf("expected error when socket is actively in use")
	}

	// 4. Stale socket (closed listener with SetUnlinkOnClose(false)) is safely reclaimed.
	if err := opsSrv.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected Shutdown to remove owned socket, got err=%v", err)
	}

	staleLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	staleLn.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = staleLn.Close()

	opsSrv2, err := StartOpsUnixSocketServer(OpsSocketConfig{
		SocketPath: sockPath,
		Token:      "ops-secret-token-0123456789",
	}, http.NotFoundHandler())
	if err != nil {
		t.Fatalf("expected stale ECONNREFUSED socket to be reclaimed, got: %v", err)
	}

	// 5. SameFile guard: if path is swapped out before Shutdown, Shutdown must NOT unlink replacement.
	if err := os.Remove(sockPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sockPath, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = opsSrv2.Shutdown(context.Background())
	if data, err := os.ReadFile(sockPath); err != nil || string(data) != "replacement" {
		t.Fatalf("Shutdown removed/altered non-owned replacement file: data=%q err=%v", string(data), err)
	}
}

func newUnixHTTPClient(sockPath string) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

func TestOpsSocket_EndToEndAuthAuditAndIsolation(t *testing.T) {
	const opsToken = "relay-ops-dedicated-secret-0123456789"
	sockPath := filepath.Join(shortSocketDir(t), "ops.sock")

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	srv, tcpHandler := newSSOTestServer(t, func(cfg *Config) {
		cfg.OpsSocketPath = sockPath
		cfg.OpsToken = opsToken
	})
	srv.logger = logger

	// Seed an A node + a B node with live in-memory disk usage reported via heartbeat.
	ctx := context.Background()
	now := time.Now().UTC()
	if err := srv.store.UpsertNode(ctx, protocol.NodeRecord{
		ID: "a-204", Name: "117.55.199.204", Role: protocol.RoleAgentA,
		PublicAddr: "https://117.55.199.204:8443", CreatedAt: now,
	}, "tok-a-204"); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.UpsertNode(ctx, protocol.NodeRecord{
		ID: "b-nas5sf", Name: "b-nas5sf", Role: protocol.RoleAgentB,
		Projects: []string{"shenfei-podcast"}, CreatedAt: now,
	}, "tok-b-nas5"); err != nil {
		t.Fatal(err)
	}
	srv.hub.UpdateA(protocol.AgentAHeartbeatReq{
		NodeID: "a-204", Name: "117.55.199.204", Version: "v1.16.13",
		DiskTotalBytes: 1000, DiskFreeBytes: 400, DiskUsedPct: 60,
	})
	srv.hub.UpdateB(protocol.AgentBHeartbeatReq{
		NodeID: "b-nas5sf", Name: "b-nas5sf", Version: "v1.16.15",
		EffectiveConcurrent: 180, MaxConcurrentCap: 200, EffectiveStreams: 270,
		AdaptiveState: "cruising",
		Disks: []protocol.DiskStatus{
			{
				Path: "/mnt/sda/relay-delivery", Enabled: true, Writable: true, DiskRole: "active",
				TotalBytes: 16_000_000_000_000, FreeBytes: 4_000_000_000_000, UsedPct: 75.0,
			},
		},
	})

	opsSrv, err := StartOpsUnixSocketServer(srv.cfg.opsSocketConfig(), srv.opsRoutes())
	if err != nil {
		t.Fatalf("StartOpsUnixSocketServer: %v", err)
	}
	go func() { _ = opsSrv.Serve() }()
	t.Cleanup(func() { _ = opsSrv.Shutdown(context.Background()) })

	client := newUnixHTTPClient(sockPath)
	doOps := func(method, path string, body string, headers map[string]string) (*http.Response, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, "http://unix"+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}

	// 1. Missing / wrong / non-ops tokens rejected with 401 (even on unknown paths).
	for _, tc := range []struct {
		path  string
		token string
	}{
		{"/ops/health", ""},
		{"/ops/health", "wrong-token"},
		{"/ops/health", srv.cfg.AdminToken},
		{"/ops/health", srv.cfg.SSOProxySecret},
		{"/does-not-exist", ""},
	} {
		hdrs := map[string]string{}
		if tc.token != "" {
			hdrs[protocol.HeaderOpsToken] = tc.token
		}
		resp, _ := doOps(http.MethodGet, tc.path, "", hdrs)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("GET %s with token=%q: got %d, want 401", tc.path, tc.token, resp.StatusCode)
		}
	}

	// 2. TCP :8440 MUST NOT accept X-Ops-Token or expose /ops/health.
	reqTCP := httptest.NewRequest(http.MethodGet, "/api/v1/admin/overview", nil)
	reqTCP.Header.Set(protocol.HeaderOpsToken, opsToken)
	reqTCP.RemoteAddr = "127.0.0.1:41234"
	recTCP := httptest.NewRecorder()
	tcpHandler.ServeHTTP(recTCP, reqTCP)
	if recTCP.Code != http.StatusUnauthorized {
		t.Fatalf("TCP /api/v1/admin/overview with X-Ops-Token got %d, want 401", recTCP.Code)
	}
	reqTCPHealth := httptest.NewRequest(http.MethodGet, "/ops/health", nil)
	reqTCPHealth.Header.Set(protocol.HeaderOpsToken, opsToken)
	recTCPHealth := httptest.NewRecorder()
	tcpHandler.ServeHTTP(recTCPHealth, reqTCPHealth)
	if recTCPHealth.Code == http.StatusOK {
		t.Fatalf("TCP /ops/health must not be mounted (got 200)")
	}

	// 3. Peer UID authorization check (synthetic middleware call for non-root, non-euid UID).
	otherUID := uint32(os.Geteuid()) + 12345
	reqUID := httptest.NewRequest(http.MethodGet, "/ops/health", nil)
	reqUID.Header.Set(protocol.HeaderOpsToken, opsToken)
	reqUID = reqUID.WithContext(context.WithValue(reqUID.Context(), opsPeerContextKey, opsPeerInfo{
		Label: "unix:uid=other,pid=9", UID: otherUID, HasUID: true,
	}))
	recUID := httptest.NewRecorder()
	srv.opsRoutes().ServeHTTP(recUID, reqUID)
	if recUID.Code != http.StatusForbidden {
		t.Fatalf("unauthorized peer UID got %d, want 403", recUID.Code)
	}

	// 3b. Linux SO_PEERCRED extraction error MUST fail closed with 403 (never fall back to allow).
	reqCredErr := httptest.NewRequest(http.MethodGet, "/ops/health", nil)
	reqCredErr.Header.Set(protocol.HeaderOpsToken, opsToken)
	reqCredErr = reqCredErr.WithContext(context.WithValue(reqCredErr.Context(), opsPeerContextKey, opsPeerInfo{
		Label: "unix:cred_error", CredFailed: true,
	}))
	recCredErr := httptest.NewRecorder()
	srv.opsRoutes().ServeHTTP(recCredErr, reqCredErr)
	if recCredErr.Code != http.StatusForbidden {
		t.Fatalf("failed SO_PEERCRED extraction got %d, want 403 fail-closed", recCredErr.Code)
	}

	// 4. Read endpoints succeed without X-Ops-Reason and expose live in-memory B-node disk metrics.
	resp, body := doOps(http.MethodGet, "/ops/health", "", map[string]string{
		protocol.HeaderOpsToken: opsToken,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /ops/health got %d: %s", resp.StatusCode, string(body))
	}
	var health OpsHealthResp
	if err := json.Unmarshal(body, &health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if health.Status != "ok" || health.OnlineANodes != 1 || health.OnlineBNodes != 1 || !health.SSOOnlyAdminConsole {
		t.Fatalf("unexpected health response: %+v", health)
	}

	resp, body = doOps(http.MethodGet, "/api/v1/admin/nodes/b-nas5sf/disks", "", map[string]string{
		protocol.HeaderOpsToken: opsToken,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET disks got %d: %s", resp.StatusCode, string(body))
	}
	var disksResp struct {
		ID     string                `json:"id"`
		Online bool                  `json:"online"`
		Disks  []protocol.DiskStatus `json:"disks"`
	}
	if err := json.Unmarshal(body, &disksResp); err != nil {
		t.Fatalf("decode disks: %v", err)
	}
	if !disksResp.Online || len(disksResp.Disks) != 1 || disksResp.Disks[0].UsedPct != 75.0 {
		t.Fatalf("unexpected live B-node disks: %+v", disksResp)
	}

	resp, body = doOps(http.MethodGet, "/api/v1/admin/overview", "", map[string]string{
		protocol.HeaderOpsToken: opsToken,
		protocol.HeaderOpsActor: "ssh:nezha",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET overview got %d: %s", resp.StatusCode, string(body))
	}
	var ov protocol.OverviewResp
	if err := json.Unmarshal(body, &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if ov.AuthRole != protocol.AccountRoleAdmin || ov.OnlineANodes != 1 || ov.OnlineBNodes != 1 {
		t.Fatalf("unexpected overview: role=%s onlineA=%d onlineB=%d", ov.AuthRole, ov.OnlineANodes, ov.OnlineBNodes)
	}

	// 5. Mutations require valid X-Ops-Actor and X-Ops-Reason (fail-closed 400).
	projPayload := `{"id":"ops-test-proj","name":"Ops Test","conflict_policy":"overwrite"}`
	resp, _ = doOps(http.MethodPost, "/api/v1/admin/projects", projPayload, map[string]string{
		protocol.HeaderOpsToken: opsToken,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("mutation without actor got %d, want 400", resp.StatusCode)
	}
	resp, _ = doOps(http.MethodPost, "/api/v1/admin/projects", projPayload, map[string]string{
		protocol.HeaderOpsToken: opsToken,
		protocol.HeaderOpsActor: "ssh:nezha",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("mutation without reason got %d, want 400", resp.StatusCode)
	}
	reqCtrl := httptest.NewRequest(http.MethodPost, "/api/v1/admin/projects", strings.NewReader(projPayload))
	reqCtrl.Header.Set("Content-Type", "application/json")
	reqCtrl.Header.Set(protocol.HeaderOpsToken, opsToken)
	reqCtrl.Header.Set(protocol.HeaderOpsActor, "ssh:nezha")
	reqCtrl.Header.Set(protocol.HeaderOpsReason, "bad\x00reason")
	recCtrl := httptest.NewRecorder()
	srv.opsRoutes().ServeHTTP(recCtrl, reqCtrl)
	if recCtrl.Code != http.StatusBadRequest {
		t.Fatalf("mutation with control char reason got %d, want 400", recCtrl.Code)
	}

	// 5b. Strict JSON decoding on ops.sock rejects unknown field typos (e.g. {"pause":true}) with 400.
	resp, _ = doOps(http.MethodPut, "/api/v1/admin/nodes/b-nas5sf", `{"pause":true}`, map[string]string{
		protocol.HeaderOpsToken:  opsToken,
		protocol.HeaderOpsActor:  "ssh:nezha",
		protocol.HeaderOpsReason: "typo test",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("ops unknown JSON field typo got %d, want 400", resp.StatusCode)
	}

	// 6. Valid mutation succeeds via SSOT handler, sets Cache-Control: no-store, and persists SQLite audit log.
	resp, body = doOps(http.MethodPost, "/api/v1/admin/projects", projPayload, map[string]string{
		protocol.HeaderOpsToken:  opsToken,
		protocol.HeaderOpsActor:  "ssh:nezha",
		protocol.HeaderOpsReason: "ops verification test",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid POST project got %d: %s", resp.StatusCode, string(body))
	}
	if gotCC := resp.Header.Get("Cache-Control"); gotCC != "no-store" {
		t.Fatalf("ops response Cache-Control = %q, want no-store", gotCC)
	}
	p, err := srv.store.GetProject(ctx, "ops-test-proj")
	if err != nil || p.Name != "Ops Test" {
		t.Fatalf("project not persisted via ops socket: p=%+v err=%v", p, err)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "admin api audit") || !strings.Contains(logs, "ssh:nezha") || !strings.Contains(logs, "ops verification test") {
		t.Fatalf("expected structured ops audit log, got: %s", logs)
	}
	auditRows, err := srv.store.ListAdminAuditLogs(ctx, 20)
	if err != nil || len(auditRows) == 0 {
		t.Fatalf("expected persisted SQLite audit rows, got len=%d err=%v", len(auditRows), err)
	}
	if auditRows[0].Channel != "ops_unix" || auditRows[0].Actor != "ssh:nezha" || auditRows[0].Reason != "ops verification test" || auditRows[0].Status != http.StatusOK {
		t.Fatalf("unexpected persisted ops audit row: %+v", auditRows[0])
	}

	// 6b. Sensitive GET /api/v1/admin/deploy/tasks/{id} on ops.sock is also audited.
	srv.deployMu.Lock()
	srv.deployTasks["ops-task-1"] = &protocol.DeployTask{ID: "ops-task-1", LocalToken: "secret-tok-1"}
	srv.deployOrder = append(srv.deployOrder, "ops-task-1")
	srv.deployMu.Unlock()
	resp, _ = doOps(http.MethodGet, "/api/v1/admin/deploy/tasks/ops-task-1", "", map[string]string{
		protocol.HeaderOpsToken: opsToken,
		protocol.HeaderOpsActor: "ssh:nezha",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET deploy task on ops.sock got %d, want 200", resp.StatusCode)
	}
	auditRows, _ = srv.store.ListAdminAuditLogs(ctx, 5)
	if len(auditRows) == 0 || auditRows[0].Path != "/api/v1/admin/deploy/tasks/ops-task-1" || auditRows[0].Method != http.MethodGet {
		t.Fatalf("expected GET deploy task to be audited, got top=%+v", auditRows)
	}

	// 6c. GET /api/v1/admin/audit-logs exposes persisted audit history via ops.sock.
	resp, body = doOps(http.MethodGet, "/api/v1/admin/audit-logs?limit=10", "", map[string]string{
		protocol.HeaderOpsToken: opsToken,
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "ops verification test") {
		t.Fatalf("GET /api/v1/admin/audit-logs got %d body=%s", resp.StatusCode, string(body))
	}

	// 7. DELETE returning 204 works cleanly and audits status=204.
	resp, _ = doOps(http.MethodDelete, "/api/v1/admin/projects/ops-test-proj", "", map[string]string{
		protocol.HeaderOpsToken:  opsToken,
		protocol.HeaderOpsActor:  "ssh:nezha",
		protocol.HeaderOpsReason: "cleanup ops test project",
	})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE project got %d, want 204", resp.StatusCode)
	}
}
