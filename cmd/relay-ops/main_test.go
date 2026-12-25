package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"relay-download/internal/center"
	"relay-download/internal/pki"
	"relay-download/internal/protocol"
)

func TestLoadOpsConfigFromEnvFile(t *testing.T) {
	t.Setenv("RELAY_OPS_INTERNAL_TOKEN", "")
	t.Setenv("RELAY_OPS_SOCKET_PATH", "")
	t.Setenv("RELAY_OPS_ENV_FILE", "")

	envPath := filepath.Join(t.TempDir(), "relay-ops.env")
	content := strings.Join([]string{
		"# comment",
		`export RELAY_OPS_SOCKET_PATH="/run/relay-center/ops.sock"`,
		`RELAY_OPS_INTERNAL_TOKEN='0123456789abcdef-secret'`,
	}, "\n")
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	tok, err := loadOpsToken("", envPath)
	if err != nil || tok != "0123456789abcdef-secret" {
		t.Fatalf("loadOpsToken = %q err=%v", tok, err)
	}
	if sock := loadOpsSocketPath("", envPath); sock != "/run/relay-center/ops.sock" {
		t.Fatalf("loadOpsSocketPath = %q, want /run/relay-center/ops.sock", sock)
	}

	// Group/world-readable env file MUST be rejected.
	if err := os.Chmod(envPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOpsToken("", envPath); err == nil {
		t.Fatalf("expected error for insecure 0644 ops env file")
	}
}

func TestDefaultActorNamePrefersSudoUser(t *testing.T) {
	t.Setenv("RELAY_OPS_ACTOR", "")
	t.Setenv("SUDO_USER", "alice")
	t.Setenv("USER", "root")
	if got := defaultActorName(); got != "sudo:alice" {
		t.Fatalf("defaultActorName = %q, want sudo:alice", got)
	}
	t.Setenv("SUDO_USER", "")
	t.Setenv("USER", "bob")
	if got := defaultActorName(); got != "ssh:bob" {
		t.Fatalf("defaultActorName = %q, want ssh:bob", got)
	}
	t.Setenv("RELAY_OPS_ACTOR", "bot:ci")
	if got := defaultActorName(); got != "bot:ci" {
		t.Fatalf("defaultActorName = %q, want bot:ci", got)
	}
}

func TestValidateOpsAPIPath(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"/ops/health", "/ops/health"},
		{"/api/v1/admin/overview?hours=6", "/api/v1/admin/overview?hours=6"},
		{"/api/v1/admin/nodes/b-nas5sf/disks", "/api/v1/admin/nodes/b-nas5sf/disks"},
	}
	for _, tc := range valid {
		got, err := validateOpsAPIPath(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("validateOpsAPIPath(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}

	invalid := []string{
		"",
		"http://127.0.0.1:8440/api/v1/admin/overview",
		"//evil/api/v1/admin/overview",
		"/api/v1/internal/backlog",
		"/api/v1/admin/../internal/backlog",
		"/api/v1/admin/nodes?a=1#frag",
		"/api/v1/admin/nodes\\x",
		"/api/v1/admin/nodes with space",
		"/api/v1/admin/nodes\x00",
	}
	for _, bad := range invalid {
		if got, err := validateOpsAPIPath(bad); err == nil {
			t.Fatalf("validateOpsAPIPath(%q) unexpectedly succeeded: %q", bad, got)
		}
	}
}

func TestRelayOpsCLI_EndToEndAndFootgunGuards(t *testing.T) {
	t.Setenv("RELAY_OPS_INTERNAL_TOKEN", "")
	t.Setenv("RELAY_OPS_SOCKET_PATH", "")
	t.Setenv("RELAY_OPS_ENV_FILE", "")
	t.Setenv("RELAY_OPS_ACTOR", "")

	dir := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "ro-cli-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := pki.InitCA(caCert, caKey, "Test CA", 365); err != nil {
		t.Fatal(err)
	}
	srvCert := filepath.Join(dir, "center.crt")
	srvKey := filepath.Join(dir, "center.key")
	if err := pki.IssueCert(caCert, caKey, srvCert, srvKey, "center", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatal(err)
	}

	sockPath := filepath.Join(sockDir, "ops.sock")
	opsTok := "relay-ops-cli-test-token-12345678"
	cfg := &center.Config{
		Listen:               "127.0.0.1:0",
		TLSCert:              srvCert,
		TLSKey:               srvKey,
		CACert:               caCert,
		PublicURL:            "https://127.0.0.1:8440",
		DBPath:               filepath.Join(dir, "center.db"),
		ReleasesDir:          filepath.Join(dir, "releases"),
		JWTSecret:            "jwt-secret",
		CenterSecret:         "center-secret",
		AdminToken:           "legacy-admin-token",
		SSOProxyCIDRs:        []string{"127.0.0.1/32"},
		SSOProxySecret:       "sso-proxy-secret",
		SSOOnlyAdminConsole:  true,
		OpsSocketPath:        sockPath,
		OpsToken:             opsTok,
		NodeOfflineSec:       45,
	}
	srv, err := center.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Start(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-errCh:
		case <-time.After(5 * time.Second):
		}
	})

	// Wait for ops socket to be ready.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Seed nodes directly into store.
	now := time.Now().UTC()
	if err := srv.Store().UpsertNode(context.Background(), protocol.NodeRecord{
		ID: "a-204", Name: "204", Role: protocol.RoleAgentA, PublicAddr: "https://1.2.3.4:8443", CreatedAt: now,
	}, "tok-a"); err != nil {
		t.Fatal(err)
	}
	if err := srv.Store().UpsertNode(context.Background(), protocol.NodeRecord{
		ID: "b-nas5sf", Name: "b-nas5sf", Role: protocol.RoleAgentB, CreatedAt: now,
	}, "tok-b"); err != nil {
		t.Fatal(err)
	}

	envPath := filepath.Join(dir, "relay-ops.env")
	if err := os.WriteFile(envPath, []byte("RELAY_OPS_SOCKET_PATH="+sockPath+"\nRELAY_OPS_INTERNAL_TOKEN="+opsTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Trailing positional args MUST be rejected.
	var buf bytes.Buffer
	if err := runCLI([]string{"ping", "--token-file", envPath, "extra-arg"}, &buf); err == nil {
		t.Fatalf("expected error on trailing positional arg")
	}

	// 2. ping succeeds.
	buf.Reset()
	if err := runCLI([]string{"ping", "--token-file", envPath}, &buf); err != nil {
		t.Fatalf("ping failed: %v", err)
	}
	if !strings.Contains(buf.String(), `"status": "ok"`) {
		t.Fatalf("unexpected ping output: %s", buf.String())
	}

	// 3. nodes --role agent_b filters cleanly.
	buf.Reset()
	if err := runCLI([]string{"nodes", "--token-file", envPath, "--role", "agent_b"}, &buf); err != nil {
		t.Fatalf("nodes --role agent_b failed: %v", err)
	}
	var bNodes []struct {
		ID   string `json:"id"`
		Role string `json:"role"`
	}
	if err := json.Unmarshal(buf.Bytes(), &bNodes); err != nil {
		t.Fatalf("decode nodes: %v (%s)", err, buf.String())
	}
	if len(bNodes) != 1 || bNodes[0].ID != "b-nas5sf" {
		t.Fatalf("expected 1 agent_b node b-nas5sf, got %+v", bNodes)
	}

	// 4. disks --node-id b-nas5sf succeeds.
	buf.Reset()
	if err := runCLI([]string{"disks", "--token-file", envPath, "--node-id", "b-nas5sf"}, &buf); err != nil {
		t.Fatalf("disks failed: %v", err)
	}
	if !strings.Contains(buf.String(), `"id": "b-nas5sf"`) {
		t.Fatalf("unexpected disks output: %s", buf.String())
	}

	// 5. Mutating api without --reason fails closed BEFORE dialing; --data on GET fails closed.
	buf.Reset()
	if err := runCLI([]string{"api", "--token-file", envPath, "--method", "POST", "--path", "/api/v1/admin/projects", "--data", `{"id":"p1","name":"P1"}`}, &buf); err == nil {
		t.Fatalf("expected error when mutating api lacks --reason")
	}
	buf.Reset()
	if err := runCLI([]string{"api", "--token-file", envPath, "--path", "/api/v1/admin/nodes", "--data", `{"paused":true}`}, &buf); err == nil {
		t.Fatalf("expected error when --data is passed with GET")
	}

	// 5b. Query filter parameters map accurately to server params (hours, bucket_min, project, a_node, b_node).
	buf.Reset()
	if err := runCLI([]string{"overview", "--token-file", envPath, "--hours", "6", "--bucket-minutes", "15"}, &buf); err != nil {
		t.Fatalf("overview with filters failed: %v", err)
	}
	var ovResp struct {
		WindowHours   int `json:"window_hours"`
		BucketMinutes int `json:"bucket_minutes"`
	}
	if err := json.Unmarshal(buf.Bytes(), &ovResp); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if ovResp.WindowHours != 6 || ovResp.BucketMinutes != 15 {
		t.Fatalf("overview query params not honored by server: got window_hours=%d bucket_minutes=%d, want 6/15", ovResp.WindowHours, ovResp.BucketMinutes)
	}
	if got := buildIntervalQueryPath("/api/v1/admin/stats/intervals", 12, 30, "p1", "a-1", "b-1"); got != "/api/v1/admin/stats/intervals?a_node=a-1&b_node=b-1&bucket_min=30&hours=12&project=p1" {
		t.Fatalf("unexpected interval query path: %q", got)
	}

	// 6. Mutating POST + DELETE (204) via api succeeds cleanly.
	buf.Reset()
	if err := runCLI([]string{
		"api", "--token-file", envPath,
		"--method", "POST", "--path", "/api/v1/admin/projects",
		"--data", `{"id":"cli-proj","name":"CLI Proj","conflict_policy":"overwrite"}`,
		"--actor", "ssh:tester", "--reason", "cli integration test",
	}, &buf); err != nil {
		t.Fatalf("api POST project failed: %v", err)
	}
	buf.Reset()
	if err := runCLI([]string{
		"api", "--token-file", envPath,
		"--method", "DELETE", "--path", "/api/v1/admin/projects/cli-proj",
		"--actor", "ssh:tester", "--reason", "cleanup cli integration test",
	}, &buf); err != nil {
		t.Fatalf("api DELETE project failed: %v", err)
	}
	if !strings.Contains(buf.String(), `"status": 204`) {
		t.Fatalf("expected 204 status JSON, got: %s", buf.String())
	}

	// 7. audit subcommand lists persisted ops mutations.
	buf.Reset()
	if err := runCLI([]string{"audit", "--token-file", envPath, "--limit", "10"}, &buf); err != nil {
		t.Fatalf("audit failed: %v", err)
	}
	if !strings.Contains(buf.String(), "cleanup cli integration test") {
		t.Fatalf("expected audit output to include mutation reason, got: %s", buf.String())
	}
}
