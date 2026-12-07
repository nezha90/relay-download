package center

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"relay-download/internal/pki"
	"relay-download/internal/protocol"
)

func newTestCenterServer(t *testing.T, internalToken string, trustedCIDRs []string) *Server {
	t.Helper()
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := pki.InitCA(caCert, caKey, "Test CA", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	if err := pki.IssueCert(caCert, caKey, certPath, keyPath, "center", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}

	srv, err := New(&Config{
		Listen:            "127.0.0.1:0",
		TLSCert:           certPath,
		TLSKey:            keyPath,
		DBPath:            filepath.Join(dir, "center.db"),
		ReleasesDir:       filepath.Join(dir, "releases"),
		JWTSecret:         "jwt-secret",
		CenterSecret:      "center-secret",
		AdminToken:        "admin-secret-token",
		InternalToken:     internalToken,
		AdminTrustedCIDRs: trustedCIDRs,
		NodeOfflineSec:    20,
	}, nil)
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	t.Cleanup(func() { _ = srv.store.Close() })
	return srv
}

func TestInternalAuthTokenPrecedenceAndFallback(t *testing.T) {
	// 1. Fallback to AdminToken when InternalToken is unset; whitelisted IP allowed without token,
	//    untrusted IP rejected without token, and explicit wrong token rejected even from whitelisted IP.
	srvFallback := newTestCenterServer(t, "", []string{"117.55.199.205/32"})
	h1 := srvFallback.routes()

	reqUntrusted := httptest.NewRequest(http.MethodGet, "/api/v1/internal/backlog", nil)
	reqUntrusted.RemoteAddr = "198.51.100.10:54321"
	rec := httptest.NewRecorder()
	h1.ServeHTTP(rec, reqUntrusted)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token from untrusted IP: expected 401, got %d (%s)", rec.Code, rec.Body.String())
	}

	reqTrustedNoTok := httptest.NewRequest(http.MethodGet, "/api/v1/internal/backlog", nil)
	reqTrustedNoTok.RemoteAddr = "117.55.199.205:54321"
	rec = httptest.NewRecorder()
	h1.ServeHTTP(rec, reqTrustedNoTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("missing token from whitelisted IP: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	reqTrustedWrongTok := httptest.NewRequest(http.MethodGet, "/api/v1/internal/backlog", nil)
	reqTrustedWrongTok.RemoteAddr = "117.55.199.205:54321"
	reqTrustedWrongTok.Header.Set(protocol.HeaderInternalToken, "wrong-token")
	rec = httptest.NewRecorder()
	h1.ServeHTTP(rec, reqTrustedWrongTok)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("explicit wrong token even from whitelisted IP: expected 401, got %d", rec.Code)
	}

	reqBearer := httptest.NewRequest(http.MethodGet, "/api/v1/internal/backlog", nil)
	reqBearer.RemoteAddr = "198.51.100.10:54321"
	reqBearer.Header.Set("Authorization", "Bearer admin-secret-token")
	rec = httptest.NewRecorder()
	h1.ServeHTTP(rec, reqBearer)
	if rec.Code != http.StatusOK {
		t.Fatalf("fallback admin bearer token: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 2. Explicit InternalToken: rejects AdminToken, accepts X-Internal-Token and Bearer, ignores Origin/CSRF.
	srvExplicit := newTestCenterServer(t, "internal-high-entropy-token", nil)
	h2 := srvExplicit.routes()

	reqAdmin := httptest.NewRequest(http.MethodGet, "/api/v1/internal/backlog", nil)
	reqAdmin.Header.Set("Authorization", "Bearer admin-secret-token")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, reqAdmin)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("admin token must be rejected when internal_token is set: expected 401, got %d", rec.Code)
	}

	reqWrongHeader := httptest.NewRequest(http.MethodGet, "/api/v1/internal/backlog", nil)
	reqWrongHeader.Header.Set(protocol.HeaderInternalToken, "wrong-token")
	reqWrongHeader.Header.Set("Authorization", "Bearer internal-high-entropy-token")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, reqWrongHeader)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("X-Internal-Token takes precedence over Bearer: expected 401, got %d", rec.Code)
	}

	reqValid := httptest.NewRequest(http.MethodPost, "/api/v1/internal/projects/sync", bytes.NewBufferString(`{"project_id":"csrf-bypass-proj"}`))
	reqValid.Header.Set(protocol.HeaderInternalToken, "internal-high-entropy-token")
	reqValid.Header.Set("Origin", "https://external.titan.internal")
	reqValid.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, reqValid)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid X-Internal-Token with Origin header must bypass CSRF: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestInternalSyncProjectIdempotentAndAccountBindings(t *testing.T) {
	srv := newTestCenterServer(t, "int-tok", nil)
	ctx := context.Background()

	// Seed two customer accounts and a receiver node owned by cust-receiver-01 subscribed to SSE.
	if err := srv.store.CreateAccount(ctx, protocol.AccountRecord{
		ID: "cust-receiver-01", Name: "客户1", Role: protocol.AccountRoleCustomer, Enabled: true, CreatedAt: time.Now().UTC(),
	}, "rcust_tok1"); err != nil {
		t.Fatalf("CreateAccount 1: %v", err)
	}
	if err := srv.store.CreateAccount(ctx, protocol.AccountRecord{
		ID: "cust-receiver-02", Name: "客户2", Role: protocol.AccountRoleCustomer, Enabled: true, CreatedAt: time.Now().UTC(),
	}, "rcust_tok2"); err != nil {
		t.Fatalf("CreateAccount 2: %v", err)
	}
	if err := srv.store.UpsertNode(ctx, protocol.NodeRecord{
		ID: "b-node-1", Name: "b-node-1", Role: protocol.RoleAgentB, OwnerAccountID: "cust-receiver-01", CreatedAt: time.Now().UTC(),
	}, "b-tok"); err != nil {
		t.Fatalf("UpsertNode: %v", err)
	}
	subCtx, subCancel := context.WithCancel(context.Background())
	defer subCancel()
	_, unsub := srv.hub.SubscribeB("b-node-1", []string{"*"}, subCancel)
	defer unsub()

	h := srv.routes()
	doSync := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/internal/projects/sync", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer int-tok")
		req.Header.Set(protocol.HeaderInternalToken, "int-tok")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Validation failures must return 400 and not half-create project.
	for _, bad := range []string{
		`{not json`,
		`{"project_id":""}`,
		`{"project_id":"bad/id!"}`,
		`{"project_id":"proj-bad-policy","conflict_policy":"bogus"}`,
		`{"project_id":"proj-bad-acc","account_ids":["cust-receiver-01","cust-missing"]}`,
	} {
		rec := doSync(bad)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body=%s: expected 400, got %d (%s)", bad, rec.Code, rec.Body.String())
		}
	}
	if _, err := srv.store.GetProject(ctx, "proj-bad-acc"); err == nil {
		t.Fatalf("proj-bad-acc must not be persisted when account_ids validation fails")
	}

	// 2. First sync creates project, binds cust-receiver-01, and triggers SSE disconnect.
	rec := doSync(`{
		"project_id": "01a23f46-1395-799d-bcd0-7b3427c92f10",
		"name": "shenfei-vi-20261201",
		"description": "Titan user #14",
		"account_ids": ["cust-receiver-01", "cust-receiver-01"],
		"conflict_policy": "auto_rename",
		"source": "titan-api"
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("first sync expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	var r1 protocol.InternalProjectSyncResp
	if err := json.Unmarshal(rec.Body.Bytes(), &r1); err != nil {
		t.Fatalf("unmarshal r1: %v", err)
	}
	if !r1.Created || r1.Name != "shenfei-vi-20261201" || !reflect.DeepEqual(r1.AccountIDs, []string{"cust-receiver-01"}) || !reflect.DeepEqual(r1.ChangedAccounts, []string{"cust-receiver-01"}) {
		t.Fatalf("unexpected r1: %+v", r1)
	}
	select {
	case <-subCtx.Done():
	case <-time.After(time.Second):
		t.Fatalf("expected affected customer Agent B SSE stream to be disconnected on binding change")
	}

	// Simulate admin setting custom quota/TTL on the existing project; subsequent sync must preserve them.
	existing, err := srv.store.GetProject(ctx, r1.ProjectID)
	if err != nil {
		t.Fatalf("GetProject: %v", err)
	}
	existing.LeaseTTLSec = 600
	existing.MaxTotalConcurrent = 120
	existing.MaxTotalRateMBps = 85.5
	if err := srv.store.UpsertProject(ctx, *existing); err != nil {
		t.Fatalf("UpsertProject custom quotas: %v", err)
	}

	// 3. Second sync with identical payload -> created=false, changed_accounts=[], quotas & conflict_policy preserved.
	rec = doSync(`{
		"project_id": "01a23f46-1395-799d-bcd0-7b3427c92f10",
		"name": "shenfei-vi-20261201",
		"account_ids": ["cust-receiver-01"],
		"source": "titan-api"
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("second sync expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	var r2 protocol.InternalProjectSyncResp
	if err := json.Unmarshal(rec.Body.Bytes(), &r2); err != nil {
		t.Fatalf("unmarshal r2: %v", err)
	}
	if r2.Created || len(r2.ChangedAccounts) != 0 || !reflect.DeepEqual(r2.AccountIDs, []string{"cust-receiver-01"}) {
		t.Fatalf("unexpected r2: %+v", r2)
	}
	after2, err := srv.store.GetProject(ctx, r1.ProjectID)
	if err != nil {
		t.Fatalf("GetProject after2: %v", err)
	}
	if after2.LeaseTTLSec != 600 || after2.MaxTotalConcurrent != 120 || after2.MaxTotalRateMBps != 85.5 || after2.ConflictPolicy != protocol.ConflictAutoRename || after2.Description != "Titan user #14" {
		t.Fatalf("existing project fields were clobbered: %+v", after2)
	}

	// 4. Third sync omitting account_ids updates name while preserving existing bindings!
	rec = doSync(`{
		"project_id": "01a23f46-1395-799d-bcd0-7b3427c92f10",
		"name": "shenfei-vi-renamed",
		"source": "titan-api"
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("third sync expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	var r3 protocol.InternalProjectSyncResp
	if err := json.Unmarshal(rec.Body.Bytes(), &r3); err != nil {
		t.Fatalf("unmarshal r3: %v", err)
	}
	if r3.Created || r3.Name != "shenfei-vi-renamed" || !reflect.DeepEqual(r3.AccountIDs, []string{"cust-receiver-01"}) || len(r3.ChangedAccounts) != 0 {
		t.Fatalf("omitting account_ids must preserve bindings: %+v", r3)
	}
}

func TestInternalBacklogAggregationAndOfflineExclusion(t *testing.T) {
	srv := newTestCenterServer(t, "int-tok", nil)
	ctx := context.Background()

	// Seed projects, account, and 4 registered A nodes (2 online, 1 stale offline, 1 never heartbeated).
	if err := srv.store.UpsertProject(ctx, protocol.Project{
		ID: "p1", Name: "project-one", ConflictPolicy: protocol.ConflictOverwrite, LeaseTTLSec: 300, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("UpsertProject p1: %v", err)
	}
	if err := srv.store.UpsertProject(ctx, protocol.Project{
		ID: "p2", Name: "project-two", ConflictPolicy: protocol.ConflictOverwrite, LeaseTTLSec: 300, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("UpsertProject p2: %v", err)
	}
	if err := srv.store.CreateAccount(ctx, protocol.AccountRecord{
		ID: "cust-1", Name: "C1", Role: protocol.AccountRoleCustomer, Projects: []string{"p1"}, Enabled: true, CreatedAt: time.Now().UTC(),
	}, "rcust_1"); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	for _, n := range []protocol.NodeRecord{
		{ID: "a1", Name: "SG-Relay-A-01", Role: protocol.RoleAgentA, CreatedAt: time.Now().UTC()},
		{ID: "a2", Name: "SG-Relay-A-02", Role: protocol.RoleAgentA, CreatedAt: time.Now().UTC()},
		{ID: "a3-offline", Name: "SG-Relay-A-03", Role: protocol.RoleAgentA, CreatedAt: time.Now().UTC()},
		{ID: "a4-never", Name: "SG-Relay-A-04", Role: protocol.RoleAgentA, Paused: true, CreatedAt: time.Now().UTC()},
	} {
		if err := srv.store.UpsertNode(ctx, n, "tok-"+n.ID); err != nil {
			t.Fatalf("UpsertNode %s: %v", n.ID, err)
		}
	}

	// Online heartbeats for a1 & a2; stale heartbeat for a3-offline.
	srv.hub.UpdateA(protocol.AgentAHeartbeatReq{
		NodeID: "a1", Name: "SG-Relay-A-01",
		DiskTotalBytes: 2000, DiskFreeBytes: 700, DiskUsedPct: 65.0, DiskAlarm: false,
		Availability: []protocol.ProjectAvailability{
			{ProjectID: "p1", ReadyCount: 600, ClaimedCount: 14, ReadyBytes: 3000},
			{ProjectID: "p2", ReadyCount: 50, ClaimedCount: 2, ReadyBytes: 500},
		},
	})
	srv.hub.UpdateA(protocol.AgentAHeartbeatReq{
		NodeID: "a2", Name: "SG-Relay-A-02",
		DiskTotalBytes: 2000, DiskFreeBytes: 1200, DiskUsedPct: 40.0, DiskAlarm: false,
		Availability: []protocol.ProjectAvailability{
			{ProjectID: "p1", ReadyCount: 400, ClaimedCount: 10, ReadyBytes: 2000},
		},
	})
	srv.hub.UpdateA(protocol.AgentAHeartbeatReq{
		NodeID: "a3-offline", Name: "SG-Relay-A-03",
		DiskTotalBytes: 2000, DiskFreeBytes: 20, DiskUsedPct: 99.0, DiskAlarm: true,
		Availability: []protocol.ProjectAvailability{
			{ProjectID: "p1", ReadyCount: 99999, ClaimedCount: 888, ReadyBytes: 99999999},
		},
	})
	// Force a3-offline past offlineTimeout.
	srv.hub.mu.Lock()
	srv.hub.aNodes["a3-offline"].LastSeen = time.Now().UTC().Add(-2 * time.Minute)
	srv.hub.mu.Unlock()

	// Record live throughput in Hub ring (simulate server up > 60s so denominator is 60s).
	now := time.Now().UTC()
	srv.hub.liveMu.Lock()
	srv.hub.startedAt = now.Add(-2 * time.Minute)
	srv.hub.liveMu.Unlock()
	srv.hub.RecordLiveCompleted([]protocol.SummaryEvent{
		{EventID: "ev1", ProjectID: "p1", ANodeID: "a1", BNodeID: "b1", EventType: protocol.EventCompleted, Bytes: 6000},
		{EventID: "ev2", ProjectID: "p1", ANodeID: "a2", BNodeID: "b1", EventType: protocol.EventCompleted, Bytes: 3000},
	}, now)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/internal/backlog", nil)
	req.Header.Set(protocol.HeaderInternalToken, "int-tok")
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("backlog expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	var resp protocol.InternalBacklogResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal backlog: %v", err)
	}

	// Summary must exclude offline a3-offline completely!
	if resp.Summary.TotalReadyBytes != 5500 || resp.Summary.TotalReadyCount != 1050 || resp.Summary.TotalClaimedCount != 26 {
		t.Fatalf("unexpected summary backlog totals (offline leaked?): %+v", resp.Summary)
	}
	if resp.Summary.OnlineANodes != 2 || resp.Summary.TotalANodes != 4 {
		t.Fatalf("expected online=2 total=4, got %+v", resp.Summary)
	}
	if resp.Summary.MaxDiskUsedPct != 65.0 {
		t.Fatalf("expected max_disk_used_pct=65.0 (online only), got %.1f", resp.Summary.MaxDiskUsedPct)
	}
	if resp.Summary.LiveSpeedBps != 150 { // (6000+3000)/60
		t.Fatalf("expected live_speed_bps=150, got %d", resp.Summary.LiveSpeedBps)
	}

	// Projects: sorted by ready_bytes desc -> p1 (5000), p2 (500).
	if len(resp.Projects) != 2 || resp.Projects[0].ProjectID != "p1" || resp.Projects[1].ProjectID != "p2" {
		t.Fatalf("unexpected projects ordering/count: %+v", resp.Projects)
	}
	p1 := resp.Projects[0]
	if p1.ProjectName != "project-one" || !reflect.DeepEqual(p1.AccountIDs, []string{"cust-1"}) || p1.ReadyBytes != 5000 || p1.ReadyCount != 1000 || p1.ClaimedCount != 24 || p1.LiveSpeedBps != 150 || len(p1.Nodes) != 2 {
		t.Fatalf("unexpected p1 backlog: %+v", p1)
	}

	// A nodes: all 4 listed; offline nodes have online=false and ready_bytes=0.
	if len(resp.ANodes) != 4 {
		t.Fatalf("expected 4 a_nodes, got %d", len(resp.ANodes))
	}
	byNode := make(map[string]protocol.InternalANodeBacklog, len(resp.ANodes))
	for _, n := range resp.ANodes {
		byNode[n.NodeID] = n
	}
	if !byNode["a1"].Online || byNode["a1"].ReadyBytes != 3500 || byNode["a1"].LiveSpeedBps != 100 {
		t.Fatalf("unexpected a1 view: %+v", byNode["a1"])
	}
	if byNode["a3-offline"].Online || byNode["a3-offline"].ReadyBytes != 0 || byNode["a3-offline"].ReadyCount != 0 {
		t.Fatalf("offline a3-offline must report online=false and zeroed ready counts: %+v", byNode["a3-offline"])
	}
	if byNode["a4-never"].Online || !byNode["a4-never"].Paused {
		t.Fatalf("a4-never must report online=false, paused=true: %+v", byNode["a4-never"])
	}
}
