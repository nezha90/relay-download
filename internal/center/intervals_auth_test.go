package center

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"relay-download/internal/pki"
	"relay-download/internal/protocol"
)

func TestIntervalStatsAggregationAndCleanup(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "center.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	// Align "now" cleanly on a 1-hour boundary so bucket math is exact.
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)

	events := []protocol.SummaryEvent{
		// Bucket 1: 10:00..10:30 (2 hours ago) - 360 MB in 1800s => 200 KB/s (209,715 B/s)
		{
			EventID:   "e1",
			ProjectID: "p1",
			ANodeID:   "a1",
			BNodeID:   "b1",
			EventType: protocol.EventCompleted,
			Bytes:     180 * 1024 * 1024,
			Timestamp: now.Add(-115 * time.Minute),
		},
		{
			EventID:   "e2",
			ProjectID: "p1",
			ANodeID:   "a1",
			BNodeID:   "b1",
			EventType: protocol.EventCompleted,
			Bytes:     180 * 1024 * 1024,
			Timestamp: now.Add(-105 * time.Minute),
		},
		// Bucket 2: 11:00..11:30 (1 hour ago) - 900 MB in 1800s => 512 KB/s (524,288 B/s)
		{
			EventID:   "e3",
			ProjectID: "p2",
			ANodeID:   "a2",
			BNodeID:   "b2",
			EventType: protocol.EventCompleted,
			Bytes:     900 * 1024 * 1024,
			Timestamp: now.Add(-50 * time.Minute),
		},
		// Expired bucket (40 days ago) to verify CleanupOldIntervals
		{
			EventID:   "e-old",
			ProjectID: "p1",
			ANodeID:   "a1",
			BNodeID:   "b1",
			EventType: protocol.EventCompleted,
			Bytes:     50 * 1024 * 1024,
			Timestamp: now.Add(-40 * 24 * time.Hour),
		},
	}

	applied, err := st.RecordSummaryEvents(ctx, events)
	if err != nil || applied != 4 {
		t.Fatalf("RecordSummaryEvents: applied=%d err=%v", applied, err)
	}

	// Query 24h window with 30m buckets (48 buckets).
	resp, err := st.QueryIntervalStats(ctx, IntervalQuery{
		Now:           now,
		Hours:         24,
		BucketMinutes: 30,
	})
	if err != nil {
		t.Fatalf("QueryIntervalStats: %v", err)
	}
	if len(resp.Buckets) != 48 {
		t.Fatalf("expected 48 30m buckets for 24h, got %d", len(resp.Buckets))
	}
	wantTotalBytes := int64(360+900) * 1024 * 1024
	if resp.TotalCompleted != 3 || resp.TotalBytes != wantTotalBytes {
		t.Fatalf("unexpected totals: completed=%d bytes=%d (want 3, %d)", resp.TotalCompleted, resp.TotalBytes, wantTotalBytes)
	}
	wantPeak := int64(900*1024*1024) / 1800
	if resp.PeakSpeedBps != wantPeak {
		t.Fatalf("expected peak=%d B/s, got %d", wantPeak, resp.PeakSpeedBps)
	}
	wantActiveAvg := wantTotalBytes / 3600 // two 1800s active buckets
	if resp.ActiveAvgSpeedBps != wantActiveAvg {
		t.Fatalf("expected active_avg=%d B/s, got %d", wantActiveAvg, resp.ActiveAvgSpeedBps)
	}
	if resp.WindowAvgSpeedBps <= 0 || resp.WindowAvgSpeedBps >= resp.ActiveAvgSpeedBps {
		t.Fatalf("expected 0 < window_avg < active_avg, got window=%d active=%d", resp.WindowAvgSpeedBps, resp.ActiveAvgSpeedBps)
	}

	// Project filter must isolate p1 only.
	p1Resp, err := st.QueryIntervalStats(ctx, IntervalQuery{
		Now:           now,
		Hours:         24,
		BucketMinutes: 30,
		ProjectID:     "p1",
	})
	if err != nil {
		t.Fatalf("QueryIntervalStats p1: %v", err)
	}
	if p1Resp.TotalCompleted != 2 || p1Resp.TotalBytes != int64(360*1024*1024) {
		t.Fatalf("unexpected p1 stats: %+v", p1Resp)
	}

	// Entity stats map should separate a1/a2, b1/b2, p1/p2 cleanly.
	aStats, bStats, pStats, err := st.GetWindowEntityStats(ctx, now, 24)
	if err != nil {
		t.Fatalf("GetWindowEntityStats: %v", err)
	}
	if aStats["a1"].Completed != 2 || aStats["a2"].Completed != 1 {
		t.Fatalf("unexpected aStats: %+v", aStats)
	}
	if bStats["b1"].Completed != 2 || bStats["b2"].Completed != 1 {
		t.Fatalf("unexpected bStats: %+v", bStats)
	}
	if pStats["p1"].Bytes != int64(360*1024*1024) || pStats["p2"].Bytes != int64(900*1024*1024) {
		t.Fatalf("unexpected pStats: %+v", pStats)
	}

	// CleanupOldIntervals removes the 40-day-old bucket while retaining recent rows.
	if err := st.CleanupOldIntervals(ctx, 31*24*time.Hour); err != nil {
		t.Fatalf("CleanupOldIntervals: %v", err)
	}
	var oldCnt int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM stats_intervals WHERE bucket_ts < ?`, now.Add(-31*24*time.Hour).Unix()).Scan(&oldCnt); err != nil {
		t.Fatalf("count old intervals: %v", err)
	}
	if oldCnt != 0 {
		t.Fatalf("expected old interval rows pruned, found %d", oldCnt)
	}
}

func TestTrustedAdminCIDRAndNoRealtimePayload(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := pki.InitCA(caCert, caKey, "Test CA", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	srvCert := filepath.Join(dir, "center.crt")
	srvKey := filepath.Join(dir, "center.key")
	if err := pki.IssueCert(caCert, caKey, srvCert, srvKey, "center", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}

	// Invalid CIDR must be rejected.
	badCfg := &Config{
		TLSCert:           srvCert,
		TLSKey:            srvKey,
		JWTSecret:         "jwt",
		CenterSecret:      "sec",
		AdminToken:        "adm",
		AdminTrustedCIDRs: []string{"not-an-ip"},
	}
	if err := badCfg.Validate(); err == nil {
		t.Fatalf("expected invalid admin_trusted_cidrs to fail validation")
	}

	srv, err := New(&Config{
		Listen:            "127.0.0.1:0",
		TLSCert:           srvCert,
		TLSKey:            srvKey,
		CACert:            caCert,
		DBPath:            filepath.Join(dir, "center.db"),
		ReleasesDir:       filepath.Join(dir, "releases"),
		JWTSecret:         "jwt-secret",
		CenterSecret:      "center-secret",
		AdminToken:        "secret-admin-token",
		AdminTrustedCIDRs: []string{"120.235.172.200", "127.0.0.1/32"},
	}, nil)
	if err != nil {
		t.Fatalf("New center server: %v", err)
	}
	defer srv.Shutdown(context.Background())

	handler := srv.routes()

	// 1. Trusted IP (bare IP & IPv4-mapped IPv6) succeeds WITHOUT X-Admin-Token and sets auth_trusted_ip=true.
	for _, remote := range []string{"120.235.172.200:54321", "[::ffff:120.235.172.200]:54321", "127.0.0.1:12345"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/overview?hours=24&bucket_min=30", nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("trusted remote %s: expected 200, got %d (%s)", remote, rec.Code, rec.Body.String())
		}
		rawBody := rec.Body.String()
		if strings.Contains(rawBody, "active_transfers") || strings.Contains(rawBody, "live_total_speed_bps") {
			t.Fatalf("overview response must not contain realtime fields, got: %s", rawBody)
		}
		var ov protocol.OverviewResp
		if err := json.Unmarshal(rec.Body.Bytes(), &ov); err != nil {
			t.Fatalf("decode overview: %v", err)
		}
		if !ov.AuthTrustedIP {
			t.Fatalf("expected auth_trusted_ip=true for %s", remote)
		}
	}

	// 2. Untrusted IP without token MUST receive 401 (even if X-Forwarded-For spoofs a trusted IP!).
	untrustedReq := httptest.NewRequest(http.MethodGet, "/api/v1/admin/overview", nil)
	untrustedReq.RemoteAddr = "198.51.100.42:40000"
	untrustedReq.Header.Set("X-Forwarded-For", "120.235.172.200")
	untrustedRec := httptest.NewRecorder()
	handler.ServeHTTP(untrustedRec, untrustedReq)
	if untrustedRec.Code != http.StatusUnauthorized {
		t.Fatalf("untrusted remote without token: expected 401, got %d", untrustedRec.Code)
	}

	// 3. Untrusted IP WITH valid token succeeds and reports auth_trusted_ip=false.
	tokReq := httptest.NewRequest(http.MethodGet, "/api/v1/admin/overview", nil)
	tokReq.RemoteAddr = "198.51.100.42:40001"
	tokReq.Header.Set(protocol.HeaderAdminToken, "secret-admin-token")
	tokRec := httptest.NewRecorder()
	handler.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("untrusted remote with token: expected 200, got %d", tokRec.Code)
	}
	var ov protocol.OverviewResp
	_ = json.Unmarshal(tokRec.Body.Bytes(), &ov)
	if ov.AuthTrustedIP {
		t.Fatalf("expected auth_trusted_ip=false for token-authenticated untrusted IP")
	}
}

func TestUpdateReceiverSingleProjectWithoutTokenRotation(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := pki.InitCA(caCert, caKey, "Test CA", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	srvCert := filepath.Join(dir, "center.crt")
	srvKey := filepath.Join(dir, "center.key")
	if err := pki.IssueCert(caCert, caKey, srvCert, srvKey, "center", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}
	srv, err := New(&Config{
		Listen:       "127.0.0.1:0",
		TLSCert:      srvCert,
		TLSKey:       srvKey,
		CACert:       caCert,
		DBPath:       filepath.Join(dir, "center.db"),
		ReleasesDir:  filepath.Join(dir, "releases"),
		JWTSecret:    "jwt-secret",
		CenterSecret: "center-secret",
		AdminToken:   "adm-tok",
	}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Shutdown(context.Background())

	h := srv.routes()

	// 1. Register receiver node with unrestricted projects.
	createBody := `{"id":"rx-01","name":"NAS 1","role":"agent_b","projects":[]}`
	cReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes", strings.NewReader(createBody))
	cReq.Header.Set(protocol.HeaderAdminToken, "adm-tok")
	cRec := httptest.NewRecorder()
	h.ServeHTTP(cRec, cReq)
	if cRec.Code != http.StatusOK {
		t.Fatalf("create node: %d %s", cRec.Code, cRec.Body.String())
	}
	var created struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(cRec.Body.Bytes(), &created)

	// 2. Lock rx-01 to ONLY "proj-alpha" via PUT /api/v1/admin/nodes/rx-01.
	uReq := httptest.NewRequest(http.MethodPut, "/api/v1/admin/nodes/rx-01", strings.NewReader(`{"name":"NAS 1 (Alpha Only)","projects":["proj-alpha"]}`))
	uReq.Header.Set(protocol.HeaderAdminToken, "adm-tok")
	uRec := httptest.NewRecorder()
	h.ServeHTTP(uRec, uReq)
	if uRec.Code != http.StatusOK {
		t.Fatalf("update node: %d %s", uRec.Code, uRec.Body.String())
	}

	// 3. Original token must STILL authenticate on heartbeat and receive allowed_projects=["proj-alpha"].
	hbReq := httptest.NewRequest(http.MethodPost, "/api/v1/b/heartbeat", strings.NewReader(`{"node_id":"rx-01","projects":["proj-alpha","proj-beta"]}`))
	hbReq.Header.Set(protocol.HeaderNodeID, "rx-01")
	hbReq.Header.Set(protocol.HeaderNodeToken, created.Token)
	hbRec := httptest.NewRecorder()
	h.ServeHTTP(hbRec, hbReq)
	if hbRec.Code != http.StatusOK {
		t.Fatalf("heartbeat with original token failed after PUT update: %d %s", hbRec.Code, hbRec.Body.String())
	}
	var hbResp protocol.HeartbeatResp
	_ = json.Unmarshal(hbRec.Body.Bytes(), &hbResp)
	if len(hbResp.AllowedProjects) != 1 || hbResp.AllowedProjects[0] != "proj-alpha" {
		t.Fatalf("expected allowed_projects=[proj-alpha], got %+v", hbResp.AllowedProjects)
	}

	// 4. Discover must ALLOW proj-alpha (200) and FORBID proj-beta (403).
	dOK := httptest.NewRequest(http.MethodGet, "/api/v1/b/discover?project=proj-alpha", nil)
	dOK.Header.Set(protocol.HeaderNodeID, "rx-01")
	dOK.Header.Set(protocol.HeaderNodeToken, created.Token)
	dOKRec := httptest.NewRecorder()
	h.ServeHTTP(dOKRec, dOK)
	if dOKRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for allowed proj-alpha, got %d", dOKRec.Code)
	}

	dDeny := httptest.NewRequest(http.MethodGet, "/api/v1/b/discover?project=proj-beta", nil)
	dDeny.Header.Set(protocol.HeaderNodeID, "rx-01")
	dDeny.Header.Set(protocol.HeaderNodeToken, created.Token)
	dDenyRec := httptest.NewRecorder()
	h.ServeHTTP(dDenyRec, dDeny)
	if dDenyRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed proj-beta, got %d", dDenyRec.Code)
	}
}

func TestAutoCreateProjectsAndReceiverDirectives(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := pki.InitCA(caCert, caKey, "Test CA", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	srvCert := filepath.Join(dir, "center.crt")
	srvKey := filepath.Join(dir, "center.key")
	if err := pki.IssueCert(caCert, caKey, srvCert, srvKey, "center", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}
	srv, err := New(&Config{
		Listen:       "127.0.0.1:0",
		TLSCert:      srvCert,
		TLSKey:       srvKey,
		CACert:       caCert,
		DBPath:       filepath.Join(dir, "center.db"),
		ReleasesDir:  filepath.Join(dir, "releases"),
		JWTSecret:    "jwt-secret",
		CenterSecret: "center-secret",
		AdminToken:   "adm-tok",
	}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Shutdown(context.Background())

	h := srv.routes()

	createNode := func(body string) string {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes", strings.NewReader(body))
		req.Header.Set(protocol.HeaderAdminToken, "adm-tok")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("create node failed: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.Token
	}

	tokA := createNode(`{"id":"edge-01","name":"Edge 1","role":"agent_a","public_addr":"https://10.0.0.1:8443","projects":[]}`)
	tokB := createNode(`{"id":"nas-01","name":"NAS 1","role":"agent_b","projects":[]}`)

	// 1. Dispatch node reports availability for an unseen project -> Center must auto-create it!
	aHB := `{"node_id":"edge-01","public_addr":"https://10.0.0.1:8443","availability":[{"project_id":"auto-proj-1","ready_count":5,"ready_bytes":10240}]}`
	aReq := httptest.NewRequest(http.MethodPost, "/api/v1/a/heartbeat", strings.NewReader(aHB))
	aReq.Header.Set(protocol.HeaderNodeID, "edge-01")
	aReq.Header.Set(protocol.HeaderNodeToken, tokA)
	aRec := httptest.NewRecorder()
	h.ServeHTTP(aRec, aReq)
	if aRec.Code != http.StatusOK {
		t.Fatalf("a heartbeat: %d %s", aRec.Code, aRec.Body.String())
	}

	// Verify auto-proj-1 now exists in /api/v1/admin/projects.
	pReq := httptest.NewRequest(http.MethodGet, "/api/v1/admin/projects", nil)
	pReq.Header.Set(protocol.HeaderAdminToken, "adm-tok")
	pRec := httptest.NewRecorder()
	h.ServeHTTP(pRec, pReq)
	var projects []protocol.Project
	_ = json.Unmarshal(pRec.Body.Bytes(), &projects)
	if len(projects) != 1 || projects[0].ID != "auto-proj-1" {
		t.Fatalf("expected auto-created project [auto-proj-1], got %+v", projects)
	}

	// 2. Admin updates receiver schedule, disk policy, and disabled_disks via PUT.
	updBody := `{"projects":[],"project_schedule":"fair","disk_policy":"most_free","disabled_disks":["/mnt/sda/relay"]}`
	uReq := httptest.NewRequest(http.MethodPut, "/api/v1/admin/nodes/nas-01", strings.NewReader(updBody))
	uReq.Header.Set(protocol.HeaderAdminToken, "adm-tok")
	uRec := httptest.NewRecorder()
	h.ServeHTTP(uRec, uReq)
	if uRec.Code != http.StatusOK {
		t.Fatalf("update receiver: %d %s", uRec.Code, uRec.Body.String())
	}

	// 3. Receiver heartbeat reports its storage_dirs & per-disk telemetry and receives full ReceiverDirective.
	bHB := `{"node_id":"nas-01","storage_dirs":["/mnt/sda/relay","/mnt/sdb/relay"],"disks":[{"path":"/mnt/sda/relay","total_bytes":1000,"free_bytes":400,"used_pct":60,"enabled":false,"writable":true},{"path":"/mnt/sdb/relay","total_bytes":1000,"free_bytes":800,"used_pct":20,"enabled":true,"writable":true}]}`
	bReq := httptest.NewRequest(http.MethodPost, "/api/v1/b/heartbeat", strings.NewReader(bHB))
	bReq.Header.Set(protocol.HeaderNodeID, "nas-01")
	bReq.Header.Set(protocol.HeaderNodeToken, tokB)
	bRec := httptest.NewRecorder()
	h.ServeHTTP(bRec, bReq)
	if bRec.Code != http.StatusOK {
		t.Fatalf("b heartbeat: %d %s", bRec.Code, bRec.Body.String())
	}
	var hbResp protocol.HeartbeatResp
	_ = json.Unmarshal(bRec.Body.Bytes(), &hbResp)
	if hbResp.Directive == nil {
		t.Fatalf("expected ReceiverDirective in HeartbeatResp")
	}
	d := hbResp.Directive
	if d.ProjectMode != "all" || d.ProjectSchedule != "fair" || d.DiskPolicy != "most_free" {
		t.Fatalf("unexpected directive fields: %+v", d)
	}
	if len(d.KnownProjects) != 1 || d.KnownProjects[0] != "auto-proj-1" {
		t.Fatalf("expected KnownProjects=[auto-proj-1], got %+v", d.KnownProjects)
	}
	if len(d.DisabledDisks) != 1 || d.DisabledDisks[0] != "/mnt/sda/relay" {
		t.Fatalf("expected DisabledDisks=[/mnt/sda/relay], got %+v", d.DisabledDisks)
	}

	// 4. /api/v1/admin/nodes must expose per-disk telemetry, storage_dirs, schedule & disk policy.
	nReq := httptest.NewRequest(http.MethodGet, "/api/v1/admin/nodes?hours=24", nil)
	nReq.Header.Set(protocol.HeaderAdminToken, "adm-tok")
	nRec := httptest.NewRecorder()
	h.ServeHTTP(nRec, nReq)
	var views []protocol.LiveNodeView
	_ = json.Unmarshal(nRec.Body.Bytes(), &views)
	var foundB *protocol.LiveNodeView
	for i := range views {
		if views[i].ID == "nas-01" {
			foundB = &views[i]
		}
	}
	if foundB == nil {
		t.Fatalf("nas-01 not found in admin nodes list")
	}
	if foundB.ProjectSchedule != "fair" || foundB.DiskPolicy != "most_free" || len(foundB.Disks) != 2 || len(foundB.StorageDirs) != 2 {
		t.Fatalf("unexpected LiveNodeView for nas-01: %+v", foundB)
	}
}

func TestClusterQuotaFairShareAndActiveReceiversSync(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := pki.InitCA(caCert, caKey, "Test CA", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	srvCert := filepath.Join(dir, "center.crt")
	srvKey := filepath.Join(dir, "center.key")
	if err := pki.IssueCert(caCert, caKey, srvCert, srvKey, "center", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}
	srv, err := New(&Config{
		Listen:       "127.0.0.1:0",
		TLSCert:      srvCert,
		TLSKey:       srvKey,
		CACert:       caCert,
		DBPath:       filepath.Join(dir, "center.db"),
		ReleasesDir:  filepath.Join(dir, "releases"),
		JWTSecret:    "jwt-secret",
		CenterSecret: "center-secret",
		AdminToken:   "adm-tok",
	}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Shutdown(context.Background())
	h := srv.routes()

	postAdmin := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set(protocol.HeaderAdminToken, "adm-tok")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST %s failed: %d %s", path, rec.Code, rec.Body.String())
		}
		return rec
	}

	// Create project with group_affinity=true, global max_total_concurrent=200, max_total_rate_mbps=100.
	postAdmin("/api/v1/admin/projects", `{"id":"proj-big","name":"Big","group_affinity":true,"max_total_concurrent":200,"max_total_rate_mbps":100}`)

	createTok := func(body string) string {
		rec := postAdmin("/api/v1/admin/nodes", body)
		var out struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.Token
	}

	tokA := createTok(`{"id":"edge-01","role":"agent_a","public_addr":"https://10.0.0.1:8443","projects":[]}`)
	tokB1 := createTok(`{"id":"nas-01","role":"agent_b","projects":["proj-big"]}`)
	tokB2 := createTok(`{"id":"nas-02","role":"agent_b","projects":["proj-big"]}`)

	// 1. Both receivers heartbeat -> each should receive fair-share 50 MB/s and max_concurrent=100!
	hbB := func(id, tok string) protocol.HeartbeatResp {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/b/heartbeat", strings.NewReader(`{"node_id":"`+id+`","projects":["proj-big"],"effective_concurrent":60,"max_concurrent_cap":100,"adaptive_state":"cruising"}`))
		req.Header.Set(protocol.HeaderNodeID, id)
		req.Header.Set(protocol.HeaderNodeToken, tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("b heartbeat %s: %d %s", id, rec.Code, rec.Body.String())
		}
		var out protocol.HeartbeatResp
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}

	// Dispatch heartbeat reports 1000 max_concurrent_streams.
	aReq := httptest.NewRequest(http.MethodPost, "/api/v1/a/heartbeat", strings.NewReader(`{"node_id":"edge-01","public_addr":"https://10.0.0.1:8443","max_concurrent_streams":1000}`))
	aReq.Header.Set(protocol.HeaderNodeID, "edge-01")
	aReq.Header.Set(protocol.HeaderNodeToken, tokA)
	aRec := httptest.NewRecorder()
	h.ServeHTTP(aRec, aReq)

	// First receiver online alone -> gets full 200 concurrent / 100 MB/s!
	r1Solo := hbB("nas-01", tokB1)
	if r1Solo.Directive.MaxConcurrent != 200 || r1Solo.Directive.RateLimitMBps != 100 {
		t.Fatalf("solo receiver expected 200/100MBps, got %+v", r1Solo.Directive)
	}

	// Second receiver joins -> both split evenly to 100 concurrent / 50 MB/s + suggested stream cap = 625!
	r2 := hbB("nas-02", tokB2)
	if r2.Directive.MaxConcurrent != 100 || r2.Directive.RateLimitMBps != 50 || r2.Directive.SuggestedStreamCap != 625 {
		t.Fatalf("2-node fair share expected 100 / 50MBps / 625 streams, got %+v", r2.Directive)
	}

	// Dispatch node heartbeat now receives sorted active_receivers={"proj-big":["nas-01","nas-02"]} and project_affinity={"proj-big":true}!
	aReq2 := httptest.NewRequest(http.MethodPost, "/api/v1/a/heartbeat", strings.NewReader(`{"node_id":"edge-01","public_addr":"https://10.0.0.1:8443","max_concurrent_streams":1000}`))
	aReq2.Header.Set(protocol.HeaderNodeID, "edge-01")
	aReq2.Header.Set(protocol.HeaderNodeToken, tokA)
	aRec2 := httptest.NewRecorder()
	h.ServeHTTP(aRec2, aReq2)
	var aResp protocol.HeartbeatResp
	_ = json.Unmarshal(aRec2.Body.Bytes(), &aResp)
	revs := aResp.ActiveReceivers["proj-big"]
	if len(revs) != 2 || revs[0] != "nas-01" || revs[1] != "nas-02" || !aResp.ProjectAffinity["proj-big"] {
		t.Fatalf("unexpected Agent A HRW routing response: active=%+v affinity=%+v", aResp.ActiveReceivers, aResp.ProjectAffinity)
	}
}

func TestTargetBandwidthMbpsDefaultZeroUpdateAndDirective(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := pki.InitCA(caCert, caKey, "Test CA", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	srvCert := filepath.Join(dir, "center.crt")
	srvKey := filepath.Join(dir, "center.key")
	if err := pki.IssueCert(caCert, caKey, srvCert, srvKey, "center", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}
	srv, err := New(&Config{
		Listen:       "127.0.0.1:0",
		TLSCert:      srvCert,
		TLSKey:       srvKey,
		CACert:       caCert,
		DBPath:       filepath.Join(dir, "center.db"),
		ReleasesDir:  filepath.Join(dir, "releases"),
		JWTSecret:    "jwt-secret",
		CenterSecret: "center-secret",
		AdminToken:   "admin-secret-token-1234",
	}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Shutdown(context.Background())
	h := srv.routes()

	doAdmin := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set(protocol.HeaderAdminToken, "admin-secret-token-1234")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Omitting target_bandwidth_mbps defaults to 1000 Mbps in DB, list view, and ReceiverDirective.
	rec := doAdmin(http.MethodPost, "/api/v1/admin/nodes", `{"id":"b-def","name":"b-def","role":"agent_b","token":"tok-b-def-12345678"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create b-def: %d %s", rec.Code, rec.Body.String())
	}
	hb := func(id, tok string) protocol.HeartbeatResp {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/b/heartbeat", strings.NewReader(`{"node_id":"`+id+`"}`))
		req.Header.Set(protocol.HeaderNodeID, id)
		req.Header.Set(protocol.HeaderNodeToken, tok)
		r := httptest.NewRecorder()
		h.ServeHTTP(r, req)
		if r.Code != http.StatusOK {
			t.Fatalf("heartbeat %s: %d %s", id, r.Code, r.Body.String())
		}
		var out protocol.HeartbeatResp
		_ = json.Unmarshal(r.Body.Bytes(), &out)
		return out
	}
	rDef := hb("b-def", "tok-b-def-12345678")
	if rDef.Directive == nil || rDef.Directive.TargetBandwidthMbps == nil || *rDef.Directive.TargetBandwidthMbps != 1000 {
		t.Fatalf("expected default target_bandwidth_mbps=1000 in directive, got %+v", rDef.Directive)
	}

	// 2. Explicitly setting target_bandwidth_mbps=0 disables soft ref and must NOT revert to 1000.
	if rec := doAdmin(http.MethodPut, "/api/v1/admin/nodes/b-def", `{"target_bandwidth_mbps":0}`); rec.Code != http.StatusOK {
		t.Fatalf("update target_bandwidth_mbps=0: %d %s", rec.Code, rec.Body.String())
	}
	rZero := hb("b-def", "tok-b-def-12345678")
	if rZero.Directive == nil || rZero.Directive.TargetBandwidthMbps == nil || *rZero.Directive.TargetBandwidthMbps != 0 {
		t.Fatalf("expected explicit 0 target_bandwidth_mbps in directive, got %+v", rZero.Directive)
	}

	// 3. Updating another field while omitting target_bandwidth_mbps must preserve 0 (never overwrite back to 1000).
	if rec := doAdmin(http.MethodPut, "/api/v1/admin/nodes/b-def", `{"name":"b-def-renamed"}`); rec.Code != http.StatusOK {
		t.Fatalf("partial update omitting target_bandwidth_mbps: %d %s", rec.Code, rec.Body.String())
	}
	rStillZero := hb("b-def", "tok-b-def-12345678")
	if rStillZero.Directive == nil || rStillZero.Directive.TargetBandwidthMbps == nil || *rStillZero.Directive.TargetBandwidthMbps != 0 {
		t.Fatalf("expected omitted PUT to preserve 0 target_bandwidth_mbps, got %+v", rStillZero.Directive)
	}

	// 4. Custom 2500 Mbps works and appears on GET /api/v1/admin/nodes; negative / huge values rejected with 400.
	if rec := doAdmin(http.MethodPut, "/api/v1/admin/nodes/b-def", `{"target_bandwidth_mbps":2500}`); rec.Code != http.StatusOK {
		t.Fatalf("update target_bandwidth_mbps=2500: %d %s", rec.Code, rec.Body.String())
	}
	listRec := doAdmin(http.MethodGet, "/api/v1/admin/nodes?role=agent_b", "")
	var views []protocol.LiveNodeView
	_ = json.Unmarshal(listRec.Body.Bytes(), &views)
	if len(views) != 1 || views[0].TargetBandwidthMbps == nil || *views[0].TargetBandwidthMbps != 2500 {
		t.Fatalf("expected live node view target_bandwidth_mbps=2500, got %+v", views)
	}
	if rec := doAdmin(http.MethodPut, "/api/v1/admin/nodes/b-def", `{"target_bandwidth_mbps":-10}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative target_bandwidth_mbps, got %d", rec.Code)
	}
	if rec := doAdmin(http.MethodPut, "/api/v1/admin/nodes/b-def", `{"target_bandwidth_mbps":2000000}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized target_bandwidth_mbps, got %d", rec.Code)
	}
}

func TestCenterNetProfileClassificationEgressRingAndOperatorLock(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := pki.InitCA(caCert, caKey, "Test CA", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	srvCert := filepath.Join(dir, "center.crt")
	srvKey := filepath.Join(dir, "center.key")
	if err := pki.IssueCert(caCert, caKey, srvCert, srvKey, "center", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}
	srv, err := New(&Config{
		Listen:       "127.0.0.1:0",
		TLSCert:      srvCert,
		TLSKey:       srvKey,
		CACert:       caCert,
		DBPath:       filepath.Join(dir, "center.db"),
		ReleasesDir:  filepath.Join(dir, "releases"),
		JWTSecret:    "jwt-secret",
		CenterSecret: "center-secret",
		AdminToken:   "admin-secret-token-1234",
	}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Shutdown(context.Background())
	h := srv.routes()

	doAdmin := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set(protocol.HeaderAdminToken, "admin-secret-token-1234")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := doAdmin(http.MethodPost, "/api/v1/admin/nodes", `{"id":"b-cgnat","name":"b-cgnat","role":"agent_b","token":"tok-cgnat-12345678"}`); rec.Code != http.StatusOK {
		t.Fatalf("create b-cgnat: %d %s", rec.Code, rec.Body.String())
	}

	// Simulate 6 heartbeats from a 2048-port CGNAT block (ports 17500..18900) with 25% TLS handshake timeouts.
	var lastResp protocol.HeartbeatResp
	for i, port := range []string{"17500", "17800", "18100", "18400", "18700", "18900"} {
		body := `{"node_id":"b-cgnat","net_telemetry":{"tls_attempts":20,"tls_timeouts":5,"tls_timeout_pct":25,"single_flow_p50_bps":12582912,"single_flow_samples":5,"handshake_rtt_p50_ms":180,"active_speed_bps":62914560,"sweet_spot":22,"adaptive_state":"cruising"}}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/b/heartbeat", strings.NewReader(body))
		req.RemoteAddr = "36.34.5.128:" + port
		req.Header.Set(protocol.HeaderNodeID, "b-cgnat")
		req.Header.Set(protocol.HeaderNodeToken, "tok-cgnat-12345678")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("hb %d: %d %s", i, rec.Code, rec.Body.String())
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &lastResp)
	}
	if lastResp.Directive == nil || lastResp.Directive.NetPolicy == nil {
		t.Fatalf("expected NetPolicy in ReceiverDirective, got %+v", lastResp.Directive)
	}
	if lastResp.Directive.NetPolicy.Profile != protocol.NetProfileCGNATFragile || lastResp.Directive.NetPolicy.WarmStartConc != 8 || lastResp.Directive.NetPolicy.SoftMaxConc != 10 {
		t.Fatalf("expected cgnat_fragile with warmStart=8 softMax=10 under default h1, got %+v", lastResp.Directive.NetPolicy)
	}

	// Verify GET /api/v1/admin/nodes exposes net_snapshot with egress port span 1400.
	listRec := doAdmin(http.MethodGet, "/api/v1/admin/nodes?role=agent_b", "")
	var views []protocol.LiveNodeView
	_ = json.Unmarshal(listRec.Body.Bytes(), &views)
	if len(views) != 1 || views[0].NetSnapshot == nil || views[0].NetSnapshot.Profile != protocol.NetProfileCGNATFragile || views[0].NetSnapshot.EgressPortSpan != 1400 {
		t.Fatalf("expected live view cgnat_fragile with port_span=1400, got %+v", views)
	}

	// Reject locking to "unknown".
	if rec := doAdmin(http.MethodPut, "/api/v1/admin/nodes/b-cgnat", `{"net_profile_mode":"locked","net_profile":"unknown"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when locking to unknown, got %d", rec.Code)
	}
	// Lock to standard -> subsequent CGNAT heartbeat MUST keep standard!
	if rec := doAdmin(http.MethodPut, "/api/v1/admin/nodes/b-cgnat", `{"net_profile_mode":"locked","net_profile":"standard"}`); rec.Code != http.StatusOK {
		t.Fatalf("lock standard failed: %d %s", rec.Code, rec.Body.String())
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/b/heartbeat", strings.NewReader(`{"node_id":"b-cgnat","net_telemetry":{"tls_attempts":20,"tls_timeouts":8,"tls_timeout_pct":40}}`))
	req.RemoteAddr = "36.34.5.128:19000"
	req.Header.Set(protocol.HeaderNodeID, "b-cgnat")
	req.Header.Set(protocol.HeaderNodeToken, "tok-cgnat-12345678")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var lockedResp protocol.HeartbeatResp
	_ = json.Unmarshal(rec.Body.Bytes(), &lockedResp)
	if lockedResp.Directive.NetPolicy.Profile != protocol.NetProfileStandard || lockedResp.Directive.NetPolicy.Mode != protocol.NetProfileModeLocked {
		t.Fatalf("locked standard must persist across CGNAT heartbeat: %+v", lockedResp.Directive.NetPolicy)
	}
}

func TestWindowEntityStatsTracksRecentFailedAndLastFailedAt(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "center.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()

	now := time.Now().UTC().Truncate(time.Minute)
	oldFailAt := now.Add(-3 * time.Hour)
	recentFailAt := now.Add(-2 * time.Minute)

	events := []protocol.SummaryEvent{
		{EventID: "f-old-1", ProjectID: "proj-old", ANodeID: "a-1", BNodeID: "b-1", EventType: protocol.EventFailed, Bytes: 100, Timestamp: oldFailAt},
		{EventID: "c-old-1", ProjectID: "proj-old", ANodeID: "a-1", BNodeID: "b-1", EventType: protocol.EventCompleted, Bytes: 100, Timestamp: oldFailAt.Add(time.Minute)},
		{EventID: "f-rec-1", ProjectID: "proj-rec", ANodeID: "a-2", BNodeID: "b-1", EventType: protocol.EventFailed, Bytes: 200, Timestamp: recentFailAt},
	}
	if _, err := st.RecordSummaryEvents(context.Background(), events); err != nil {
		t.Fatalf("RecordSummaryEvents: %v", err)
	}

	aStats, bStats, pStats, err := st.GetWindowEntityStats(context.Background(), now, 24)
	if err != nil {
		t.Fatalf("GetWindowEntityStats: %v", err)
	}

	oldP := pStats["proj-old"]
	if oldP.Failed != 1 || oldP.RecentFailed != 0 || oldP.LastFailedAt == nil {
		t.Fatalf("proj-old expected failed=1 recent_failed=0 last_failed_at!=nil, got %+v", oldP)
	}
	if now.Sub(*oldP.LastFailedAt) < 2*time.Hour {
		t.Fatalf("proj-old last_failed_at should be >2h ago, got %v (now=%v)", oldP.LastFailedAt, now)
	}

	recP := pStats["proj-rec"]
	if recP.Failed != 1 || recP.RecentFailed != 1 || recP.LastFailedAt == nil {
		t.Fatalf("proj-rec expected failed=1 recent_failed=1 last_failed_at!=nil, got %+v", recP)
	}
	if now.Sub(*recP.LastFailedAt) > 10*time.Minute {
		t.Fatalf("proj-rec last_failed_at should be within 10m, got %v (now=%v)", recP.LastFailedAt, now)
	}

	if aStats["a-1"].RecentFailed != 0 || aStats["a-2"].RecentFailed != 1 || bStats["b-1"].Failed != 2 || bStats["b-1"].RecentFailed != 1 {
		t.Fatalf("unexpected node failure stats: a=%+v b=%+v", aStats, bStats)
	}
}

func TestLiveSpeedRingAndActive24hConsistency(t *testing.T) {
	// 1. Verify Hub 60s sliding live speed ring is exact, additive across A/B/Project, and customer-scoped.
	hub := NewHub(30 * time.Second)
	base := time.Now().UTC().Truncate(time.Second)
	hub.startedAt = base.Add(-2 * time.Minute)

	hub.RecordLiveCompleted([]protocol.SummaryEvent{
		{EventID: "e1", ProjectID: "p1", ANodeID: "a1", BNodeID: "b1", EventType: protocol.EventCompleted, Bytes: 6000 << 20},
		{EventID: "e2", ProjectID: "p2", ANodeID: "a2", BNodeID: "b2", EventType: protocol.EventCompleted, Bytes: 6600 << 20},
	}, base)

	allSnap := hub.LiveSpeedSnapshot(base, false, nil, "")
	if !allSnap.Warm {
		t.Fatalf("expected hub live speed tracker to be warm")
	}
	wantB1 := int64(6000<<20) / 60
	wantB2 := int64(6600<<20) / 60
	if allSnap.ByB["b1"] != wantB1 || allSnap.ByB["b2"] != wantB2 {
		t.Fatalf("unexpected per-B live speeds: got b1=%d b2=%d, want b1=%d b2=%d", allSnap.ByB["b1"], allSnap.ByB["b2"], wantB1, wantB2)
	}
	if allSnap.ByA["a1"]+allSnap.ByA["a2"] != allSnap.TotalBps || allSnap.ByB["b1"]+allSnap.ByB["b2"] != allSnap.TotalBps {
		t.Fatalf("live speeds must be strictly additive: total=%d sumA=%d sumB=%d",
			allSnap.TotalBps, allSnap.ByA["a1"]+allSnap.ByA["a2"], allSnap.ByB["b1"]+allSnap.ByB["b2"])
	}

	// Customer scoped to p1 only must never see p2 bytes.
	custSnap := hub.LiveSpeedSnapshot(base, true, []string{"p1"}, "")
	if custSnap.TotalBps != wantB1 || custSnap.ByB["b2"] != 0 {
		t.Fatalf("customer live speed leaked unauthorized project: %+v", custSnap)
	}
	// After 61s with no new events, sliding window cleanly decays to 0.
	expiredSnap := hub.LiveSpeedSnapshot(base.Add(61*time.Second), false, nil, "")
	if expiredSnap.TotalBps != 0 {
		t.Fatalf("expected 0 live speed after 60s window expires, got %d", expiredSnap.TotalBps)
	}

	// 2. Verify GetWindowEntityStatsScoped aligns exact 24h slot boundaries (ActiveAvgSpeedBps >= WindowAvgSpeedBps)
	//    and matches QueryIntervalStats(hours=24, bucket=5m).
	st, err := OpenStore(filepath.Join(t.TempDir(), "center.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 2, 9, 2, 34, 0, time.UTC)
	var evs []protocol.SummaryEvent
	// Fill all 288 5-minute slots across 24h for b1 (100 MB/s) and b2 (110 MB/s), plus 1 extra slot older than 24h.
	lastSlot := (now.Unix() / BaseIntervalSec) * BaseIntervalSec
	for i := 0; i <= 288; i++ {
		ts := time.Unix(lastSlot-int64(i)*BaseIntervalSec+10, 0).UTC()
		evs = append(evs,
			protocol.SummaryEvent{EventID: fmt.Sprintf("b1-%d", i), ProjectID: "p1", ANodeID: "a1", BNodeID: "b1", EventType: protocol.EventCompleted, Bytes: 30000 << 20, Timestamp: ts},
			protocol.SummaryEvent{EventID: fmt.Sprintf("b2-%d", i), ProjectID: "p2", ANodeID: "a2", BNodeID: "b2", EventType: protocol.EventCompleted, Bytes: 33000 << 20, Timestamp: ts},
		)
	}
	if _, err := st.RecordSummaryEvents(context.Background(), evs); err != nil {
		t.Fatalf("RecordSummaryEvents: %v", err)
	}

	_, bStats, _, err := st.GetWindowEntityStats(context.Background(), now, 24)
	if err != nil {
		t.Fatalf("GetWindowEntityStats: %v", err)
	}
	iv24, err := st.QueryIntervalStats(context.Background(), IntervalQuery{Now: now, Hours: 24, BucketMinutes: 5})
	if err != nil {
		t.Fatalf("QueryIntervalStats: %v", err)
	}
	for _, id := range []string{"b1", "b2"} {
		ws := bStats[id]
		if ws.ActiveAvgSpeedBps < ws.WindowAvgSpeedBps {
			t.Fatalf("%s: active_avg (%d) must never be less than window_avg (%d)", id, ws.ActiveAvgSpeedBps, ws.WindowAvgSpeedBps)
		}
	}
	sumB := bStats["b1"].ActiveAvgSpeedBps + bStats["b2"].ActiveAvgSpeedBps
	diff := sumB - iv24.ActiveAvgSpeedBps
	if diff < -2 || diff > 2 {
		t.Fatalf("sum of active_24h speeds (%d) diverged from overview 5m active_24h (%d)", sumB, iv24.ActiveAvgSpeedBps)
	}
}

func TestNetStreamProtocolOverrideValidationAndHeartbeatPersistence(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := pki.InitCA(caCert, caKey, "Test CA", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	srvCert := filepath.Join(dir, "center.crt")
	srvKey := filepath.Join(dir, "center.key")
	if err := pki.IssueCert(caCert, caKey, srvCert, srvKey, "center", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}
	srv, err := New(&Config{
		Listen:       "127.0.0.1:0",
		TLSCert:      srvCert,
		TLSKey:       srvKey,
		CACert:       caCert,
		DBPath:       filepath.Join(dir, "center.db"),
		ReleasesDir:  filepath.Join(dir, "releases"),
		JWTSecret:    "jwt-secret",
		CenterSecret: "center-secret",
		AdminToken:   "adm-tok",
	}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Shutdown(context.Background())
	h := srv.routes()

	cReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes", strings.NewReader(`{"id":"rx-h2","name":"NAS H2","role":"agent_b","projects":[]}`))
	cReq.Header.Set(protocol.HeaderAdminToken, "adm-tok")
	cRec := httptest.NewRecorder()
	h.ServeHTTP(cRec, cReq)
	if cRec.Code != http.StatusOK {
		t.Fatalf("create node: %d %s", cRec.Code, cRec.Body.String())
	}
	var created struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(cRec.Body.Bytes(), &created)

	// 1. Invalid net_stream_protocol must be rejected with HTTP 400.
	badReq := httptest.NewRequest(http.MethodPut, "/api/v1/admin/nodes/rx-h2", strings.NewReader(`{"net_stream_protocol":"quic"}`))
	badReq.Header.Set(protocol.HeaderAdminToken, "adm-tok")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid net_stream_protocol, got %d %s", badRec.Code, badRec.Body.String())
	}

	// 2. Pin to h2_pooled via admin API.
	okReq := httptest.NewRequest(http.MethodPut, "/api/v1/admin/nodes/rx-h2", strings.NewReader(`{"net_stream_protocol":"h2_pooled"}`))
	okReq.Header.Set(protocol.HeaderAdminToken, "adm-tok")
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 pinning h2_pooled, got %d %s", okRec.Code, okRec.Body.String())
	}

	// 3. Heartbeat triggers UpdateNodeNetProfile; net_stream_protocol must survive and push locked h2_pooled policy!
	hbReq := httptest.NewRequest(http.MethodPost, "/api/v1/b/heartbeat", strings.NewReader(`{"node_id":"rx-h2","projects":[],"net_telemetry":{"tls_attempts":10,"single_flow_p50_bps":8388608,"single_flow_samples":6,"handshake_rtt_p50_ms":180,"active_speed_bps":62914560,"active_protocol":"h2_pooled"}}`))
	hbReq.RemoteAddr = "36.34.5.128:18001"
	hbReq.Header.Set(protocol.HeaderNodeID, "rx-h2")
	hbReq.Header.Set(protocol.HeaderNodeToken, created.Token)
	hbRec := httptest.NewRecorder()
	h.ServeHTTP(hbRec, hbReq)
	if hbRec.Code != http.StatusOK {
		t.Fatalf("heartbeat failed: %d %s", hbRec.Code, hbRec.Body.String())
	}
	var hbResp protocol.HeartbeatResp
	_ = json.Unmarshal(hbRec.Body.Bytes(), &hbResp)
	if hbResp.Directive == nil || hbResp.Directive.NetPolicy == nil {
		t.Fatalf("expected NetPolicy in heartbeat directive")
	}
	pol := hbResp.Directive.NetPolicy
	if pol.StreamProtocol != protocol.StreamProtoH2Pooled || !pol.StreamProtocolLocked || pol.H2PoolConns != 10 {
		t.Fatalf("expected locked h2_pooled policy with 10 conns, got %+v", pol)
	}

	// 4. Verify persisted DB record still holds net_stream_protocol="h2_pooled" and active_protocol="h2_pooled".
	rec, err := srv.store.GetNode(context.Background(), "rx-h2")
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if rec.NetStreamProtocol != protocol.StreamProtoH2Pooled {
		t.Fatalf("expected persisted net_stream_protocol=h2_pooled after heartbeat flush, got %q", rec.NetStreamProtocol)
	}
	if rec.NetSnapshot == nil || rec.NetSnapshot.ActiveProtocol != protocol.StreamProtoH2Pooled {
		t.Fatalf("expected persisted ActiveProtocol=h2_pooled, got %+v", rec.NetSnapshot)
	}
}

func TestActiveProbeEndpointsAuthCooldownPortSpanAndNonceMatching(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := pki.InitCA(caCert, caKey, "Test CA", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	srvCert := filepath.Join(dir, "center.crt")
	srvKey := filepath.Join(dir, "center.key")
	if err := pki.IssueCert(caCert, caKey, srvCert, srvKey, "center", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}
	srv, err := New(&Config{
		Listen:       "127.0.0.1:0",
		TLSCert:      srvCert,
		TLSKey:       srvKey,
		CACert:       caCert,
		DBPath:       filepath.Join(dir, "center.db"),
		ReleasesDir:  filepath.Join(dir, "releases"),
		JWTSecret:    "jwt-secret",
		CenterSecret: "center-secret",
		AdminToken:   "adm-tok",
	}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Shutdown(context.Background())
	h := srv.routes()

	// Create two customer accounts and one B-node owned by cust-a plus one A-node.
	mkAcc := func(id string) string {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/admin/accounts", strings.NewReader(`{"id":"`+id+`","name":"`+id+`","role":"customer","projects":["p1"]}`))
		r.Header.Set(protocol.HeaderAdminToken, "adm-tok")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("create account %s: %d %s", id, w.Code, w.Body.String())
		}
		var out struct{ Token string `json:"token"` }
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out.Token
	}
	tokCustA := mkAcc("cust-a")
	tokCustB := mkAcc("cust-b")

	mkNode := func(body string) string {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes", strings.NewReader(body))
		r.Header.Set(protocol.HeaderAdminToken, "adm-tok")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("create node: %d %s", w.Code, w.Body.String())
		}
		var out struct{ Token string `json:"token"` }
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out.Token
	}
	bTok := mkNode(`{"id":"rx-probe","name":"RX Probe","role":"agent_b","owner_account_id":"cust-a","projects":["p1"]}`)
	aTok := mkNode(`{"id":"tx-probe","name":"TX Probe","role":"agent_a","public_addr":"https://127.0.0.1:8443","projects":["p1"]}`)

	// 1. Offline B-node -> 409 Conflict; A-node -> 400 Bad Request; unknown -> 404 Not Found.
	for _, tc := range []struct {
		id   string
		want int
	}{
		{"no-such-node", http.StatusNotFound},
		{"tx-probe", http.StatusBadRequest},
		{"rx-probe", http.StatusConflict},
	} {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes/"+tc.id+"/probe", nil)
		r.Header.Set(protocol.HeaderAdminToken, "adm-tok")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("probe %s: got %d want %d (%s)", tc.id, w.Code, tc.want, w.Body.String())
		}
	}

	// Bring rx-probe online via heartbeat.
	hb := httptest.NewRequest(http.MethodPost, "/api/v1/b/heartbeat", strings.NewReader(`{"node_id":"rx-probe","projects":["p1"]}`))
	hb.RemoteAddr = "36.34.5.128:18000"
	hb.Header.Set(protocol.HeaderNodeID, "rx-probe")
	hb.Header.Set(protocol.HeaderNodeToken, bTok)
	hbW := httptest.NewRecorder()
	h.ServeHTTP(hbW, hb)
	if hbW.Code != http.StatusOK {
		t.Fatalf("heartbeat failed: %d", hbW.Code)
	}

	// 2. Cross-tenant Customer B MUST get 403 Forbidden.
	forb := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes/rx-probe/probe", nil)
	forb.Header.Set(protocol.HeaderAdminToken, tokCustB)
	forbW := httptest.NewRecorder()
	h.ServeHTTP(forbW, forb)
	if forbW.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant probe expected 403, got %d", forbW.Code)
	}

	// 3. Owning Customer A MUST get 200 OK with probe_nonce, and immediate 2nd trigger MUST get 429!
	okReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes/rx-probe/probe", nil)
	okReq.Header.Set(protocol.HeaderAdminToken, tokCustA)
	okW := httptest.NewRecorder()
	h.ServeHTTP(okW, okReq)
	if okW.Code != http.StatusOK {
		t.Fatalf("owning customer probe expected 200, got %d %s", okW.Code, okW.Body.String())
	}
	var pResp struct {
		ProbeNonce string `json:"probe_nonce"`
	}
	_ = json.Unmarshal(okW.Body.Bytes(), &pResp)
	if pResp.ProbeNonce == "" {
		t.Fatalf("expected non-empty probe_nonce")
	}

	dupReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes/rx-probe/probe", nil)
	dupReq.Header.Set(protocol.HeaderAdminToken, "adm-tok")
	dupW := httptest.NewRecorder()
	h.ServeHTTP(dupW, dupReq)
	if dupW.Code != http.StatusTooManyRequests || dupW.Header().Get("Retry-After") == "" {
		t.Fatalf("2nd probe inside 60s cooldown expected 429 + Retry-After, got %d (%s)", dupW.Code, dupW.Header().Get("Retry-After"))
	}

	// 4. GET /api/v1/b/probe/ping rejects agent_a (401), accepts agent_b with Connection: close,
	//    and accumulates 12 distinct ports into egress port-span ring.
	badPing := httptest.NewRequest(http.MethodGet, "/api/v1/b/probe/ping", nil)
	badPing.Header.Set(protocol.HeaderNodeID, "tx-probe")
	badPing.Header.Set(protocol.HeaderNodeToken, aTok)
	badPingW := httptest.NewRecorder()
	h.ServeHTTP(badPingW, badPing)
	if badPingW.Code != http.StatusUnauthorized {
		t.Fatalf("agent_a calling /b/probe/ping expected 401, got %d", badPingW.Code)
	}
	for i := 1; i <= 12; i++ {
		pr := httptest.NewRequest(http.MethodGet, "/api/v1/b/probe/ping", nil)
		pr.RemoteAddr = fmt.Sprintf("36.34.5.128:%d", 18000+i*100)
		pr.Header.Set(protocol.HeaderNodeID, "rx-probe")
		pr.Header.Set(protocol.HeaderNodeToken, bTok)
		pw := httptest.NewRecorder()
		h.ServeHTTP(pw, pr)
		if pw.Code != http.StatusOK || pw.Header().Get("Connection") != "close" {
			t.Fatalf("probe ping %d failed: code=%d conn=%q", i, pw.Code, pw.Header().Get("Connection"))
		}
	}

	// 5. Stale ProbeNonce completion MUST NOT clear active nonce; matching ProbeNonce MUST clear it!
	hbStale := httptest.NewRequest(http.MethodPost, "/api/v1/b/heartbeat", strings.NewReader(`{"node_id":"rx-probe","projects":["p1"],"net_telemetry":{"probe_completed":true,"probe_nonce":"stale-nonce","tls_attempts":12,"tls_timeouts":3,"tls_timeout_pct":25}}`))
	hbStale.RemoteAddr = "36.34.5.128:18050"
	hbStale.Header.Set(protocol.HeaderNodeID, "rx-probe")
	hbStale.Header.Set(protocol.HeaderNodeToken, bTok)
	hbStaleW := httptest.NewRecorder()
	h.ServeHTTP(hbStaleW, hbStale)
	var staleResp protocol.HeartbeatResp
	_ = json.Unmarshal(hbStaleW.Body.Bytes(), &staleResp)
	if staleResp.Directive == nil || staleResp.Directive.NetPolicy == nil || staleResp.Directive.NetPolicy.ProbeNonce != pResp.ProbeNonce {
		t.Fatalf("stale probe nonce must not clear active probe nonce %q: got %+v", pResp.ProbeNonce, staleResp.Directive)
	}

	hbMatch := httptest.NewRequest(http.MethodPost, "/api/v1/b/heartbeat", strings.NewReader(`{"node_id":"rx-probe","projects":["p1"],"net_telemetry":{"probe_completed":true,"probe_nonce":"`+pResp.ProbeNonce+`","tls_attempts":12,"tls_timeouts":3,"tls_timeout_pct":25}}`))
	hbMatch.RemoteAddr = "36.34.5.128:18060"
	hbMatch.Header.Set(protocol.HeaderNodeID, "rx-probe")
	hbMatch.Header.Set(protocol.HeaderNodeToken, bTok)
	hbMatchW := httptest.NewRecorder()
	h.ServeHTTP(hbMatchW, hbMatch)
	var matchResp protocol.HeartbeatResp
	_ = json.Unmarshal(hbMatchW.Body.Bytes(), &matchResp)
	if matchResp.Directive == nil || matchResp.Directive.NetPolicy == nil || matchResp.Directive.NetPolicy.ProbeNonce != "" {
		t.Fatalf("matching probe nonce must clear pending nonce, got %+v", matchResp.Directive)
	}
	if matchResp.Directive.NetPolicy.Profile != protocol.NetProfileCGNATFragile || matchResp.Directive.NetPolicy.StreamProtocol != protocol.StreamProtoH1 || matchResp.Directive.NetPolicy.ConnHint != protocol.ConnHintSticky {
		t.Fatalf("expected 3s active probe to immediately classify cgnat_fragile -> h1 sticky, got %+v", matchResp.Directive.NetPolicy)
	}

	// 6. Empty-nonce auto-probe completion MUST NOT wipe a pending operator probe nonce, and
	//    /api/v1/b/probe/ping flood MUST be rate-limited (429) before hitting SQLite.
	srv.hub.netMu.Lock()
	if st := srv.hub.bNet["rx-probe"]; st != nil {
		st.lastProbeAt = time.Time{} // bypass 60s cooldown for test
	}
	srv.hub.netMu.Unlock()
	opNonce, _, ok := srv.hub.TriggerBProbe("rx-probe", time.Now().UTC())
	if !ok || opNonce == "" {
		t.Fatalf("TriggerBProbe failed")
	}
	hbAutoEmpty := httptest.NewRequest(http.MethodPost, "/api/v1/b/heartbeat", strings.NewReader(`{"node_id":"rx-probe","projects":["p1"],"net_telemetry":{"probe_completed":true,"probe_nonce":"","tls_attempts":12}}`))
	hbAutoEmpty.RemoteAddr = "36.34.5.128:18070"
	hbAutoEmpty.Header.Set(protocol.HeaderNodeID, "rx-probe")
	hbAutoEmpty.Header.Set(protocol.HeaderNodeToken, bTok)
	hbAutoEmptyW := httptest.NewRecorder()
	h.ServeHTTP(hbAutoEmptyW, hbAutoEmpty)
	var autoResp protocol.HeartbeatResp
	_ = json.Unmarshal(hbAutoEmptyW.Body.Bytes(), &autoResp)
	if autoResp.Directive == nil || autoResp.Directive.NetPolicy == nil || autoResp.Directive.NetPolicy.ProbeNonce != opNonce {
		t.Fatalf("empty-nonce auto-probe must NOT clear pending operator probe nonce %q: got %+v", opNonce, autoResp.Directive)
	}

	// Verify pre-auth IP-keyed rate limit blocks spoofed X-Relay-Node-ID floods from a single IP.
	rateLimited := false
	for i := 0; i < 80; i++ {
		pr := httptest.NewRequest(http.MethodGet, "/api/v1/b/probe/ping", nil)
		pr.RemoteAddr = "198.51.100.77:19000"
		pr.Header.Set(protocol.HeaderNodeID, fmt.Sprintf("spoof-node-%d", i))
		pr.Header.Set(protocol.HeaderNodeToken, "wrong-tok")
		pw := httptest.NewRecorder()
		h.ServeHTTP(pw, pr)
		if pw.Code == http.StatusTooManyRequests {
			rateLimited = true
			break
		}
	}
	if !rateLimited {
		t.Fatalf("expected /api/v1/b/probe/ping flood with spoofed node IDs from one IP to trigger 429 rate limit")
	}

	// 7. Project MaxTotalConcurrent MUST NOT disable cgnat_fragile SoftMaxConc=10 protection.
	upProj := httptest.NewRequest(http.MethodPost, "/api/v1/admin/projects", strings.NewReader(`{"id":"p1","name":"P1","max_total_concurrent":200}`))
	upProj.Header.Set(protocol.HeaderAdminToken, "adm-tok")
	upProjW := httptest.NewRecorder()
	h.ServeHTTP(upProjW, upProj)
	if upProjW.Code != http.StatusOK {
		t.Fatalf("upsert project with max_total_concurrent: %d %s", upProjW.Code, upProjW.Body.String())
	}
	hbCap := httptest.NewRequest(http.MethodPost, "/api/v1/b/heartbeat", strings.NewReader(`{"node_id":"rx-probe","projects":["p1"]}`))
	hbCap.RemoteAddr = "36.34.5.128:18080"
	hbCap.Header.Set(protocol.HeaderNodeID, "rx-probe")
	hbCap.Header.Set(protocol.HeaderNodeToken, bTok)
	hbCapW := httptest.NewRecorder()
	h.ServeHTTP(hbCapW, hbCap)
	var capResp protocol.HeartbeatResp
	_ = json.Unmarshal(hbCapW.Body.Bytes(), &capResp)
	if capResp.Directive == nil || capResp.Directive.NetPolicy == nil {
		t.Fatalf("missing directive/netpolicy")
	}
	if capResp.Directive.ManualMaxConcurrent {
		t.Fatalf("project MaxTotalConcurrent must NOT set ManualMaxConcurrent=true")
	}
	if capResp.Directive.NetPolicy.SoftMaxConc != 10 {
		t.Fatalf("project MaxTotalConcurrent=200 must preserve cgnat_fragile SoftMaxConc=10, got %+v", capResp.Directive.NetPolicy)
	}

	// 8. Non-net PUT (paused=true) MUST preserve AutoLockUnpluggedDisks and NetSnapshot, while
	//    unlocking locked(cgnat_fragile) -> auto resets NetProfile to unknown cleanly.
	_, _, _, _ = srv.store.AutoLockUnpluggedDisks(context.Background(), "rx-probe", 0, []string{"/mnt/sdd/relay-delivery"})
	pauseReq := httptest.NewRequest(http.MethodPut, "/api/v1/admin/nodes/rx-probe", strings.NewReader(`{"paused":true}`))
	pauseReq.Header.Set(protocol.HeaderAdminToken, "adm-tok")
	pauseW := httptest.NewRecorder()
	h.ServeHTTP(pauseW, pauseReq)
	if pauseW.Code != http.StatusOK {
		t.Fatalf("pause node: %d %s", pauseW.Code, pauseW.Body.String())
	}
	afterPause, err := srv.store.GetNode(context.Background(), "rx-probe")
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if len(afterPause.UnplugLockedDisks) != 1 || afterPause.UnplugLockedDisks[0] != "/mnt/sdd/relay-delivery" {
		t.Fatalf("unrelated pause update must preserve unplug_locked_disks, got %+v", afterPause.UnplugLockedDisks)
	}
	lockReq := httptest.NewRequest(http.MethodPut, "/api/v1/admin/nodes/rx-probe", strings.NewReader(`{"net_profile_mode":"locked","net_profile":"cgnat_fragile"}`))
	lockReq.Header.Set(protocol.HeaderAdminToken, "adm-tok")
	lockW := httptest.NewRecorder()
	h.ServeHTTP(lockW, lockReq)
	if lockW.Code != http.StatusOK {
		t.Fatalf("lock profile: %d %s", lockW.Code, lockW.Body.String())
	}
	unlockReq := httptest.NewRequest(http.MethodPut, "/api/v1/admin/nodes/rx-probe", strings.NewReader(`{"net_profile_mode":"auto"}`))
	unlockReq.Header.Set(protocol.HeaderAdminToken, "adm-tok")
	unlockW := httptest.NewRecorder()
	h.ServeHTTP(unlockW, unlockReq)
	if unlockW.Code != http.StatusOK {
		t.Fatalf("unlock profile: %d %s", unlockW.Code, unlockW.Body.String())
	}
	afterUnlock, _ := srv.store.GetNode(context.Background(), "rx-probe")
	if afterUnlock.NetProfileMode != protocol.NetProfileModeAuto || afterUnlock.NetProfile != protocol.NetProfileUnknown {
		t.Fatalf("unlocking locked->auto must reset NetProfile to unknown, got mode=%q profile=%q", afterUnlock.NetProfileMode, afterUnlock.NetProfile)
	}
}

func TestProbePingRateLimitExistingKeyAndIPKeying(t *testing.T) {
	hub := NewHub(15 * time.Second)
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	// 1. Seed a legitimate IP key, then fill the limiter map to maxProbePingLimitKeys with distinct keys.
	if !hub.AllowProbePing("ip:198.51.100.1", now) {
		t.Fatalf("initial probe ping for legitimate IP must succeed")
	}
	for i := 0; i < maxProbePingLimitKeys; i++ {
		_ = hub.AllowProbePing(fmt.Sprintf("ip:10.0.%d.%d", i/256, i%256), now)
	}
	// Existing tracked IP MUST NOT be locked out even when map is full!
	if !hub.AllowProbePing("ip:198.51.100.1", now) {
		t.Fatalf("existing tracked IP must not be locked out when probePingLimits reaches capacity")
	}
	// Brand-new key while map is full and none expired MUST be rejected cleanly.
	if hub.AllowProbePing("ip:203.0.113.99", now) {
		t.Fatalf("brand-new key when map is full must be rejected")
	}

	// 2. Concurrent UpdateNodeProjects + SetNodePaused + ActiveReceiversByProject + ComputeClusterQuotas
	//    MUST run completely free of data races under -race!
	hub.UpdateB(protocol.AgentBHeartbeatReq{NodeID: "b-race", Projects: []string{"p1", "p2"}})
	dbNodes := []protocol.NodeRecord{{ID: "b-race", Role: protocol.RoleAgentB, Projects: []string{"p1", "p2"}}}
	projs := []protocol.Project{{ID: "p1", MaxTotalConcurrent: 50}, {ID: "p2", MaxTotalConcurrent: 50}}
	node := &StoredNode{NodeRecord: dbNodes[0]}

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			hub.UpdateNodeProjects("b-race", []string{"p1"})
			hub.SetNodePaused("b-race", i%2 == 0)
			hub.UpdateNodeProjects("b-race", []string{"p1", "p2"})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = hub.ActiveReceiversByProject([]string{"p1", "p2"}, dbNodes)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_, _, _ = hub.ComputeClusterQuotas(node, projs, dbNodes)
		}
	}()
	wg.Wait()
}
