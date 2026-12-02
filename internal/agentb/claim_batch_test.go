package agentb

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"relay-download/internal/pki"
	"relay-download/internal/protocol"
	"relay-download/internal/transfer"
)

func TestDefaultMaxConcurrentAndStreamConns(t *testing.T) {
	cfg := Config{
		NodeID:      "rx-default",
		CenterURL:   "https://127.0.0.1:8440",
		CenterToken: "tok",
		StorageDirs: []string{t.TempDir()},
	}
	cfg.ApplyDefaults()
	if cfg.MaxConcurrent != 128 {
		t.Fatalf("expected default MaxConcurrent=128, got %d", cfg.MaxConcurrent)
	}
	if cfg.StreamProtocol != "h1" {
		t.Fatalf("expected default StreamProtocol=h1, got %q", cfg.StreamProtocol)
	}
	if cfg.StreamConns != 8 {
		t.Fatalf("expected default StreamConns=8, got %d", cfg.StreamConns)
	}
	if cfg.ClaimBatchSize != 32 {
		t.Fatalf("expected default ClaimBatchSize=32, got %d", cfg.ClaimBatchSize)
	}
	if cfg.AckBatchIntervalMs != 2000 {
		t.Fatalf("expected default AckBatchIntervalMs=2000, got %d", cfg.AckBatchIntervalMs)
	}
	if cfg.AckBatchSize != 64 {
		t.Fatalf("expected default AckBatchSize=64, got %d", cfg.AckBatchSize)
	}

	// Explicit h2 override stays respected.
	h2Cfg := Config{
		NodeID:         "rx-h2",
		CenterURL:      "https://127.0.0.1:8440",
		CenterToken:    "tok",
		StorageDirs:    []string{t.TempDir()},
		StreamProtocol: "h2",
	}
	h2Cfg.ApplyDefaults()
	if h2Cfg.StreamProtocol != "h2" {
		t.Fatalf("expected explicit h2 to be preserved, got %q", h2Cfg.StreamProtocol)
	}

	// Legacy YAML with low max_concurrent=3 still gets 8 lazy H2 stream sockets so Center override can scale.
	legacy := Config{
		NodeID:        "rx-legacy",
		CenterURL:     "https://127.0.0.1:8440",
		CenterToken:   "tok",
		StorageDirs:   []string{t.TempDir()},
		MaxConcurrent: 3,
	}
	legacy.ApplyDefaults()
	if legacy.StreamConns != 8 {
		t.Fatalf("expected legacy max_concurrent=3 to keep StreamConns=8, got %d", legacy.StreamConns)
	}
}

func TestClaimBatchUsedForSingleSlotAndExactWorkGateAccounting(t *testing.T) {
	var claimBatchHits atomic.Int32
	var legacyClaimHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/claim-batch":
			claimBatchHits.Add(1)
			var req protocol.ClaimBatchReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.MaxCount != 1 {
				t.Errorf("expected max_count=1, got %d", req.MaxCount)
			}
			// Simulate paired asset-group bundling returning 2 files for max_count=1.
			if claimBatchHits.Load() == 1 {
				protocol.WriteJSON(w, http.StatusOK, protocol.ClaimBatchResp{
					Items: []protocol.ClaimResp{
						{FileID: "f1", ProjectID: "p1", Filename: "vid.opus", Size: 10, SHA256: "abc", LeaseID: "l1", LeaseToken: "t1", LeaseExpiresAt: time.Now().Add(time.Minute)},
						{FileID: "f2", ProjectID: "p1", Filename: "vid.info.json", Size: 5, SHA256: "def", LeaseID: "l2", LeaseToken: "t2", LeaseExpiresAt: time.Now().Add(time.Minute)},
					},
				})
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case "/api/v1/claim":
			legacyClaimHits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	st, err := OpenStore(filepath.Join(dir, "b.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()

	cfg := Config{
		NodeID:        "rx-slot",
		CenterURL:     srv.URL,
		CenterToken:   "tok",
		StorageDirs:   []string{filepath.Join(dir, "disk")},
		MaxConcurrent: 2,
	}
	cfg.ApplyDefaults()

	workGate := NewDynamicGate(2)
	// Occupy 1 slot to simulate another active download; only 1 slot remains free.
	if !workGate.TryAcquire() {
		t.Fatal("failed to acquire busy slot")
	}

	ag := &Agent{
		cfg:             &cfg,
		store:           st,
		logger:          slog.Default(),
		apiClient:       srv.Client(),
		streamClients:   []*http.Client{srv.Client()},
		workGate:        workGate,
		streamGate:      NewDynamicGate(8),
		adaptive:        NewAdaptiveController(protocol.ConcurrencyAuto, 2, 8, 50, workGate, NewDynamicGate(8)),
		limiter:         transfer.NewDynamicRateLimiter(0),
		wakeupCh:        make(chan string, 16),
		ackWakeCh:       make(chan struct{}, 1),
		hbWakeCh:        make(chan struct{}, 1),
		discCache:       make(map[string]cachedDiscover),
		peerCooldown:    make(map[string]time.Time),
		ackPeerBackoff:  make(map[string]ackBackoffState),
		projectSchedule: protocol.ScheduleFIFO,
		diskPolicy:      protocol.DiskPolicyRoundRobin,
		maxDiskUsagePct: 99.0,
		diskHealth:      transfer.NewDiskHealthTracker(),
	}
	ag.discCache["p1"] = cachedDiscover{
		resp: &protocol.DiscoverResp{
			ProjectID:      "p1",
			LeaseTTLSec:    300,
			ConflictPolicy: protocol.ConflictOverwrite,
			Candidates: []protocol.DiscoverCandidate{
				{ANodeID: "a-1", PublicAddr: srv.URL, AccessJWT: "jwt"},
			},
		},
		expiresAt: time.Now().Add(time.Minute),
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Verify claimBatchFromA directly uses /api/v1/claim-batch even when maxCount==1.
	claimed, status, err := ag.claimBatchFromA(ctx, ag.discCache["p1"].resp.Candidates[0], "p1", 1<<30, 300, 1)
	if err != nil || status != http.StatusOK || len(claimed) != 2 {
		t.Fatalf("claimBatchFromA(maxCount=1): len=%d status=%d err=%v", len(claimed), status, err)
	}
	if legacyClaimHits.Load() != 0 {
		t.Fatalf("expected /api/v1/claim-batch to be used instead of legacy /api/v1/claim (legacy hits=%d)", legacyClaimHits.Load())
	}

	// Verify exact workGate slot accounting when 2 items arrive for 1 reserved slot while 1 other slot is busy.
	if !workGate.TryAcquire() {
		t.Fatal("expected 2nd slot to be free")
	}
	// Now InFlight == 2 (1 external worker + 1 reserved slot).
	// Determine slot ownership for all items BEFORE any goroutine finishes (mirrors scanProjectWithLimit).
	slotsHeld := 1
	holds := make([]bool, len(claimed))
	for i := range claimed {
		holdsSlot := i < slotsHeld
		if !holdsSlot {
			holdsSlot = workGate.TryAcquire()
		}
		holds[i] = holdsSlot
	}
	if !holds[0] || holds[1] {
		t.Fatalf("expected only item 0 to hold a slot while gate is full, got holds=%v", holds)
	}
	var releasedCount atomic.Int32
	for _, h := range holds {
		if h {
			workGate.Release()
			releasedCount.Add(1)
		}
	}
	if releasedCount.Load() != 1 {
		t.Fatalf("expected exactly 1 slot release for 1 reserved slot, got %d", releasedCount.Load())
	}
	if got := workGate.InFlight(); got != 1 {
		t.Fatalf("external busy worker slot must remain intact (InFlight=1), got %d", got)
	}
	workGate.Release()
	if got := workGate.InFlight(); got != 0 {
		t.Fatalf("expected InFlight=0 after external worker releases, got %d", got)
	}
}

func TestShouldResumePersistedWithCenterDirectives(t *testing.T) {
	diskA := filepath.Join(t.TempDir(), "diskA")
	diskB := filepath.Join(t.TempDir(), "diskB")

	cfg := Config{
		NodeID:             "nas2sf-test",
		CenterURL:          "https://127.0.0.1:8440",
		CenterToken:        "tok",
		AwaitDiskSelection: true, // Center-managed node with empty local StorageDirs
	}
	cfg.ApplyDefaults()

	ag := &Agent{
		cfg:             &cfg,
		logger:          slog.Default(),
		discCache:       make(map[string]cachedDiscover),
		wakeupCh:        make(chan string, 16),
		projectSchedule: protocol.ScheduleFIFO,
		diskPolicy:      protocol.DiskPolicyRoundRobin,
		maxDiskUsagePct: 95.0,
		diskHealth:      transfer.NewDiskHealthTracker(),
	}

	dlValid := ActiveDownload{
		FileID:    "f1",
		ProjectID: "proj-th",
		DestDir:   filepath.Join(diskA, "proj-th"),
	}

	// 1. Before Center responds (transient startup unreachable), await_disk node must NOT falsely NACK valid persisted downloads.
	if ok, reason := ag.shouldResumePersisted(dlValid); !ok {
		t.Fatalf("expected persisted download to resume when await_disk node has not yet synced Center, got reason=%q", reason)
	}

	// 2. After Center heartbeat syncs storage_dirs + exclusive disk_projects for proj-th:
	ag.applyDirective(&protocol.ReceiverDirective{
		ProjectMode:     "selected",
		AllowedProjects: []string{"proj-th"},
		StorageDirs:     []string{diskA, diskB},
		DiskProjects:    map[string]string{diskA: "proj-th"},
	}, nil)

	// Valid persisted download on assigned exclusive disk resumes cleanly (fixes nas2sf OTA restart NACK bug).
	if ok, reason := ag.shouldResumePersisted(dlValid); !ok {
		t.Fatalf("expected proj-th on diskA to resume after directive sync, got reason=%q", reason)
	}

	// Persisted download whose old disk is no longer allowed for proj-th (now exclusive to diskA) is cleanly rejected.
	dlWrongDisk := ActiveDownload{
		FileID:    "f2",
		ProjectID: "proj-th",
		DestDir:   filepath.Join(diskB, "proj-th"),
	}
	if ok, _ := ag.shouldResumePersisted(dlWrongDisk); ok {
		t.Fatalf("expected proj-th download on non-exclusive diskB to be rejected after exclusive directive")
	}

	// Unsubscribed project is cleanly rejected.
	dlUnsub := ActiveDownload{
		FileID:    "f3",
		ProjectID: "proj-other",
		DestDir:   filepath.Join(diskB, "proj-other"),
	}
	if ok, _ := ag.shouldResumePersisted(dlUnsub); ok {
		t.Fatalf("expected unsubscribed project to be rejected")
	}

	// 3. Static local OnlyProject always blocks other projects even before directive sync.
	agOnly := &Agent{
		cfg: &Config{
			NodeID:             "rx-only",
			OnlyProject:        "proj-only",
			AwaitDiskSelection: true,
		},
		logger:     slog.Default(),
		diskHealth: transfer.NewDiskHealthTracker(),
	}
	if ok, _ := agOnly.shouldResumePersisted(dlValid); ok {
		t.Fatalf("expected static OnlyProject to reject other project")
	}
}

func TestRecordPeerBackpressureIsolatesSingleThrottledPeer(t *testing.T) {
	workGate := NewDynamicGate(100)
	streamGate := NewDynamicGate(100)
	adaptive := NewAdaptiveController(protocol.ConcurrencyAuto, 100, 100, 50, workGate, streamGate)
	initConc := adaptive.Snapshot().EffectiveConcurrent

	ag := &Agent{
		cfg:          &Config{NodeID: "rx-bp"},
		logger:       slog.Default(),
		adaptive:     adaptive,
		discCache:    make(map[string]cachedDiscover),
		peerCooldown: make(map[string]time.Time),
		peerThrottle: make(map[string]time.Time),
	}
	ag.discCache["p1"] = cachedDiscover{
		resp: &protocol.DiscoverResp{
			ProjectID: "p1",
			Candidates: []protocol.DiscoverCandidate{
				{ANodeID: "a-throttled"},
				{ANodeID: "a-healthy"},
			},
		},
		expiresAt: time.Now().Add(time.Minute),
	}

	// 1. One dispatch node returning 503 isolates ONLY that peer without collapsing global concurrency.
	ag.recordPeerBackpressure("p1", "a-throttled")
	if !ag.isPeerThrottled("a-throttled") {
		t.Fatalf("expected a-throttled to be marked throttled")
	}
	if ag.isPeerThrottled("a-healthy") {
		t.Fatalf("a-healthy must not be marked throttled")
	}
	adaptive.RecordBytes(50 << 20)
	snap := adaptive.Evaluate(5*time.Second, initConc, 0)
	if snap.State == "backoff" || snap.EffectiveConcurrent < initConc {
		t.Fatalf("single throttled peer must NOT trigger global backoff while healthy peers remain: %+v", snap)
	}

	// 2. When ALL candidates are throttled, global AIMD backpressure DOES trigger cleanly.
	ag.recordPeerBackpressure("p1", "a-healthy")
	adaptive.RecordBytes(50 << 20)
	snap2 := adaptive.Evaluate(5*time.Second, snap.EffectiveConcurrent, 0)
	if snap2.State != "backoff" || snap2.EffectiveConcurrent >= snap.EffectiveConcurrent {
		t.Fatalf("expected global backoff when all peers are throttled, got %+v", snap2)
	}
}

func TestAPIClientHTTP11PoolAndClaimTimeout(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := pki.InitCA(caCert, caKey, "agentb-h1-api-ca", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}

	cfg := &Config{
		NodeID:      "rx-h1-api",
		CenterURL:   "https://127.0.0.1:8440",
		CenterToken: "tok",
		CACert:      caCert,
		StorageDirs: []string{filepath.Join(dir, "disk")},
		StateDir:    filepath.Join(dir, "state"),
	}
	cfg.ApplyDefaults()
	ag, err := New(cfg, slog.Default())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ag.store.Close()

	tr, ok := ag.getAPIClient().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport on apiClient, got %T", ag.getAPIClient().Transport)
	}
	if tr.ForceAttemptHTTP2 {
		t.Fatalf("expected control-plane apiClient to disable HTTP/2 to avoid HoL blocking")
	}
	if tr.MaxIdleConnsPerHost < 16 {
		t.Fatalf("expected apiClient MaxIdleConnsPerHost >= 16, got %d", tr.MaxIdleConnsPerHost)
	}
	if tr.TLSClientConfig == nil || len(tr.TLSClientConfig.NextProtos) != 1 || tr.TLSClientConfig.NextProtos[0] != "http/1.1" {
		t.Fatalf("expected apiClient ALPN NextProtos=[http/1.1], got %+v", tr.TLSClientConfig)
	}
	if tr.TLSClientConfig.ClientSessionCache == nil {
		t.Fatalf("expected apiClient TLS ClientSessionCache to be enabled")
	}

	// Verify claimBatchFromA bounds stalled dispatch peers via claimRPCTimeout.
	origTimeout := claimRPCTimeout
	claimRPCTimeout = 80 * time.Millisecond
	t.Cleanup(func() { claimRPCTimeout = origTimeout })

	release := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(release)
		slowSrv.Close()
	}()
	ag.apiClient = slowSrv.Client()

	start := time.Now()
	_, _, err = ag.claimBatchFromA(context.Background(), protocol.DiscoverCandidate{
		ANodeID:    "a-slow",
		PublicAddr: slowSrv.URL,
		AccessJWT:  "jwt",
	}, "p1", 1<<30, 300, 16)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded from stalled peer, got %v", err)
	}
	if elapsed > 1*time.Second {
		t.Fatalf("claimBatchFromA took too long to time out: %v", elapsed)
	}
}
