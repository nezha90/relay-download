package agentb

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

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
	if cfg.StreamConns != 8 {
		t.Fatalf("expected default StreamConns=8, got %d", cfg.StreamConns)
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
