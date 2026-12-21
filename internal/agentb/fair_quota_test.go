package agentb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relay-download/internal/protocol"
	"relay-download/internal/transfer"
)

func TestComputeFairTargetsDiskAutoAndOverrides(t *testing.T) {
	// 1. Default auto by exclusive disk count: 3 disks vs 1 disk out of 200 -> 150 : 50.
	got := computeFairTargets([]string{"proj-a", "proj-b"}, 200, map[string]float64{
		"proj-a": 3,
		"proj-b": 1,
	}, nil)
	if got["proj-a"] != 150 || got["proj-b"] != 50 {
		t.Fatalf("3:1 auto targets = %+v, want proj-a=150 proj-b=50", got)
	}

	// 2. Manual half-and-half override {50, 50} overrides 3:1 disks -> 100 : 100.
	gotHalf := computeFairTargets([]string{"proj-a", "proj-b"}, 200, map[string]float64{
		"proj-a": 3,
		"proj-b": 1,
	}, map[string]int{
		"proj-a": 50,
		"proj-b": 50,
	})
	if gotHalf["proj-a"] != 100 || gotHalf["proj-b"] != 100 {
		t.Fatalf("50:50 override targets = %+v, want 100:100", gotHalf)
	}

	// 3. Relative ratio weights {1, 1} also yield exact 50% / 50%.
	gotRatio := computeFairTargets([]string{"proj-a", "proj-b"}, 200, map[string]float64{
		"proj-a": 4,
		"proj-b": 1,
	}, map[string]int{
		"proj-a": 1,
		"proj-b": 1,
	})
	if gotRatio["proj-a"] != 100 || gotRatio["proj-b"] != 100 {
		t.Fatalf("1:1 override targets = %+v, want 100:100", gotRatio)
	}

	// 4. Custom 70:30 override -> 140 : 60.
	got7030 := computeFairTargets([]string{"proj-a", "proj-b"}, 200, map[string]float64{
		"proj-a": 1,
		"proj-b": 3,
	}, map[string]int{
		"proj-a": 70,
		"proj-b": 30,
	})
	if got7030["proj-a"] != 140 || got7030["proj-b"] != 60 {
		t.Fatalf("70:30 override targets = %+v, want 140:60", got7030)
	}

	// 5. Mixed override (<100): proj-a pinned to 50%, proj-b (2 disks) & proj-c (1 disk) share remaining 50% by disk count.
	gotMixed := computeFairTargets([]string{"proj-a", "proj-b", "proj-c"}, 120, map[string]float64{
		"proj-a": 1,
		"proj-b": 2,
		"proj-c": 1,
	}, map[string]int{
		"proj-a": 50,
	})
	if gotMixed["proj-a"] != 60 || gotMixed["proj-b"] != 40 || gotMixed["proj-c"] != 20 {
		t.Fatalf("mixed <100 targets = %+v, want a=60 b=40 c=20", gotMixed)
	}

	// 6. Mixed override (>=100): unspecified project must never be starved.
	gotMixedHigh := computeFairTargets([]string{"proj-a", "proj-b", "proj-c"}, 120, map[string]float64{
		"proj-a": 1,
		"proj-b": 1,
		"proj-c": 1,
	}, map[string]int{
		"proj-a": 60,
		"proj-b": 60,
	})
	if gotMixedHigh["proj-c"] <= 0 || gotMixedHigh["proj-a"]+gotMixedHigh["proj-b"]+gotMixedHigh["proj-c"] != 120 {
		t.Fatalf("mixed >=100 targets = %+v, expected positive share for proj-c and sum 120", gotMixedHigh)
	}

	// 7. Minimum 1 slot guarantee when capacity >= number of active projects.
	gotMin := computeFairTargets([]string{"proj-a", "proj-b"}, 10, nil, map[string]int{
		"proj-a": 99,
		"proj-b": 1,
	})
	if gotMin["proj-a"] != 9 || gotMin["proj-b"] != 1 {
		t.Fatalf("min-1 guarantee targets = %+v, want 9:1", gotMin)
	}

	// 8. Monotonicity across manualSum = 95 -> 99 -> 100 -> 120 with an auto peer (no 99->100 share cliff).
	shares := map[string]float64{"proj-a": 1, "proj-b": 1}
	prevA := 0
	for _, w := range []int{95, 99, 100, 120} {
		gotW := computeFairTargets([]string{"proj-a", "proj-b"}, 100, shares, map[string]int{"proj-a": w})
		if gotW["proj-a"] < prevA {
			t.Fatalf("non-monotonic target drop at weight=%d: got=%+v prevA=%d", w, gotW, prevA)
		}
		if gotW["proj-b"] < 1 || gotW["proj-a"]+gotW["proj-b"] != 100 {
			t.Fatalf("invalid mixed target at weight=%d: got=%+v", w, gotW)
		}
		prevA = gotW["proj-a"]
	}
}

func TestWritableDiskSharesExclusiveMixedAndWatermarkTransitions(t *testing.T) {
	tmp := t.TempDir()
	disk1 := filepath.Join(tmp, "d1", "relay-delivery")
	disk2 := filepath.Join(tmp, "d2", "relay-delivery")
	disk3 := filepath.Join(tmp, "d3", "relay-delivery")
	disk4 := filepath.Join(tmp, "d4", "relay-delivery")
	for _, d := range []string{disk1, disk2, disk3, disk4} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	ag := &Agent{
		cfg: &Config{
			StorageDirs:     []string{disk1, disk2, disk3, disk4},
			MaxDiskUsagePct: 98,
			ProjectSchedule: protocol.ScheduleFair,
		},
		diskHealth: transfer.NewDiskHealthTracker(),
	}

	// 1. proj-a owns 3 disks (d1,d2,d3), proj-b owns 1 disk (d4) -> 3 : 1.
	ag.applyDirective(&protocol.ReceiverDirective{
		ProjectMode:     "selected",
		AllowedProjects: []string{"proj-a", "proj-b"},
		ProjectSchedule: protocol.ScheduleFair,
		StorageDirs:     []string{disk1, disk2, disk3, disk4},
		MaxDiskUsagePct: 98,
		DiskProjects: map[string]string{
			disk1: "proj-a",
			disk2: "proj-a",
			disk3: "proj-a",
			disk4: "proj-b",
		},
	}, nil)

	eligible, shares := ag.writableDiskShares([]string{"proj-a", "proj-b"})
	if len(eligible) != 2 || shares["proj-a"] != 3 || shares["proj-b"] != 1 {
		t.Fatalf("3:1 writableDiskShares = eligible=%v shares=%+v", eligible, shares)
	}

	// 2. Disabling d1 & d2 dynamically transitions proj-a to 1 writable disk -> 1 : 1.
	ag.applyDirective(&protocol.ReceiverDirective{
		ProjectMode:     "selected",
		AllowedProjects: []string{"proj-a", "proj-b"},
		ProjectSchedule: protocol.ScheduleFair,
		StorageDirs:     []string{disk1, disk2, disk3, disk4},
		DisabledDisks:   []string{disk1, disk2},
		MaxDiskUsagePct: 98,
		DiskProjects: map[string]string{
			disk1: "proj-a",
			disk2: "proj-a",
			disk3: "proj-a",
			disk4: "proj-b",
		},
	}, nil)

	eligible, shares = ag.writableDiskShares([]string{"proj-a", "proj-b"})
	if len(eligible) != 2 || shares["proj-a"] != 1 || shares["proj-b"] != 1 {
		t.Fatalf("1:1 after disable writableDiskShares = eligible=%v shares=%+v", eligible, shares)
	}

	// 3. Mixed exclusive + shared pool: proj-a owns 2 exclusive disks (d1,d2),
	//    proj-b and proj-c share remaining 2 disks (d3,d4) -> 2 : 1 : 1.
	ag.applyDirective(&protocol.ReceiverDirective{
		ProjectMode:     "selected",
		AllowedProjects: []string{"proj-a", "proj-b", "proj-c"},
		ProjectSchedule: protocol.ScheduleFair,
		StorageDirs:     []string{disk1, disk2, disk3, disk4},
		MaxDiskUsagePct: 98,
		DiskProjects: map[string]string{
			disk1: "proj-a",
			disk2: "proj-a",
		},
	}, nil)

	eligible, shares = ag.writableDiskShares([]string{"proj-a", "proj-b", "proj-c"})
	if len(eligible) != 3 || shares["proj-a"] != 2 || shares["proj-b"] != 1 || shares["proj-c"] != 1 {
		t.Fatalf("mixed 2:1:1 writableDiskShares = eligible=%v shares=%+v", eligible, shares)
	}
}

func TestScanFairProjectsWeightedDeficitOverrideAndSpillover(t *testing.T) {
	tmp := t.TempDir()
	disk1 := filepath.Join(tmp, "d1", "relay-delivery")
	disk2 := filepath.Join(tmp, "d2", "relay-delivery")
	disk3 := filepath.Join(tmp, "d3", "relay-delivery")
	disk4 := filepath.Join(tmp, "d4", "relay-delivery")
	for _, d := range []string{disk1, disk2, disk3, disk4} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	payload := []byte("weighted-fair-test-payload")
	sum := sha256.Sum256(payload)
	payloadSHA := hex.EncodeToString(sum[:])

	var (
		mu          sync.Mutex
		queues      = map[string]int{}
		claimedBy   = map[string]int{}
		releaseGate chan struct{}
		fileSeq     atomic.Int64
	)

	mockA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/claim-batch":
			var req protocol.ClaimBatchReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			avail := queues[req.ProjectID]
			take := req.MaxCount
			if take > avail {
				take = avail
			}
			queues[req.ProjectID] = avail - take
			claimedBy[req.ProjectID] += take
			mu.Unlock()
			if take == 0 {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			items := make([]protocol.ClaimResp, 0, take)
			for i := 0; i < take; i++ {
				id := fmt.Sprintf("f-%s-%d", req.ProjectID, fileSeq.Add(1))
				items = append(items, protocol.ClaimResp{
					FileID:         id,
					ProjectID:      req.ProjectID,
					Filename:       id + ".bin",
					Size:           int64(len(payload)),
					SHA256:         payloadSHA,
					LeaseID:        "lease-" + id,
					LeaseToken:     "tok-" + id,
					LeaseExpiresAt: time.Now().Add(5 * time.Minute),
				})
			}
			_ = json.NewEncoder(w).Encode(protocol.ClaimBatchResp{Items: items})
		case "/api/v1/ack-batch":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"results":[]}`))
		default:
			if r.Method == http.MethodGet {
				mu.Lock()
				gate := releaseGate
				mu.Unlock()
				if gate != nil {
					select {
					case <-gate:
					case <-r.Context().Done():
						return
					}
				}
				w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(payload)
				return
			}
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer mockA.Close()

	mockCenter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proj := r.URL.Query().Get("project")
		_ = json.NewEncoder(w).Encode(protocol.DiscoverResp{
			ProjectID:      proj,
			ConflictPolicy: protocol.ConflictOverwrite,
			LeaseTTLSec:    300,
			Candidates: []protocol.DiscoverCandidate{{
				ANodeID:    "a-1",
				PublicAddr: mockA.URL,
				ReadyCount: 100,
				AccessJWT:  "jwt-test",
			}},
		})
	}))
	defer mockCenter.Close()

	st, err := OpenStore(filepath.Join(tmp, "b.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()

	workGate := NewDynamicGate(12)
	streamGate := NewDynamicGate(24)
	ag := &Agent{
		cfg: &Config{
			NodeID:          "b-fair-test",
			CenterURL:       mockCenter.URL,
			CenterToken:     "tok",
			StorageDirs:     []string{disk1, disk2, disk3, disk4},
			MaxConcurrent:   12,
			MaxTotalStreams: 24,
			ClaimBatchSize:  4,
			AckBatchSize:    50,
			ChunkConcurrency: 1,
			MaxDiskUsagePct: 98,
			ProjectSchedule: protocol.ScheduleFair,
			DiskPolicy:      protocol.DiskPolicyRoundRobin,
		},
		store:           st,
		logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		apiClient:       mockCenter.Client(),
		streamClients:   []*http.Client{mockA.Client()},
		workGate:        workGate,
		streamGate:      streamGate,
		adaptive:        NewAdaptiveController(protocol.ConcurrencyManual, 12, 24, 50, workGate, streamGate),
		wakeupCh:        make(chan string, 64),
		ackWakeCh:       make(chan struct{}, 1),
		hbWakeCh:        make(chan struct{}, 1),
		discCache:       make(map[string]cachedDiscover),
		peerCooldown:    make(map[string]time.Time),
		peerThrottle:    make(map[string]time.Time),
		ackPeerBackoff:  make(map[string]ackBackoffState),
		projInFlight:    make(map[string]int),
		projectSchedule: protocol.ScheduleFair,
		diskPolicy:      protocol.DiskPolicyRoundRobin,
		diskHealth:      transfer.NewDiskHealthTracker(),
	}

	runRound := func(weights map[string]int, qA, qB int) map[string]int {
		ag.applyDirective(&protocol.ReceiverDirective{
			ProjectMode:     "selected",
			AllowedProjects: []string{"proj-a", "proj-b"},
			ProjectSchedule: protocol.ScheduleFair,
			ProjectWeights:  weights,
			DiskPolicy:      protocol.DiskPolicyRoundRobin,
			StorageDirs:     []string{disk1, disk2, disk3, disk4},
			MaxDiskUsagePct: 98,
			DiskProjects: map[string]string{
				disk1: "proj-a",
				disk2: "proj-a",
				disk3: "proj-a",
				disk4: "proj-b",
			},
		}, nil)

		mu.Lock()
		queues["proj-a"] = qA
		queues["proj-b"] = qB
		claimedBy = map[string]int{}
		gate := make(chan struct{})
		releaseGate = gate
		mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		ag.scanAllProjects(ctx)

		snap := ag.snapshotProjectInFlight()
		close(gate)
		ag.wg.Wait()
		if after := ag.snapshotProjectInFlight(); len(after) != 0 {
			t.Fatalf("expected zero project in-flight after drain, got %+v", after)
		}
		if ag.workGate.InFlight() != 0 {
			t.Fatalf("expected workGate InFlight=0 after drain, got %d", ag.workGate.InFlight())
		}
		return snap
	}

	// Case 1: Default auto by exclusive disk count (3 disks vs 1 disk) with cap=12 -> 9 : 3.
	if got := runRound(nil, 50, 50); got["proj-a"] != 9 || got["proj-b"] != 3 {
		t.Fatalf("auto 3:1 in-flight = %+v, want proj-a=9 proj-b=3", got)
	}

	// Case 2: Custom 50:50 override despite 3:1 disks -> exact 6 : 6.
	if got := runRound(map[string]int{"proj-a": 50, "proj-b": 50}, 50, 50); got["proj-a"] != 6 || got["proj-b"] != 6 {
		t.Fatalf("custom 50:50 in-flight = %+v, want proj-a=6 proj-b=6", got)
	}

	// Case 3: Work-conserving spillover when proj-a only has 2 queued files -> proj-b borrows remaining 10 slots!
	if got := runRound(nil, 2, 50); got["proj-a"] != 2 || got["proj-b"] != 10 {
		t.Fatalf("spillover in-flight = %+v, want proj-a=2 proj-b=10", got)
	}

	// Case 4: Idle projects in shared pool must NOT dilute active shared-pool project in Pass 2!
	// proj-a owns 2 exclusive disks (d1,d2); proj-b + 8 idle projects share 2 shared disks (d3,d4).
	// Only proj-a and proj-b have ready files -> active share is 2:2 = 6:6 (NOT diluted to 10:2!).
	all10 := []string{"proj-a", "proj-b", "idle-1", "idle-2", "idle-3", "idle-4", "idle-5", "idle-6", "idle-7", "idle-8"}
	ag.applyDirective(&protocol.ReceiverDirective{
		ProjectMode:     "selected",
		AllowedProjects: all10,
		ProjectSchedule: protocol.ScheduleFair,
		DiskPolicy:      protocol.DiskPolicyRoundRobin,
		StorageDirs:     []string{disk1, disk2, disk3, disk4},
		MaxDiskUsagePct: 98,
		DiskProjects: map[string]string{
			disk1: "proj-a",
			disk2: "proj-a",
		},
	}, nil)
	mu.Lock()
	queues = map[string]int{"proj-a": 50, "proj-b": 50}
	claimedBy = map[string]int{}
	gate := make(chan struct{})
	releaseGate = gate
	mu.Unlock()
	ctx4, cancel4 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel4()
	ag.scanAllProjects(ctx4)
	got4 := ag.snapshotProjectInFlight()
	close(gate)
	ag.wg.Wait()
	if got4["proj-a"] != 6 || got4["proj-b"] != 6 {
		t.Fatalf("idle shared-pool projects diluted active project: got %+v, want proj-a=6 proj-b=6", got4)
	}
}
