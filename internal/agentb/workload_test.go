package agentb

import (
	"testing"
	"time"

	"relay-download/internal/protocol"
)

func TestWorkloadProfilerByteWeightedMedianImmuneToCompanions(t *testing.T) {
	wp := newWorkloadProfiler()
	t0 := time.Date(2026, 12, 25, 5, 0, 0, 0, time.UTC)

	// 1. Mixed audio + companion metadata (1:1 split of 20 MiB .m4a and 8 KiB .info.json):
	//    Byte-weighted median MUST classify as WorkloadMedium (20 MiB), NOT WorkloadSmall!
	mixed := make([]int64, 0, 64)
	for i := 0; i < 32; i++ {
		mixed = append(mixed, 20<<20, 8<<10)
	}
	wp.RecordClaimedSizes(t0, mixed)
	tier, rep := wp.Classify(t0.Add(5 * time.Second))
	if tier != WorkloadMedium || rep != 20<<20 {
		t.Fatalf("mixed 20MiB+8KiB batch must classify as WorkloadMedium (20MiB), got tier=%s rep=%d", tier, rep)
	}

	// 2. Pure small-file workload (200 KiB images) after previous samples expire -> WorkloadSmall!
	small := make([]int64, 32)
	for i := range small {
		small[i] = 200 << 10
	}
	t1 := t0.Add(3 * time.Minute)
	wp.RecordClaimedSizes(t1, small)
	tier2, rep2 := wp.Classify(t1.Add(time.Second))
	if tier2 != WorkloadSmall || rep2 != 200<<10 {
		t.Fatalf("pure 200KiB dataset must classify as WorkloadSmall, got tier=%s rep=%d", tier2, rep2)
	}

	// 3. Zero-RTT Discover queue hint before any claims exist classifies huge TAR queue immediately.
	wpHint := newWorkloadProfiler()
	wpHint.RecordQueueHint(t0, 3, 30<<30) // 3 x 10 GiB
	htier, hrep := wpHint.Classify(t0.Add(time.Second))
	if htier != WorkloadHuge || hrep != 10<<30 {
		t.Fatalf("queue hint 3x10GiB must classify WorkloadHuge immediately, got tier=%s rep=%d", htier, hrep)
	}
}

func TestDynamicClaimBatchSizing(t *testing.T) {
	// Tiny files (<= 256 KiB) expand batch up to 256 (agent-a max).
	if got := computeDynamicClaimBatch(32, 5000, 5000*(100<<10), WorkloadUnknown, 0); got != 256 {
		t.Fatalf("tiny-file queue expected claim batch 256, got %d", got)
	}
	// Small files (500 KiB) expand batch to 192.
	if got := computeDynamicClaimBatch(32, 1000, 1000*(500<<10), WorkloadSmall, 500<<10); got != 192 {
		t.Fatalf("small-file queue expected claim batch 192, got %d", got)
	}
	// Medium files keep cfgBatch (32).
	if got := computeDynamicClaimBatch(32, 1000, 1000*(25<<20), WorkloadMedium, 25<<20); got != 32 {
		t.Fatalf("medium-file queue expected claim batch 32, got %d", got)
	}
	// Huge files shrink batch to <= 16 to avoid locking excess leases.
	if got := computeDynamicClaimBatch(32, 5, 5*(10<<30), WorkloadHuge, 10<<30); got != 16 {
		t.Fatalf("huge-file queue expected claim batch 16, got %d", got)
	}
}

func TestChunkingStrictlyDisabledByConfigDefaults(t *testing.T) {
	// Even if legacy YAML specifies chunk_concurrency > 1 or max_total_streams > max_concurrent,
	// ApplyDefaults strictly disables Range chunking (1:1 stream-to-file concurrency only).
	cfg := Config{
		MaxConcurrent:    200,
		ChunkConcurrency: 6,
		MaxTotalStreams:  300,
	}
	cfg.ApplyDefaults()
	if cfg.ChunkConcurrency != 1 {
		t.Fatalf("ChunkConcurrency must always be forced to 1 (no chunking), got %d", cfg.ChunkConcurrency)
	}
	if cfg.MaxTotalStreams != 200 {
		t.Fatalf("MaxTotalStreams must match MaxConcurrent (200) with 1:1 streams, got %d", cfg.MaxTotalStreams)
	}
}

func TestAdaptiveSmallFileH2MultiplexingBoostAndRevert(t *testing.T) {
	wg := NewDynamicGate(128)
	sg := NewDynamicGate(128)
	ac := NewAdaptiveController(protocol.ConcurrencyAuto, 128, 128, 64, wg, sg)
	ac.Configure(protocol.ConcurrencyAuto, 0, 0, 1000, 0)
	ac.ApplyNetPolicy(&protocol.NetPolicy{
		Profile:        protocol.NetProfileCGNATFragile,
		WarmStartConc:  16,
		SoftMaxConc:    28,
		StreamProtocol: protocol.StreamProtoH2Pooled,
		H2PoolConns:    10,
	})

	if cap0 := ac.Snapshot().MaxConcurrentCap; cap0 != 28 {
		t.Fatalf("expected cgnat_fragile base SoftMaxConc=28, got %d", cap0)
	}

	// Workload shifts to WorkloadSmall (<2 MiB) on h2_pooled -> logical concurrency ceiling expands to 128
	// while physical TCP connections remain hard-capped at H2PoolConns=10!
	ac.SetWorkloadSmallH2Boost(true)
	if capBoost := ac.Snapshot().MaxConcurrentCap; capBoost != 128 {
		t.Fatalf("expected small-file h2_pooled logical cap=128, got %d", capBoost)
	}

	// Climb cleanly above 28 under small-file boost.
	for i := 0; i < 6; i++ {
		cur := ac.Snapshot()
		ac.RecordBytes(int64(300+i*60) << 20)
		for j := 0; j < 200; j++ {
			ac.RecordCompleted()
		}
		ac.Evaluate(10*time.Second, cur.EffectiveConcurrent, 0)
	}
	if climbed := ac.Snapshot().EffectiveConcurrent; climbed <= 28 {
		t.Fatalf("expected small-file h2_pooled boost to climb above 28, got %d", climbed)
	}

	// Workload shifts back to WorkloadMedium -> cap cleanly reverts to 28 and clamps currentConc!
	ac.SetWorkloadSmallH2Boost(false)
	reverted := ac.Snapshot()
	if reverted.MaxConcurrentCap != 28 || reverted.EffectiveConcurrent > 28 {
		t.Fatalf("reverting from small-file boost must clamp back to SoftMaxConc=28, got %+v", reverted)
	}
}

func TestApplyDirectiveUnpinH2ToH1ImmediatelyClampsSmallH2Boost(t *testing.T) {
	ag, _ := newTestAgentBForIsolation(t)
	// Raise localMaxConc from the isolation helper's 4 to 128 so smallH2Boost expands cleanly to 128.
	ag.workGate = NewDynamicGate(128)
	ag.streamGate = NewDynamicGate(128)
	ag.adaptive = NewAdaptiveController(protocol.ConcurrencyAuto, 128, 128, 64, ag.workGate, ag.streamGate)

	// 1. Pin h2_pooled on cgnat_fragile and enable small-file logical concurrency boost (cap=128).
	ag.applyDirective(&protocol.ReceiverDirective{
		ConcurrencyMode: protocol.ConcurrencyAuto,
		NetPolicy: &protocol.NetPolicy{
			Profile:              protocol.NetProfileCGNATFragile,
			WarmStartConc:        16,
			SoftMaxConc:          28,
			StreamProtocol:       protocol.StreamProtoH2Pooled,
			StreamProtocolLocked: true,
			H2PoolConns:          10,
		},
	}, []string{"proj-1"})
	ag.adaptive.SetWorkloadSmallH2Boost(true)
	if got := ag.adaptive.Snapshot().MaxConcurrentCap; got != 128 {
		t.Fatalf("expected smallH2Boost cap=128 under pinned h2_pooled, got %d", got)
	}
	// Simulate climbing above 10 under small-file boost before un-pinning.
	for i := 0; i < 4; i++ {
		cur := ag.adaptive.Snapshot()
		ag.adaptive.RecordBytes(int64(300+i*60) << 20)
		for j := 0; j < 200; j++ {
			ag.adaptive.RecordCompleted()
		}
		ag.adaptive.Evaluate(10*time.Second, cur.EffectiveConcurrent, 0)
	}
	if before := ag.adaptive.Snapshot().EffectiveConcurrent; before <= 10 {
		t.Fatalf("expected boosted h2_pooled concurrency > 10 before un-pin, got %d", before)
	}

	// 2. Un-pin back to auto h1 (SoftMaxConc=10): applyDirective MUST hot-switch transport to h1
	//    BEFORE clearing smallH2Boost and clamping AdaptiveController to <= 10 on the exact same
	//    heartbeat (zero 10-second window of 128-socket H1 CGNAT dial storm!).
	ag.applyDirective(&protocol.ReceiverDirective{
		ConcurrencyMode: protocol.ConcurrencyAuto,
		NetPolicy: &protocol.NetPolicy{
			Profile:        protocol.NetProfileCGNATFragile,
			WarmStartConc:  8,
			SoftMaxConc:    10,
			StreamProtocol: protocol.StreamProtoH1,
			ConnHint:       protocol.ConnHintSticky,
		},
	}, []string{"proj-1"})
	snap := ag.adaptive.Snapshot()
	if ag.activeStreamProtocol() != protocol.StreamProtoH1 {
		t.Fatalf("expected activeStreamProtocol=h1 after un-pin, got %q", ag.activeStreamProtocol())
	}
	if snap.MaxConcurrentCap != 10 || snap.EffectiveConcurrent > 10 {
		t.Fatalf("un-pinning h2_pooled -> h1 must immediately clear smallH2Boost and clamp cap/conc <= 10, got %+v", snap)
	}
}
