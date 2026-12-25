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

func TestElasticChunkWorkersOrthogonalSizingAndHDDProtection(t *testing.T) {
	// 1. Default cfgChunkConc=1: medium files (<100 MiB) ALWAYS stay single-stream (zero HDD seek overhead).
	if got := computeElasticChunkWorkers(40<<20, 1, 4, 4, 128, 1, 1, 1, protocol.NetProfileHighRTTLossy); got != 1 {
		t.Fatalf("40 MiB medium file with default chunk_conc=1 must stay 1, got %d", got)
	}

	// 2. Scarce 10 GiB huge file (totalInFlight=1, activeLarge=1) on high_rtt_lossy:
	//    - 1 HDD -> capped at 16 sequential 32MiB chunks (HDD protection).
	//    - 2 HDDs -> scales up to 32 chunks to saturate 1 Gbps!
	if got := computeElasticChunkWorkers(10<<30, 1, 4, 4, 100, 1, 1, 1, protocol.NetProfileHighRTTLossy); got != 16 {
		t.Fatalf("10 GiB single file on 1 HDD expected 16 chunks, got %d", got)
	}
	if got := computeElasticChunkWorkers(10<<30, 1, 4, 4, 100, 1, 1, 2, protocol.NetProfileHighRTTLossy); got != 32 {
		t.Fatalf("10 GiB single file on 2 HDDs expected 32 chunks, got %d", got)
	}

	// 3. Scarce 10 GiB huge file on cgnat_fragile (2 HDDs) stays gentle <= 16 chunks.
	if got := computeElasticChunkWorkers(10<<30, 1, 4, 4, 28, 1, 1, 2, protocol.NetProfileCGNATFragile); got != 16 {
		t.Fatalf("10 GiB single file on cgnat_fragile expected 16 chunks, got %d", got)
	}

	// 4. Busy mixed podcast queue (reproduces live b-nas5sf/nas3sf regression!):
	//    200 files in flight (only 10 are >= 100 MiB, 190 are medium), streamLimit=300:
	//    MUST stay single-stream (1) instead of spawning 80 extra TCP sockets & random HDD seeks!
	if got := computeElasticChunkWorkers(120<<20, 1, 4, 4, 300, 200, 10, 1, protocol.NetProfileHighRTTLossy); got != 1 {
		t.Fatalf("busy 200-file mixed podcast queue must keep 120MiB file single-stream (1), got %d", got)
	}
	if got := computeElasticChunkWorkers(120<<20, 1, 4, 4, 28, 28, 3, 1, protocol.NetProfileCGNATFragile); got != 1 {
		t.Fatalf("busy 28-file CGNAT podcast queue must keep 120MiB file single-stream (1), got %d", got)
	}

	// 4b. Scarce 200 MiB files (only 2 files in flight, ample spare streamLimit=64):
	//     STILL elastically chunks to 8 workers so scarce large files saturate 1 Gbps!
	if got := computeElasticChunkWorkers(200<<20, 1, 4, 4, 64, 2, 2, 1, protocol.NetProfileHighRTTLossy); got != 8 {
		t.Fatalf("scarce 2x 200MiB files with 64 streamLimit expected 8 chunks, got %d", got)
	}

	// 5. Explicit legacy cfgChunkConc=4, chunk_size=4 MiB, thresh=16 MiB preserved for 16 MiB file (4 chunks,
	//    verifying chunkSizeMB != chunkThreshMB is handled accurately!).
	if got := computeElasticChunkWorkers(16<<20, 4, 4, 16, 64, 10, 10, 1, protocol.NetProfileStandard); got != 4 {
		t.Fatalf("explicit cfgChunkConc=4 on 16MiB file with chunkSize=4MiB thresh=16MiB must preserve 4 chunks, got %d", got)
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
