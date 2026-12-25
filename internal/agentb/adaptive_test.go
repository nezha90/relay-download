package agentb

import (
	"context"
	"testing"
	"time"

	"relay-download/internal/protocol"
)

func TestDynamicGateResizeAndCancel(t *testing.T) {
	g := NewDynamicGate(2)
	if !g.TryAcquire() || !g.TryAcquire() {
		t.Fatalf("expected 2 initial acquires to succeed")
	}
	if g.TryAcquire() {
		t.Fatalf("expected 3rd TryAcquire to fail at limit 2")
	}

	// Raising limit immediately unblocks a waiting Acquire.
	done := make(chan error, 1)
	go func() {
		done <- g.Acquire(context.Background())
	}()
	time.Sleep(15 * time.Millisecond)
	g.SetLimit(3)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Acquire after SetLimit(3): %v", err)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for Acquire after SetLimit increase")
	}

	// Context cancellation aborts waiting Acquire cleanly.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := g.Acquire(ctx); err == nil {
		t.Fatalf("expected context deadline error when gate is full")
	}
	g.Release()
	g.Release()
	g.Release()
	if g.InFlight() != 0 {
		t.Fatalf("expected InFlight=0, got %d", g.InFlight())
	}
}

func TestAdaptiveControllerProbeCruiseBackoffAndManual(t *testing.T) {
	wg := NewDynamicGate(100)
	sg := NewDynamicGate(200)
	ac := NewAdaptiveController(protocol.ConcurrencyAuto, 100, 200, 50, wg, sg)

	initSnap := ac.Snapshot()
	if initSnap.EffectiveConcurrent != 60 || initSnap.State != "probing" {
		t.Fatalf("unexpected initial warm-start snap: %+v", initSnap)
	}

	// 1. Saturated + scaling throughput -> probes upward cleanly.
	ac.RecordBytes(100 * 1024 * 1024) // 10 MB/s over 10s
	ac.RecordCompleted()
	s1 := ac.Evaluate(10*time.Second, 58, 0)
	if s1.EffectiveConcurrent <= initSnap.EffectiveConcurrent || s1.State != "probing" {
		t.Fatalf("expected upward probe on baseline epoch, got %+v", s1)
	}

	ac.RecordBytes(160 * 1024 * 1024) // 16 MB/s (+60% raw, +27% EWMA gain!)
	ac.RecordCompleted()
	s2 := ac.Evaluate(10*time.Second, s1.EffectiveConcurrent, 0)
	if s2.EffectiveConcurrent <= s1.EffectiveConcurrent || s2.State != "probing" {
		t.Fatalf("expected continued upward probe on throughput gain, got %+v", s2)
	}

	// 2. Plateau (flat goodput despite higher concurrency) -> parks into cruising at sweetSpot!
	ac.RecordBytes(120 * 1024 * 1024) // pulls EWMA flat (~12.4 vs 12.7 MB/s -> plateau)
	ac.RecordCompleted()
	s3 := ac.Evaluate(10*time.Second, s2.EffectiveConcurrent, 0)
	if s3.State != "cruising" || s3.EffectiveConcurrent != s1.EffectiveConcurrent {
		t.Fatalf("expected plateau cruise at sweetSpot=%d, got %+v", s1.EffectiveConcurrent, s3)
	}

	// 3. HTTP 503 backpressure -> immediate AIMD multiplicative decrease (0.80x).
	ac.RecordBytes(120 * 1024 * 1024)
	ac.RecordBackpressure()
	s4 := ac.Evaluate(10*time.Second, s3.EffectiveConcurrent, 0)
	if s4.State != "backoff" || s4.EffectiveConcurrent >= s3.EffectiveConcurrent {
		t.Fatalf("expected AIMD backoff on 503, got %+v (prev=%d)", s4, s3.EffectiveConcurrent)
	}
	if wg.Limit() != s4.EffectiveConcurrent {
		t.Fatalf("workGate limit (%d) out of sync with adaptive controller (%d)", wg.Limit(), s4.EffectiveConcurrent)
	}

	// 4. Switching to manual mode via Center directive locks exact override cap.
	ac.Configure(protocol.ConcurrencyManual, 88, 120, 1000, 0)
	s5 := ac.Snapshot()
	if s5.Mode != protocol.ConcurrencyManual || s5.EffectiveConcurrent != 88 || s5.EffectiveStreams != 120 {
		t.Fatalf("unexpected manual override snapshot: %+v", s5)
	}
}

func TestAdaptiveStepsDownFromMaxCapOnSevereGoodputCollapseAndRecovers(t *testing.T) {
	wg := NewDynamicGate(300)
	sg := NewDynamicGate(600)
	ac := NewAdaptiveController(protocol.ConcurrencyAuto, 300, 600, 64, wg, sg)

	// Climb cleanly to maxCap=300 at ~100 MB/s (1000 MB per 10s).
	for i := 0; i < 6; i++ {
		snap := ac.Snapshot()
		ac.RecordBytes(int64(700+i*80) * 1024 * 1024)
		ac.RecordCompleted()
		ac.Evaluate(10*time.Second, snap.EffectiveConcurrent, 0)
	}
	top := ac.Snapshot()
	if top.EffectiveConcurrent != 300 || top.State != "cruising" {
		t.Fatalf("expected cruising at 300/300, got %+v", top)
	}

	// Simulate severe WAN packet-loss collapse down to ~15 MB/s (150 MB per 10s) with zero 503s.
	var after AdaptiveSnapshot
	for i := 0; i < 4; i++ {
		ac.RecordBytes(150 * 1024 * 1024)
		ac.RecordCompleted()
		after = ac.Evaluate(10*time.Second, 290, 0)
	}
	if after.EffectiveConcurrent >= 240 {
		t.Fatalf("expected proactive step-down from 300 on >45%% collapse, got %+v", after)
	}

	// Simulate congestion clearing: after cooldown + periodic re-probe, controller climbs back to 300.
	for i := 0; i < 15; i++ {
		cur := ac.Snapshot()
		ac.RecordBytes(int64(800+i*40) * 1024 * 1024)
		ac.RecordCompleted()
		ac.Evaluate(10*time.Second, cur.EffectiveConcurrent, 0)
	}
	recovered := ac.Snapshot()
	if recovered.EffectiveConcurrent != 300 {
		t.Fatalf("expected controller to recover back to 300 after congestion clears, got %+v", recovered)
	}
}

func TestAdaptiveHighErrsResistsTransientLossWhileBackingOffOnErrorStorm(t *testing.T) {
	wg := NewDynamicGate(300)
	sg := NewDynamicGate(450)
	ac := NewAdaptiveController(protocol.ConcurrencyAuto, 300, 450, 64, wg, sg)
	startConc := ac.Snapshot().EffectiveConcurrent

	// 1. Transient WAN loss glitches (10 errors vs 25 completions) must NOT trigger backoff death spiral.
	ac.RecordBytes(100 << 20)
	for i := 0; i < 25; i++ {
		ac.RecordCompleted()
	}
	for i := 0; i < 10; i++ {
		ac.RecordError()
	}
	s1 := ac.Evaluate(10*time.Second, startConc, 0)
	if s1.State == "backoff" || s1.EffectiveConcurrent < startConc {
		t.Fatalf("transient WAN errors should not collapse concurrency: %+v (start=%d)", s1, startConc)
	}

	// 2. Sustained severe error storm (>=16 errors and >50% of completions) must still trigger AIMD backoff.
	ac.RecordBytes(20 << 20)
	for i := 0; i < 20; i++ {
		ac.RecordCompleted()
	}
	for i := 0; i < 16; i++ {
		ac.RecordError()
	}
	s2 := ac.Evaluate(10*time.Second, s1.EffectiveConcurrent, 0)
	if s2.State != "backoff" || s2.EffectiveConcurrent >= s1.EffectiveConcurrent {
		t.Fatalf("severe error storm must trigger AIMD backoff: %+v (prev=%d)", s2, s1.EffectiveConcurrent)
	}
}

func TestAdaptiveBelowCapCongestionDoesNotEscalateAndEscapesCollapse(t *testing.T) {
	wg := NewDynamicGate(128)
	sg := NewDynamicGate(128)
	ac := NewAdaptiveController(protocol.ConcurrencyAuto, 128, 128, 64, wg, sg)

	// Warm-start at 76, establish 60 MiB/s baseline, hit plateau to park in cruising at 76 (< 128).
	ac.RecordBytes(600 << 20)
	ac.RecordCompleted()
	s1 := ac.Evaluate(10*time.Second, 74, 0) // 76 -> 90
	ac.RecordBytes(580 << 20)
	ac.RecordCompleted()
	s2 := ac.Evaluate(10*time.Second, s1.EffectiveConcurrent, 0) // plateau -> park at 76
	if s2.State != "cruising" || s2.EffectiveConcurrent != 76 {
		t.Fatalf("expected cruising at 76/128, got %+v", s2)
	}

	// 1. Moderate sustained dip (~45 MiB/s < 85% of 60 MiB/s) MUST NEVER escalate concurrency above 76!
	for i := 0; i < 4; i++ {
		ac.RecordBytes(440 << 20)
		ac.RecordCompleted()
		cur := ac.Evaluate(10*time.Second, ac.Snapshot().EffectiveConcurrent, 0)
		if cur.EffectiveConcurrent > 76 {
			t.Fatalf("BUG REGRESSION: throughput dip escalated concurrency %d > 76 (epoch %d, %+v)", cur.EffectiveConcurrent, i, cur)
		}
	}

	// 2. Severe congestion collapse (< 55% of bestGoodput) BELOW maxCap (e.g. 64 < 128) MUST proactively step down.
	wg2 := NewDynamicGate(128)
	sg2 := NewDynamicGate(128)
	ac2 := NewAdaptiveController(protocol.ConcurrencyAuto, 128, 128, 64, wg2, sg2)
	ac2.RecordBytes(600 << 20)
	ac2.Evaluate(10*time.Second, 76, 0)
	ac2.RecordBytes(590 << 20)
	parked := ac2.Evaluate(10*time.Second, ac2.Snapshot().EffectiveConcurrent, 0)
	if parked.State != "cruising" || parked.EffectiveConcurrent != 76 {
		t.Fatalf("expected cruising at 76, got %+v", parked)
	}
	for i := 0; i < 4; i++ {
		ac2.RecordBytes(100 << 20) // ~10 MiB/s collapse
		ac2.Evaluate(10*time.Second, 74, 0)
	}
	if after := ac2.Snapshot(); after.EffectiveConcurrent >= 60 {
		t.Fatalf("expected below-cap congestion collapse to step down well below 76, got %+v", after)
	}
}

func TestAdaptiveUnderUtilizedCongestionStepsDownWhileLightQueueDoesNot(t *testing.T) {
	// 1. Under-utilized congestion stall (inFlight=30 of 76, util=0.39 < 0.65) with severe collapse MUST step down.
	wg := NewDynamicGate(128)
	sg := NewDynamicGate(128)
	ac := NewAdaptiveController(protocol.ConcurrencyAuto, 128, 128, 64, wg, sg)
	ac.RecordBytes(600 << 20)
	ac.Evaluate(10*time.Second, 76, 0)
	ac.RecordBytes(590 << 20)
	ac.Evaluate(10*time.Second, ac.Snapshot().EffectiveConcurrent, 0) // parked at 76

	for i := 0; i < 4; i++ {
		ac.RecordBytes(80 << 20) // severe collapse
		ac.Evaluate(10*time.Second, 30, 0)
	}
	if after := ac.Snapshot(); after.EffectiveConcurrent >= 60 {
		t.Fatalf("expected congested partial-utilization stall to step down from 76, got %+v", after)
	}

	// 2. Truly light/draining queue (inFlight=2 < minConc) must NOT collapse concurrency.
	wg2 := NewDynamicGate(128)
	sg2 := NewDynamicGate(128)
	ac2 := NewAdaptiveController(protocol.ConcurrencyAuto, 128, 128, 64, wg2, sg2)
	ac2.RecordBytes(600 << 20)
	ac2.Evaluate(10*time.Second, 76, 0)
	ac2.RecordBytes(590 << 20)
	ac2.Evaluate(10*time.Second, ac2.Snapshot().EffectiveConcurrent, 0) // parked at 76

	for i := 0; i < 6; i++ {
		ac2.RecordBytes(5 << 20)
		ac2.Evaluate(10*time.Second, 2, 0)
	}
	if after := ac2.Snapshot(); after.EffectiveConcurrent != 76 {
		t.Fatalf("light queue (inFlight=2) must not collapse concurrency, got %+v", after)
	}
}

func TestAdaptiveDownwardTrimRescuesCongestedWarmStartAndRestoresOnDrop(t *testing.T) {
	// 1. Link warm-starts congested at 76 (35 MiB/s), where lowering concurrency actually boosts speed to 60 MiB/s.
	wg := NewDynamicGate(128)
	sg := NewDynamicGate(128)
	ac := NewAdaptiveController(protocol.ConcurrencyAuto, 128, 128, 64, wg, sg)

	// Epoch 1..2: 76 -> 90 drops -> parks in cruising at 76.
	ac.RecordBytes(350 << 20)
	ac.Evaluate(10*time.Second, 76, 0)
	ac.RecordBytes(300 << 20)
	sPark := ac.Evaluate(10*time.Second, ac.Snapshot().EffectiveConcurrent, 0)
	if sPark.State != "cruising" || sPark.EffectiveConcurrent != 76 {
		t.Fatalf("expected cruising at 76, got %+v", sPark)
	}

	// Flat cruise for 6 epochs -> triggers downward trim (-12% -> 66).
	for i := 0; i < 6; i++ {
		ac.RecordBytes(340 << 20)
		ac.Evaluate(10*time.Second, 74, 0)
	}
	sTrim := ac.Snapshot()
	if sTrim.EffectiveConcurrent >= 76 || sTrim.State != "probing" {
		t.Fatalf("expected downward trim probe below 76 after flat cruise, got %+v", sTrim)
	}

	// Lower concurrency boosts throughput -> controller keeps trimming down toward congestion-free sweet spot!
	prev := sTrim.EffectiveConcurrent
	for i := 0; i < 3; i++ {
		ac.RecordBytes(int64(480+i*80) << 20)
		cur := ac.Evaluate(10*time.Second, prev, 0)
		if cur.EffectiveConcurrent >= prev {
			t.Fatalf("expected continued downward trim while throughput rises on relief: prev=%d cur=%+v", prev, cur)
		}
		prev = cur.EffectiveConcurrent
	}

	// 2. When downward trim reduces throughput >3%, controller MUST immediately restore prior concurrency.
	wg2 := NewDynamicGate(128)
	sg2 := NewDynamicGate(128)
	ac2 := NewAdaptiveController(protocol.ConcurrencyAuto, 128, 128, 64, wg2, sg2)
	ac2.RecordBytes(500 << 20)
	ac2.Evaluate(10*time.Second, 76, 0)
	ac2.RecordBytes(490 << 20)
	ac2.Evaluate(10*time.Second, ac2.Snapshot().EffectiveConcurrent, 0) // parked at 76
	for i := 0; i < 6; i++ {
		ac2.RecordBytes(495 << 20)
		ac2.Evaluate(10*time.Second, 74, 0)
	}
	trimmed := ac2.Snapshot()
	if trimmed.EffectiveConcurrent >= 76 {
		t.Fatalf("expected trim start below 76, got %+v", trimmed)
	}
	ac2.RecordBytes(350 << 20) // drops >3% -> must restore 76!
	restored := ac2.Evaluate(10*time.Second, trimmed.EffectiveConcurrent, 0)
	if restored.EffectiveConcurrent != 76 || restored.State != "cruising" {
		t.Fatalf("expected immediate restore to 76 on trim speed drop, got %+v", restored)
	}
}

func TestAdaptiveSoftBandwidthCeilingFineTuneBreakoutAndHardRateLinkage(t *testing.T) {
	// 1. Inside 85%..115% of 1000 Mbps (106.25..143.75 MB/s), upward step shrinks to fine-tune (<=6).
	wg := NewDynamicGate(200)
	sg := NewDynamicGate(400)
	ac := NewAdaptiveController(protocol.ConcurrencyAuto, 200, 400, 64, wg, sg)
	// Warm-start is 120. Record 115 MB/s (920 Mbps -> in 85%..115% of 1000 Mbps).
	ac.RecordBytes(1150 * 1000 * 1000) // 115 MB/s over 10s
	s1 := ac.Evaluate(10*time.Second, 118, 0)
	stepInBand := s1.EffectiveConcurrent - 120
	if stepInBand < 2 || stepInBand > 6 {
		t.Fatalf("expected micro fine-tune step [2..6] inside 1Gbps soft band, got +%d (%+v)", stepInBand, s1)
	}

	// 2. Breakout on 2.5G/10G link: if real throughput crosses 1150 Mbps (>143.75 MB/s), controller
	//    must NOT cap speed and must resume normal fast climbing (+18%).
	ac.RecordBytes(2200 * 1000 * 1000) // 220 MB/s (~1.76 Gbps, EWMA -> ~162 MB/s > 143.75 MB/s)
	s2 := ac.Evaluate(10*time.Second, s1.EffectiveConcurrent, 0)
	stepBreakout := s2.EffectiveConcurrent - s1.EffectiveConcurrent
	if stepBreakout <= 6 {
		t.Fatalf("expected normal fast climb breakout above 1.15 Gbps, got +%d (%+v)", stepBreakout, s2)
	}

	// 3. Hard rate_limit_mbps linkage: with 50 MiB/s hard limit, controller enters soft fine-tune at 45+ MiB/s
	//    even when target_bandwidth_mbps is 1000 Mbps.
	wg2 := NewDynamicGate(200)
	sg2 := NewDynamicGate(400)
	ac2 := NewAdaptiveController(protocol.ConcurrencyAuto, 200, 400, 64, wg2, sg2)
	ac2.Configure(protocol.ConcurrencyAuto, 0, 0, 1000, 50)
	ac2.RecordBytes(490 << 20) // 49 MiB/s (>= 85% of 50 MiB/s hard cap)
	sr := ac2.Evaluate(10*time.Second, 118, 0)
	if sr.EffectiveConcurrent-120 > 6 {
		t.Fatalf("expected fine-tune step when hitting 50 MiB/s hard rate limit, got +%d (%+v)", sr.EffectiveConcurrent-120, sr)
	}
}

func TestAdaptiveDownwardTrimDoesNotRatchetDownUnderEWMALag(t *testing.T) {
	// Regression test for live T+0 finding:
	// A real -6% speed drop (e.g. 50 -> 47 MiB/s) looks like only -2.7% in 0.45-weighted EWMA
	// (0.45*47 + 0.55*50 = 48.65 = 0.973 >= 0.97), which previously falsely accepted every trim
	// and ratcheted concurrency down repeatedly (28 -> 23 -> 19 -> 13) while never re-probing up.
	wg := NewDynamicGate(128)
	sg := NewDynamicGate(128)
	ac := NewAdaptiveController(protocol.ConcurrencyAuto, 128, 128, 64, wg, sg)

	// Park in cruising at 76 with steady 50 MiB/s.
	ac.RecordBytes(500 << 20)
	ac.Evaluate(10*time.Second, 76, 0)
	ac.RecordBytes(500 << 20)
	parked := ac.Evaluate(10*time.Second, ac.Snapshot().EffectiveConcurrent, 0)
	if parked.State != "cruising" || parked.EffectiveConcurrent != 76 {
		t.Fatalf("expected cruising at 76, got %+v", parked)
	}

	// Cruise flat for 6 epochs -> triggers downward trim below 76.
	for i := 0; i < 6; i++ {
		ac.RecordBytes(500 << 20)
		ac.Evaluate(10*time.Second, 74, 0)
	}
	trimSnap := ac.Snapshot()
	if trimSnap.EffectiveConcurrent >= 76 {
		t.Fatalf("expected downward trim start below 76, got %+v", trimSnap)
	}

	// Simulate real -6% throughput loss (50 -> 47 MiB/s): EWMA is ~48.65 (>= 0.97*50)
	// but raw goodput is 47 (< 0.97*50) -> MUST reject trim and immediately restore 76!
	ac.RecordBytes(470 << 20)
	after := ac.Evaluate(10*time.Second, trimSnap.EffectiveConcurrent, 0)
	if after.EffectiveConcurrent != 76 || after.State != "cruising" {
		t.Fatalf("EWMA lag must not mask real -6%% speed drop during trim: got %+v", after)
	}

	// Also verify: after a successful flat trim, the next 6-epoch cycle probes UPWARD (not downward again)
	// because trimCooldownEpochs (18) > reprobeEpochs (6).
	wg2 := NewDynamicGate(128)
	sg2 := NewDynamicGate(128)
	ac2 := NewAdaptiveController(protocol.ConcurrencyAuto, 128, 128, 64, wg2, sg2)
	ac2.RecordBytes(500 << 20)
	ac2.Evaluate(10*time.Second, 76, 0)
	ac2.RecordBytes(500 << 20)
	ac2.Evaluate(10*time.Second, ac2.Snapshot().EffectiveConcurrent, 0) // cruising at 76
	for i := 0; i < 6; i++ {
		ac2.RecordBytes(500 << 20)
		ac2.Evaluate(10*time.Second, 74, 0)
	}
	trimmedConc := ac2.Snapshot().EffectiveConcurrent
	ac2.RecordBytes(500 << 20) // flat 100% -> accepts trimmedConc
	accepted := ac2.Evaluate(10*time.Second, trimmedConc, 0)
	if accepted.EffectiveConcurrent != trimmedConc || accepted.State != "cruising" {
		t.Fatalf("expected flat trim acceptance at %d, got %+v", trimmedConc, accepted)
	}
	for i := 0; i < 6; i++ {
		ac2.RecordBytes(500 << 20)
		ac2.Evaluate(10*time.Second, trimmedConc, 0)
	}
	nextProbe := ac2.Snapshot()
	if nextProbe.EffectiveConcurrent <= trimmedConc || nextProbe.State != "probing" {
		t.Fatalf("expected upward re-probe (not another downward trim) 6 epochs after accepted trim: trimmed=%d next=%+v", trimmedConc, nextProbe)
	}
}

func TestAdaptiveLeftOfKneeFailedTrimPivotsUpwardAndNeverDeadlocks(t *testing.T) {
	// 1. Reproduce live b-nas5sf & nas3sf deadlock:
	//    Historical peak was 100 MiB/s; per-flow speed drops to 1 MiB/s so at conc=46 throughput
	//    is 46 MiB/s (between 55% and 85% of peak? Here let's test 60 MiB/s = 60% of 100 MiB/s).
	//    After 3 epochs lowGoodputStreak triggers downward trim 60 -> 51 -> speed drops 60 -> 51 MiB/s.
	//    Controller MUST immediately pivot UPWARD (>60) and climb toward 100 MiB/s instead of
	//    repeating downward trims every 30s while permanently locked out of upward probing!
	wg := NewDynamicGate(200)
	sg := NewDynamicGate(200)
	ac := NewAdaptiveController(protocol.ConcurrencyAuto, 200, 200, 64, wg, sg)
	ac.Configure(protocol.ConcurrencyAuto, 0, 0, 1000, 0)
	ac.ApplyNetPolicy(&protocol.NetPolicy{WarmStartConc: 60})

	// Seed bestGoodput = 100 MiB/s and park in cruising at 60.
	ac.RecordBytes(1000 << 20)
	ac.Evaluate(10*time.Second, 60, 0)
	ac.RecordBytes(600 << 20) // plateau -> cruising at 60 (ewma ~82)
	ac.Evaluate(10*time.Second, ac.Snapshot().EffectiveConcurrent, 0)
	if ac.Snapshot().State != "cruising" || ac.Snapshot().EffectiveConcurrent != 60 {
		t.Fatalf("expected cruising at 60, got %+v", ac.Snapshot())
	}

	// Simulate per-flow speed = 1.0 MiB/s per flow (linear in concurrency up to 100 MiB/s):
	// 3 epochs at 60 MiB/s (< 85% of 100 MiB/s) -> triggers downward trim to 51.
	var snap AdaptiveSnapshot
	for i := 0; i < 4; i++ {
		c := ac.Snapshot().EffectiveConcurrent
		ac.RecordBytes(int64(c) * 10 << 20)
		snap = ac.Evaluate(10*time.Second, c, 0)
		if snap.State == "probing" && snap.EffectiveConcurrent < 60 {
			break
		}
	}
	if snap.EffectiveConcurrent >= 60 {
		t.Fatalf("expected moderate dip to test downward trim below 60 first, got %+v", snap)
	}

	// Next epoch at trimmed concurrency (51): speed drops linearly to 51 MiB/s ->
	// MUST reject trim, set trimCooldownEpochs, and IMMEDIATELY pivot UPWARD above 60!
	ac.RecordBytes(int64(snap.EffectiveConcurrent) * 10 << 20)
	rebound := ac.Evaluate(10*time.Second, snap.EffectiveConcurrent, 0)
	if rebound.EffectiveConcurrent <= 60 || rebound.State != "probing" {
		t.Fatalf("failed downward trim below 85%% peak must pivot upward above 60, got %+v", rebound)
	}

	// Continue running 6 linear epochs -> MUST climb smoothly >= 95 instead of trapping!
	for i := 0; i < 6; i++ {
		c := ac.Snapshot().EffectiveConcurrent
		bps := min(c, 100)
		ac.RecordBytes(int64(bps) * 10 << 20)
		snap = ac.Evaluate(10*time.Second, c, 0)
	}
	if snap.EffectiveConcurrent < 95 {
		t.Fatalf("expected controller to climb smoothly >= 95 after left-of-knee pivot, got %+v", snap)
	}

	// 2. Negative spec: flat ISP cap at 60 MiB/s (neither lower nor higher concurrency beats 60)
	//    after a failed trim MUST NOT falsely climb using the dipped trim EWMA!
	wg2 := NewDynamicGate(200)
	sg2 := NewDynamicGate(200)
	ac2 := NewAdaptiveController(protocol.ConcurrencyAuto, 200, 200, 64, wg2, sg2)
	ac2.Configure(protocol.ConcurrencyAuto, 0, 0, 1000, 0)
	ac2.ApplyNetPolicy(&protocol.NetPolicy{WarmStartConc: 60})
	ac2.RecordBytes(1000 << 20)
	ac2.Evaluate(10*time.Second, 60, 0)
	ac2.RecordBytes(600 << 20)
	ac2.Evaluate(10*time.Second, ac2.Snapshot().EffectiveConcurrent, 0)
	for i := 0; i < 4; i++ {
		c := ac2.Snapshot().EffectiveConcurrent
		ac2.RecordBytes(600 << 20)
		snap = ac2.Evaluate(10*time.Second, c, 0)
		if snap.EffectiveConcurrent < 60 {
			break
		}
	}
	// Trimmed conc (51) gives 51 MiB/s -> rebounds to 71
	ac2.RecordBytes(510 << 20)
	reb2 := ac2.Evaluate(10*time.Second, snap.EffectiveConcurrent, 0)
	if reb2.EffectiveConcurrent <= 60 {
		t.Fatalf("expected upward rebound above 60, got %+v", reb2)
	}
	// At 71, ISP flat cap STILL yields only 60 MiB/s (0% gain over pre-trim 60 MiB/s baseline!)
	// -> MUST recognize plateau and park cleanly back at 60 (NOT falsely climb to 84!).
	ac2.RecordBytes(600 << 20)
	afterCap := ac2.Evaluate(10*time.Second, reb2.EffectiveConcurrent, 0)
	if afterCap.EffectiveConcurrent != 60 || afterCap.State != "cruising" {
		t.Fatalf("flat ISP cap after upward pivot must park cleanly at 60 (no false climb), got %+v", afterCap)
	}

	// 3. Negative spec: while trimCooldownEpochs > 0, sustained 60% of peak MUST NOT loop downward
	//    trims every 30s; instead periodic upward re-probe runs at epoch 6.
	for i := 0; i < 6; i++ {
		c := ac2.Snapshot().EffectiveConcurrent
		ac2.RecordBytes(600 << 20)
		afterCap = ac2.Evaluate(10*time.Second, c, 0)
		if afterCap.EffectiveConcurrent < 60 {
			t.Fatalf("must not re-trigger downward trim inside trimCooldownEpochs (epoch %d): %+v", i+1, afterCap)
		}
	}
	if afterCap.EffectiveConcurrent <= 60 || afterCap.State != "probing" {
		t.Fatalf("expected upward re-probe at epoch 6 despite lowGoodputStreak > 0 during trimCooldown: %+v", afterCap)
	}
}

func TestAdaptiveSoftBandNoChainTrimOnJitter(t *testing.T) {
	// Reproduces live nas2sf regression: at 108 MiB/s (inside 85..115% of 1000 Mbps soft band),
	// a +4% WAN jitter tick (108 -> 112 MiB/s) during periodic downward trim MUST accept at most
	// ONE trim step and park in cruising with 3-min trimCooldown (NEVER chain-cut 115->103->92->82).
	wg := NewDynamicGate(128)
	sg := NewDynamicGate(128)
	ac := NewAdaptiveController(protocol.ConcurrencyAuto, 128, 128, 64, wg, sg)
	ac.Configure(protocol.ConcurrencyAuto, 0, 0, 1000, 0)
	ac.ApplyNetPolicy(&protocol.NetPolicy{WarmStartConc: 128})

	// Cruise at 128 pulling 108 MiB/s (~906 Mbps, inside soft band [850..1150 Mbps]).
	ac.RecordBytes(1080 << 20)
	ac.Evaluate(10*time.Second, 128, 0)
	for i := 0; i < 6; i++ {
		ac.RecordBytes(1080 << 20)
		ac.Evaluate(10*time.Second, 128, 0)
	}
	trimmed := ac.Snapshot()
	if trimmed.EffectiveConcurrent >= 128 || trimmed.State != "probing" {
		t.Fatalf("expected periodic single-step trim below 128, got %+v", trimmed)
	}

	// Next epoch at trimmed concurrency gets a +4% WAN jitter spike (112 MiB/s):
	// MUST accept trimmed conc and enter cruising (NO second consecutive downward cut!).
	ac.RecordBytes(1120 << 20)
	after := ac.Evaluate(10*time.Second, trimmed.EffectiveConcurrent, 0)
	if after.State != "cruising" || after.EffectiveConcurrent != trimmed.EffectiveConcurrent {
		t.Fatalf("inSoftBand +4%% jitter must NOT chain-cut further: trimmed=%d after=%+v", trimmed.EffectiveConcurrent, after)
	}
}

func TestAdaptiveInSoftBandUpwardReprobeNotStarvedByDownwardTrim(t *testing.T) {
	// Negative spec: inside inSoftBand (reprobeEpochs=18), post-trim trimCooldownEpochs MUST be
	// strictly > 18 (24) so upward reprobe at epoch 18 fires instead of being permanently starved
	// by downward trim winning every 18 epochs.
	wg := NewDynamicGate(128)
	sg := NewDynamicGate(128)
	ac := NewAdaptiveController(protocol.ConcurrencyAuto, 128, 128, 64, wg, sg)
	ac.ConfigureWithPolicy(protocol.ConcurrencyAuto, 0, false, 0, 1000, 0, &protocol.NetPolicy{
		Profile:       protocol.NetProfileStandard,
		WarmStartConc: 80,
	})

	// Seed cruising inside soft band (~108 MiB/s = 906 Mbps, within [850..1150 Mbps]).
	ac.RecordBytes(1080 << 20)
	ac.Evaluate(10*time.Second, 80, 0)
	// Trigger plateau -> cruising at 80.
	ac.RecordBytes(1080 << 20)
	ac.Evaluate(10*time.Second, ac.Snapshot().EffectiveConcurrent, 0)
	// Run 6 flat cruising epochs -> triggers downward trim (80 -> 72).
	var snap AdaptiveSnapshot
	for i := 0; i < 6; i++ {
		c := ac.Snapshot().EffectiveConcurrent
		ac.RecordBytes(1080 << 20)
		snap = ac.Evaluate(10*time.Second, c, 0)
	}
	if snap.State != "probing" || snap.EffectiveConcurrent >= 80 {
		t.Fatalf("expected downward trim below 80, got %+v", snap)
	}
	trimmedConc := snap.EffectiveConcurrent
	// Accept downward trim (flat 108 MiB/s -> cruising at trimmedConc with trimCooldownEpochs=24).
	ac.RecordBytes(1080 << 20)
	snap = ac.Evaluate(10*time.Second, trimmedConc, 0)
	if snap.State != "cruising" || snap.EffectiveConcurrent != trimmedConc {
		t.Fatalf("expected accepted trim cruising at %d, got %+v", trimmedConc, snap)
	}

	// Run 18 flat cruising epochs inside inSoftBand: epoch 18 MUST probe UPWARD (> trimmedConc),
	// NOT trim downward again!
	probedUp := false
	for i := 0; i < 18; i++ {
		c := ac.Snapshot().EffectiveConcurrent
		ac.RecordBytes(1080 << 20)
		snap = ac.Evaluate(10*time.Second, c, 0)
		if snap.EffectiveConcurrent < trimmedConc {
			t.Fatalf("downward trim starved upward reprobe at cruising epoch %d: %+v", i+1, snap)
		}
		if snap.State == "probing" && snap.EffectiveConcurrent > trimmedConc {
			probedUp = true
			break
		}
	}
	if !probedUp {
		t.Fatalf("expected inSoftBand upward reprobe to fire by epoch 18, final=%+v", snap)
	}
}
