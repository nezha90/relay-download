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
	ac.Configure(protocol.ConcurrencyManual, 88, 120)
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
