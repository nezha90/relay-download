package agentb

import (
	"errors"
	"testing"
	"time"

	"relay-download/internal/protocol"
)

func TestNetTelemetryTrackerSlidingWindowAndMedians(t *testing.T) {
	tr := newNetTelemetryTracker()
	t0 := time.Date(2026, 12, 25, 4, 0, 0, 0, time.UTC)

	// Record 4 TLS handshakes (1 timeout, 3 successes: 150ms, 180ms, 240ms) + 1 parent-canceled (ignored!).
	tr.RecordTLSHandshake(t0, 150*time.Millisecond, nil, false)
	tr.RecordTLSHandshake(t0.Add(time.Second), 180*time.Millisecond, nil, false)
	tr.RecordTLSHandshake(t0.Add(2*time.Second), 240*time.Millisecond, nil, false)
	tr.RecordTLSHandshake(t0.Add(3*time.Second), 2500*time.Millisecond, errors.New("i/o timeout"), false)
	tr.RecordTLSHandshake(t0.Add(4*time.Second), 100*time.Millisecond, errors.New("canceled"), true)

	// Record small file (2 MiB -> MUST be ignored) and three >= 8 MiB files (8, 12, 16 MiB/s -> median 12 MiB/s).
	tr.RecordCompletedFile(t0.Add(5*time.Second), 2<<20, 100*time.Millisecond)
	tr.RecordCompletedFile(t0.Add(6*time.Second), 16<<20, 2*time.Second) // 8 MiB/s
	tr.RecordCompletedFile(t0.Add(7*time.Second), 24<<20, 2*time.Second) // 12 MiB/s
	tr.RecordCompletedFile(t0.Add(8*time.Second), 32<<20, 2*time.Second) // 16 MiB/s

	tr.RecordStreamAttempt(t0.Add(9 * time.Second))
	tr.RecordStreamAttempt(t0.Add(9 * time.Second))
	tr.RecordStallEvict(t0.Add(9 * time.Second))

	snap := tr.Snapshot(t0.Add(10*time.Second), 60<<20, 24, 520.0, "cruising")
	if snap.TLSAttempts != 4 || snap.TLSTimeouts != 1 || snap.TLSTimeoutPct != 25.0 {
		t.Fatalf("unexpected TLS stats: %+v", snap)
	}
	if snap.SingleFlowSamples != 3 || snap.SingleFlowP50Bps != 12<<20 {
		t.Fatalf("expected 3 >=8MiB flow samples with P50=12MiB/s, got %+v", snap)
	}
	if snap.HandshakeRTTP50Ms != 180.0 {
		t.Fatalf("expected RTT P50=180ms, got %.1f", snap.HandshakeRTTP50Ms)
	}
	if snap.StreamAttempts != 2 || snap.StallEvictCount != 1 {
		t.Fatalf("unexpected stream/stall stats: %+v", snap)
	}

	// Verify old TLS counts expire past the 60s sliding window.
	expired := tr.Snapshot(t0.Add(75*time.Second), 0, 24, 520.0, "cruising")
	if expired.TLSAttempts != 0 || expired.TLSTimeouts != 0 || expired.StreamAttempts != 0 {
		t.Fatalf("expected 60s window counters to expire, got %+v", expired)
	}
}

func TestAdaptiveApplyWarmStartOnceAppliesBeforeFirstEvaluateOnly(t *testing.T) {
	wg := NewDynamicGate(128)
	sg := NewDynamicGate(128)
	ac := NewAdaptiveController(protocol.ConcurrencyAuto, 128, 128, 64, wg, sg)
	if ac.Snapshot().EffectiveConcurrent != 76 {
		t.Fatalf("expected default warm start 76, got %d", ac.Snapshot().EffectiveConcurrent)
	}

	// 1. Even after Snapshot() and Configure() (which run on initial heartbeat before first Evaluate!),
	//    learned/profile warm-start (e.g. 22 for cgnat_fragile) MUST override 76 cleanly!
	ac.Configure(protocol.ConcurrencyAuto, 0, 0, 1000, 0)
	ac.ApplyWarmStartOnce(22)
	if got := ac.Snapshot().EffectiveConcurrent; got != 22 || wg.Limit() != 22 {
		t.Fatalf("expected ApplyWarmStartOnce(22) -> 22, got snap=%d gate=%d", got, wg.Limit())
	}

	// 2. Subsequent calls must NOT reset concurrency after it was already applied.
	ac.ApplyWarmStartOnce(40)
	if got := ac.Snapshot().EffectiveConcurrent; got != 22 {
		t.Fatalf("second ApplyWarmStartOnce must be a no-op, got %d", got)
	}

	// 3. After Evaluate has run, ApplyWarmStartOnce must NEVER disturb active tuning.
	wg2 := NewDynamicGate(128)
	sg2 := NewDynamicGate(128)
	ac2 := NewAdaptiveController(protocol.ConcurrencyAuto, 128, 128, 64, wg2, sg2)
	ac2.RecordBytes(400 << 20)
	ac2.Evaluate(10*time.Second, 76, 0)
	before := ac2.Snapshot().EffectiveConcurrent
	ac2.ApplyWarmStartOnce(22)
	if got := ac2.Snapshot().EffectiveConcurrent; got != before {
		t.Fatalf("ApplyWarmStartOnce after Evaluate must be a no-op: before=%d got=%d", before, got)
	}
}
