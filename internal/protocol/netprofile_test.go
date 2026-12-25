package protocol

import (
	"testing"
	"time"
)

func TestClassifyNetProfile_OrthogonalProfilesAndHysteresis(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 4, 0, 0, 0, time.UTC)

	// 1. Cold start -> CGNAT fragile (small port block 1800 + 22% TLS timeout + fast single flow 12 MiB/s).
	s1 := ClassifyNetProfile(NetProfileSnapshot{}, NetObservation{
		Now:               t0,
		EgressIP:          "36.34.5.128",
		EgressPortSpan:    1800,
		EgressPortSamples: 12,
		Telemetry: &NetTelemetry{
			TLSAttempts:       20,
			TLSTimeouts:       4,
			TLSTimeoutPct:     20.0,
			SingleFlowP50Bps:  12 << 20,
			SingleFlowSamples: 8,
			HandshakeRTTP50Ms: 185,
			ActiveSpeedBps:    60 << 20,
			SweetSpot:         22,
			AdaptiveState:     "cruising",
		},
	}, 1000)
	if s1.Profile != NetProfileCGNATFragile || s1.Confidence != "high" {
		t.Fatalf("expected high-confidence cgnat_fragile, got %+v", s1)
	}
	if s1.LearnedSweetSpot != 22 {
		t.Fatalf("expected LearnedSweetSpot=22, got %d", s1.LearnedSweetSpot)
	}
	pol := BuildNetPolicy(s1, 0)
	if pol.WarmStartConc != 22 || pol.SoftMaxConc != 32 || pol.DialRatePerSec != 5.0 || pol.IdleConnTimeoutSec != 25 || pol.ConnHint != ConnHintSticky {
		t.Fatalf("unexpected cgnat_fragile policy: %+v", pol)
	}

	// 2. Hysteresis anti-flap: 1 or 2 clean windows must NOT exit cgnat_fragile prematurely (requires 3).
	cleanObs := func(at time.Time) NetObservation {
		return NetObservation{
			Now:               at,
			EgressIP:          "36.34.5.128",
			EgressPortSpan:    28000,
			EgressPortSamples: 12,
			Telemetry: &NetTelemetry{
				TLSAttempts:       15,
				TLSTimeouts:       0,
				TLSTimeoutPct:     0,
				SingleFlowP50Bps:  12 << 20,
				SingleFlowSamples: 6,
				HandshakeRTTP50Ms: 120,
				ActiveSpeedBps:    80 << 20,
				SweetSpot:         24,
				AdaptiveState:     "cruising",
			},
		}
	}
	// Heartbeat 10s later (inside 60s window interval) must NOT even advance streak.
	sFast := ClassifyNetProfile(s1, cleanObs(t0.Add(10*time.Second)), 1000)
	if sFast.Profile != NetProfileCGNATFragile || sFast.CandidateStreak != 0 {
		t.Fatalf("heartbeat within 60s must not advance hysteresis streak: %+v", sFast)
	}
	sW1 := ClassifyNetProfile(sFast, cleanObs(t0.Add(65*time.Second)), 1000)
	sW2 := ClassifyNetProfile(sW1, cleanObs(t0.Add(130*time.Second)), 1000)
	if sW1.Profile != NetProfileCGNATFragile || sW2.Profile != NetProfileCGNATFragile || sW2.CandidateStreak != 2 {
		t.Fatalf("expected 2 clean windows still in cgnat_fragile, got w1=%+v w2=%+v", sW1, sW2)
	}
	sW3 := ClassifyNetProfile(sW2, cleanObs(t0.Add(195*time.Second)), 1000)
	if sW3.Profile != NetProfileStandard {
		t.Fatalf("expected 3rd consecutive clean window to exit cgnat_fragile -> standard, got %+v", sW3)
	}

	// 3. Re-entering cgnat_fragile from standard requires 2 consecutive windows (not 1 spike).
	badObs := func(at time.Time) NetObservation {
		return NetObservation{
			Now:               at,
			EgressIP:          "36.34.5.128",
			EgressPortSpan:    1900,
			EgressPortSamples: 10,
			Telemetry: &NetTelemetry{
				TLSAttempts:       12,
				TLSTimeouts:       3,
				TLSTimeoutPct:     25.0,
				SingleFlowP50Bps:  10 << 20,
				SingleFlowSamples: 4,
				ActiveSpeedBps:    50 << 20,
			},
		}
	}
	sRe1 := ClassifyNetProfile(sW3, badObs(t0.Add(260*time.Second)), 1000)
	if sRe1.Profile != NetProfileStandard || sRe1.CandidateStreak != 1 {
		t.Fatalf("single noisy window must not flip standard -> cgnat_fragile: %+v", sRe1)
	}
	sRe2 := ClassifyNetProfile(sRe1, badObs(t0.Add(325*time.Second)), 1000)
	if sRe2.Profile != NetProfileCGNATFragile {
		t.Fatalf("2nd consecutive cgnat window must flip to cgnat_fragile: %+v", sRe2)
	}
}

func TestClassifyNetProfile_HighRTTLossyOutageImmunityLockedAndIPReset(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 4, 0, 0, 0, time.UTC)

	// 1. High-RTT lossy multi-flow WAN (like b-nas5sf / nas2sf): clean handshakes, 290ms RTT, 2 MiB/s per flow.
	sMob := ClassifyNetProfile(NetProfileSnapshot{}, NetObservation{
		Now:               t0,
		EgressIP:          "112.32.34.76",
		EgressPortSpan:    26000,
		EgressPortSamples: 16,
		Telemetry: &NetTelemetry{
			TLSAttempts:       30,
			TLSTimeouts:       0,
			TLSTimeoutPct:     0,
			SingleFlowP50Bps:  2 << 20,
			SingleFlowSamples: 12,
			HandshakeRTTP50Ms: 290,
			ActiveSpeedBps:    95 << 20,
			SweetSpot:         82,
			AdaptiveState:     "cruising",
		},
	}, 1000)
	if sMob.Profile != NetProfileHighRTTLossy {
		t.Fatalf("expected high_rtt_lossy, got %+v", sMob)
	}
	polMob := BuildNetPolicy(sMob, 0)
	if polMob.WarmStartConc != 82 || polMob.ConnHint != "" || polMob.DialRatePerSec != 0 {
		t.Fatalf("unexpected high_rtt_lossy policy: %+v", polMob)
	}

	// 2. Short outage / idle queue (0 speed, 0 samples) MUST NOT corrupt profile or LearnedSweetSpot!
	sOutage := ClassifyNetProfile(sMob, NetObservation{
		Now:      t0.Add(2 * time.Minute),
		EgressIP: "112.32.34.76",
		Telemetry: &NetTelemetry{
			ActiveSpeedBps: 0,
			SweetSpot:      12,
			AdaptiveState:  "backoff",
		},
	}, 1000)
	if sOutage.Profile != NetProfileHighRTTLossy || sOutage.LearnedSweetSpot != 82 {
		t.Fatalf("outage/backoff must not corrupt profile or learned sweetSpot: %+v", sOutage)
	}

	// 3. Egress IP change resets learned memory and auto profile so new line re-learns cleanly.
	sNewIP := ClassifyNetProfile(sMob, NetObservation{
		Now:      t0.Add(4 * time.Minute),
		EgressIP: "1.2.3.4",
	}, 1000)
	if sNewIP.Profile != NetProfileUnknown || sNewIP.LearnedSweetSpot != 0 || sNewIP.EgressIP != "1.2.3.4" {
		t.Fatalf("egress IP change must reset auto profile and learned memory: %+v", sNewIP)
	}

	// 4. Locked mode preserves operator-chosen profile across IP change and opposite telemetry.
	locked := sMob
	locked.Mode = NetProfileModeLocked
	locked.Profile = NetProfileStandard
	sLocked := ClassifyNetProfile(locked, NetObservation{
		Now:               t0.Add(6 * time.Minute),
		EgressIP:          "36.34.5.128",
		EgressPortSpan:    1500,
		EgressPortSamples: 12,
		Telemetry: &NetTelemetry{
			TLSAttempts:   20,
			TLSTimeouts:   8,
			TLSTimeoutPct: 40.0,
		},
	}, 1000)
	if sLocked.Profile != NetProfileStandard || sLocked.Mode != NetProfileModeLocked {
		t.Fatalf("locked mode must preserve locked profile: %+v", sLocked)
	}
	if sLocked.EgressIP != "36.34.5.128" || sLocked.TLSTimeoutPct != 40.0 {
		t.Fatalf("locked mode must still refresh live telemetry metrics: %+v", sLocked)
	}
}
