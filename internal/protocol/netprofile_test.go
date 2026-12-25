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
	pol := BuildNetPolicy(s1, 0, "")
	if pol.WarmStartConc != 8 || pol.SoftMaxConc != 10 || pol.DialRatePerSec != 0 || pol.IdleConnTimeoutSec != 60 || pol.ConnHint != ConnHintSticky || pol.StreamProtocol != StreamProtoH1 || pol.H2PoolConns != 10 || pol.StreamProtocolLocked {
		t.Fatalf("unexpected cgnat_fragile h1 policy (should default to h1 sticky + SoftMaxConc=10 + WarmStart=8 + 60s idle): %+v", pol)
	}
	// Learned sweet spot inside [6..10] is respected under h1.
	s1Low := s1
	s1Low.LearnedSweetSpot = 9
	if polLow := BuildNetPolicy(s1Low, 0, ""); polLow.WarmStartConc != 9 || polLow.SoftMaxConc != 10 {
		t.Fatalf("expected cgnat_fragile h1 to honor learned sweetSpot=9 within [6..10], got %+v", polLow)
	}
	// Stream protocol override locks immediately and preserves h2_pooled logical concurrency (SoftMaxConc=28 on 10 physical TCP sockets).
	polH2 := BuildNetPolicy(s1, 0, StreamProtoH2Pooled)
	if polH2.StreamProtocol != StreamProtoH2Pooled || !polH2.StreamProtocolLocked || polH2.H2PoolConns != 10 || polH2.SoftMaxConc != 28 || polH2.WarmStartConc != 22 {
		t.Fatalf("expected locked h2_pooled override with SoftMaxConc=28 WarmStart=22, got %+v", polH2)
	}
	// Manual maxConcOverride disables SoftMaxConc cap.
	polOvr := BuildNetPolicy(s1, 64, "")
	if polOvr.SoftMaxConc != 0 {
		t.Fatalf("expected SoftMaxConc=0 when maxConcOverride=64, got %+v", polOvr)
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
	polMob := BuildNetPolicy(sMob, 0, "")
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

	// 3. Egress IP change resets learned memory, stale metrics, and auto profile so new line re-learns cleanly.
	sMobWithStall := sMob
	sMobWithStall.StallEvictRate = 25.0
	sNewIP := ClassifyNetProfile(sMobWithStall, NetObservation{
		Now:      t0.Add(4 * time.Minute),
		EgressIP: "1.2.3.4",
	}, 1000)
	if sNewIP.Profile != NetProfileUnknown || sNewIP.LearnedSweetSpot != 0 || sNewIP.EgressIP != "1.2.3.4" || sNewIP.StallEvictRate != 0 || sNewIP.SingleFlowSamples != 0 {
		t.Fatalf("egress IP change must reset auto profile, learned memory, and stale metrics: %+v", sNewIP)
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

func TestClassifyNetProfile_FastFlowStallEvictCGNATAndProtocolOverride(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 4, 0, 0, 0, time.UTC)

	// Empirical Unicom CGNAT signature: 2048-port block + fast established flows (4.8 MiB/s) +
	// heavy mid-stream stall evictions (20%) even when low-volume passive TLS timeouts show 0%.
	snap := ClassifyNetProfile(NetProfileSnapshot{}, NetObservation{
		Now:               t0,
		EgressIP:          "36.34.5.128",
		EgressPortSpan:    2028,
		EgressPortSamples: 29,
		Telemetry: &NetTelemetry{
			TLSAttempts:       20,
			SingleFlowP50Bps:  5 << 20,
			SingleFlowSamples: 16,
			HandshakeRTTP50Ms: 195,
			StreamAttempts:    50,
			StallEvictCount:   10, // 20%
			ActiveSpeedBps:    40 << 20,
			ActiveProtocol:    StreamProtoH2Pooled,
		},
	}, 1000)
	if snap.Profile != NetProfileCGNATFragile || snap.Confidence != "high" {
		t.Fatalf("expected high-confidence cgnat_fragile from fast-flow + stall evict + port block, got %+v", snap)
	}
	if snap.ActiveProtocol != StreamProtoH2Pooled {
		t.Fatalf("expected ActiveProtocol=%s, got %q", StreamProtoH2Pooled, snap.ActiveProtocol)
	}

	if v, ok := NormalizeStreamProtocolOverride("auto"); !ok || v != "" {
		t.Fatalf("expected auto -> '', true; got %q, %v", v, ok)
	}
	if v, ok := NormalizeStreamProtocolOverride("h2_pooled"); !ok || v != StreamProtoH2Pooled {
		t.Fatalf("expected h2_pooled, true; got %q, %v", v, ok)
	}
	if _, ok := NormalizeStreamProtocolOverride("quic"); ok {
		t.Fatalf("expected invalid protocol 'quic' to be rejected")
	}

	// Control-theory anti-oscillation guard: once cgnat_fragile is active on h2_pooled and
	// cures passive TLS/stall symptoms on the SAME egress IP, passive clean windows MUST NOT
	// exit back to standard (preventing 33-min h2_pooled <-> h1 oscillation).
	cur := snap
	for i := 1; i <= 5; i++ {
		cur = ClassifyNetProfile(cur, NetObservation{
			Now:               t0.Add(time.Duration(i*70) * time.Second),
			EgressIP:          "36.34.5.128",
			EgressPortSpan:    1200,
			EgressPortSamples: 20,
			Telemetry: &NetTelemetry{
				TLSAttempts:       10,
				TLSTimeouts:       0,
				SingleFlowP50Bps:  12 << 20,
				SingleFlowSamples: 8,
				HandshakeRTTP50Ms: 180,
				StreamAttempts:    40,
				StallEvictCount:   0,
				ActiveSpeedBps:    80 << 20,
				ActiveProtocol:    StreamProtoH2Pooled,
			},
		}, 1000)
		if cur.Profile != NetProfileCGNATFragile {
			t.Fatalf("h2_pooled mitigation curing passive symptoms must NOT oscillate out of cgnat_fragile (window %d): %+v", i, cur)
		}
	}

	// Negative spec 1: explicit active 3s probe (ProbeCompleted=true) with clean wide-port telemetry
	// MUST still be allowed to exit cgnat_fragile when operator forces re-evaluation.
	probed := ClassifyNetProfile(cur, NetObservation{
		Now:               t0.Add(7 * time.Minute),
		EgressIP:          "36.34.5.128",
		EgressPortSpan:    48000,
		EgressPortSamples: 12,
		Telemetry: &NetTelemetry{
			TLSAttempts:       12,
			TLSTimeouts:       0,
			SingleFlowP50Bps:  15 << 20,
			SingleFlowSamples: 6,
			HandshakeRTTP50Ms: 120,
			ActiveProtocol:    StreamProtoH2Pooled,
			ProbeCompleted:    true,
		},
	}, 1000)
	if probed.Profile != NetProfileStandard {
		t.Fatalf("explicit 3s probe with clean wide-port telemetry must exit cgnat_fragile, got %+v", probed)
	}

	// Negative spec 2: egress IP rotation MUST reset cgnat_fragile and reclassify cleanly.
	rotated := ClassifyNetProfile(cur, NetObservation{
		Now:               t0.Add(8 * time.Minute),
		EgressIP:          "36.34.88.1",
		EgressPortSpan:    50000,
		EgressPortSamples: 12,
		Telemetry: &NetTelemetry{
			TLSAttempts:       10,
			TLSTimeouts:       0,
			SingleFlowP50Bps:  15 << 20,
			SingleFlowSamples: 6,
			HandshakeRTTP50Ms: 100,
			ActiveProtocol:    StreamProtoH2Pooled,
		},
	}, 1000)
	if rotated.Profile != NetProfileStandard {
		t.Fatalf("egress IP change must reset cgnat_fragile and reclassify cleanly, got %+v", rotated)
	}
}

func TestClassifyNetProfile_NegativeInvariantsProductionGroundTruth(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 9, 30, 0, 0, time.UTC)

	// 1. Real production ground truth (b-nas5sf / nas2sf): China Mobile high_rtt_lossy nodes ALSO
	//    observe small egress_port_span (831..919). A multi-minute 10% TLS blip MUST NEVER demote
	//    a confirmed slow-flow high-RTT node to cgnat_fragile (SoftMaxConc=10 -> -82% collapse).
	nas2 := ClassifyNetProfile(NetProfileSnapshot{}, NetObservation{
		Now:               t0,
		EgressIP:          "112.32.135.46",
		EgressPortSpan:    831,
		EgressPortSamples: 12,
		Telemetry: &NetTelemetry{
			TLSAttempts:       120,
			TLSTimeouts:       0,
			SingleFlowP50Bps:  2 << 20, // 2.0 MiB/s
			SingleFlowSamples: 64,
			HandshakeRTTP50Ms: 265,
			ActiveSpeedBps:    105 << 20,
			SweetSpot:         98,
			AdaptiveState:     "cruising",
		},
	}, 1000)
	if nas2.Profile != NetProfileHighRTTLossy {
		t.Fatalf("nas2sf baseline expected high_rtt_lossy, got %+v", nas2)
	}
	cur := nas2
	for i := 1; i <= 4; i++ {
		cur = ClassifyNetProfile(cur, NetObservation{
			Now:               t0.Add(time.Duration(i*70) * time.Second),
			EgressIP:          "112.32.135.46",
			EgressPortSpan:    831,
			EgressPortSamples: 16,
			Telemetry: &NetTelemetry{
				TLSAttempts:       50,
				TLSTimeouts:       6, // 12% evening blip
				TLSTimeoutPct:     12.0,
				SingleFlowP50Bps:  1900 << 10,
				SingleFlowSamples: 64,
				HandshakeRTTP50Ms: 270,
				ActiveSpeedBps:    85 << 20,
				SweetSpot:         96,
				AdaptiveState:     "cruising",
			},
		}, 1000)
		if cur.Profile != NetProfileHighRTTLossy {
			t.Fatalf("small-port-span China Mobile high_rtt_lossy must NEVER flip to %s on TLS blip (window %d): %+v", cur.Profile, i, cur)
		}
	}

	// 2. Stateless sliding-window TLS metrics: a 1-window startup TLS spike followed by a clean
	//    keep-alive window (TLSAttempts == 0) MUST decay TLSTimeoutPct to 0 and NEVER trigger
	//    cgnat_fragile on the second window via stale latched metrics.
	clean := ClassifyNetProfile(NetProfileSnapshot{}, NetObservation{
		Now:               t0,
		EgressIP:          "203.0.113.10",
		EgressPortSpan:    35000,
		EgressPortSamples: 12,
		Telemetry: &NetTelemetry{
			TLSAttempts:       12,
			TLSTimeouts:       0,
			SingleFlowP50Bps:  12 << 20,
			SingleFlowSamples: 6,
			HandshakeRTTP50Ms: 80,
			ActiveSpeedBps:    90 << 20,
		},
	}, 1000)
	if clean.Profile != NetProfileStandard {
		t.Fatalf("expected standard baseline, got %+v", clean)
	}
	w1 := ClassifyNetProfile(clean, NetObservation{
		Now:               t0.Add(70 * time.Second),
		EgressIP:          "203.0.113.10",
		EgressPortSpan:    35000,
		EgressPortSamples: 12,
		Telemetry: &NetTelemetry{
			TLSAttempts:       6,
			TLSTimeouts:       1, // 16.7% 1-window spike
			SingleFlowP50Bps:  12 << 20,
			SingleFlowSamples: 6,
			ActiveSpeedBps:    90 << 20,
		},
	}, 1000)
	if w1.Profile != NetProfileStandard || w1.CandidateStreak != 1 {
		t.Fatalf("1-window spike should only set streak=1, got %+v", w1)
	}
	w2 := ClassifyNetProfile(w1, NetObservation{
		Now:               t0.Add(140 * time.Second),
		EgressIP:          "203.0.113.10",
		EgressPortSpan:    35000,
		EgressPortSamples: 12,
		Telemetry: &NetTelemetry{
			TLSAttempts:       0, // steady keep-alive, zero new dials
			SingleFlowP50Bps:  12 << 20,
			SingleFlowSamples: 6,
			ActiveSpeedBps:    95 << 20,
		},
	}, 1000)
	if w2.Profile != NetProfileStandard || w2.TLSTimeoutPct != 0 || w2.CandidateStreak != 0 {
		t.Fatalf("zero-dial steady keep-alive window must clear stale TLSTimeoutPct and stay standard, got %+v", w2)
	}

	// 3. Active 3s probe on mitigated CGNAT node (nas3sf real state: port_span=1029, 0% TLS timeouts)
	//    MUST NOT falsely downgrade cgnat_fragile -> standard!
	nas3 := NetProfileSnapshot{
		Profile:           NetProfileCGNATFragile,
		Mode:              NetProfileModeAuto,
		EgressIP:          "36.34.5.128",
		EgressPortSpan:    1029,
		EgressPortSamples: 32,
		SingleFlowP50MBps: 13.78,
		SingleFlowSamples: 64,
		HandshakeRTTP50Ms: 189.3,
		ActiveProtocol:    StreamProtoH1,
	}
	nas3Probed := ClassifyNetProfile(nas3, NetObservation{
		Now:               t0.Add(3 * time.Minute),
		EgressIP:          "36.34.5.128",
		EgressPortSpan:    1029,
		EgressPortSamples: 32,
		Telemetry: &NetTelemetry{
			TLSAttempts:       12,
			TLSTimeouts:       0,
			SingleFlowP50Bps:  13 << 20,
			SingleFlowSamples: 64,
			HandshakeRTTP50Ms: 189.3,
			ActiveSpeedBps:    35 << 20,
			ActiveProtocol:    StreamProtoH1,
			ProbeCompleted:    true,
			ProbeNonce:        "p-1",
		},
	}, 1000)
	if nas3Probed.Profile != NetProfileCGNATFragile {
		t.Fatalf("active 3s probe while still on small CGNAT port block (1029) must NOT downgrade to %s: %+v", nas3Probed.Profile, nas3Probed)
	}

	// 4. Clean idle public-IP node completing 3s active probe (0% TLS timeouts, wide port span,
	//    zero file samples, zero dispatch RTT) MUST classify as standard instead of staying unknown.
	idlePublic := ClassifyNetProfile(NetProfileSnapshot{}, NetObservation{
		Now:               t0,
		EgressIP:          "198.51.100.20",
		EgressPortSpan:    42000,
		EgressPortSamples: 12,
		Telemetry: &NetTelemetry{
			TLSAttempts:    12,
			TLSTimeouts:    0,
			ProbeCompleted: true,
		},
	}, 1000)
	if idlePublic.Profile != NetProfileStandard {
		t.Fatalf("idle clean public-IP node after 3s probe must classify as standard, got %+v", idlePublic)
	}

	// 5. Mitigated <160ms CGNAT receiver (port_span=1029, peak < 400 Mbps, RTT=80ms, 0% TLS timeouts)
	//    MUST NOT oscillate to constrained (neither passively over 4 windows nor on a 3s active probe)!
	cgnatLowRTT := NetProfileSnapshot{
		Profile:           NetProfileCGNATFragile,
		Mode:              NetProfileModeAuto,
		EgressIP:          "36.34.5.129",
		EgressPortSpan:    1029,
		EgressPortSamples: 32,
		SingleFlowP50MBps: 8.0,
		SingleFlowSamples: 20,
		HandshakeRTTP50Ms: 80.0,
		LearnedPeakMbps:   280.0,
		ActiveProtocol:    StreamProtoH1,
	}
	lowCur := cgnatLowRTT
	for i := 1; i <= 4; i++ {
		lowCur = ClassifyNetProfile(lowCur, NetObservation{
			Now:               t0.Add(time.Duration(i*70) * time.Second),
			EgressIP:          "36.34.5.129",
			EgressPortSpan:    1029,
			EgressPortSamples: 32,
			Telemetry: &NetTelemetry{
				TLSAttempts:       12,
				TLSTimeouts:       0,
				SingleFlowP50Bps:  8 << 20,
				SingleFlowSamples: 20,
				HandshakeRTTP50Ms: 80.0,
				PeakGoodputMbps:   280.0,
				ActiveProtocol:    StreamProtoH1,
				ProbeCompleted:    i == 4, // 4th pass also tests active 3s probe!
				ProbeNonce:        "p-low-rtt",
			},
		}, 1000)
		if lowCur.Profile != NetProfileCGNATFragile {
			t.Fatalf("mitigated <160ms CGNAT node must not oscillate to %s at window %d: %+v", lowCur.Profile, i, lowCur)
		}
	}
}
