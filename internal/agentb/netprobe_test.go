package agentb

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relay-download/internal/pki"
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

	snap := tr.Snapshot(t0.Add(10*time.Second), 60<<20, 24, 520.0, "cruising", protocol.StreamProtoH1)
	if snap.TLSAttempts != 4 || snap.TLSTimeouts != 1 || snap.TLSTimeoutPct != 25.0 || snap.ActiveProtocol != protocol.StreamProtoH1 {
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
	expired := tr.Snapshot(t0.Add(75*time.Second), 0, 24, 520.0, "cruising", protocol.StreamProtoH1)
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

func TestAdaptiveSoftMaxConcOverrideAndBreakout(t *testing.T) {
	wg := NewDynamicGate(128)
	sg := NewDynamicGate(128)
	ac := NewAdaptiveController(protocol.ConcurrencyAuto, 128, 128, 64, wg, sg)
	ac.Configure(protocol.ConcurrencyAuto, 0, 0, 1000, 0)

	// 1. SoftMaxConc=28 + WarmStartConc=12 clamps cap to 28 and starts gently at 12.
	ac.ApplyNetPolicy(&protocol.NetPolicy{
		Profile:       protocol.NetProfileCGNATFragile,
		WarmStartConc: 12,
		SoftMaxConc:   28,
	})
	snap := ac.Snapshot()
	if snap.EffectiveConcurrent != 12 || snap.MaxConcurrentCap != 28 {
		t.Fatalf("expected conc=12 cap=28 under SoftMaxConc, got %+v", snap)
	}

	// Climb repeatedly at modest speed (40 MiB/s -> 320 Mbps < 1150 Mbps): must never exceed SoftMaxConc=28.
	for i := 0; i < 12; i++ {
		ac.RecordBytes(int64(400+i*25) << 20)
		snap = ac.Evaluate(10*time.Second, snap.EffectiveConcurrent, 0)
	}
	if snap.EffectiveConcurrent > 28 || snap.MaxConcurrentCap != 28 {
		t.Fatalf("below-breakout link must respect SoftMaxConc=28, got %+v", snap)
	}

	// 2. Explicit manual max_concurrent_override (64) MUST always win over SoftMaxConc=28!
	ac.Configure(protocol.ConcurrencyAuto, 64, 0, 1000, 0)
	if got := ac.Snapshot().MaxConcurrentCap; got != 64 {
		t.Fatalf("manual max_concurrent_override=64 must beat SoftMaxConc=28, got cap=%d", got)
	}

	// 3. Bandwidth-upgrade breakout (>115% of 1000 Mbps = >143.75 MiB/s with no hard rate limit)
	//    MUST automatically unlock SoftMaxConc=28 so 2.5G/10G upgrades are never capped!
	wg2 := NewDynamicGate(128)
	sg2 := NewDynamicGate(128)
	ac2 := NewAdaptiveController(protocol.ConcurrencyAuto, 128, 128, 64, wg2, sg2)
	ac2.Configure(protocol.ConcurrencyAuto, 0, 0, 1000, 0)
	ac2.ApplyNetPolicy(&protocol.NetPolicy{Profile: protocol.NetProfileCGNATFragile, WarmStartConc: 20, SoftMaxConc: 28})
	// Feed 200 MiB/s (1600 Mbps > 1150 Mbps) -> EWMA crosses 115% breakout!
	for i := 0; i < 4; i++ {
		ac2.RecordBytes(2000 << 20)
		snap = ac2.Evaluate(10*time.Second, snap.EffectiveConcurrent, 0)
	}
	if snap.MaxConcurrentCap != 128 {
		t.Fatalf("expected >115%% target BW breakout to unlock SoftMaxConc -> 128, got %+v", snap)
	}
}

func TestDialRateLimiterPacingAndCancelRefund(t *testing.T) {
	// 20/s (50ms per token), burst 2 -> 6 dials need 4 extra tokens -> >= 150ms.
	lim := newDialRateLimiter(20.0, 2)
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := lim.Wait(context.Background()); err != nil {
				t.Errorf("Wait failed: %v", err)
			}
		}()
	}
	wg.Wait()
	if elapsed := time.Since(start); elapsed < 140*time.Millisecond {
		t.Fatalf("expected 6 dials at 20/s burst 2 to take >=140ms, took %v", elapsed)
	}

	// Canceled context must abort promptly and refund its token so next healthy dial isn't penalized.
	lim2 := newDialRateLimiter(5.0, 1) // 200ms per token
	if err := lim2.Wait(context.Background()); err != nil {
		t.Fatalf("first burst token failed: %v", err)
	}
	cCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := lim2.Wait(cCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context deadline exceeded, got %v", err)
	}
	// Because canceled waiter refunded its token, next healthy dial only waits <=230ms (1 slot, not 2!).
	t1 := time.Now()
	if err := lim2.Wait(context.Background()); err != nil {
		t.Fatalf("healthy dial after cancel failed: %v", err)
	}
	if d := time.Since(t1); d > 300*time.Millisecond {
		t.Fatalf("canceled waiter leaked token (healthy dial took %v, expected <=250ms)", d)
	}
}

func TestAgentApplyNetPolicyHotSwitchAndAntiFlapDwell(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := pki.InitCA(caCert, caKey, "agentb-netpol-ca", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	cfg := &Config{
		NodeID:         "b-netpol",
		CenterURL:      "https://127.0.0.1:1",
		CenterToken:    "tok",
		CACert:         caCert,
		StorageDirs:    []string{filepath.Join(dir, "disk1")},
		StateDir:       filepath.Join(dir, "state"),
		MaxConcurrent:  64,
		StreamProtocol: "h1",
	}
	ag, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ag.store.Close()

	if got := ag.activeStreamProtocol(); got != protocol.StreamProtoH1 {
		t.Fatalf("expected initial protocol h1, got %q", got)
	}

	// 1. Auto policy transition to h2_pooled + sticky applies immediately on first switch.
	ag.applyNetPolicy(&protocol.NetPolicy{
		Profile:            protocol.NetProfileCGNATFragile,
		Mode:               protocol.NetProfileModeAuto,
		StreamProtocol:     protocol.StreamProtoH2Pooled,
		H2PoolConns:        10,
		DialRatePerSec:     5.0,
		IdleConnTimeoutSec: 25,
		ConnHint:           protocol.ConnHintSticky,
	})
	if ag.activeStreamProtocol() != protocol.StreamProtoH2Pooled || ag.effectiveConnHint() != protocol.ConnHintSticky {
		t.Fatalf("expected h2_pooled + sticky, got proto=%q hint=%q", ag.activeStreamProtocol(), ag.effectiveConnHint())
	}
	ag.streamMu.RLock()
	h2Count := len(ag.streamClients)
	tr0, _ := ag.streamClients[0].Transport.(*http.Transport)
	ag.streamMu.RUnlock()
	if h2Count != 10 || tr0 == nil || !tr0.ForceAttemptHTTP2 || tr0.HTTP2 == nil || tr0.HTTP2.MaxReceiveBufferPerConnection != 32<<20 || tr0.HTTP2.SendPingTimeout != 15*time.Second || tr0.HTTP2.PingTimeout != 8*time.Second {
		t.Fatalf("expected 10 independent H2 transports with 32MiB conn window & 15s/8s PING health check, got count=%d tr=%+v", h2Count, tr0)
	}

	// 1b. Stalled H2 slot eviction replaces ONLY the single stalled slot (preserving sibling 9 slots)
	//     and respects per-slot cooldown so a transient hiccup never storms dials!
	ag.streamMu.RLock()
	slot3Before := ag.streamClients[3]
	slot4Before := ag.streamClients[4]
	ag.streamMu.RUnlock()
	if !ag.evictStalledStreamClient(slot3Before) {
		t.Fatalf("expected first eviction of stalled H2 slot 3 to succeed")
	}
	ag.streamMu.RLock()
	slot3After := ag.streamClients[3]
	slot4After := ag.streamClients[4]
	ag.streamMu.RUnlock()
	if slot3After == slot3Before || slot4After != slot4Before {
		t.Fatalf("eviction must swap ONLY stalled slot 3 and preserve healthy sibling slot 4")
	}
	if ag.evictStalledStreamClient(slot3After) {
		t.Fatalf("immediate 2nd eviction of same slot inside 15s cooldown must be rate-limited")
	}

	// 2. Immediate auto flip back to h1 inside 30-min dwell MUST be blocked!
	ag.applyNetPolicy(&protocol.NetPolicy{
		Profile:        protocol.NetProfileStandard,
		Mode:           protocol.NetProfileModeAuto,
		StreamProtocol: protocol.StreamProtoH1,
	})
	if ag.activeStreamProtocol() != protocol.StreamProtoH2Pooled {
		t.Fatalf("30-min anti-flap dwell must block immediate auto flip back to h1, got %q", ag.activeStreamProtocol())
	}

	// 3. Explicit StreamProtocolLocked=true MUST bypass dwell immediately!
	ag.applyNetPolicy(&protocol.NetPolicy{
		Profile:              protocol.NetProfileCGNATFragile,
		Mode:                 protocol.NetProfileModeAuto,
		StreamProtocol:       protocol.StreamProtoH1,
		StreamProtocolLocked: true,
		DialRatePerSec:       5.0,
		IdleConnTimeoutSec:   25,
		ConnHint:             protocol.ConnHintSticky,
	})
	if ag.activeStreamProtocol() != protocol.StreamProtoH1 {
		t.Fatalf("locked stream protocol must bypass dwell immediately, got %q", ag.activeStreamProtocol())
	}
	ag.streamMu.RLock()
	h1Tr, _ := ag.streamClients[0].Transport.(*http.Transport)
	h1Cli0 := ag.streamClients[0]
	ag.streamMu.RUnlock()
	if h1Tr == nil || h1Tr.ForceAttemptHTTP2 || h1Tr.IdleConnTimeout != 25*time.Second || h1Tr.TLSClientConfig == nil || h1Tr.TLSClientConfig.NextProtos[0] != "http/1.1" {
		t.Fatalf("expected h1 sticky transport with 25s idle timeout, got %+v", h1Tr)
	}
	if ag.evictStalledStreamClient(h1Cli0) {
		t.Fatalf("evictStalledStreamClient must be a no-op under h1 protocol")
	}

	// 4. Un-pinning a locked stream protocol (locked -> auto) must ALSO bypass dwell immediately
	//    so reverting an A/B override back to auto takes effect without a 30-minute wait.
	ag.applyNetPolicy(&protocol.NetPolicy{
		Profile:              protocol.NetProfileCGNATFragile,
		Mode:                 protocol.NetProfileModeAuto,
		StreamProtocol:       protocol.StreamProtoH2Pooled,
		StreamProtocolLocked: false,
		H2PoolConns:          10,
	})
	if ag.activeStreamProtocol() != protocol.StreamProtoH2Pooled {
		t.Fatalf("un-pinning locked stream protocol must bypass dwell immediately, got %q", ag.activeStreamProtocol())
	}
	_ = tls.VersionTLS13
}

func TestActiveProbePingsDedupPreservesCrossBorderRTTAndAcksDurably(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := pki.InitCA(caCert, caKey, "probe-ca", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	srvCert := filepath.Join(dir, "srv.crt")
	srvKey := filepath.Join(dir, "srv.key")
	if err := pki.IssueCert(caCert, caKey, srvCert, srvKey, "center", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}
	tlsCfg, err := pki.ServerTLSConfig(srvCert, srvKey)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}

	var pingCount atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/b/probe/ping" {
			pingCount.Add(1)
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"client_ip":"127.0.0.1","client_port":12345}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	srv.TLS = tlsCfg
	srv.StartTLS()
	defer srv.Close()

	// Speed up test pacing cleanly.
	oldCount, oldInterval := probePingCount, probePingInterval
	probePingCount = 6
	probePingInterval = 5 * time.Millisecond
	defer func() {
		probePingCount = oldCount
		probePingInterval = oldInterval
	}()

	cfg := &Config{
		NodeID:         "b-probe",
		CenterURL:      srv.URL,
		CenterToken:    "tok",
		CACert:         caCert,
		StorageDirs:    []string{filepath.Join(dir, "disk1")},
		StateDir:       filepath.Join(dir, "state"),
		MaxConcurrent:  32,
		StreamProtocol: "h1",
	}
	ag, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ag.store.Close()

	// Pre-seed cross-border dispatch RTT (310ms): domestic Center probe MUST NOT pollute it!
	ag.netTracker.RecordTLSHandshake(time.Now(), 310*time.Millisecond, nil, false)

	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ag.runMu.Lock()
	ag.runCtx = runCtx
	ag.runMu.Unlock()

	// Concurrent triggers with same nonce must dedupe to exactly 1 probe run (6 pings total).
	pol := &protocol.NetPolicy{Profile: protocol.NetProfileStandard, ProbeNonce: "p-100"}
	ag.maybeStartActiveProbe(pol)
	ag.maybeStartActiveProbe(pol)
	ag.bgWG.Wait()

	if got := pingCount.Load(); got != 6 {
		t.Fatalf("expected exactly 6 deduped probe pings, got %d", got)
	}

	// ProbeCompleted must remain armed across multiple Snapshots until AckProbeCompleted!
	snap1 := ag.netTracker.Snapshot(time.Now(), 0, 16, 0, "cruising", protocol.StreamProtoH1)
	snap2 := ag.netTracker.Snapshot(time.Now(), 0, 16, 0, "cruising", protocol.StreamProtoH1)
	if !snap1.ProbeCompleted || snap1.ProbeNonce != "p-100" || !snap2.ProbeCompleted {
		t.Fatalf("ProbeCompleted must stay armed until heartbeat ACK: snap1=%+v snap2=%+v", snap1, snap2)
	}
	if snap1.HandshakeRTTP50Ms < 250 {
		t.Fatalf("domestic Center probe polluted cross-border RTT: got %.1fms, want ~310ms", snap1.HandshakeRTTP50Ms)
	}
	if snap1.TLSAttempts < 7 {
		t.Fatalf("expected 1 pre-seeded + 6 probe TLS attempts >= 7, got %d", snap1.TLSAttempts)
	}

	ag.netTracker.AckProbeCompleted("p-100")
	snap3 := ag.netTracker.Snapshot(time.Now(), 0, 16, 0, "cruising", protocol.StreamProtoH1)
	if snap3.ProbeCompleted || snap3.ProbeNonce != "" {
		t.Fatalf("expected AckProbeCompleted to clear probe flag, got %+v", snap3)
	}
}

func TestAdaptiveUpwardProbeSymmetryLargeFileErrorAndStreamUtil(t *testing.T) {
	// 1. Reproduce live b-nas5sf / nas3sf EWMA-inertia upward probe trap:
	//    conc=32 at 30 MiB/s probes up to 39 and gains +4% raw (31.2 MiB/s), where
	//    0.45-weighted EWMA only moves +1.8% (< 2%!). Symmetrical raw-goodput check
	//    MUST accept the gain and keep climbing instead of snapping back to 32 forever!
	wg := NewDynamicGate(200)
	sg := NewDynamicGate(200)
	ac := NewAdaptiveController(protocol.ConcurrencyAuto, 200, 200, 64, wg, sg)
	ac.Configure(protocol.ConcurrencyAuto, 0, 0, 1000, 0)
	ac.ApplyWarmStartOnce(32)

	ac.RecordBytes(300 << 20) // 30 MiB/s baseline -> probes 32 -> 38
	s1 := ac.Evaluate(10*time.Second, 32, 0)
	if s1.EffectiveConcurrent <= 32 {
		t.Fatalf("expected upward probe from 32, got %+v", s1)
	}
	// +4% raw goodput (31.2 MiB/s): EWMA is 0.45*31.2 + 0.55*30 = 30.54 (+1.8% < 2.0%),
	// yet raw goodput genuinely grew +4% >= 2.5% -> MUST keep climbing!
	ac.RecordBytes(312 << 20)
	s2 := ac.Evaluate(10*time.Second, s1.EffectiveConcurrent, 0)
	if s2.EffectiveConcurrent <= s1.EffectiveConcurrent || s2.State != "probing" {
		t.Fatalf("EWMA inertia must not reject genuine +4%% raw upward gain: s1=%+v s2=%+v", s1, s2)
	}

	// 2. Large-file completed==0 with 100 MiB/s throughput + 16 transient chunk retries
	//    MUST NOT trigger false error-storm backoff (effCompleted = 1000MiB/4MiB = 250)!
	ac.RecordBytes(1000 << 20)
	for i := 0; i < 16; i++ {
		ac.RecordError()
	}
	s3 := ac.EvaluateWithStreams(10*time.Second, 2, s2.EffectiveStreams, 0)
	if s3.State == "backoff" {
		t.Fatalf("100 MiB/s large-file transfer with completed=0 must not false-trigger error storm: %+v", s3)
	}

	// 3. Stream-level utilization (only 2 huge files in workGate, but full streamGate!)
	//    must NOT be treated as under-utilized idle queue!
	if s3.EffectiveConcurrent <= s2.EffectiveConcurrent {
		t.Fatalf("full streamGate utilization with 2 huge files should still probe upward: s2=%+v s3=%+v", s2, s3)
	}
}

func TestStreamOnceMidBodyStallEvictsH2SlotAndRecordsStall(t *testing.T) {
	oldStall := streamStallTimeout
	oldTick := streamWatchdogTick
	streamStallTimeout = 150 * time.Millisecond
	streamWatchdogTick = 30 * time.Millisecond
	defer func() {
		streamStallTimeout = oldStall
		streamWatchdogTick = oldTick
	}()

	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := pki.InitCA(caCert, caKey, "stall-ca", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	srvCert := filepath.Join(dir, "srv.crt")
	srvKey := filepath.Join(dir, "srv.key")
	if err := pki.IssueCert(caCert, caKey, srvCert, srvKey, "edge", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}
	srvTLS, err := pki.ServerTLSConfig(srvCert, srvKey)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	srvTLS.NextProtos = []string{"h2", "http/1.1"}
	cliTLS, err := pki.ClientTLSConfig(caCert)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}

	releaseSrv := make(chan struct{})
	defer close(releaseSrv)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1048576")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, 16384))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-releaseSrv:
		}
	}))
	srv.TLS = srvTLS
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	wg := NewDynamicGate(16)
	sg := NewDynamicGate(16)
	ag := &Agent{
		cfg:        &Config{NodeID: "b-stall", StreamConns: 16},
		clientTLS:  cliTLS,
		streamGate: sg,
		workGate:   wg,
		adaptive:   NewAdaptiveController(protocol.ConcurrencyAuto, 16, 16, 16, wg, sg),
		netTracker: newNetTelemetryTracker(),
	}
	ag.applyNetPolicy(&protocol.NetPolicy{
		Profile:        protocol.NetProfileCGNATFragile,
		Mode:           protocol.NetProfileModeAuto,
		StreamProtocol: protocol.StreamProtoH2Pooled,
		H2PoolConns:    4,
		ConnHint:       protocol.ConnHintSticky,
	})

	ag.streamMu.RLock()
	slot0Before := ag.streamClients[0]
	slot1Before := ag.streamClients[1]
	ag.streamMu.RUnlock()

	dl := ActiveDownload{
		FileID:     "stall-file-1",
		ANodeID:    "edge-test",
		PublicAddr: srv.URL,
		LeaseToken: "tok",
		PartPath:   filepath.Join(dir, "part.bin"),
		Size:       1048576,
	}
	written, _, statusCode, err := ag.streamOnce(context.Background(), dl, 0)
	if err == nil {
		t.Fatalf("expected mid-body stall error, got nil (written=%d status=%d)", written, statusCode)
	}
	if written == 0 {
		t.Fatalf("expected initial 16KiB written before mid-body Read stall, got 0")
	}
	snap := ag.netTracker.Snapshot(time.Now(), 0, 16, 0, "cruising", protocol.StreamProtoH2Pooled)
	if snap.StallEvictCount != 1 {
		t.Fatalf("expected mid-body Read stall to record StallEvictCount=1, got %d", snap.StallEvictCount)
	}
	ag.streamMu.RLock()
	slot0After := ag.streamClients[0]
	slot1After := ag.streamClients[1]
	ag.streamMu.RUnlock()
	if slot0After == slot0Before {
		t.Fatalf("expected stalled H2 slot 0 to be evicted after mid-body Read stall")
	}
	if slot1After != slot1Before {
		t.Fatalf("healthy sibling H2 slot 1 must remain untouched")
	}
}
