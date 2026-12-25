package agentb

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"relay-download/internal/protocol"
)

const (
	netTelWindowSec       = 60
	netTelMinSingleFileSz = 8 << 20 // 8 MiB floor to avoid small-file RTT distortion
	netTelSampleRingCap   = 64
)

var (
	probePingCount       = 12
	probePingInterval    = 100 * time.Millisecond
	probeOverallTimeout  = 5 * time.Second
	probeHandshakeWindow = 2500 * time.Millisecond
	autoProbeMinInterval = 10 * time.Minute
)

type netTelBucket struct {
	sec            int64
	tlsAttempts    int
	tlsTimeouts    int
	streamAttempts int
	stallEvicts    int
}

// netTelemetryTracker maintains bounded O(1)-memory sliding-window passive network
// fingerprints (TCP-connected TLS handshake timeouts, handshake RTT P50, >=8 MiB
// single-flow throughput P50, and stream stall eviction rate) for heartbeat reporting.
type netTelemetryTracker struct {
	mu      sync.Mutex
	buckets [netTelWindowSec]netTelBucket

	flowRing  [netTelSampleRingCap]int64
	flowTimes [netTelSampleRingCap]int64
	flowPos   int
	flowCount int

	rttRing  [netTelSampleRingCap]float64
	rttTimes [netTelSampleRingCap]int64
	rttPos   int
	rttCount int

	probeDonePending bool
	probeDoneNonce   string
	probeDoneAt      time.Time
}

func newNetTelemetryTracker() *netTelemetryTracker {
	return &netTelemetryTracker{}
}

func (t *netTelemetryTracker) bucketLocked(sec int64) *netTelBucket {
	idx := int(((sec % netTelWindowSec) + netTelWindowSec) % netTelWindowSec)
	b := &t.buckets[idx]
	if b.sec != sec {
		*b = netTelBucket{sec: sec}
	}
	return b
}

// RecordTLSHandshake records one TLS handshake that began AFTER TCP connect succeeded.
// Parent context cancellations (shutdown/upgrade) are excluded so clean restarts never
// distort CGNAT timeout ratios.
func (t *netTelemetryTracker) RecordTLSHandshake(now time.Time, dur time.Duration, err error, parentCanceled bool) {
	if t == nil || parentCanceled {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	sec := now.Unix()

	t.mu.Lock()
	b := t.bucketLocked(sec)
	b.tlsAttempts++
	if err != nil {
		b.tlsTimeouts++
	} else if dur > 0 {
		ms := float64(dur.Microseconds()) / 1000.0
		t.rttRing[t.rttPos] = ms
		t.rttTimes[t.rttPos] = sec
		t.rttPos = (t.rttPos + 1) % netTelSampleRingCap
		if t.rttCount < netTelSampleRingCap {
			t.rttCount++
		}
	}
	t.mu.Unlock()
}

// RecordProbeTLSResult records an active Center-probe TLS handshake outcome into the
// sliding TLS timeout bucket WITHOUT writing domestic Center RTT into rttRing (which
// tracks cross-border dispatch-node RTT for high_rtt_lossy classification).
func (t *netTelemetryTracker) RecordProbeTLSResult(now time.Time, err error, parentCanceled bool) {
	if t == nil || parentCanceled {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	t.mu.Lock()
	b := t.bucketLocked(now.Unix())
	b.tlsAttempts++
	if err != nil {
		b.tlsTimeouts++
	}
	t.mu.Unlock()
}

// MarkProbeCompleted arms the ProbeCompleted flag until the heartbeat succeeds (AckProbeCompleted)
// or expires after 30s, so a transient heartbeat failure never loses probe completion delivery.
func (t *netTelemetryTracker) MarkProbeCompleted(nonce string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.probeDonePending = true
	t.probeDoneNonce = nonce
	t.probeDoneAt = time.Now()
	t.mu.Unlock()
}

// AckProbeCompleted clears the armed ProbeCompleted flag once Center acknowledges the heartbeat.
func (t *netTelemetryTracker) AckProbeCompleted(nonce string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.probeDonePending && t.probeDoneNonce == nonce {
		t.probeDonePending = false
		t.probeDoneNonce = ""
		t.probeDoneAt = time.Time{}
	}
	t.mu.Unlock()
}

// RecordCompletedFile records effective single-flow download speed for files >= 8 MiB.
func (t *netTelemetryTracker) RecordCompletedFile(now time.Time, sizeBytes int64, dur time.Duration) {
	if t == nil || sizeBytes < netTelMinSingleFileSz || dur <= 10*time.Millisecond {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	bps := int64(float64(sizeBytes) / dur.Seconds())
	if bps <= 0 {
		return
	}
	sec := now.Unix()
	t.mu.Lock()
	t.flowRing[t.flowPos] = bps
	t.flowTimes[t.flowPos] = sec
	t.flowPos = (t.flowPos + 1) % netTelSampleRingCap
	if t.flowCount < netTelSampleRingCap {
		t.flowCount++
	}
	t.mu.Unlock()
}

func (t *netTelemetryTracker) RecordStreamAttempt(now time.Time) {
	if t == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	t.mu.Lock()
	t.bucketLocked(now.Unix()).streamAttempts++
	t.mu.Unlock()
}

func (t *netTelemetryTracker) RecordStallEvict(now time.Time) {
	if t == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	t.mu.Lock()
	t.bucketLocked(now.Unix()).stallEvicts++
	t.mu.Unlock()
}

func (t *netTelemetryTracker) Snapshot(now time.Time, activeSpeedBps int64, sweetSpot int, peakMbps float64, adaptiveState, activeProtocol string) *protocol.NetTelemetry {
	if t == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	nowSec := now.Unix()
	minSec := nowSec - netTelWindowSec + 1
	// Keep single-flow and RTT samples slightly longer (3 min) so low-volume periods stay accurate.
	sampleMinSec := nowSec - 180

	t.mu.Lock()
	var tlsAtt, tlsTO, streamAtt, stallEv int
	for i := range t.buckets {
		b := &t.buckets[i]
		if b.sec >= minSec && b.sec <= nowSec {
			tlsAtt += b.tlsAttempts
			tlsTO += b.tlsTimeouts
			streamAtt += b.streamAttempts
			stallEv += b.stallEvicts
		}
	}
	flows := make([]int64, 0, t.flowCount)
	for i := 0; i < t.flowCount; i++ {
		if t.flowTimes[i] >= sampleMinSec && t.flowRing[i] > 0 {
			flows = append(flows, t.flowRing[i])
		}
	}
	rtts := make([]float64, 0, t.rttCount)
	for i := 0; i < t.rttCount; i++ {
		if t.rttTimes[i] >= sampleMinSec && t.rttRing[i] > 0 {
			rtts = append(rtts, t.rttRing[i])
		}
	}
	probeDone := false
	probeNonce := ""
	if t.probeDonePending {
		if !t.probeDoneAt.IsZero() && now.Sub(t.probeDoneAt) > 30*time.Second {
			t.probeDonePending = false
			t.probeDoneNonce = ""
			t.probeDoneAt = time.Time{}
		} else {
			probeDone = true
			probeNonce = t.probeDoneNonce
		}
	}
	t.mu.Unlock()

	var tlsPct float64
	if tlsAtt > 0 {
		tlsPct = float64(tlsTO) * 100.0 / float64(tlsAtt)
	}
	var flowP50 int64
	if len(flows) > 0 {
		sort.Slice(flows, func(i, j int) bool { return flows[i] < flows[j] })
		flowP50 = flows[len(flows)/2]
	}
	var rttP50 float64
	if len(rtts) > 0 {
		sort.Float64s(rtts)
		rttP50 = rtts[len(rtts)/2]
	}

	return &protocol.NetTelemetry{
		TLSAttempts:       tlsAtt,
		TLSTimeouts:       tlsTO,
		TLSTimeoutPct:     tlsPct,
		SingleFlowP50Bps:  flowP50,
		SingleFlowSamples: len(flows),
		HandshakeRTTP50Ms: rttP50,
		StallEvictCount:   stallEv,
		StreamAttempts:    streamAtt,
		ActiveSpeedBps:    activeSpeedBps,
		SweetSpot:         sweetSpot,
		PeakGoodputMbps:   peakMbps,
		AdaptiveState:     adaptiveState,
		ActiveProtocol:    activeProtocol,
		WindowSec:         netTelWindowSec,
		ProbeCompleted:    probeDone,
		ProbeNonce:        probeNonce,
	}
}

// dialRateLimiter is a lightweight context-cancellable token-bucket limiter for pacing
// new outbound TCP dials on CGNAT / state-table-fragile receivers without thundering herds.
// Zero rate disables limiting with negligible overhead.
type dialRateLimiter struct {
	mu     sync.Mutex
	rate   float64 // dials/sec
	burst  float64
	tokens float64
	last   time.Time
}

func newDialRateLimiter(ratePerSec float64, burst int) *dialRateLimiter {
	if ratePerSec <= 0 {
		return nil
	}
	if burst < 1 {
		burst = 1
	}
	return &dialRateLimiter{
		rate:   ratePerSec,
		burst:  float64(burst),
		tokens: float64(burst),
		last:   time.Now(),
	}
}

func (l *dialRateLimiter) Wait(ctx context.Context) error {
	if l == nil || l.rate <= 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	now := time.Now()
	if !l.last.IsZero() && now.After(l.last) {
		l.tokens += now.Sub(l.last).Seconds() * l.rate
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
	}
	l.last = now
	l.tokens -= 1.0
	var waitDur time.Duration
	if l.tokens < 0 {
		waitDur = time.Duration((-l.tokens / l.rate) * float64(time.Second))
	}
	l.mu.Unlock()

	if waitDur <= 0 {
		return nil
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		// Refund reserved token so canceled dials never starve healthy peers.
		l.mu.Lock()
		l.tokens += 1.0
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.mu.Unlock()
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// withTLSTrace attaches an httptrace.ClientTrace that passively measures TCP-connected
// TLS handshake latency and timeouts while ignoring already-isolated dead peers and
// parent-context cancellations.
func (a *Agent) withTLSTrace(req *http.Request, parentCtx context.Context, peerID string) *http.Request {
	if a == nil || a.netTracker == nil || req == nil {
		return req
	}
	var hsStart atomic.Int64
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() {
			hsStart.Store(time.Now().UnixNano())
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if peerID != "" && a.isPeerDead(peerID) {
				return
			}
			parentCanceled := parentCtx != nil && parentCtx.Err() != nil
			if err != nil && errors.Is(err, context.Canceled) && parentCanceled {
				return
			}
			var dur time.Duration
			if st := hsStart.Load(); st > 0 {
				dur = time.Since(time.Unix(0, st))
			}
			a.netTracker.RecordTLSHandshake(time.Now(), dur, err, parentCanceled)
		},
	}
	return req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
}

// maybeStartActiveProbe triggers a bounded 3-second active light probe against Center's
// GET /api/v1/b/probe/ping (12 paced Connection: close requests) whenever:
//  1. Center pushed a new operator-requested ProbeNonce, OR
//  2. The node is cold-starting / IP-changed in auto mode (Profile == "unknown"), rate-limited
//     to at most once per autoProbeMinInterval (10m).
func (a *Agent) maybeStartActiveProbe(pol *protocol.NetPolicy) {
	if a == nil || pol == nil || a.netTracker == nil || a.clientTLS == nil || strings.TrimSpace(a.cfg.CenterURL) == "" {
		return
	}
	nonce := strings.TrimSpace(pol.ProbeNonce)
	wantExplicit := nonce != ""
	wantAuto := !wantExplicit && pol.Mode != protocol.NetProfileModeLocked &&
		(pol.Profile == "" || pol.Profile == protocol.NetProfileUnknown)
	if !wantExplicit && !wantAuto {
		return
	}

	a.runMu.Lock()
	parentCtx := a.runCtx
	a.runMu.Unlock()
	if parentCtx == nil || parentCtx.Err() != nil {
		return
	}

	now := time.Now()
	a.probeMu.Lock()
	if a.probeInFlight {
		a.probeMu.Unlock()
		return
	}
	if wantExplicit {
		if nonce == a.lastProbeNonce {
			a.probeMu.Unlock()
			return
		}
		a.lastProbeNonce = nonce
	} else {
		if !a.lastAutoProbeAt.IsZero() && now.Sub(a.lastAutoProbeAt) < autoProbeMinInterval {
			a.probeMu.Unlock()
			return
		}
		a.lastAutoProbeAt = now
	}
	a.probeInFlight = true
	a.probeMu.Unlock()

	a.bgWG.Add(1)
	go func() {
		defer a.bgWG.Done()
		defer func() {
			a.probeMu.Lock()
			a.probeInFlight = false
			a.probeMu.Unlock()
		}()
		a.runActiveProbe(parentCtx, nonce)
	}()
}

// runActiveProbe executes probePingCount (12) paced Connection: close HTTPS pings against
// Center's /api/v1/b/probe/ping on a dedicated isolated client so Center immediately observes
// 12 fresh ephemeral egress ports (for CGNAT PBA span detection) and agent-b measures fresh
// TLS handshake reliability without disturbing in-flight downloads.
func (a *Agent) runActiveProbe(parentCtx context.Context, nonce string) {
	probeCtx, cancel := context.WithTimeout(parentCtx, probeOverallTimeout)
	defer cancel()

	probeTLS := a.clientTLS.Clone()
	probeTLS.NextProtos = []string{"http/1.1"}
	probeDialer := &net.Dialer{
		Timeout: probeHandshakeWindow,
	}
	tr := &http.Transport{
		DialContext:           probeDialer.DialContext,
		TLSClientConfig:       probeTLS,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   probeHandshakeWindow,
		ResponseHeaderTimeout: probeHandshakeWindow,
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr}

	pingURL := strings.TrimRight(a.cfg.CenterURL, "/") + "/api/v1/b/probe/ping"
	count := probePingCount
	if count < 1 {
		count = 1
	}

	var wg sync.WaitGroup
pingLoop:
	for i := 0; i < count; i++ {
		if i > 0 && probePingInterval > 0 {
			timer := time.NewTimer(probePingInterval)
			select {
			case <-probeCtx.Done():
				timer.Stop()
				break pingLoop
			case <-timer.C:
			}
		}
		if probeCtx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, pingURL, nil)
			if err != nil {
				return
			}
			req.Close = true
			req.Header.Set(protocol.HeaderNodeID, a.cfg.NodeID)
			req.Header.Set(protocol.HeaderNodeToken, a.cfg.CenterToken)
			trace := &httptrace.ClientTrace{
				TLSHandshakeDone: func(_ tls.ConnectionState, hsErr error) {
					parentCanceled := parentCtx.Err() != nil
					if hsErr != nil && errors.Is(hsErr, context.Canceled) && parentCanceled {
						return
					}
					a.netTracker.RecordProbeTLSResult(time.Now(), hsErr, parentCanceled)
				},
			}
			resp, err := cli.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
			if err == nil && resp != nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
			}
		}()
	}
	wg.Wait()

	if parentCtx.Err() != nil {
		return
	}
	a.netTracker.MarkProbeCompleted(nonce)
	a.triggerHeartbeat()
	if a.logger != nil {
		a.logger.Info("completed active 3s network line probe", "nonce", nonce, "pings", count)
	}
}
