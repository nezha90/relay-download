package agentb

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptrace"
	"sort"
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

func (t *netTelemetryTracker) Snapshot(now time.Time, activeSpeedBps int64, sweetSpot int, peakMbps float64, adaptiveState string) *protocol.NetTelemetry {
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
		WindowSec:         netTelWindowSec,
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
