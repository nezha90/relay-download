package agentb

import (
	"context"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"relay-download/internal/protocol"
)

// DynamicGate is a resizable concurrency semaphore supporting non-blocking try-acquire,
// context-aware blocking acquire, and live limit adjustments without dropping in-flight work.
type DynamicGate struct {
	mu       sync.Mutex
	limit    int
	inFlight int
	notify   chan struct{}
}

func NewDynamicGate(limit int) *DynamicGate {
	if limit < 1 {
		limit = 1
	}
	return &DynamicGate{
		limit:  limit,
		notify: make(chan struct{}),
	}
}

func (g *DynamicGate) broadcastLocked() {
	close(g.notify)
	g.notify = make(chan struct{})
}

func (g *DynamicGate) TryAcquire() bool {
	g.mu.Lock()
	if g.inFlight < g.limit {
		g.inFlight++
		g.mu.Unlock()
		return true
	}
	g.mu.Unlock()
	return false
}

func (g *DynamicGate) Acquire(ctx context.Context) error {
	for {
		g.mu.Lock()
		if g.inFlight < g.limit {
			g.inFlight++
			g.mu.Unlock()
			return nil
		}
		ch := g.notify
		g.mu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

func (g *DynamicGate) Release() {
	g.mu.Lock()
	if g.inFlight > 0 {
		g.inFlight--
	}
	if g.inFlight < g.limit {
		g.broadcastLocked()
	}
	g.mu.Unlock()
}

func (g *DynamicGate) SetLimit(limit int) {
	if limit < 1 {
		limit = 1
	}
	g.mu.Lock()
	old := g.limit
	g.limit = limit
	if limit > old && g.inFlight < g.limit {
		g.broadcastLocked()
	}
	g.mu.Unlock()
}

func (g *DynamicGate) Limit() int {
	g.mu.Lock()
	n := g.limit
	g.mu.Unlock()
	return n
}

func (g *DynamicGate) InFlight() int {
	g.mu.Lock()
	n := g.inFlight
	g.mu.Unlock()
	return n
}

func (g *DynamicGate) Free() int {
	g.mu.Lock()
	free := g.limit - g.inFlight
	g.mu.Unlock()
	if free < 0 {
		return 0
	}
	return free
}

// AdaptiveSnapshot captures the live controller status reported to Center heartbeats and Web UI.
type AdaptiveSnapshot struct {
	Mode                string
	EffectiveConcurrent int
	MaxConcurrentCap    int
	EffectiveStreams    int
	State               string // "probing" | "cruising" | "backoff" | "manual"
	Reason              string
}

// AdaptiveController implements a closed-loop BBR/Gradient + AIMD concurrency controller:
// - Probes upward while throughput scales with concurrency
// - Soft-brakes into fine-tune steps near target_bandwidth_mbps (default 1000 Mbps, 0=disabled;
//   never hard-caps throughput, automatically breaks out if real speed exceeds 115% of reference)
// - Links with hard rate_limit_mbps so rate-limited nodes never pile up excess sockets
// - Periodically trims concurrency downward to find the minimum concurrency that saturates the link
// - Proactively escapes severe congestion collapse at ANY concurrency above minConc
// - Steps back immediately (AIMD multiplicative decrease) on 503 backpressure, sustained error
//   storms, or pending-ACK disk backlog.
type AdaptiveController struct {
	workGate   *DynamicGate
	streamGate *DynamicGate

	epochBytes        atomic.Int64
	epochCompleted    atomic.Int64
	epochBackpressure atomic.Int64
	epochErrors       atomic.Int64

	mu                  sync.Mutex
	mode                string
	localMaxConc        int
	localMaxStreams     int
	ackBatchSize        int
	streamRatio         float64
	minConc             int
	maxCap              int
	manualMaxConc       bool   // true ONLY when operator explicitly set node max_concurrent_override
	softMaxConc         int    // >0 advisory profile ceiling when !manualMaxConc
	softMaxProfile      string // active NetPolicy.Profile owning softMaxConc (e.g. cgnat_fragile never auto-breaks out)
	smallH2Boost        bool   // true on WorkloadSmall + h2_pooled: expands logical workGate ceiling while physical H2 TCP pool stays fixed
	suggestedStreamCap  int
	targetBandwidthMbps float64 // soft reference ceiling in Mbps (default 1000; 0 = disabled)
	hardRateLimitMBps   float64 // effective hard rate limit in MiB/s (0 = unlimited)

	currentConc        int
	currentStreams     int
	sweetSpot          int
	state              string
	reason             string
	ewmaGoodput        float64
	bestGoodput        float64
	probeBaseGoodput   float64
	probeDir           int // +1 = upward probe, -1 = downward trim probe, 0 = cruise/idle
	probePrevConc      int
	cooldownEpochs     int
	cruiseEpochs       int
	trimCooldownEpochs int
	lowGoodputStreak   int
	cliffStreak        int
	warmStartApplied   bool
	evaluatedOnce      bool
}

func NewAdaptiveController(mode string, localMaxConc, localMaxStreams, ackBatchSize int, workGate, streamGate *DynamicGate) *AdaptiveController {
	if localMaxConc < 1 {
		localMaxConc = 1
	}
	if localMaxStreams < localMaxConc {
		localMaxStreams = localMaxConc
	}
	if ackBatchSize < 50 {
		ackBatchSize = 50
	}
	if mode != protocol.ConcurrencyManual {
		mode = protocol.ConcurrencyAuto
	}
	ratio := float64(localMaxStreams) / float64(localMaxConc)
	if ratio < 1.0 {
		ratio = 1.0
	}
	if ratio > 8.0 {
		ratio = 8.0
	}
	minC := computeMinConc(localMaxConc)
	initConc := localMaxConc
	state := "manual"
	reason := "固定并发上限"
	probeDir := 0
	if mode == protocol.ConcurrencyAuto {
		// Warm start at 60% of cap (at least minConc) so high-RTT WAN links hit peak throughput rapidly.
		initConc = (localMaxConc * 3) / 5
		if initConc < minC {
			initConc = minC
		}
		if localMaxConc <= 8 {
			initConc = localMaxConc
		}
		state = "probing"
		probeDir = 1
		reason = "启动探优中"
	}
	initStreams := computeStreamLimit(initConc, ratio, localMaxStreams, 0)
	if workGate != nil {
		workGate.SetLimit(initConc)
	}
	if streamGate != nil {
		streamGate.SetLimit(initStreams)
	}
	return &AdaptiveController{
		workGate:            workGate,
		streamGate:          streamGate,
		mode:                mode,
		localMaxConc:        localMaxConc,
		localMaxStreams:     localMaxStreams,
		ackBatchSize:        ackBatchSize,
		streamRatio:         ratio,
		minConc:             minC,
		maxCap:              localMaxConc,
		targetBandwidthMbps: protocol.DefaultTargetBandwidthMbps,
		currentConc:         initConc,
		currentStreams:      initStreams,
		sweetSpot:           initConc,
		state:               state,
		reason:              reason,
		probeDir:            probeDir,
		probePrevConc:       initConc,
	}
}

func computeMinConc(maxCap int) int {
	if maxCap <= 4 {
		return 1
	}
	m := maxCap / 6
	if m < 4 {
		m = 4
	}
	if m > 32 {
		m = 32
	}
	if m > maxCap {
		m = maxCap
	}
	return m
}

func computeStreamLimit(conc int, ratio float64, localMaxStreams, suggestedCap int) int {
	streams := int(math.Round(float64(conc) * ratio))
	if streams < conc {
		streams = conc
	}
	capLimit := localMaxStreams
	if capLimit < conc {
		capLimit = conc
	}
	if suggestedCap > 0 && suggestedCap < capLimit {
		capLimit = suggestedCap
	}
	if capLimit > 1024 {
		capLimit = 1024
	}
	if streams > capLimit {
		streams = capLimit
	}
	if streams < 1 {
		streams = 1
	}
	return streams
}

func (c *AdaptiveController) RecordBytes(n int64) {
	if c != nil && n > 0 {
		c.epochBytes.Add(n)
	}
}

func (c *AdaptiveController) RecordCompleted() {
	if c != nil {
		c.epochCompleted.Add(1)
	}
}

func (c *AdaptiveController) RecordBackpressure() {
	if c != nil {
		c.epochBackpressure.Add(1)
	}
}

func (c *AdaptiveController) RecordError() {
	if c != nil {
		c.epochErrors.Add(1)
	}
}

// Configure updates runtime bounds, mode, soft reference bandwidth (Mbps; 0=disabled),
// and effective hard rate limit (MiB/s; 0=unlimited) pushed from Center directives without restart.
// Any positive maxConcOverride passed directly here is treated as an explicit manual override.
func (c *AdaptiveController) Configure(mode string, maxConcOverride, suggestedStreamCap int, targetBandwidthMbps, hardRateLimitMBps float64) {
	c.configureInternal(mode, maxConcOverride, maxConcOverride > 0, suggestedStreamCap, targetBandwidthMbps, hardRateLimitMBps, false, nil)
}

// ConfigureWithPolicy atomically updates runtime bounds, bandwidth limits, and Center's
// network-profile NetPolicy in a single mutex acquisition so gates never transiently overshoot
// between Configure and ApplyNetPolicy, and project-level MaxConcurrent caps (manualMaxConc=false)
// never bypass CGNAT SoftMaxConc.
func (c *AdaptiveController) ConfigureWithPolicy(mode string, maxConc int, manualMaxConc bool, suggestedStreamCap int, targetBandwidthMbps, hardRateLimitMBps float64, pol *protocol.NetPolicy) {
	c.configureInternal(mode, maxConc, manualMaxConc && maxConc > 0, suggestedStreamCap, targetBandwidthMbps, hardRateLimitMBps, true, pol)
}

func (c *AdaptiveController) configureInternal(mode string, maxConc int, manualMaxConc bool, suggestedStreamCap int, targetBandwidthMbps, hardRateLimitMBps float64, applyPol bool, pol *protocol.NetPolicy) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if mode == protocol.ConcurrencyAuto || mode == protocol.ConcurrencyManual {
		c.mode = mode
	}
	newCap := c.localMaxConc
	if maxConc > 0 {
		newCap = maxConc
		if newCap > 1024 {
			newCap = 1024
		}
	}
	c.manualMaxConc = manualMaxConc
	c.maxCap = newCap
	c.minConc = computeMinConc(newCap)
	c.suggestedStreamCap = suggestedStreamCap
	if targetBandwidthMbps < 0 || math.IsNaN(targetBandwidthMbps) || math.IsInf(targetBandwidthMbps, 0) {
		targetBandwidthMbps = 0
	}
	if hardRateLimitMBps < 0 || math.IsNaN(hardRateLimitMBps) || math.IsInf(hardRateLimitMBps, 0) {
		hardRateLimitMBps = 0
	}
	c.targetBandwidthMbps = targetBandwidthMbps
	c.hardRateLimitMBps = hardRateLimitMBps

	warm := 0
	if applyPol {
		warm = c.setNetPolicyFieldsLocked(pol)
	}

	effCap := c.effectiveCapLocked()
	effMin := c.effectiveMinLocked(effCap)
	if c.mode == protocol.ConcurrencyManual {
		c.currentConc = newCap
		c.sweetSpot = newCap
		c.state = "manual"
		c.probeDir = 0
		c.reason = "手动固定并发"
	} else {
		if warm > 0 && !c.warmStartApplied && !c.evaluatedOnce {
			clamped := clampInt(warm, effMin, effCap)
			c.warmStartApplied = true
			c.currentConc = clamped
			c.sweetSpot = clamped
			c.probePrevConc = clamped
		}
		if c.currentConc > effCap {
			c.currentConc = effCap
		}
		if c.currentConc < effMin {
			c.currentConc = effMin
		}
		if c.sweetSpot > effCap {
			c.sweetSpot = effCap
		}
		if c.sweetSpot < effMin {
			c.sweetSpot = effMin
		}
		if c.probePrevConc > effCap {
			c.probePrevConc = effCap
		}
		if c.probePrevConc < effMin {
			c.probePrevConc = effMin
		}
		if c.state == "manual" {
			c.state = "probing"
			c.probeDir = 1
			c.probePrevConc = c.currentConc
			c.reason = "已切换智能自适应，探优中"
			c.probeBaseGoodput = 0
		}
	}
	c.currentStreams = computeStreamLimit(c.currentConc, c.streamRatio, max(c.localMaxStreams, c.maxCap), c.suggestedStreamCap)
	c.applyGatesLocked()
}

// effectiveCapLocked returns the active concurrency upper bound. Manual mode and explicit
// operator max_concurrent_override always win. Otherwise an advisory SoftMaxConc from Center's
// network profile bounds concurrency. For non-CGNAT profiles (e.g. constrained), live goodput
// breaking out >115% above target_bandwidth_mbps unlocks maxCap so line upgrades (2.5G/10G)
// are never artificially capped; cgnat_fragile NEVER breaks out of SoftMaxConc on H1 because
// doing so exhausts the NAT PBA port table and induces TLS handshake storms.
func (c *AdaptiveController) effectiveCapLocked() int {
	if c.mode == protocol.ConcurrencyManual || c.manualMaxConc || c.softMaxConc <= 0 || c.softMaxConc >= c.maxCap {
		return c.maxCap
	}
	if c.hardRateLimitMBps <= 0 && c.softMaxProfile != protocol.NetProfileCGNATFragile {
		if softRef := c.effectiveSoftRefBpsLocked(); softRef > 0 && c.ewmaGoodput > softRef*1.15 {
			return c.maxCap
		}
	}
	if c.smallH2Boost {
		// Under h2_pooled, physical TCP connections are already hard-bounded by H2PoolConns (e.g. 10),
		// so small-file workloads (<2 MiB) can safely multiplex higher logical concurrency to saturate 1 Gbps.
		boosted := max(c.softMaxConc*4, 128)
		if boosted > c.maxCap {
			boosted = c.maxCap
		}
		return boosted
	}
	return c.softMaxConc
}

// SetWorkloadSmallH2Boost enables or disables logical concurrency expansion when running
// small-file workloads (< 2 MiB) over an h2_pooled connection pool.
func (c *AdaptiveController) SetWorkloadSmallH2Boost(enabled bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.smallH2Boost == enabled {
		return
	}
	c.smallH2Boost = enabled
	if c.mode != protocol.ConcurrencyAuto {
		return
	}
	effCap := c.effectiveCapLocked()
	effMin := c.effectiveMinLocked(effCap)
	changed := false
	if c.currentConc > effCap {
		c.currentConc = effCap
		changed = true
	}
	if c.currentConc < effMin {
		c.currentConc = effMin
		changed = true
	}
	if c.sweetSpot > effCap {
		c.sweetSpot = effCap
	}
	if c.probePrevConc > effCap {
		c.probePrevConc = effCap
	}
	if changed {
		c.currentStreams = computeStreamLimit(c.currentConc, c.streamRatio, max(c.localMaxStreams, c.maxCap), c.suggestedStreamCap)
		c.applyGatesLocked()
	}
}

func (c *AdaptiveController) effectiveMinLocked(effCap int) int {
	m := computeMinConc(effCap)
	if m > effCap {
		return effCap
	}
	return m
}

func (c *AdaptiveController) setNetPolicyFieldsLocked(pol *protocol.NetPolicy) int {
	softCap := 0
	warm := 0
	profile := ""
	if pol != nil {
		if pol.SoftMaxConc > 0 {
			softCap = pol.SoftMaxConc
			if softCap > 1024 {
				softCap = 1024
			}
		}
		warm = pol.WarmStartConc
		profile = pol.Profile
	}
	c.softMaxConc = softCap
	c.softMaxProfile = profile
	return warm
}

// ApplyNetPolicy applies Center's network-profile advisory ceiling (SoftMaxConc) and one-shot
// boot warm-start concurrency without overriding explicit operator concurrency overrides.
func (c *AdaptiveController) ApplyNetPolicy(pol *protocol.NetPolicy) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	warm := c.setNetPolicyFieldsLocked(pol)
	if c.mode != protocol.ConcurrencyAuto {
		return
	}

	effCap := c.effectiveCapLocked()
	effMin := c.effectiveMinLocked(effCap)
	changed := false
	if warm > 0 && !c.warmStartApplied && !c.evaluatedOnce {
		clamped := clampInt(warm, effMin, effCap)
		c.warmStartApplied = true
		c.currentConc = clamped
		c.sweetSpot = clamped
		c.probePrevConc = clamped
		changed = true
	}
	if c.currentConc > effCap {
		c.currentConc = effCap
		changed = true
	}
	if c.currentConc < effMin {
		c.currentConc = effMin
		changed = true
	}
	if c.sweetSpot > effCap {
		c.sweetSpot = effCap
	}
	if c.sweetSpot < effMin {
		c.sweetSpot = effMin
	}
	if c.probePrevConc > effCap {
		c.probePrevConc = effCap
	}
	if c.probePrevConc < effMin {
		c.probePrevConc = effMin
	}
	if changed {
		c.currentStreams = computeStreamLimit(c.currentConc, c.streamRatio, max(c.localMaxStreams, c.maxCap), c.suggestedStreamCap)
		c.applyGatesLocked()
	}
}

// effectiveSoftRefBpsLocked returns the effective soft reference ceiling in bytes/sec,
// taking the tighter of target_bandwidth_mbps (decimal Mbps) and hard rate_limit_mbps (MiB/s).
// Zero means soft-ceiling fine-tuning is disabled.
func (c *AdaptiveController) effectiveSoftRefBpsLocked() float64 {
	var ref float64
	if c.targetBandwidthMbps > 0 {
		ref = c.targetBandwidthMbps * 125_000.0
	}
	if c.hardRateLimitMBps > 0 {
		hard := c.hardRateLimitMBps * 1024.0 * 1024.0
		if ref <= 0 || hard < ref {
			ref = hard
		}
	}
	return ref
}

func (c *AdaptiveController) applyGatesLocked() {
	if c.workGate != nil {
		c.workGate.SetLimit(c.currentConc)
	}
	if c.streamGate != nil {
		c.streamGate.SetLimit(c.currentStreams)
	}
}

// TelemetryStats returns smoothed live goodput, current sweetSpot, best peak Mbps, and state
// for piggybacking on regular heartbeats to Center's network profiler.
func (c *AdaptiveController) TelemetryStats() (ewmaBps int64, sweetSpot int, peakMbps float64, state string) {
	if c == nil {
		return 0, 0, 0, ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return int64(c.ewmaGoodput), c.sweetSpot, c.bestGoodput * 8.0 / 1e6, c.state
}

func (c *AdaptiveController) Snapshot() AdaptiveSnapshot {
	if c == nil {
		return AdaptiveSnapshot{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshotLocked()
}

// Evaluate runs one closed-loop control step for an elapsed window dt.
func (c *AdaptiveController) Evaluate(dt time.Duration, inFlight int, pendingAcks int64) AdaptiveSnapshot {
	return c.EvaluateWithStreams(dt, inFlight, 0, pendingAcks)
}

// EvaluateWithStreams runs one closed-loop control step considering both file-level inFlight
// and chunk/stream-level streamInFlight so large-file parallel chunking never appears "idle".
func (c *AdaptiveController) EvaluateWithStreams(dt time.Duration, inFlight, streamInFlight int, pendingAcks int64) AdaptiveSnapshot {
	if c == nil {
		return AdaptiveSnapshot{}
	}
	bytes := c.epochBytes.Swap(0)
	completed := c.epochCompleted.Swap(0)
	bp503 := c.epochBackpressure.Swap(0)
	errs := c.epochErrors.Swap(0)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.evaluatedOnce = true

	if c.mode == protocol.ConcurrencyManual {
		c.currentConc = c.maxCap
		c.currentStreams = computeStreamLimit(c.currentConc, c.streamRatio, max(c.localMaxStreams, c.maxCap), c.suggestedStreamCap)
		c.state = "manual"
		c.reason = "手动固定并发"
		c.applyGatesLocked()
		return AdaptiveSnapshot{
			Mode:                c.mode,
			EffectiveConcurrent: c.currentConc,
			MaxConcurrentCap:    c.maxCap,
			EffectiveStreams:    c.currentStreams,
			State:               c.state,
			Reason:              c.reason,
		}
	}

	secs := dt.Seconds()
	if secs <= 0.1 {
		secs = 1.0
	}
	goodput := float64(bytes) / secs
	if c.ewmaGoodput == 0 {
		c.ewmaGoodput = goodput
	} else {
		c.ewmaGoodput = 0.45*goodput + 0.55*c.ewmaGoodput
	}
	// Capture pre-decay bestGoodput so flat steady-state plateaus don't look like "growth"
	// solely because of the 0.996 per-epoch peak decay.
	prevBestGoodput := c.bestGoodput
	// Gentle decay on historical peak so long-term network shifts are re-learned.
	c.bestGoodput *= 0.996

	effCap := c.effectiveCapLocked()
	effMin := c.effectiveMinLocked(effCap)
	if c.currentConc > effCap {
		c.currentConc = effCap
		if c.sweetSpot > effCap {
			c.sweetSpot = effCap
		}
		if c.probePrevConc > effCap {
			c.probePrevConc = effCap
		}
		c.currentStreams = computeStreamLimit(c.currentConc, c.streamRatio, max(c.localMaxStreams, c.maxCap), c.suggestedStreamCap)
		c.applyGatesLocked()
	}

	// 1. Hard backpressure signals -> immediate multiplicative decrease (AIMD beta = 0.80).
	// Anchor diskLag to static configured caps (never currentConc!) to prevent death-spiral cascades
	// when ack_batch_size is large (e.g. 384 files buffered normally every 3s).
	// Compute effective completions using max(completed, bytes/4MiB) so multi-GiB files that take
	// several epochs to finish (completed == 0 while sustaining 100 MiB/s) never falsely trigger
	// an error-storm backoff on transient chunk retries.
	effCompleted := max64(completed, bytes/(4<<20))
	highErrs := errs >= 16 && errs*2 > max64(effCompleted, 1)
	diskLagLimit := int64(max(c.ackBatchSize*4, max(c.maxCap*4, 1024)))
	diskLag := pendingAcks > diskLagLimit
	if bp503 > 0 || (c.cooldownEpochs == 0 && (highErrs || diskLag)) {
		next := int(math.Floor(float64(c.currentConc) * 0.80))
		if next < effMin {
			next = effMin
		}
		c.currentConc = next
		c.sweetSpot = next
		c.state = "backoff"
		c.probeDir = 0
		c.probePrevConc = next
		c.cooldownEpochs = 1
		c.cruiseEpochs = 0
		c.lowGoodputStreak = 0
		c.cliffStreak = 0
		c.probeBaseGoodput = c.ewmaGoodput
		switch {
		case bp503 > 0:
			c.reason = "分发端限流(503)，自动降载退避"
		case diskLag:
			c.reason = "本地磁盘落盘积压，自动降载保护"
		default:
			c.reason = "传输错误率升高，自动降载避障"
		}
		c.currentStreams = computeStreamLimit(c.currentConc, c.streamRatio, max(c.localMaxStreams, c.maxCap), c.suggestedStreamCap)
		c.applyGatesLocked()
		return c.snapshotLocked()
	}

	// 2. Post-backoff / post-escape stabilization cooldown.
	if c.cooldownEpochs > 0 {
		c.cooldownEpochs--
		if c.cooldownEpochs == 0 {
			c.state = "probing"
			c.probeDir = 1
			c.probePrevConc = c.currentConc
			c.probeBaseGoodput = c.ewmaGoodput
			c.reason = "退避稳定，恢复平滑探优"
		}
		return c.snapshotLocked()
	}

	// 3. Idle / under-utilized guard: never inflate concurrency when queue isn't busy,
	//    but DO still escape severe congestion collapse when a meaningful active workload
	//    (activeInFlight >= effMin && util >= 0.25) stalls below 55% of bestGoodput.
	activeInFlight := max(inFlight, streamInFlight)
	if bytes == 0 && activeInFlight == 0 {
		c.state = "cruising"
		c.probeDir = 0
		c.lowGoodputStreak = 0
		c.reason = "队列空闲待命"
		return c.snapshotLocked()
	}
	util := float64(inFlight) / float64(max(c.currentConc, 1))
	if streamInFlight > 0 && c.currentStreams > 0 {
		if sUtil := float64(streamInFlight) / float64(c.currentStreams); sUtil > util {
			util = sUtil
		}
	}
	if util < 0.65 {
		if c.ewmaGoodput > c.bestGoodput {
			c.bestGoodput = c.ewmaGoodput
			c.sweetSpot = c.currentConc
			c.lowGoodputStreak = 0
		} else if activeInFlight >= effMin && util >= 0.25 && c.currentConc > effMin &&
			c.bestGoodput > 0 && c.ewmaGoodput < c.bestGoodput*0.55 {
			c.lowGoodputStreak++
			if c.lowGoodputStreak >= 3 {
				next := int(math.Floor(float64(c.currentConc) * 0.65))
				if next < effMin {
					next = effMin
				}
				c.currentConc = next
				c.sweetSpot = next
				c.bestGoodput = c.ewmaGoodput
				c.probeBaseGoodput = c.ewmaGoodput
				c.probePrevConc = next
				c.state = "cruising"
				c.probeDir = 0
				c.cooldownEpochs = 1
				c.cruiseEpochs = 0
				c.lowGoodputStreak = 0
				c.cliffStreak = 0
				c.reason = "低利用率伴随吞吐骤降，主动降载避拥塞"
				c.currentStreams = computeStreamLimit(c.currentConc, c.streamRatio, max(c.localMaxStreams, c.maxCap), c.suggestedStreamCap)
				c.applyGatesLocked()
				return c.snapshotLocked()
			}
		} else {
			c.lowGoodputStreak = 0
		}
		c.state = "cruising"
		c.probeDir = 0
		c.reason = "当前并发充足，稳态巡航"
		return c.snapshotLocked()
	}

	// Soft reference ceiling regime:
	// - Below 85% of softRefBps -> normal climbing
	// - Inside [85%, 115%] of softRefBps (or >= 85% of hard rate limit) -> fine-tune micro-steps + longer reprobe + downward trim
	// - Above 115% of softRefBps (without hard rate limit) -> auto-breakout (e.g. 2.5G/10G NIC with default 1000 Mbps ref)
	softRefBps := c.effectiveSoftRefBpsLocked()
	inSoftBand := softRefBps > 0 && c.ewmaGoodput >= softRefBps*0.85 && c.ewmaGoodput <= softRefBps*1.15
	if c.hardRateLimitMBps > 0 {
		hardBps := c.hardRateLimitMBps * 1024.0 * 1024.0
		if c.ewmaGoodput >= hardBps*0.85 {
			inSoftBand = true
		}
	}

	// 4. Saturated & healthy: gradient hill-climbing, soft-ceiling fine-tuning, downward trim,
	//    and generalized congestion escape using smoothed EWMA goodput.
	if c.state == "cruising" {
		c.cruiseEpochs++
		if c.trimCooldownEpochs > 0 {
			c.trimCooldownEpochs--
		}
		grew := false
		if c.bestGoodput > 0 && c.ewmaGoodput < c.bestGoodput*0.85 {
			c.lowGoodputStreak++
		} else {
			c.lowGoodputStreak = 0
			if prevBestGoodput > 0 && c.ewmaGoodput > prevBestGoodput*1.01 {
				grew = true
			}
			if c.ewmaGoodput > c.bestGoodput {
				c.bestGoodput = c.ewmaGoodput
				c.sweetSpot = c.currentConc
			}
		}

		// Generalized congestion escape: at ANY concurrency above minConc (not only maxCap!),
		// if throughput collapses severely (<55% of bestGoodput for 3 epochs) without HTTP 503s
		// (e.g. CGNAT/WAN packet-loss congestion), proactively step down to relieve queueing.
		if c.currentConc > effMin &&
			c.lowGoodputStreak >= 3 && c.bestGoodput > 0 && c.ewmaGoodput < c.bestGoodput*0.55 {
			factor := 0.65
			if c.currentConc >= effCap {
				factor = 0.55
			}
			next := int(math.Floor(float64(c.currentConc) * factor))
			if next < effMin {
				next = effMin
			}
			c.currentConc = next
			c.sweetSpot = next
			c.bestGoodput = c.ewmaGoodput
			c.probeBaseGoodput = c.ewmaGoodput
			c.probePrevConc = next
			c.probeDir = 0
			c.cooldownEpochs = 1
			c.cruiseEpochs = 0
			c.lowGoodputStreak = 0
			c.cliffStreak = 0
			c.reason = "吞吐骤降，主动降载避拥塞"
			c.currentStreams = computeStreamLimit(c.currentConc, c.streamRatio, max(c.localMaxStreams, c.maxCap), c.suggestedStreamCap)
			c.applyGatesLocked()
			return c.snapshotLocked()
		}

		// Moderate sustained dip (55%..85% of bestGoodput for 3 epochs) while above minConc:
		// NEVER escalate concurrency into congestion before checking downward trim; respect
		// trimCooldownEpochs so a node proven left-of-knee does not loop downward trims every 30s.
		if c.currentConc > effMin && c.trimCooldownEpochs == 0 && c.lowGoodputStreak >= 3 &&
			c.bestGoodput > 0 && c.ewmaGoodput >= c.bestGoodput*0.55 {
			c.startDownwardTrimLocked(0.15, effMin, "吞吐持续偏低，尝试降并发排拥塞")
			return c.snapshotLocked()
		}

		// Periodic downward trim while flat & saturated: sheds redundant sockets (and rescues
		// links that warm-started above their CGNAT/router knee) with zero throughput sacrifice.
		if c.lowGoodputStreak == 0 && !grew && c.trimCooldownEpochs == 0 &&
			c.currentConc > effMin && c.cruiseEpochs >= 6 {
			trimFrac := 0.12
			if inSoftBand {
				trimFrac = 0.10
			}
			c.startDownwardTrimLocked(trimFrac, effMin, "反向瘦身探优，寻找最小满速并发")
			return c.snapshotLocked()
		}

		// Periodic upward re-probe: run when healthy (lowGoodputStreak == 0), OR after a recent
		// downward trim already proved we are not right-of-knee (trimCooldownEpochs > 0), OR at
		// effMin (where downward trim cannot run) so below-peak links can never deadlock low.
		reprobeEpochs := 6
		if inSoftBand {
			reprobeEpochs = 18
		}
		canProbeUp := c.lowGoodputStreak == 0 || c.trimCooldownEpochs > 0 || c.currentConc <= effMin
		if c.currentConc < effCap && canProbeUp && c.cruiseEpochs >= reprobeEpochs {
			c.cruiseEpochs = 0
			c.lowGoodputStreak = 0
			c.cliffStreak = 0
			c.probeBaseGoodput = c.ewmaGoodput
			c.probePrevConc = c.currentConc
			c.sweetSpot = c.currentConc
			c.probeDir = 1
			var step int
			if inSoftBand {
				step = clampInt(int(math.Ceil(float64(c.currentConc)*0.05)), 2, 6)
				c.reason = "近参考上限微幅探优"
			} else {
				step = clampInt(int(math.Ceil(float64(c.currentConc)*0.20)), 4, 48)
				c.reason = "周期探优，检测可用剩余带宽"
			}
			c.currentConc = min(effCap, c.currentConc+step)
			c.state = "probing"
			c.currentStreams = computeStreamLimit(c.currentConc, c.streamRatio, max(c.localMaxStreams, c.maxCap), c.suggestedStreamCap)
			c.applyGatesLocked()
		}
		return c.snapshotLocked()
	}

	// Currently in "probing" state: branch cleanly by direction (downward trim vs upward climb).
	if c.probeDir < 0 {
		// Keep post-trim cooldown strictly greater than upward reprobeEpochs (18 vs 6 normally;
		// 24 vs 18 inside inSoftBand) so upward reprobe is never starved by downward trim.
		postTrimCooldown := 18
		if inSoftBand {
			postTrimCooldown = 24
		}
		// Evaluate downward trim against BOTH raw epoch goodput and EWMA so EWMA inertia
		// (55% prior-epoch carry-over) can never mask a -5%..-6% real speed loss and ratchet
		// concurrency down repeatedly. When already saturating >=85% of soft ceiling (inSoftBand),
		// NEVER chain-cut immediately on +/-4% WAN jitter (accept one step + enforce cooldown).
		if !inSoftBand && c.probeBaseGoodput > 0 && goodput >= c.probeBaseGoodput*1.06 && c.ewmaGoodput >= c.probeBaseGoodput*1.03 {
			// Lower concurrency genuinely INCREASED throughput (+6% raw) -> congestion relief confirmed!
			if c.ewmaGoodput > c.bestGoodput {
				c.bestGoodput = c.ewmaGoodput
			}
			c.sweetSpot = c.currentConc
			c.probeBaseGoodput = c.ewmaGoodput
			c.probePrevConc = c.currentConc
			if c.currentConc > effMin {
				step := clampInt(int(math.Ceil(float64(c.currentConc)*0.15)), 2, 24)
				c.currentConc = max(effMin, c.currentConc-step)
				c.state = "probing"
				c.probeDir = -1
				c.reason = "降并发后吞吐反升，继续瘦身避拥塞"
			} else {
				c.state = "cruising"
				c.probeDir = 0
				c.cruiseEpochs = 0
				c.trimCooldownEpochs = postTrimCooldown
				c.reason = "已达最小最优并发，稳态巡航"
			}
		} else if c.probeBaseGoodput <= 0 ||
			(goodput >= c.probeBaseGoodput*0.97 && c.ewmaGoodput >= c.probeBaseGoodput*0.985 &&
				(prevBestGoodput <= 0 || goodput >= prevBestGoodput*0.94)) {
			// Raw throughput held within 97% (and within 94% of peak) with fewer sockets -> accept!
			if c.ewmaGoodput > c.bestGoodput {
				c.bestGoodput = c.ewmaGoodput
			}
			c.sweetSpot = c.currentConc
			c.state = "cruising"
			c.probeDir = 0
			c.cruiseEpochs = 0
			c.trimCooldownEpochs = postTrimCooldown
			c.reason = "瘦身验证无降速，锁定更低并发巡航"
		} else {
			// Real throughput dropped >3% -> true knee or left-of-knee found, restore prior concurrency.
			restore := clampInt(c.probePrevConc, effMin, effCap)
			c.currentConc = restore
			c.sweetSpot = restore
			c.probePrevConc = restore
			c.cruiseEpochs = 0
			c.lowGoodputStreak = 0
			c.trimCooldownEpochs = postTrimCooldown
			if restore < effCap && !inSoftBand && c.bestGoodput > 0 && c.ewmaGoodput < c.bestGoodput*0.85 {
				// Empirically proved cutting concurrency HURTS while still below 85% of historical
				// peak (e.g. WAN per-flow speed dropped on high_rtt_lossy or h2_pooled starved
				// sockets): immediately pivot upward from restore, anchoring probeBaseGoodput to
				// the pre-trim baseline so a flat ISP cap cannot trigger false climbing.
				if c.ewmaGoodput > c.probeBaseGoodput {
					c.probeBaseGoodput = c.ewmaGoodput
				}
				step := clampInt(int(math.Ceil(float64(restore)*0.18)), 4, 48)
				c.currentConc = min(effCap, restore+step)
				c.state = "probing"
				c.probeDir = 1
				c.reason = "降并发导致降速，改为向上探优"
			} else {
				c.state = "cruising"
				c.probeDir = 0
				c.reason = "瘦身触发降速，回调至最优巡航"
			}
		}
		c.currentStreams = computeStreamLimit(c.currentConc, c.streamRatio, max(c.localMaxStreams, c.maxCap), c.suggestedStreamCap)
		c.applyGatesLocked()
		return c.snapshotLocked()
	}

	// Upward probing: compare BOTH smoothed EWMA and raw epoch goodput against pre-probe
	// baseline so 55%-weighted EWMA inertia from the previous lower-concurrency epoch cannot
	// falsely reject a genuine +3%..+5% throughput gain and trap concurrency on a low plateau.
	gainThresh := 1.02
	rawGainThresh := 1.025
	if inSoftBand {
		gainThresh = 1.04
		rawGainThresh = 1.04
	}
	if c.probeBaseGoodput <= 0 || c.ewmaGoodput >= c.probeBaseGoodput*gainThresh || goodput >= c.probeBaseGoodput*rawGainThresh {
		c.cliffStreak = 0
		if c.ewmaGoodput > c.bestGoodput {
			c.bestGoodput = c.ewmaGoodput
		}
		c.sweetSpot = c.currentConc
		c.probeBaseGoodput = c.ewmaGoodput
		c.probePrevConc = c.currentConc
		if c.currentConc < effCap {
			var step int
			if inSoftBand {
				step = clampInt(int(math.Ceil(float64(c.currentConc)*0.05)), 2, 6)
				c.reason = "近参考上限微调探优"
			} else {
				step = clampInt(int(math.Ceil(float64(c.currentConc)*0.18)), 4, 48)
				c.reason = "吞吐随并发提升，继续探优"
			}
			c.currentConc = min(effCap, c.currentConc+step)
			c.state = "probing"
			c.probeDir = 1
		} else {
			c.state = "cruising"
			c.probeDir = 0
			c.cruiseEpochs = 0
			c.reason = "已达上限且健康，稳态巡航"
		}
	} else if c.ewmaGoodput < c.probeBaseGoodput*0.80 {
		// Require 2 consecutive severe drops before rolling back so transient WAN bursts don't oscillate.
		c.cliffStreak++
		if c.cliffStreak >= 2 {
			back := int(math.Floor(float64(c.currentConc) * 0.85))
			if c.sweetSpot >= effMin && c.sweetSpot < back {
				back = c.sweetSpot
			}
			if back < effMin {
				back = effMin
			}
			c.currentConc = back
			c.sweetSpot = back
			c.probePrevConc = back
			c.state = "cruising"
			c.probeDir = 0
			c.cooldownEpochs = 1
			c.cruiseEpochs = 0
			c.cliffStreak = 0
			c.trimCooldownEpochs = 0
			c.reason = "检测到拥塞拐点，回调至最优并发"
		}
	} else {
		// Plateau (0.80 .. gainThresh): bandwidth ceiling saturated -> park at optimal sweetSpot.
		c.cliffStreak = 0
		if c.sweetSpot >= effMin && c.sweetSpot <= c.currentConc {
			c.currentConc = c.sweetSpot
		}
		c.probePrevConc = c.currentConc
		c.state = "cruising"
		c.probeDir = 0
		c.cruiseEpochs = 0
		if inSoftBand {
			c.reason = "已近参考带宽上限，锁定最优巡航"
		} else {
			c.reason = "带宽趋于饱和，锁定最优巡航"
		}
	}

	c.currentStreams = computeStreamLimit(c.currentConc, c.streamRatio, max(c.localMaxStreams, c.maxCap), c.suggestedStreamCap)
	c.applyGatesLocked()
	return c.snapshotLocked()
}

func (c *AdaptiveController) startDownwardTrimLocked(frac float64, effMin int, reason string) {
	c.cruiseEpochs = 0
	c.lowGoodputStreak = 0
	c.cliffStreak = 0
	c.probeBaseGoodput = c.ewmaGoodput
	c.probePrevConc = c.currentConc
	c.sweetSpot = c.currentConc
	c.probeDir = -1
	step := clampInt(int(math.Ceil(float64(c.currentConc)*frac)), 2, 24)
	c.currentConc = max(effMin, c.currentConc-step)
	c.state = "probing"
	c.reason = reason
	c.currentStreams = computeStreamLimit(c.currentConc, c.streamRatio, max(c.localMaxStreams, c.maxCap), c.suggestedStreamCap)
	c.applyGatesLocked()
}

func (c *AdaptiveController) snapshotLocked() AdaptiveSnapshot {
	return AdaptiveSnapshot{
		Mode:                c.mode,
		EffectiveConcurrent: c.currentConc,
		MaxConcurrentCap:    c.effectiveCapLocked(),
		EffectiveStreams:    c.currentStreams,
		State:               c.state,
		Reason:              c.reason,
	}
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
