package protocol

import (
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	NetProfileUnknown      = "unknown"
	NetProfileStandard     = "standard"
	NetProfileHighRTTLossy = "high_rtt_lossy"
	NetProfileCGNATFragile = "cgnat_fragile"
	NetProfileConstrained  = "constrained"

	NetProfileModeAuto   = "auto"
	NetProfileModeLocked = "locked"

	StreamProtoH1       = "h1"
	StreamProtoH2Pooled = "h2_pooled"

	ConnHintSticky = "sticky"
)

// NormalizeNetProfile validates a canonical network profile name.
// Returns "" for unrecognized values.
func NormalizeNetProfile(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", NetProfileUnknown:
		return NetProfileUnknown
	case NetProfileStandard:
		return NetProfileStandard
	case NetProfileHighRTTLossy:
		return NetProfileHighRTTLossy
	case NetProfileCGNATFragile:
		return NetProfileCGNATFragile
	case NetProfileConstrained:
		return NetProfileConstrained
	default:
		return ""
	}
}

// NormalizeNetProfileMode validates "auto" or "locked" (empty defaults to "auto").
// Returns "" for unrecognized values.
func NormalizeNetProfileMode(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", NetProfileModeAuto:
		return NetProfileModeAuto
	case NetProfileModeLocked:
		return NetProfileModeLocked
	default:
		return ""
	}
}

// NormalizeStreamProtocolOverride validates an optional operator stream-protocol override
// ("" / "auto" => automatic, "h1", or "h2_pooled").
func NormalizeStreamProtocolOverride(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto":
		return "", true
	case StreamProtoH1:
		return StreamProtoH1, true
	case StreamProtoH2Pooled:
		return StreamProtoH2Pooled, true
	default:
		return "", false
	}
}

// NetTelemetry is passively collected by agent-b (plus optional 3s active probe)
// and piggybacked on regular heartbeats to Center.
type NetTelemetry struct {
	TLSAttempts       int     `json:"tls_attempts,omitempty"`         // TCP-connected TLS handshake attempts in window
	TLSTimeouts       int     `json:"tls_timeouts,omitempty"`         // TLS handshake timeouts/EOFs after TCP connect
	TLSTimeoutPct     float64 `json:"tls_timeout_pct,omitempty"`      // 0..100
	SingleFlowP50Bps  int64   `json:"single_flow_p50_bps,omitempty"`  // median bytes/sec on completed files >= 8 MiB
	SingleFlowSamples int     `json:"single_flow_samples,omitempty"`  // number of >= 8 MiB file samples in window
	HandshakeRTTP50Ms float64 `json:"handshake_rtt_p50_ms,omitempty"` // median TLS handshake latency in ms
	StallEvictCount   int     `json:"stall_evict_count,omitempty"`    // mid-stream stall/slow-flow watchdog evictions
	StreamAttempts    int     `json:"stream_attempts,omitempty"`      // stream requests started in window
	ActiveSpeedBps    int64   `json:"active_speed_bps,omitempty"`     // controller EWMA goodput in bytes/sec
	SweetSpot         int     `json:"sweet_spot,omitempty"`           // controller current sweetSpot concurrency
	PeakGoodputMbps   float64 `json:"peak_goodput_mbps,omitempty"`    // controller best sustained goodput in Mbps
	AdaptiveState     string  `json:"adaptive_state,omitempty"`       // "probing" | "cruising" | "backoff" | "manual"
	ActiveProtocol    string  `json:"active_protocol,omitempty"`      // active data-plane protocol ("h1" | "h2_pooled")
	WindowSec         int     `json:"window_sec,omitempty"`           // sliding telemetry window length in seconds
	ProbeCompleted    bool    `json:"probe_completed,omitempty"`      // true when freshly populated by active 3s probe
	ProbeNonce        string  `json:"probe_nonce,omitempty"`          // echoes Center's requested probe_nonce on completion
}

// NetObservation combines Center-observed egress IP/port-span with agent-b's NetTelemetry.
type NetObservation struct {
	Now               time.Time
	EgressIP          string
	EgressPortSpan    int
	EgressPortSamples int
	Telemetry         *NetTelemetry
}

// NetProfileSnapshot is the persisted per-receiver network profile & fingerprint summary.
type NetProfileSnapshot struct {
	Profile             string    `json:"profile"`
	Mode                string    `json:"mode"`
	EgressIP            string    `json:"egress_ip,omitempty"`
	EgressPortSpan      int       `json:"egress_port_span,omitempty"`
	EgressPortSamples   int       `json:"egress_port_samples,omitempty"`
	TLSTimeoutPct       float64   `json:"tls_timeout_pct,omitempty"`
	TLSAttempts         int       `json:"tls_attempts,omitempty"`
	SingleFlowP50MBps   float64   `json:"single_flow_p50_mbps,omitempty"` // MiB/s
	SingleFlowSamples   int       `json:"single_flow_samples,omitempty"`
	HandshakeRTTP50Ms   float64   `json:"handshake_rtt_p50_ms,omitempty"`
	StallEvictRate      float64   `json:"stall_evict_rate,omitempty"` // 0..100%
	LearnedSweetSpot    int       `json:"learned_sweet_spot,omitempty"`
	LearnedPeakMbps     float64   `json:"learned_peak_mbps,omitempty"`
	ActiveProtocol      string    `json:"active_protocol,omitempty"`
	RecommendedProtocol string    `json:"recommended_protocol,omitempty"`
	Confidence          string    `json:"confidence,omitempty"` // "low" | "medium" | "high"
	Diagnosis           string    `json:"diagnosis,omitempty"`
	CandidateProfile    string    `json:"candidate_profile,omitempty"`
	CandidateStreak     int       `json:"candidate_streak,omitempty"`
	LastWindowAt        time.Time `json:"last_window_at,omitempty"`
	UpdatedAt           time.Time `json:"updated_at,omitempty"`
}

// NetPolicy is pushed by Center inside ReceiverDirective so agent-b applies the
// active profile's transport & warm-start parameters without manual YAML edits.
type NetPolicy struct {
	Profile            string  `json:"profile,omitempty"`
	Mode               string  `json:"mode,omitempty"`
	WarmStartConc      int     `json:"warm_start_conc,omitempty"`       // >0 gentle warm-start concurrency on boot
	SoftMaxConc        int     `json:"soft_max_conc,omitempty"`         // >0 advisory ceiling when no manual override is set
	DialRatePerSec     float64 `json:"dial_rate_per_sec,omitempty"`     // >0 new TCP dial rate cap (dials/sec)
	IdleConnTimeoutSec int     `json:"idle_conn_timeout_sec,omitempty"` // >0 tighter idle timeout for short NAT state tables
	ConnHint             string  `json:"conn_hint,omitempty"`              // "" | "sticky" (sent as X-Relay-Conn-Hint to agent-a)
	StreamProtocol       string  `json:"stream_protocol,omitempty"`        // "" | "h1" | "h2_pooled"
	StreamProtocolLocked bool    `json:"stream_protocol_locked,omitempty"` // true when operator explicitly pinned stream protocol (bypasses 30m anti-flap dwell)
	H2PoolConns          int     `json:"h2_pool_conns,omitempty"`          // >0 independent H2 transports when StreamProtocol=="h2_pooled"
	ProbeNonce           string  `json:"probe_nonce,omitempty"`            // non-empty monotonic token requesting a 1-shot 3s active probe
}

const (
	// Minimum time between hysteresis streak increments so 2s heartbeats cannot burn
	// through a 2- or 3-window anti-flap requirement in 6 seconds.
	netProfileWindowInterval = 60 * time.Second
)

// ClassifyNetProfile is the single source of truth for classifying receiver network lines
// with hysteresis, egress-IP change reset, short-outage immunity, and sweet-spot learning.
func ClassifyNetProfile(prev NetProfileSnapshot, obs NetObservation, targetBwMbps float64) NetProfileSnapshot {
	now := obs.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	out := prev
	out.Mode = NormalizeNetProfileMode(out.Mode)
	if out.Mode == "" {
		out.Mode = NetProfileModeAuto
	}
	out.Profile = NormalizeNetProfile(out.Profile)
	if out.Profile == "" {
		out.Profile = NetProfileUnknown
	}
	out.UpdatedAt = now

	// 1. Egress IP change resets learned memory and re-evaluates profile cleanly (unless locked).
	ip := strings.TrimSpace(obs.EgressIP)
	ipChanged := ip != "" && out.EgressIP != "" && ip != out.EgressIP
	if ip != "" {
		out.EgressIP = ip
	}
	if ipChanged {
		out.EgressPortSpan = 0
		out.EgressPortSamples = 0
		out.TLSTimeoutPct = 0
		out.TLSAttempts = 0
		out.SingleFlowP50MBps = 0
		out.SingleFlowSamples = 0
		out.HandshakeRTTP50Ms = 0
		out.StallEvictRate = 0
		out.LearnedSweetSpot = 0
		out.LearnedPeakMbps = 0
		out.CandidateProfile = ""
		out.CandidateStreak = 0
		out.LastWindowAt = time.Time{}
		if out.Mode != NetProfileModeLocked {
			out.Profile = NetProfileUnknown
		}
	}

	if obs.EgressPortSamples > 0 {
		out.EgressPortSpan = obs.EgressPortSpan
		out.EgressPortSamples = obs.EgressPortSamples
	}

	tel := obs.Telemetry
	if tel != nil {
		// Sliding-window handshake and stall counters are stateless per window so a brief
		// startup blip never stays latched forever once keep-alive stabilizes to 0 dials/min.
		out.TLSAttempts = tel.TLSAttempts
		if tel.TLSAttempts > 0 {
			pct := tel.TLSTimeoutPct
			if pct <= 0 && tel.TLSTimeouts > 0 {
				pct = float64(tel.TLSTimeouts) * 100.0 / float64(tel.TLSAttempts)
			}
			out.TLSTimeoutPct = round1(clampFloat(pct, 0, 100))
		} else {
			out.TLSTimeoutPct = 0
		}
		if tel.SingleFlowSamples > 0 && tel.SingleFlowP50Bps > 0 {
			out.SingleFlowP50MBps = round2(float64(tel.SingleFlowP50Bps) / (1024 * 1024))
			out.SingleFlowSamples = tel.SingleFlowSamples
		}
		if tel.HandshakeRTTP50Ms > 0 {
			out.HandshakeRTTP50Ms = round1(tel.HandshakeRTTP50Ms)
		}
		if tel.StreamAttempts > 0 {
			out.StallEvictRate = round1(clampFloat(float64(tel.StallEvictCount)*100.0/float64(tel.StreamAttempts), 0, 100))
		} else {
			out.StallEvictRate = 0
		}
		if ap := strings.ToLower(strings.TrimSpace(tel.ActiveProtocol)); ap == StreamProtoH1 || ap == StreamProtoH2Pooled {
			out.ActiveProtocol = ap
		}
		if tel.PeakGoodputMbps > out.LearnedPeakMbps && !math.IsNaN(tel.PeakGoodputMbps) && !math.IsInf(tel.PeakGoodputMbps, 0) {
			out.LearnedPeakMbps = round1(tel.PeakGoodputMbps)
		}
		// Learn sweetSpot ONLY from genuinely active cruising telemetry (never from idle/backoff stalls).
		activeMbps := float64(tel.ActiveSpeedBps) * 8.0 / 1e6
		if activeMbps > out.LearnedPeakMbps {
			out.LearnedPeakMbps = round1(activeMbps)
		}
		healthyForLearn := tel.AdaptiveState == "cruising" && tel.SweetSpot > 0 &&
			(tel.ActiveSpeedBps >= 15<<20 || (out.LearnedPeakMbps > 0 && activeMbps >= out.LearnedPeakMbps*0.55))
		if healthyForLearn {
			if out.LearnedSweetSpot <= 0 {
				out.LearnedSweetSpot = tel.SweetSpot
			} else {
				// Smooth learned sweet spot so a transient dip does not distort next boot warm-start.
				blended := int(math.Round(0.35*float64(tel.SweetSpot) + 0.65*float64(out.LearnedSweetSpot)))
				if blended < 4 {
					blended = 4
				}
				out.LearnedSweetSpot = blended
			}
		}
	}

	// 2. Guard against short outage / idle queue: never reclassify on empty telemetry.
	probeFast := tel != nil && tel.ProbeCompleted
	hasLiveSignal := (tel != nil && (tel.ActiveSpeedBps > 0 || tel.SingleFlowSamples > 0 || tel.TLSAttempts >= 4 || probeFast)) ||
		(out.EgressPortSamples >= 8 && out.EgressPortSpan > 0 && out.EgressPortSpan <= 3072 && out.TLSAttempts >= 4)
	if !hasLiveSignal {
		out.RecommendedProtocol = RecommendedProtocolFor(out.Profile)
		out.Diagnosis = BuildNetDiagnosis(out)
		return out
	}

	// 3. Evaluate orthogonal candidate profile from current snapshot evidence.
	rawCandidate, confidence := evaluateCandidateProfile(out, targetBwMbps, probeFast)
	out.Confidence = confidence

	// 4. Apply locked mode or hysteresis anti-flap transition.
	if out.Mode == NetProfileModeLocked {
		out.CandidateProfile = ""
		out.CandidateStreak = 0
		out.RecommendedProtocol = RecommendedProtocolFor(out.Profile)
		out.Diagnosis = BuildNetDiagnosis(out)
		return out
	}

	if rawCandidate == NetProfileUnknown {
		out.RecommendedProtocol = RecommendedProtocolFor(out.Profile)
		out.Diagnosis = BuildNetDiagnosis(out)
		return out
	}

	smallPortBlock := out.EgressPortSamples >= 4 && out.EgressPortSpan > 0 && out.EgressPortSpan <= 4096
	// Control-theory anti-oscillation guard: once cgnat_fragile mitigation (h1@10 sticky
	// or h2_pooled) cures passive handshake/stall symptoms on the same CGNAT egress IP, do NOT
	// downgrade to standard OR constrained while the CGNAT port block still holds (neither
	// passively nor on a 3s probe against domestic Center). A confirmed slow-flow high_rtt_lossy
	// line is still allowed to exit cgnat_fragile cleanly, and moving to a public/wide-port IP
	// exits immediately on active probe.
	cgnatMitigatedHold := out.Profile == NetProfileCGNATFragile &&
		rawCandidate != NetProfileHighRTTLossy &&
		(smallPortBlock || (!probeFast && out.ActiveProtocol == StreamProtoH2Pooled))
	if cgnatMitigatedHold {
		out.CandidateProfile = ""
		out.CandidateStreak = 0
	} else if out.Profile == NetProfileUnknown || probeFast {
		out.Profile = rawCandidate
		out.CandidateProfile = ""
		out.CandidateStreak = 0
		out.LastWindowAt = now
	} else if rawCandidate == out.Profile {
		out.CandidateProfile = ""
		out.CandidateStreak = 0
		out.LastWindowAt = now
	} else {
		// Advance hysteresis streak at most once per netProfileWindowInterval so 2s heartbeats
		// cannot prematurely flip profiles during a brief spike.
		if out.LastWindowAt.IsZero() || now.Sub(out.LastWindowAt) >= netProfileWindowInterval {
			out.LastWindowAt = now
			if out.CandidateProfile == rawCandidate {
				out.CandidateStreak++
			} else {
				out.CandidateProfile = rawCandidate
				out.CandidateStreak = 1
			}
			need := 3
			if rawCandidate == NetProfileCGNATFragile {
				need = 2
			}
			if out.CandidateStreak >= need {
				out.Profile = rawCandidate
				out.CandidateProfile = ""
				out.CandidateStreak = 0
			}
		}
	}

	out.RecommendedProtocol = RecommendedProtocolFor(out.Profile)
	out.Diagnosis = BuildNetDiagnosis(out)
	return out
}

func evaluateCandidateProfile(s NetProfileSnapshot, targetBwMbps float64, probeCompleted bool) (string, string) {
	smallPortBlock := s.EgressPortSamples >= 4 && s.EgressPortSpan > 0 && s.EgressPortSpan <= 4096
	tightPortBlock := s.EgressPortSamples >= 8 && s.EgressPortSpan > 0 && s.EgressPortSpan <= 3072
	fastSingleFlow := s.SingleFlowSamples >= 2 && s.SingleFlowP50MBps >= 4.0
	slowSingleFlow := s.SingleFlowSamples >= 3 && s.SingleFlowP50MBps > 0 && s.SingleFlowP50MBps < 4.0

	// Priority 1: High-RTT lossy multi-flow WAN (e.g. China Mobile cross-border: high RTT >= 160ms,
	// slow per-flow < 4 MiB/s requiring 64-150+ concurrent streams). Even when behind carrier NAT
	// with a small egress port span (observed live at 831..919 on b-nas5sf / nas2sf), capping
	// concurrency to SoftMaxConc=10 would catastrophically collapse throughput (-82%), so confirmed
	// slow-flow high-RTT lines must NEVER be misclassified as cgnat_fragile.
	if s.HandshakeRTTP50Ms >= 160 && slowSingleFlow {
		conf := "medium"
		if s.SingleFlowSamples >= 6 {
			conf = "high"
		}
		return NetProfileHighRTTLossy, conf
	}

	// Priority 2: CGNAT / fragile new-connection profile (fast per-flow or cold-start probe with
	// severe TLS handshake loss or mid-stream stalls on a constrained port block).
	if !slowSingleFlow && ((smallPortBlock && s.TLSAttempts >= 6 && s.TLSTimeoutPct >= 8.0) ||
		(tightPortBlock && s.TLSAttempts >= 4 && s.TLSTimeoutPct >= 4.0) ||
		(fastSingleFlow && s.TLSAttempts >= 6 && s.TLSTimeoutPct >= 15.0) ||
		(smallPortBlock && fastSingleFlow && s.SingleFlowSamples >= 4 && s.StallEvictRate >= 12.0)) {
		conf := "medium"
		if smallPortBlock && (s.TLSAttempts >= 8 || s.StallEvictRate >= 15.0) {
			conf = "high"
		}
		return NetProfileCGNATFragile, conf
	}

	// Priority 3: Constrained small-bandwidth / slow-disk receiver (clean handshakes, low RTT, low peak).
	bwCap := targetBwMbps
	if bwCap <= 0 {
		bwCap = DefaultTargetBandwidthMbps
	}
	if s.LearnedPeakMbps > 0 && s.LearnedPeakMbps < math.Min(400, bwCap*0.45) &&
		s.SingleFlowSamples >= 5 && s.TLSTimeoutPct < 8.0 && s.HandshakeRTTP50Ms > 0 && s.HandshakeRTTP50Ms < 160 {
		return NetProfileConstrained, "medium"
	}

	// Priority 4: Standard clean direct/public-IP link (requires wide port span when port samples
	// exist so an active 12-ping probe against domestic Center cannot falsely downgrade a mitigated
	// CGNAT port-block node to standard). Idle public-IP nodes completing an active probe with clean
	// handshakes also classify as standard instead of looping unknown every 10 minutes.
	if !smallPortBlock && s.TLSAttempts >= 6 && s.TLSTimeoutPct < 5.0 &&
		(fastSingleFlow || (s.HandshakeRTTP50Ms > 0 && s.HandshakeRTTP50Ms < 160) || probeCompleted) {
		conf := "medium"
		if s.SingleFlowSamples >= 4 && s.TLSAttempts >= 10 {
			conf = "high"
		}
		return NetProfileStandard, conf
	}

	// Fast single-flow evidence even when few TLS handshakes occurred (very stable keep-alive pool).
	if fastSingleFlow && s.TLSTimeoutPct < 5.0 && !smallPortBlock {
		return NetProfileStandard, "medium"
	}

	return NetProfileUnknown, "low"
}

// RecommendedProtocolFor returns the SSOT default data-plane protocol for a network profile.
func RecommendedProtocolFor(profile string) string {
	// Default to HTTP/1.1 across all profiles (including cgnat_fragile): empirically verified
	// across controlled 4-way live A/B tests on Anhui Unicom 2048-port CGNAT (185ms RTT,
	// 1.5% loss, 300-pkt reordering), low-concurrency sticky H1 (conc=10) outperformed both
	// h1@28 (self-inflicted CGNAT dial storms & 57s domestic heartbeat drops) and 10-socket
	// h2_pooled (HTTP/2 TCP HoL blocking: 32.1 MiB/s, 36.4% stall) across every dimension
	// (40.1 MiB/s sustained, 0 domestic TLS errors, 1.4/m edge TLS errors, 3.7% stall, 14s max ACK gap).
	// Operators can still explicitly pin h2_pooled per node via net_stream_protocol.
	return StreamProtoH1
}

// BuildNetPolicy derives the active runtime policy from a node's NetProfileSnapshot and optional
// operator stream-protocol override. Single source of truth used by both Center directives and UI previews.
func BuildNetPolicy(snap NetProfileSnapshot, maxConcOverride int, streamProtoOverride string) *NetPolicy {
	prof := NormalizeNetProfile(snap.Profile)
	if prof == "" {
		prof = NetProfileUnknown
	}
	mode := NormalizeNetProfileMode(snap.Mode)
	if mode == "" {
		mode = NetProfileModeAuto
	}

	pol := &NetPolicy{
		Profile:        prof,
		Mode:           mode,
		StreamProtocol: RecommendedProtocolFor(prof),
	}
	if sp, ok := NormalizeStreamProtocolOverride(streamProtoOverride); ok && sp != "" {
		pol.StreamProtocol = sp
		pol.StreamProtocolLocked = true
	}

	switch prof {
	case NetProfileCGNATFragile:
		if pol.StreamProtocol == StreamProtoH2Pooled {
			// Under explicit h2_pooled override, physical TCP sockets are already hard-bounded by
			// H2PoolConns=10, so higher logical stream concurrency does not burn CGNAT NAT slots.
			warm := 16
			if snap.LearnedSweetSpot >= 8 && snap.LearnedSweetSpot <= 24 {
				warm = snap.LearnedSweetSpot
			}
			pol.WarmStartConc = warm
			if maxConcOverride <= 0 {
				pol.SoftMaxConc = 28
			}
		} else {
			// Under default 1:1 HTTP/1.1, each concurrent worker holds a physical CGNAT 5-tuple.
			// Live A/B proof on 2048-port Unicom CGNAT showed conc=10 saturates single-flow BBR
			// cleanly without tripping CGNAT new-session policers (0 domestic TLS timeouts,
			// 3.7% stall, 14s max ACK gap), whereas conc=16..28 triggers self-DoS dial storms.
			warm := 8
			if snap.LearnedSweetSpot >= 6 && snap.LearnedSweetSpot <= 10 {
				warm = snap.LearnedSweetSpot
			}
			pol.WarmStartConc = warm
			if maxConcOverride <= 0 {
				pol.SoftMaxConc = 10
			}
		}
		// Bounded physical sockets + ConnHintSticky keep warm sockets alive without queuing
		// cold dials behind a tight token bucket that collides with the 8s stall watchdog.
		pol.DialRatePerSec = 0
		pol.IdleConnTimeoutSec = 60
		pol.ConnHint = ConnHintSticky
		pol.H2PoolConns = 10
	case NetProfileHighRTTLossy:
		warm := 64
		if snap.LearnedSweetSpot >= 24 && snap.LearnedSweetSpot <= 120 {
			warm = snap.LearnedSweetSpot
		}
		pol.WarmStartConc = warm
	case NetProfileConstrained:
		warm := 16
		if snap.LearnedSweetSpot >= 8 && snap.LearnedSweetSpot <= 40 {
			warm = snap.LearnedSweetSpot
		}
		pol.WarmStartConc = warm
		if maxConcOverride <= 0 {
			pol.SoftMaxConc = 48
		}
	case NetProfileStandard:
		warm := 32
		if snap.LearnedSweetSpot >= 12 && snap.LearnedSweetSpot <= 96 {
			warm = snap.LearnedSweetSpot
		}
		pol.WarmStartConc = warm
	default:
		if snap.LearnedSweetSpot >= 12 && snap.LearnedSweetSpot <= 96 {
			pol.WarmStartConc = snap.LearnedSweetSpot
		}
	}

	if pol.StreamProtocol == StreamProtoH2Pooled && pol.H2PoolConns <= 0 {
		pol.H2PoolConns = 10
	}
	return pol
}

// BuildNetDiagnosis produces a concise human-readable diagnostic summary visible to operators and customers.
func BuildNetDiagnosis(s NetProfileSnapshot) string {
	switch NormalizeNetProfile(s.Profile) {
	case NetProfileCGNATFragile:
		parts := []string{"检测到 CGNAT / 建连脆弱线路"}
		if s.EgressPortSpan > 0 && s.EgressPortSamples >= 4 {
			parts = append(parts, fmt.Sprintf("源端口跨度 %d", s.EgressPortSpan))
		}
		if s.TLSTimeoutPct > 0 {
			parts = append(parts, fmt.Sprintf("TLS 握手超时 %.1f%%", s.TLSTimeoutPct))
		}
		if s.SingleFlowP50MBps > 0 {
			parts = append(parts, fmt.Sprintf("单流 %.1f MiB/s", s.SingleFlowP50MBps))
		}
		if s.ActiveProtocol == StreamProtoH2Pooled {
			return strings.Join(parts, " · ") + "；已手动锁定 H2 多路复用保长连，如希望长期满千兆建议申请公网 IPv4 脱离 CGNAT"
		}
		return strings.Join(parts, " · ") + "；已自动收敛为低并发 H1 保长连防 CGNAT 限速，如希望长期满千兆建议申请公网 IPv4 脱离 CGNAT"
	case NetProfileHighRTTLossy:
		return fmt.Sprintf("跨国高 RTT 多流线路（RTT %.0fms · 单流 %.1f MiB/s · 建连超时 %.1f%%）；适合 H1 多连接聚合跑满带宽",
			s.HandshakeRTTP50Ms, s.SingleFlowP50MBps, s.TLSTimeoutPct)
	case NetProfileConstrained:
		return fmt.Sprintf("中小带宽/受限写入线路（历史峰值 %.0f Mbps · RTT %.0fms）；采用低并发稳态运行",
			s.LearnedPeakMbps, s.HandshakeRTTP50Ms)
	case NetProfileStandard:
		return fmt.Sprintf("标准直连线路（单流 %.1f MiB/s · RTT %.0fms · 建连超时 %.1f%%）；H1 长连平滑自适应",
			s.SingleFlowP50MBps, s.HandshakeRTTP50Ms, s.TLSTimeoutPct)
	default:
		if s.EgressIP != "" {
			return fmt.Sprintf("线路画像采样中（出口 %s · 端口样本 %d），积累样本后自动匹配策略", s.EgressIP, s.EgressPortSamples)
		}
		return "等待接收节点上报线路指纹"
	}
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func clampFloat(v, lo, hi float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return lo
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
