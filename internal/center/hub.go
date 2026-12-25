package center

import (
	"context"
	"math/rand/v2"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"relay-download/internal/protocol"
)

type LiveAState struct {
	NodeID               string
	Name                 string
	PublicAddr           string
	Projects             []string
	Version              string
	OS                   string
	Arch                 string
	DiskTotalBytes       uint64
	DiskFreeBytes        uint64
	DiskUsedPct          float64
	DiskAlarm            bool
	StorageDirs          []string
	Disks                []protocol.DiskStatus
	HostDisks            []protocol.HostDisk
	AwaitingDisk         bool
	Paused               bool
	ActiveStreams        int
	MaxConcurrentStreams int
	Availability         map[string]protocol.ProjectAvailability // project_id -> availability
	LastSeen             time.Time
}

type LiveBState struct {
	NodeID              string
	Name                string
	Projects            []string
	StorageDirs         []string
	Disks               []protocol.DiskStatus
	HostDisks           []protocol.HostDisk
	ProjectSchedule     string
	DiskPolicy          string
	ActiveDiskWindow    int
	ConcurrencyMode     string
	EffectiveConcurrent int
	MaxConcurrentCap    int
	EffectiveStreams    int
	EffectiveRateMBps   float64
	AdaptiveState       string
	AdaptiveReason      string
	Version             string
	OS                  string
	Arch                string
	DiskTotalBytes      uint64
	DiskFreeBytes       uint64
	DiskUsedPct         float64
	AwaitingDisk        bool
	Paused              bool
	ActiveCount         int
	LastSeen            time.Time
}

type bSub struct {
	ch     chan string
	cancel context.CancelFunc
}

const liveSpeedWindowSec = 60

type liveTuple struct {
	projectID string
	aNodeID   string
	bNodeID   string
}

type liveRingSlot struct {
	sec   int64
	bytes map[liveTuple]int64
}

// LiveSpeedReport holds exact, additive 60-second rolling throughput (bytes/sec)
// across total, per-dispatch-node, per-receiver-node, and per-project dimensions.
type LiveSpeedReport struct {
	Warm      bool
	TotalBps  int64
	ByA       map[string]int64
	ByB       map[string]int64
	ByProject map[string]int64
}

type bNetState struct {
	egressIP      string
	ports         [32]int
	portCount     int
	portPos       int
	snap          *protocol.NetProfileSnapshot
	lastPersisted time.Time
	probeNonce    string
	probeIssuedAt time.Time
	lastProbeAt   time.Time
}

type probePingBucket struct {
	tokens float64
	last   time.Time
}

// Hub maintains purely in-memory live availability and B wakeup SSE subscribers.
// No file lists are stored here; only per-(project, A-node) ready counts.
type Hub struct {
	mu             sync.RWMutex
	offlineTimeout time.Duration
	aNodes         map[string]*LiveAState
	bNodes         map[string]*LiveBState
	// projectID -> bNodeID -> wakeup subscription
	bSubs map[string]map[string]*bSub

	liveMu    sync.Mutex
	startedAt time.Time
	liveRing  [liveSpeedWindowSec]liveRingSlot

	netMu           sync.Mutex
	bNet            map[string]*bNetState
	probePingLimits map[string]*probePingBucket
}

func NewHub(offlineTimeout time.Duration) *Hub {
	return &Hub{
		offlineTimeout:  offlineTimeout,
		aNodes:          make(map[string]*LiveAState),
		bNodes:          make(map[string]*LiveBState),
		bSubs:           make(map[string]map[string]*bSub),
		startedAt:       time.Now().UTC(),
		bNet:            make(map[string]*bNetState),
		probePingLimits: make(map[string]*probePingBucket),
	}
}

const (
	probePingRateBurst    = 64.0
	probePingRefillPerSec = 2.0 // per remote IP: allows multiple receivers behind one NAT IP while blocking pre-auth SQLite floods
	maxProbePingLimitKeys = 4096
	probeNonceTTL         = 90 * time.Second
)

// AllowProbePing enforces an O(1) in-memory token-bucket rate limit on GET /api/v1/b/probe/ping
// BEFORE SQLite node authentication runs, preventing single-connection SQLite / TLS handshake DoS.
func (h *Hub) AllowProbePing(key string, now time.Time) bool {
	if key == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	h.netMu.Lock()
	defer h.netMu.Unlock()
	if h.probePingLimits == nil {
		h.probePingLimits = make(map[string]*probePingBucket)
	}
	// Check existing key BEFORE enforcing maxProbePingLimitKeys so an attacker flooding distinct
	// keys cannot lock out already-tracked legitimate IPs.
	b, ok := h.probePingLimits[key]
	if !ok {
		if len(h.probePingLimits) >= maxProbePingLimitKeys {
			for k, ent := range h.probePingLimits {
				if now.Sub(ent.last) > 5*time.Minute {
					delete(h.probePingLimits, k)
				}
			}
			if len(h.probePingLimits) >= maxProbePingLimitKeys {
				return false
			}
		}
		b = &probePingBucket{tokens: probePingRateBurst, last: now}
		h.probePingLimits[key] = b
	}
	if now.After(b.last) {
		b.tokens += now.Sub(b.last).Seconds() * probePingRefillPerSec
		if b.tokens > probePingRateBurst {
			b.tokens = probePingRateBurst
		}
		b.last = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func parseRemoteIPPort(remoteAddr string) (string, int) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		host = strings.TrimSpace(remoteAddr)
	}
	if addr, pErr := netip.ParseAddr(host); pErr == nil {
		host = addr.Unmap().String()
	}
	port, _ := strconv.Atoi(portStr)
	return host, port
}

// RecordBEgress observes the TCP client IP and ephemeral source port of an authenticated
// receiver request into a 32-slot distinct-port ring buffer to detect CGNAT port blocks
// (e.g. 2048-port PBA) and egress IP changes at zero extra network cost.
func (h *Hub) RecordBEgress(nodeID, remoteAddr string) (ip string, portSpan int, portSamples int, ipChanged bool) {
	if nodeID == "" || remoteAddr == "" {
		return "", 0, 0, false
	}
	host, port := parseRemoteIPPort(remoteAddr)
	if host == "" {
		return "", 0, 0, false
	}
	h.netMu.Lock()
	defer h.netMu.Unlock()
	if h.bNet == nil {
		h.bNet = make(map[string]*bNetState)
	}
	st, ok := h.bNet[nodeID]
	if !ok {
		st = &bNetState{}
		h.bNet[nodeID] = st
	}
	return recordEgressLocked(st, host, port)
}

func recordEgressLocked(st *bNetState, host string, port int) (string, int, int, bool) {
	ipChanged := false
	if host != "" {
		if st.egressIP != "" && st.egressIP != host {
			ipChanged = true
			st.portCount = 0
			st.portPos = 0
		}
		st.egressIP = host
	}
	if port > 0 && port <= 65535 {
		dup := false
		for i := 0; i < st.portCount; i++ {
			if st.ports[i] == port {
				dup = true
				break
			}
		}
		if !dup {
			st.ports[st.portPos] = port
			st.portPos = (st.portPos + 1) % len(st.ports)
			if st.portCount < len(st.ports) {
				st.portCount++
			}
		}
	}
	span := 0
	if st.portCount >= 2 {
		minP, maxP := st.ports[0], st.ports[0]
		for i := 1; i < st.portCount; i++ {
			if st.ports[i] < minP {
				minP = st.ports[i]
			}
			if st.ports[i] > maxP {
				maxP = st.ports[i]
			}
		}
		span = maxP - minP
	}
	return st.egressIP, span, st.portCount, ipChanged
}

// ProcessBNetTelemetry fuses Center-observed egress IP/port-span with agent-b's passive
// telemetry, runs the SSOT classifier with hysteresis, and reports whether SQLite persistence is due.
func (h *Hub) ProcessBNetTelemetry(node *StoredNode, remoteAddr string, tel *protocol.NetTelemetry, now time.Time) (protocol.NetProfileSnapshot, bool) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	host, port := parseRemoteIPPort(remoteAddr)

	h.netMu.Lock()
	defer h.netMu.Unlock()
	if h.bNet == nil {
		h.bNet = make(map[string]*bNetState)
	}
	st, ok := h.bNet[node.ID]
	if !ok {
		st = &bNetState{}
		h.bNet[node.ID] = st
	}
	egressIP, portSpan, portSamples, ipChanged := recordEgressLocked(st, host, port)

	var prev protocol.NetProfileSnapshot
	if st.snap != nil {
		prev = *st.snap
	} else if node.NetSnapshot != nil {
		prev = *node.NetSnapshot
	} else {
		prev = protocol.NetProfileSnapshot{
			Mode:     node.NetProfileMode,
			Profile:  node.NetProfile,
			EgressIP: node.NetEgressIP,
		}
	}
	// Always honor authoritative DB mode / locked profile so operator changes apply immediately.
	dbMode := protocol.NormalizeNetProfileMode(node.NetProfileMode)
	if dbMode == "" {
		dbMode = protocol.NetProfileModeAuto
	}
	prev.Mode = dbMode
	if dbMode == protocol.NetProfileModeLocked {
		if lp := protocol.NormalizeNetProfile(node.NetProfile); lp != "" {
			prev.Profile = lp
		}
	}

	next := protocol.ClassifyNetProfile(prev, protocol.NetObservation{
		Now:               now,
		EgressIP:          egressIP,
		EgressPortSpan:    portSpan,
		EgressPortSamples: portSamples,
		Telemetry:         tel,
	}, node.EffectiveTargetBandwidthMbps())
	copySnap := next
	st.snap = &copySnap

	if tel != nil && tel.ProbeCompleted && st.probeNonce != "" {
		// Clear pending operator probe nonce ONLY when the completed probe explicitly echoes
		// that exact nonce (never let an empty-nonce cold-start auto-probe wipe an operator request).
		if tel.ProbeNonce != "" && tel.ProbeNonce == st.probeNonce {
			st.probeNonce = ""
			st.probeIssuedAt = time.Time{}
		}
	}

	changed := ipChanged || prev.Profile != next.Profile || prev.LearnedSweetSpot != next.LearnedSweetSpot ||
		(tel != nil && tel.ProbeCompleted)
	shouldPersist := changed || st.lastPersisted.IsZero() || now.Sub(st.lastPersisted) >= 60*time.Second
	return next, shouldPersist
}

// MarkBNetPersisted records a successful SQLite flush of nodeID's NetProfileSnapshot.
func (h *Hub) MarkBNetPersisted(nodeID string, now time.Time) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	h.netMu.Lock()
	if st, ok := h.bNet[nodeID]; ok {
		st.lastPersisted = now
	}
	h.netMu.Unlock()
}

const probeTriggerCooldown = 60 * time.Second

// TriggerBProbe schedules a one-shot 3-second active network probe on receiver nodeID,
// enforcing a 60-second per-node cooldown to prevent probe storms.
func (h *Hub) TriggerBProbe(nodeID string, now time.Time) (nonce string, retryAfter time.Duration, ok bool) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	h.netMu.Lock()
	defer h.netMu.Unlock()
	if h.bNet == nil {
		h.bNet = make(map[string]*bNetState)
	}
	st, exists := h.bNet[nodeID]
	if !exists {
		st = &bNetState{}
		h.bNet[nodeID] = st
	}
	if !st.lastProbeAt.IsZero() {
		elapsed := now.Sub(st.lastProbeAt)
		if elapsed < probeTriggerCooldown {
			return "", probeTriggerCooldown - elapsed, false
		}
	}
	nonce = "p-" + strconv.FormatInt(now.UnixNano(), 10)
	if nonce == st.probeNonce {
		nonce = nonce + "-1"
	}
	st.probeNonce = nonce
	st.probeIssuedAt = now
	st.lastProbeAt = now
	return nonce, 0, true
}

// ActiveBProbeNonce returns any non-expired pending operator-requested probe nonce for nodeID.
func (h *Hub) ActiveBProbeNonce(nodeID string) string {
	h.netMu.Lock()
	defer h.netMu.Unlock()
	if st, ok := h.bNet[nodeID]; ok && st.probeNonce != "" {
		if !st.probeIssuedAt.IsZero() && time.Since(st.probeIssuedAt) > probeNonceTTL {
			st.probeNonce = ""
			st.probeIssuedAt = time.Time{}
			return ""
		}
		return st.probeNonce
	}
	return ""
}

// GetBNetSnapshot returns the latest in-memory network profile snapshot for a receiver node.
func (h *Hub) GetBNetSnapshot(nodeID string) *protocol.NetProfileSnapshot {
	h.netMu.Lock()
	defer h.netMu.Unlock()
	if st, ok := h.bNet[nodeID]; ok && st.snap != nil {
		cp := *st.snap
		return &cp
	}
	return nil
}

// ApplyBNetConfig immediately synchronizes an operator's profile mode / lock edit into memory.
func (h *Hub) ApplyBNetConfig(nodeID, mode, profile string) {
	h.netMu.Lock()
	defer h.netMu.Unlock()
	st, ok := h.bNet[nodeID]
	if !ok || st.snap == nil {
		return
	}
	normMode := protocol.NormalizeNetProfileMode(mode)
	if normMode == "" {
		normMode = protocol.NetProfileModeAuto
	}
	st.snap.Mode = normMode
	if normMode == protocol.NetProfileModeLocked {
		if lp := protocol.NormalizeNetProfile(profile); lp != "" {
			st.snap.Profile = lp
		}
	} else {
		if np := protocol.NormalizeNetProfile(profile); np != "" {
			st.snap.Profile = np
		} else {
			st.snap.Profile = protocol.NetProfileUnknown
		}
	}
	st.snap.CandidateProfile = ""
	st.snap.CandidateStreak = 0
	st.snap.LastWindowAt = time.Time{}
	st.snap.RecommendedProtocol = protocol.RecommendedProtocolFor(st.snap.Profile)
	st.snap.Diagnosis = protocol.BuildNetDiagnosis(*st.snap)
}

// RecordLiveCompleted appends newly deduplicated completed transfer bytes into the 60s sliding ring.
func (h *Hub) RecordLiveCompleted(events []protocol.SummaryEvent, now time.Time) {
	if len(events) == 0 {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	sec := now.Unix()
	idx := int(((sec % liveSpeedWindowSec) + liveSpeedWindowSec) % liveSpeedWindowSec)

	h.liveMu.Lock()
	defer h.liveMu.Unlock()
	slot := &h.liveRing[idx]
	if slot.sec != sec || slot.bytes == nil {
		slot.sec = sec
		slot.bytes = make(map[liveTuple]int64, 8)
	}
	for _, ev := range events {
		if ev.EventType != protocol.EventCompleted || ev.Bytes <= 0 {
			continue
		}
		k := liveTuple{
			projectID: ev.ProjectID,
			aNodeID:   ev.ANodeID,
			bNodeID:   ev.BNodeID,
		}
		slot.bytes[k] += ev.Bytes
	}
}

// LiveSpeedSnapshot computes exact 60-second sliding real-time speeds scoped to allowedProjects and projectFilter.
func (h *Hub) LiveSpeedSnapshot(now time.Time, scopeRestricted bool, allowedProjects []string, projectFilter string) LiveSpeedReport {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rep := LiveSpeedReport{
		ByA:       make(map[string]int64),
		ByB:       make(map[string]int64),
		ByProject: make(map[string]int64),
	}

	h.liveMu.Lock()
	uptime := now.Unix() - h.startedAt.Unix()
	rep.Warm = uptime >= 15
	if scopeRestricted && len(allowedProjects) == 0 {
		h.liveMu.Unlock()
		return rep
	}

	var allowedSet map[string]struct{}
	if len(allowedProjects) > 0 {
		allowedSet = make(map[string]struct{}, len(allowedProjects))
		for _, p := range allowedProjects {
			allowedSet[p] = struct{}{}
		}
	}

	denom := uptime
	if denom < 5 {
		denom = 5
	}
	if denom > liveSpeedWindowSec {
		denom = liveSpeedWindowSec
	}
	nowSec := now.Unix()
	minSec := nowSec - liveSpeedWindowSec + 1

	var totalBytes int64
	aBytes := make(map[string]int64)
	bBytes := make(map[string]int64)
	pBytes := make(map[string]int64)

	for i := range h.liveRing {
		slot := &h.liveRing[i]
		if slot.sec < minSec || slot.sec > nowSec || len(slot.bytes) == 0 {
			continue
		}
		for k, b := range slot.bytes {
			if b <= 0 {
				continue
			}
			if allowedSet != nil {
				if _, ok := allowedSet[k.projectID]; !ok {
					continue
				}
			}
			if projectFilter != "" && k.projectID != projectFilter {
				continue
			}
			totalBytes += b
			if k.aNodeID != "" {
				aBytes[k.aNodeID] += b
			}
			if k.bNodeID != "" {
				bBytes[k.bNodeID] += b
			}
			if k.projectID != "" {
				pBytes[k.projectID] += b
			}
		}
	}
	h.liveMu.Unlock()

	rep.TotalBps = totalBytes / denom
	for id, b := range aBytes {
		rep.ByA[id] = b / denom
	}
	for id, b := range bBytes {
		rep.ByB[id] = b / denom
	}
	for id, b := range pBytes {
		rep.ByProject[id] = b / denom
	}
	return rep
}

func (h *Hub) UpdateA(hb protocol.AgentAHeartbeatReq) {
	now := time.Now().UTC()
	availMap := make(map[string]protocol.ProjectAvailability, len(hb.Availability))
	var wakeupProjects []protocol.ProjectAvailability

	h.mu.Lock()
	for _, av := range hb.Availability {
		availMap[av.ProjectID] = av
		if av.ReadyCount > 0 {
			wakeupProjects = append(wakeupProjects, av)
		}
	}
	h.aNodes[hb.NodeID] = &LiveAState{
		NodeID:               hb.NodeID,
		Name:                 hb.Name,
		PublicAddr:           hb.PublicAddr,
		Projects:             append([]string(nil), hb.Projects...),
		Version:              hb.Version,
		OS:                   hb.OS,
		Arch:                 hb.Arch,
		DiskTotalBytes:       hb.DiskTotalBytes,
		DiskFreeBytes:        hb.DiskFreeBytes,
		DiskUsedPct:          hb.DiskUsedPct,
		DiskAlarm:            hb.DiskAlarm,
		StorageDirs:          append([]string(nil), hb.StorageDirs...),
		Disks:                append([]protocol.DiskStatus(nil), hb.Disks...),
		HostDisks:            append([]protocol.HostDisk(nil), hb.HostDisks...),
		AwaitingDisk:         hb.AwaitingDisk,
		Paused:               hb.Paused,
		ActiveStreams:        hb.ActiveStreams,
		MaxConcurrentStreams: hb.MaxConcurrentStreams,
		Availability:         availMap,
		LastSeen:             now,
	}
	h.mu.Unlock()

	if !hb.Paused && !hb.AwaitingDisk {
		for _, av := range wakeupProjects {
			h.WakeupB(av.ProjectID, av.ReadyCount)
		}
	}
}

func (h *Hub) UpdateB(hb protocol.AgentBHeartbeatReq) {
	now := time.Now().UTC()
	activeCnt := hb.ActiveCount
	if activeCnt == 0 && len(hb.LegacyActiveTransfers) > 0 {
		activeCnt = len(hb.LegacyActiveTransfers)
	}
	h.mu.Lock()
	h.bNodes[hb.NodeID] = &LiveBState{
		NodeID:              hb.NodeID,
		Name:                hb.Name,
		Projects:            append([]string(nil), hb.Projects...),
		StorageDirs:         append([]string(nil), hb.StorageDirs...),
		Disks:               append([]protocol.DiskStatus(nil), hb.Disks...),
		HostDisks:           append([]protocol.HostDisk(nil), hb.HostDisks...),
		ProjectSchedule:     hb.ProjectSchedule,
		DiskPolicy:          hb.DiskPolicy,
		ActiveDiskWindow:    hb.ActiveDiskWindow,
		ConcurrencyMode:     hb.ConcurrencyMode,
		EffectiveConcurrent: hb.EffectiveConcurrent,
		MaxConcurrentCap:    hb.MaxConcurrentCap,
		EffectiveStreams:    hb.EffectiveStreams,
		EffectiveRateMBps:   hb.EffectiveRateMBps,
		AdaptiveState:       hb.AdaptiveState,
		AdaptiveReason:      hb.AdaptiveReason,
		Version:             hb.Version,
		OS:                  hb.OS,
		Arch:                hb.Arch,
		DiskTotalBytes:      hb.DiskTotalBytes,
		DiskFreeBytes:       hb.DiskFreeBytes,
		DiskUsedPct:         hb.DiskUsedPct,
		AwaitingDisk:        hb.AwaitingDisk,
		Paused:              hb.Paused,
		ActiveCount:         activeCnt,
		LastSeen:            now,
	}
	h.mu.Unlock()
}

func (h *Hub) SubscribeB(bNodeID string, projects []string, cancel context.CancelFunc) (<-chan string, func()) {
	sub := &bSub{ch: make(chan string, 16), cancel: cancel}
	var replacedCancels []context.CancelFunc
	seenReplaced := make(map[*bSub]struct{})

	h.mu.Lock()
	for _, p := range projects {
		if _, ok := h.bSubs[p]; !ok {
			h.bSubs[p] = make(map[string]*bSub)
		}
		if prev, exists := h.bSubs[p][bNodeID]; exists && prev != nil && prev != sub {
			if _, dup := seenReplaced[prev]; !dup {
				seenReplaced[prev] = struct{}{}
				if prev.cancel != nil {
					replacedCancels = append(replacedCancels, prev.cancel)
				}
			}
		}
		h.bSubs[p][bNodeID] = sub
	}
	h.mu.Unlock()

	for _, c := range replacedCancels {
		c()
	}

	unsub := func() {
		h.mu.Lock()
		for _, p := range projects {
			if m, ok := h.bSubs[p]; ok {
				if cur, exists := m[bNodeID]; exists && cur == sub {
					delete(m, bNodeID)
				}
				if len(m) == 0 {
					delete(h.bSubs, p)
				}
			}
		}
		h.mu.Unlock()
	}
	return sub.ch, unsub
}

// DisconnectSSE cancels any active SSE subscriptions for nodeID (e.g. on token rotation).
func (h *Hub) DisconnectSSE(nodeID string) {
	var cancels []context.CancelFunc
	seen := make(map[*bSub]struct{})

	h.mu.Lock()
	for p, m := range h.bSubs {
		if sub, ok := m[nodeID]; ok {
			delete(m, nodeID)
			if len(m) == 0 {
				delete(h.bSubs, p)
			}
			if _, dup := seen[sub]; !dup {
				seen[sub] = struct{}{}
				if sub.cancel != nil {
					cancels = append(cancels, sub.cancel)
				}
			}
		}
	}
	h.mu.Unlock()

	for _, c := range cancels {
		c()
	}
}

// RemoveNode evicts a deleted node from in-memory state and disconnects any active SSE streams.
func (h *Hub) RemoveNode(nodeID string) {
	h.mu.Lock()
	delete(h.aNodes, nodeID)
	delete(h.bNodes, nodeID)
	h.mu.Unlock()
	h.netMu.Lock()
	delete(h.bNet, nodeID)
	h.netMu.Unlock()
	h.DisconnectSSE(nodeID)
}

// MarkAgentAOffline immediately marks a gracefully shutting-down dispatch node offline so
// receivers stop discovering or claiming from it without waiting for node_offline_sec.
func (h *Hub) MarkAgentAOffline(nodeID string) {
	h.mu.Lock()
	if st, ok := h.aNodes[nodeID]; ok {
		cp := *st
		cp.LastSeen = time.Time{}
		cp.Availability = make(map[string]protocol.ProjectAvailability)
		cp.ActiveStreams = 0
		h.aNodes[nodeID] = &cp
	}
	h.mu.Unlock()
}

// UpdateNodeProjects updates in-memory project restrictions for a node (copy-on-write so
// concurrent lock-free readers holding *LiveAState/*LiveBState never race) and disconnects
// its SSE streams so updated project subscriptions take effect immediately.
func (h *Hub) UpdateNodeProjects(nodeID string, projects []string) {
	h.mu.Lock()
	if st, ok := h.aNodes[nodeID]; ok {
		cp := *st
		cp.Projects = append([]string(nil), projects...)
		h.aNodes[nodeID] = &cp
	}
	if st, ok := h.bNodes[nodeID]; ok {
		cp := *st
		cp.Projects = append([]string(nil), projects...)
		h.bNodes[nodeID] = &cp
	}
	h.mu.Unlock()
	h.DisconnectSSE(nodeID)
}

// SetNodePaused updates in-memory pause state immediately (copy-on-write) so discovery,
// wakeups, and HRW routing reflect pause/resume in real time without waiting for the next heartbeat.
func (h *Hub) SetNodePaused(nodeID string, paused bool) {
	var wakeupProjects []protocol.ProjectAvailability
	h.mu.Lock()
	if st, ok := h.aNodes[nodeID]; ok {
		cp := *st
		cp.Paused = paused
		h.aNodes[nodeID] = &cp
		if !paused && h.IsOnline(cp.LastSeen) {
			for _, av := range cp.Availability {
				if av.ReadyCount > 0 {
					wakeupProjects = append(wakeupProjects, av)
				}
			}
		}
	}
	if st, ok := h.bNodes[nodeID]; ok {
		cp := *st
		cp.Paused = paused
		h.bNodes[nodeID] = &cp
	}
	h.mu.Unlock()

	for _, av := range wakeupProjects {
		h.WakeupB(av.ProjectID, av.ReadyCount)
	}
}

// WakeupB wakes up at most readyCount+1 subscribed B nodes for projectID (including wildcard "*"
// subscribers running in all-projects mode), preferring currently idle B nodes to prevent thundering herd.
func (h *Hub) WakeupB(projectID string, readyCount int) {
	type subInfo struct {
		bNodeID string
		active  int
		ch      chan string
	}
	h.mu.RLock()
	subsMap := h.bSubs[projectID]
	wildMap := h.bSubs["*"]
	if len(subsMap) == 0 && len(wildMap) == 0 {
		h.mu.RUnlock()
		return
	}
	seen := make(map[string]struct{}, len(subsMap)+len(wildMap))
	subs := make([]subInfo, 0, len(subsMap)+len(wildMap))
	addSub := func(bID string, sub *bSub) {
		if _, dup := seen[bID]; dup {
			return
		}
		seen[bID] = struct{}{}
		active := 0
		if st, ok := h.bNodes[bID]; ok {
			if st.Paused || st.AwaitingDisk {
				return
			}
			active = st.ActiveCount
		}
		subs = append(subs, subInfo{bNodeID: bID, active: active, ch: sub.ch})
	}
	for bID, sub := range subsMap {
		addSub(bID, sub)
	}
	for bID, sub := range wildMap {
		addSub(bID, sub)
	}
	h.mu.RUnlock()

	// Shuffle first for fair tie-breaking, then stably sort by active transfer count ascending.
	rand.Shuffle(len(subs), func(i, j int) { subs[i], subs[j] = subs[j], subs[i] })
	sort.SliceStable(subs, func(i, j int) bool {
		return subs[i].active < subs[j].active
	})

	limit := readyCount + 1
	if limit > len(subs) {
		limit = len(subs)
	}
	for i := 0; i < limit; i++ {
		select {
		case subs[i].ch <- projectID:
		default:
		}
	}
}

func (h *Hub) IsOnline(lastSeen time.Time) bool {
	return !lastSeen.IsZero() && time.Since(lastSeen) <= h.offlineTimeout
}

// DiscoverCandidates returns online A nodes that currently have ready_count > 0 for projectID,
// shuffled to spread preemptive B load across A1/A2/A3.
func (h *Hub) DiscoverCandidates(projectID string) []protocol.DiscoverCandidate {
	h.mu.RLock()
	list := make([]protocol.DiscoverCandidate, 0)
	for _, st := range h.aNodes {
		if !h.IsOnline(st.LastSeen) || st.Paused || st.AwaitingDisk {
			continue
		}
		av, ok := st.Availability[projectID]
		if !ok || av.ReadyCount <= 0 {
			continue
		}
		list = append(list, protocol.DiscoverCandidate{
			ANodeID:    st.NodeID,
			AName:      st.Name,
			PublicAddr: st.PublicAddr,
			ReadyCount: av.ReadyCount,
			ReadyBytes: av.ReadyBytes,
		})
	}
	h.mu.RUnlock()

	rand.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
	return list
}

func (h *Hub) GetLiveA(nodeID string) (*LiveAState, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	st, ok := h.aNodes[nodeID]
	if !ok {
		return nil, false
	}
	cp := *st
	cp.Availability = make(map[string]protocol.ProjectAvailability, len(st.Availability))
	for k, v := range st.Availability {
		cp.Availability[k] = v
	}
	return &cp, true
}

func (h *Hub) GetLiveB(nodeID string) (*LiveBState, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	st, ok := h.bNodes[nodeID]
	if !ok {
		return nil, false
	}
	cp := *st
	cp.Projects = append([]string(nil), st.Projects...)
	cp.StorageDirs = append([]string(nil), st.StorageDirs...)
	cp.Disks = append([]protocol.DiskStatus(nil), st.Disks...)
	cp.HostDisks = append([]protocol.HostDisk(nil), st.HostDisks...)
	return &cp, true
}

func (h *Hub) Snapshot() (map[string]*LiveAState, map[string]*LiveBState) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	aOut := make(map[string]*LiveAState, len(h.aNodes))
	for k, st := range h.aNodes {
		cp := *st
		cp.StorageDirs = append([]string(nil), st.StorageDirs...)
		cp.Disks = append([]protocol.DiskStatus(nil), st.Disks...)
		cp.HostDisks = append([]protocol.HostDisk(nil), st.HostDisks...)
		cp.Availability = make(map[string]protocol.ProjectAvailability, len(st.Availability))
		for pk, pv := range st.Availability {
			cp.Availability[pk] = pv
		}
		aOut[k] = &cp
	}
	bOut := make(map[string]*LiveBState, len(h.bNodes))
	for k, st := range h.bNodes {
		cp := *st
		cp.Projects = append([]string(nil), st.Projects...)
		cp.StorageDirs = append([]string(nil), st.StorageDirs...)
		cp.Disks = append([]protocol.DiskStatus(nil), st.Disks...)
		cp.HostDisks = append([]protocol.HostDisk(nil), st.HostDisks...)
		bOut[k] = &cp
	}
	return aOut, bOut
}

// EffectiveNodeScope carries the resolved SSOT authorization scope of a receiver node
// (incorporating owning customer account enablement and project allowlists).
type EffectiveNodeScope struct {
	Projects   []string
	Restricted bool
	Active     bool
}

func scopeAllowsProject(sc EffectiveNodeScope, hasScope bool, fallbackProjects []string, projectID string) bool {
	if hasScope {
		if !sc.Active {
			return false
		}
		if !sc.Restricted {
			return true
		}
		if len(sc.Projects) == 0 {
			return false
		}
		return nodeAllowsProject(sc.Projects, projectID)
	}
	return nodeAllowsProject(fallbackProjects, projectID)
}

// ActiveReceiversByProject builds the deterministic sorted list of online receiver node IDs
// eligible for each project so all dispatch nodes compute the exact same HRW asset-group owner.
func (h *Hub) ActiveReceiversByProject(projectIDs []string, dbNodes []protocol.NodeRecord, scopes ...map[string]EffectiveNodeScope) map[string][]string {
	var scopeMap map[string]EffectiveNodeScope
	if len(scopes) > 0 {
		scopeMap = scopes[0]
	}
	nodePolicy := make(map[string][]string, len(dbNodes))
	nodePaused := make(map[string]bool, len(dbNodes))
	for _, n := range dbNodes {
		if n.Role == protocol.RoleAgentB {
			nodePolicy[n.ID] = n.Projects
			nodePaused[n.ID] = n.Paused
		}
	}

	h.mu.RLock()
	onlineB := make([]*LiveBState, 0, len(h.bNodes))
	for _, st := range h.bNodes {
		if h.IsOnline(st.LastSeen) && !st.Paused && !st.AwaitingDisk && !nodePaused[st.NodeID] {
			onlineB = append(onlineB, st)
		}
	}
	h.mu.RUnlock()

	res := make(map[string][]string, len(projectIDs))
	for _, pid := range projectIDs {
		var ids []string
		for _, bSt := range onlineB {
			sc, hasScope := scopeMap[bSt.NodeID]
			dbProjs, known := nodePolicy[bSt.NodeID]
			if hasScope {
				if !scopeAllowsProject(sc, true, dbProjs, pid) {
					continue
				}
			} else if known && !nodeAllowsProject(dbProjs, pid) {
				continue
			}
			// Only treat empty bSt.Projects as wildcard when the node itself is unrestricted.
			if len(bSt.Projects) > 0 && !nodeAllowsProject(bSt.Projects, pid) {
				continue
			}
			ids = append(ids, bSt.NodeID)
		}
		if len(ids) > 0 {
			sort.Strings(ids)
			res[pid] = ids
		}
	}
	return res
}

// ComputeClusterQuotas calculates smart per-receiver concurrency, stream, and rate ceilings
// based on node overrides, project-wide cluster limits, and online dispatch-node stream capacity.
func (h *Hub) ComputeClusterQuotas(node *StoredNode, projects []protocol.Project, dbNodes []protocol.NodeRecord, scopes ...map[string]EffectiveNodeScope) (maxConc int, suggestedStreamCap int, rateLimitMBps float64) {
	var scopeMap map[string]EffectiveNodeScope
	if len(scopes) > 0 {
		scopeMap = scopes[0]
	}
	maxConc = node.MaxConcurrentOverride
	rateLimitMBps = node.RateLimitMBps

	nodePolicy := make(map[string][]string, len(dbNodes))
	nodePaused := make(map[string]bool, len(dbNodes))
	for _, n := range dbNodes {
		if n.Role == protocol.RoleAgentB {
			nodePolicy[n.ID] = n.Projects
			nodePaused[n.ID] = n.Paused
		}
	}

	h.mu.RLock()
	var totalDispatchStreams int
	for _, aSt := range h.aNodes {
		if h.IsOnline(aSt.LastSeen) && !aSt.Paused && !aSt.AwaitingDisk && aSt.MaxConcurrentStreams > 0 {
			totalDispatchStreams += aSt.MaxConcurrentStreams
		}
	}
	onlineB := make([]*LiveBState, 0, len(h.bNodes))
	for _, bSt := range h.bNodes {
		if h.IsOnline(bSt.LastSeen) && !bSt.Paused && !bSt.AwaitingDisk && !nodePaused[bSt.NodeID] {
			onlineB = append(onlineB, bSt)
		}
	}
	h.mu.RUnlock()

	// Cluster-wide dispatch stream protection when multiple receivers share the same source pool.
	if totalDispatchStreams > 0 {
		if len(onlineB) <= 1 {
			suggestedStreamCap = totalDispatchStreams
		} else {
			// Fair share + 25% work-conserving headroom so active nodes absorb idle peer slack.
			share := int(float64(totalDispatchStreams)*1.25/float64(len(onlineB)) + 0.5)
			if share < 16 {
				share = 16
			}
			suggestedStreamCap = share
		}
	}

	selfScope, hasSelfScope := scopeMap[node.ID]
	// Project-level global concurrency & bandwidth quotas evenly divided across online peers.
	for _, proj := range projects {
		if !scopeAllowsProject(selfScope, hasSelfScope, node.Projects, proj.ID) {
			continue
		}
		if proj.MaxTotalConcurrent <= 0 && proj.MaxTotalRateMBps <= 0 {
			continue
		}
		peers := 0
		selfCounted := false
		for _, bSt := range onlineB {
			sc, hasScope := scopeMap[bSt.NodeID]
			dbP, known := nodePolicy[bSt.NodeID]
			if hasScope {
				if !scopeAllowsProject(sc, true, dbP, proj.ID) {
					continue
				}
			} else if known && !nodeAllowsProject(dbP, proj.ID) {
				continue
			}
			if len(bSt.Projects) > 0 && !nodeAllowsProject(bSt.Projects, proj.ID) {
				continue
			}
			peers++
			if bSt.NodeID == node.ID {
				selfCounted = true
			}
		}
		if !selfCounted {
			peers++
		}
		if peers < 1 {
			peers = 1
		}
		if proj.MaxTotalConcurrent > 0 {
			share := (proj.MaxTotalConcurrent + peers - 1) / peers
			if share < 1 {
				share = 1
			}
			if maxConc == 0 || share < maxConc {
				maxConc = share
			}
		}
		if proj.MaxTotalRateMBps > 0 {
			share := proj.MaxTotalRateMBps / float64(peers)
			if rateLimitMBps == 0 || share < rateLimitMBps {
				rateLimitMBps = share
			}
		}
	}
	return maxConc, suggestedStreamCap, rateLimitMBps
}
