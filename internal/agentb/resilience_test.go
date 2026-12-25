package agentb

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relay-download/internal/auth"
	"relay-download/internal/protocol"
)

func TestHeartbeatShortTimeoutAndFreshSocketRetry(t *testing.T) {
	ag, _ := newTestAgentBForIsolation(t)

	// Verify dedicated heartbeat client uses HTTP/1.1 with short handshake/header timeouts.
	tr, ok := ag.getHBClient().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport on hbClient, got %T", ag.getHBClient().Transport)
	}
	if tr.ForceAttemptHTTP2 {
		t.Fatalf("expected hbClient to disable HTTP/2")
	}
	if tr.TLSHandshakeTimeout != 5*time.Second || tr.ResponseHeaderTimeout != 5*time.Second {
		t.Fatalf("expected hbClient 5s handshake/header timeouts, got tls=%v hdr=%v", tr.TLSHandshakeTimeout, tr.ResponseHeaderTimeout)
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.ClientSessionCache == nil {
		t.Fatalf("expected hbClient TLS ClientSessionCache enabled")
	}

	origTimeout := heartbeatAttemptTimeout
	heartbeatAttemptTimeout = 120 * time.Millisecond
	t.Cleanup(func() { heartbeatAttemptTimeout = origTimeout })

	var (
		attempts atomic.Int32
		mu       sync.Mutex
		addrs    []string
		release  = make(chan struct{})
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		mu.Lock()
		addrs = append(addrs, r.RemoteAddr)
		mu.Unlock()
		if n == 1 {
			// Simulate half-open TCP socket stalling beyond heartbeatAttemptTimeout.
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		protocol.WriteJSON(w, http.StatusOK, protocol.HeartbeatResp{
			Paused: true,
			Directive: &protocol.ReceiverDirective{
				Paused: true,
			},
		})
	}))
	defer func() {
		close(release)
		srv.Close()
	}()

	ag.cfg.CenterURL = srv.URL
	ag.hbClient = srv.Client()

	start := time.Now()
	ag.sendHeartbeat(context.Background())
	elapsed := time.Since(start)

	if attempts.Load() != 2 {
		t.Fatalf("expected exactly 2 heartbeat attempts (timeout + fresh retry), got %d", attempts.Load())
	}
	if elapsed > 1*time.Second {
		t.Fatalf("heartbeat retry took too long: %v", elapsed)
	}
	if !ag.paused.Load() {
		t.Fatalf("expected directive from retried heartbeat response to be applied")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(addrs) != 2 || addrs[0] == addrs[1] {
		t.Fatalf("expected retry to dial a fresh TCP socket, got remote addrs %v", addrs)
	}
}

func TestHeartbeatDoesNotRetryOn4xx(t *testing.T) {
	ag, _ := newTestAgentBForIsolation(t)

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	ag.cfg.CenterURL = srv.URL
	ag.hbClient = srv.Client()

	ag.sendHeartbeat(context.Background())
	if attempts.Load() != 1 {
		t.Fatalf("expected 401 heartbeat not to retry, got %d attempts", attempts.Load())
	}
}

func TestDiscoverCachePreservedOnSinglePeerFailureAndCenterOutage(t *testing.T) {
	ag, _ := newTestAgentBForIsolation(t)

	origTTL := discoverCacheTTL
	origRetry := discoverFailRetryBackoff
	origClaimTO := claimRPCTimeout
	origDiscTO := discoverRPCTimeout
	discoverCacheTTL = 80 * time.Millisecond
	discoverFailRetryBackoff = 250 * time.Millisecond
	claimRPCTimeout = 120 * time.Millisecond
	discoverRPCTimeout = 120 * time.Millisecond
	t.Cleanup(func() {
		discoverCacheTTL = origTTL
		discoverFailRetryBackoff = origRetry
		claimRPCTimeout = origClaimTO
		discoverRPCTimeout = origDiscTO
	})

	// Dead dispatch node (closed listener -> immediate dial error on claim-batch).
	deadA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadA.URL
	deadA.Close()

	// Healthy dispatch node returning 204 No Content (or 401 when switched).
	var healthyClaims atomic.Int32
	var healthyStatus atomic.Int32
	healthyStatus.Store(http.StatusNoContent)
	healthyA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/claim-batch" {
			healthyClaims.Add(1)
			w.WriteHeader(int(healthyStatus.Load()))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer healthyA.Close()

	jwtTok, err := auth.SignAccessJWT("test-secret", auth.AccessClaims{
		BNodeID:   "b-iso-1",
		ProjectID: "proj-res",
		ANodeID:   "a-healthy",
		IssuedAt:  time.Now().Unix(),
		ExpiresAt: time.Now().Add(15 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignAccessJWT: %v", err)
	}

	var centerDown atomic.Bool
	var discoverCalls atomic.Int32
	centerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		discoverCalls.Add(1)
		if centerDown.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		protocol.WriteJSON(w, http.StatusOK, protocol.DiscoverResp{
			ProjectID:      "proj-res",
			LeaseTTLSec:    300,
			ConflictPolicy: protocol.ConflictOverwrite,
			Candidates: []protocol.DiscoverCandidate{
				{ANodeID: "a-dead", PublicAddr: deadURL, ReadyCount: 100, AccessJWT: jwtTok},
				{ANodeID: "a-healthy", PublicAddr: healthyA.URL, ReadyCount: 10, AccessJWT: jwtTok},
			},
		})
	}))
	defer centerSrv.Close()

	ag.cfg.CenterURL = centerSrv.URL
	ag.apiClient = centerSrv.Client()
	ag.hbClient = centerSrv.Client()

	// 1. Initial scan: discover succeeds once; a-dead fails claim and is marked dead,
	//    a-healthy is reached (204). Verify a-dead failure did NOT delete discCache.
	ag.scanProject(context.Background(), "proj-res")
	if discoverCalls.Load() != 1 {
		t.Fatalf("expected 1 discover call, got %d", discoverCalls.Load())
	}
	if !ag.isPeerDead("a-dead") {
		t.Fatalf("expected a-dead to be isolated in peerCooldown")
	}
	if healthyClaims.Load() != 1 {
		t.Fatalf("expected healthy peer to be queried despite a-dead failure, got %d", healthyClaims.Load())
	}
	ag.discMu.Lock()
	_, stillCached := ag.discCache["proj-res"]
	ag.discMu.Unlock()
	if !stillCached {
		t.Fatalf("expected discCache entry to be retained after single-peer failure")
	}

	// 2. Center now goes down! Next scan tries discover -> fails -> MUST fall back to
	//    the unexpired cached candidates so a-healthy continues receiving claim calls.
	centerDown.Store(true)
	ag.scanProject(context.Background(), "proj-res")
	if discoverCalls.Load() != 2 {
		t.Fatalf("expected 1 refresh attempt against Center, got %d", discoverCalls.Load())
	}
	if healthyClaims.Load() != 2 {
		t.Fatalf("expected healthy peer to keep claiming via stale discover fallback, got %d", healthyClaims.Load())
	}

	// 3. Even while a-healthy has files (so expireDiscover isn't called), verify discoverCached
	//    backs off Center retries during discoverFailRetryBackoff instead of stalling every scan.
	disc, err := ag.discoverCached(context.Background(), "proj-res")
	if err != nil || len(disc.Candidates) != 2 {
		t.Fatalf("expected cached fallback candidates without error, got disc=%v err=%v", disc, err)
	}
	// Note: previous scan soft-expired cache because healthyA returned 204; this call tried Center (call #3)
	// and armed discoverFailRetryBackoff. An immediate follow-up discoverCached must NOT hit Center again.
	callsBefore := discoverCalls.Load()
	disc2, err := ag.discoverCached(context.Background(), "proj-res")
	if err != nil || len(disc2.Candidates) != 2 {
		t.Fatalf("expected backed-off cached fallback, got disc=%v err=%v", disc2, err)
	}
	if discoverCalls.Load() != callsBefore {
		t.Fatalf("expected discover to stay backed off during Center outage, calls jumped %d -> %d", callsBefore, discoverCalls.Load())
	}

	// 4. If healthyA rejects the cached JWT with 401 Unauthorized, invalidateDiscover must hard-delete
	//    the cache so stale JWTs are NEVER reused while Center is down.
	healthyStatus.Store(http.StatusUnauthorized)
	ag.scanProject(context.Background(), "proj-res")
	if _, err := ag.discoverCached(context.Background(), "proj-res"); err == nil {
		t.Fatalf("expected discoverCached to return error after 401 invalidated stale cache while Center is down")
	}
}

func TestDiscoverCacheRejectsExpiredJWTFallback(t *testing.T) {
	ag, _ := newTestAgentBForIsolation(t)

	origTTL := discoverCacheTTL
	discoverCacheTTL = 20 * time.Millisecond
	t.Cleanup(func() { discoverCacheTTL = origTTL })

	// Issue a JWT expiring in 10s (already inside the 30s safety margin -> staleUntil is in the past).
	shortJWT, err := auth.SignAccessJWT("test-secret", auth.AccessClaims{
		BNodeID:   "b-iso-1",
		ProjectID: "proj-exp",
		ANodeID:   "a-1",
		IssuedAt:  time.Now().Unix(),
		ExpiresAt: time.Now().Add(10 * time.Second).Unix(),
	})
	if err != nil {
		t.Fatalf("SignAccessJWT: %v", err)
	}

	var centerDown atomic.Bool
	centerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if centerDown.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		b, _ := json.Marshal(protocol.DiscoverResp{
			ProjectID:   "proj-exp",
			LeaseTTLSec: 300,
			Candidates: []protocol.DiscoverCandidate{
				{ANodeID: "a-1", PublicAddr: "https://127.0.0.1:1", ReadyCount: 1, AccessJWT: shortJWT},
			},
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	defer centerSrv.Close()

	ag.cfg.CenterURL = centerSrv.URL
	ag.apiClient = centerSrv.Client()

	if _, err := ag.discoverCached(context.Background(), "proj-exp"); err != nil {
		t.Fatalf("initial discover failed: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	centerDown.Store(true)

	if _, err := ag.discoverCached(context.Background(), "proj-exp"); err == nil {
		t.Fatalf("expected discoverCached not to serve near-expired JWT when Center fails")
	}
}

func TestSolePeerClaimTimeoutRetriesFreshSocketWithout15sBlackout(t *testing.T) {
	ag, _ := newTestAgentBForIsolation(t)

	origClaimTO := claimRPCTimeout
	origCooldown := solePeerClaimCooldown
	claimRPCTimeout = 120 * time.Millisecond
	solePeerClaimCooldown = 250 * time.Millisecond
	t.Cleanup(func() {
		claimRPCTimeout = origClaimTO
		solePeerClaimCooldown = origCooldown
	})

	var (
		claimAttempts atomic.Int32
		mu            sync.Mutex
		addrs         []string
		release       = make(chan struct{})
	)
	soleA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/claim-batch" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		n := claimAttempts.Add(1)
		mu.Lock()
		addrs = append(addrs, r.RemoteAddr)
		mu.Unlock()
		if n == 1 {
			// Simulate CGNAT blackholed TCP socket timing out on first claim-batch.
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		// Retry on fresh 5-tuple succeeds cleanly with 204 No Content.
		w.WriteHeader(http.StatusNoContent)
	}))
	defer func() {
		close(release)
		soleA.Close()
	}()

	jwtTok, err := auth.SignAccessJWT("test-secret", auth.AccessClaims{
		BNodeID:   "b-iso-1",
		ProjectID: "proj-sole",
		ANodeID:   "a-sole",
		IssuedAt:  time.Now().Unix(),
		ExpiresAt: time.Now().Add(15 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignAccessJWT: %v", err)
	}

	centerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		protocol.WriteJSON(w, http.StatusOK, protocol.DiscoverResp{
			ProjectID:      "proj-sole",
			LeaseTTLSec:    300,
			ConflictPolicy: protocol.ConflictOverwrite,
			Candidates: []protocol.DiscoverCandidate{
				{ANodeID: "a-sole", PublicAddr: soleA.URL, ReadyCount: 100, AccessJWT: jwtTok},
			},
		})
	}))
	defer centerSrv.Close()

	ag.cfg.CenterURL = centerSrv.URL
	ag.apiClient = centerSrv.Client()
	ag.hbClient = centerSrv.Client()

	start := time.Now()
	ag.scanProject(context.Background(), "proj-sole")
	elapsed := time.Since(start)

	if claimAttempts.Load() != 2 {
		t.Fatalf("expected sole-peer claim to retry once immediately (2 attempts), got %d", claimAttempts.Load())
	}
	if elapsed > 1*time.Second {
		t.Fatalf("sole-peer fresh-socket retry took too long: %v", elapsed)
	}
	if ag.isPeerDead("a-sole") {
		t.Fatalf("sole peer must NOT be marked dead when fresh-socket retry succeeds")
	}
	mu.Lock()
	if len(addrs) != 2 || addrs[0] == addrs[1] {
		t.Fatalf("expected retry to use a fresh TCP socket, got %v", addrs)
	}
	mu.Unlock()

	// Verify when BOTH attempts fail on sole peer, cooldown is short (solePeerClaimCooldown), NOT 15s.
	deadA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadA.URL
	deadA.Close()
	ag.discMu.Lock()
	ag.discCache["proj-sole-down"] = cachedDiscover{
		resp: &protocol.DiscoverResp{
			ProjectID:   "proj-sole-down",
			LeaseTTLSec: 300,
			Candidates: []protocol.DiscoverCandidate{
				{ANodeID: "a-sole-down", PublicAddr: deadURL, ReadyCount: 10, AccessJWT: jwtTok},
			},
		},
		expiresAt:  time.Now().Add(time.Minute),
		staleUntil: time.Now().Add(10 * time.Minute),
	}
	ag.discMu.Unlock()

	ag.scanProject(context.Background(), "proj-sole-down")
	if !ag.isPeerDead("a-sole-down") {
		t.Fatalf("expected short cooldown after both sole-peer attempts fail")
	}
	time.Sleep(300 * time.Millisecond)
	if ag.isPeerDead("a-sole-down") {
		t.Fatalf("expected sole-peer short cooldown (%v) to expire quickly, not 15s", solePeerClaimCooldown)
	}
}

func TestDiscoverStaleWhileRevalidateNonBlockingAndInvalidationGuard(t *testing.T) {
	ag, _ := newTestAgentBForIsolation(t)

	origTTL := discoverCacheTTL
	origDiscTO := discoverRPCTimeout
	discoverCacheTTL = 40 * time.Millisecond
	discoverRPCTimeout = 2 * time.Second
	t.Cleanup(func() {
		discoverCacheTTL = origTTL
		discoverRPCTimeout = origDiscTO
	})

	jwtTok, err := auth.SignAccessJWT("test-secret", auth.AccessClaims{
		BNodeID:   "b-iso-1",
		ProjectID: "proj-swr",
		ANodeID:   "a-1",
		IssuedAt:  time.Now().Unix(),
		ExpiresAt: time.Now().Add(15 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignAccessJWT: %v", err)
	}

	var (
		calls         atomic.Int32
		slowGate      = make(chan struct{})
		closeSlowOnce sync.Once
		closeSlow     = func() { closeSlowOnce.Do(func() { close(slowGate) }) }
		inSlowRefresh = make(chan struct{}, 1)
	)
	centerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 2 {
			select {
			case inSlowRefresh <- struct{}{}:
			default:
			}
			<-slowGate
		}
		protocol.WriteJSON(w, http.StatusOK, protocol.DiscoverResp{
			ProjectID:   "proj-swr",
			LeaseTTLSec: 300,
			Candidates: []protocol.DiscoverCandidate{
				{ANodeID: "a-1", PublicAddr: "https://127.0.0.1:8443", ReadyCount: int(n * 10), AccessJWT: jwtTok},
			},
		})
	}))
	defer func() {
		closeSlow()
		centerSrv.Close()
		ag.bgWG.Wait()
	}()

	ag.cfg.CenterURL = centerSrv.URL
	ag.apiClient = centerSrv.Client()

	// 1. Initial sync discover populates cache.
	d1, err := ag.discoverCached(context.Background(), "proj-swr")
	if err != nil || d1.Candidates[0].ReadyCount != 10 {
		t.Fatalf("initial discover: d=%+v err=%v", d1, err)
	}

	// 2. Wait for periodic TTL expiry (non-zero expiresAt), call discoverCached -> MUST return immediately
	//    without blocking on slow Center call #2!
	time.Sleep(55 * time.Millisecond)
	start := time.Now()
	d2, err := ag.discoverCached(context.Background(), "proj-swr")
	if err != nil || d2.Candidates[0].ReadyCount != 10 {
		t.Fatalf("stale-while-revalidate discover: d=%+v err=%v", d2, err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("expected non-blocking stale-while-revalidate, took %v", elapsed)
	}

	// 3. Wait until background refresh #2 is in-flight, then invalidateDiscover (simulating 401 JWT expiry).
	//    When #2 completes, it MUST NOT resurrect the invalidated cache entry!
	select {
	case <-inSlowRefresh:
	case <-time.After(time.Second):
		t.Fatalf("expected background discover refresh to start")
	}
	ag.invalidateDiscover("proj-swr")
	closeSlow()
	ag.bgWG.Wait()

	ag.discMu.Lock()
	_, resurrected := ag.discCache["proj-swr"]
	ag.discMu.Unlock()
	if resurrected {
		t.Fatalf("in-flight background discover refresh resurrected a 401-invalidated cache entry")
	}
}

func TestDedicatedClaimClientIsolationSlotRefillAndActivePeerGuard(t *testing.T) {
	ag, _ := newTestAgentBForIsolation(t)

	// 1. Verify claimClient is dedicated with CGNAT-resilient handshake/header timeouts and long keep-alive.
	tr, ok := ag.getClaimClient().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport on claimClient, got %T", ag.getClaimClient().Transport)
	}
	if tr.TLSHandshakeTimeout != 4500*time.Millisecond || tr.ResponseHeaderTimeout != 6*time.Second || tr.IdleConnTimeout != 120*time.Second || tr.MaxIdleConnsPerHost != 6 {
		t.Fatalf("unexpected claimClient timeouts/pool: tls=%v hdr=%v idle=%v maxIdleHost=%d", tr.TLSHandshakeTimeout, tr.ResponseHeaderTimeout, tr.IdleConnTimeout, tr.MaxIdleConnsPerHost)
	}
	if ag.getClaimClient() == ag.getAPIClient() {
		t.Fatalf("claimClient must be isolated from shared apiClient")
	}

	// 2. Verify active-peer cooldown guard: if other concurrent downloads on a-active made recent
	//    progress, markPeerUnreachable must NOT black out the peer for 15s.
	ag.recordPeerProgress("a-active")
	ag.markPeerUnreachable("proj-x", "a-active")
	if ag.isPeerDead("a-active") {
		t.Fatalf("markPeerUnreachable must NOT isolate a dispatch peer with active recent progress")
	}

	// 3. Verify sole-peer claim retry re-acquires newly freed workGate slots so one retry refills pipeline.
	origClaimTO := claimRPCTimeout
	claimRPCTimeout = 120 * time.Millisecond
	t.Cleanup(func() { claimRPCTimeout = origClaimTO })

	// Occupy 2 of 4 workGate slots initially (leaving 2 free). While attempt #1 stalls, release those 2 slots!
	if !ag.workGate.TryAcquire() || !ag.workGate.TryAcquire() {
		t.Fatalf("expected 2 pre-acquires on workGate(4)")
	}
	var (
		mu       sync.Mutex
		reqCount []int
		attempt  atomic.Int32
		release  = make(chan struct{})
	)
	soleA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body protocol.ClaimBatchReq
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		reqCount = append(reqCount, body.MaxCount)
		mu.Unlock()
		if attempt.Add(1) == 1 {
			ag.workGate.Release()
			ag.workGate.Release()
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer func() {
		close(release)
		soleA.Close()
	}()

	ag.discMu.Lock()
	ag.discCache["proj-refill"] = cachedDiscover{
		resp: &protocol.DiscoverResp{
			ProjectID:   "proj-refill",
			LeaseTTLSec: 300,
			Candidates: []protocol.DiscoverCandidate{
				{ANodeID: "a-refill", PublicAddr: soleA.URL, ReadyCount: 50, AccessJWT: "tok"},
			},
		},
		expiresAt:  time.Now().Add(time.Minute),
		staleUntil: time.Now().Add(10 * time.Minute),
	}
	ag.discMu.Unlock()
	ag.apiClient = soleA.Client()

	ag.scanProject(context.Background(), "proj-refill")
	mu.Lock()
	defer mu.Unlock()
	if len(reqCount) != 2 || reqCount[0] != 2 || reqCount[1] != 4 {
		t.Fatalf("expected attempt 1 max_count=2 and retry max_count=4 after slots freed, got %v", reqCount)
	}
	if ag.workGate.InFlight() != 0 {
		t.Fatalf("workGate leaked slots after 204 retry: inFlight=%d", ag.workGate.InFlight())
	}
}
