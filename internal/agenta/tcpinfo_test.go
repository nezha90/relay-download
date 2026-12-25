package agenta

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relay-download/internal/auth"
	"relay-download/internal/pki"
	"relay-download/internal/protocol"
)

func TestShouldRetireStreamConn(t *testing.T) {
	cases := []struct {
		name    string
		wallAge time.Duration
		info    tcpConnInfo
		sticky  bool
		want    bool
	}{
		{
			name:    "clean WAN low loss never retires even if old or slow",
			wallAge: 10 * time.Minute,
			info: tcpConnInfo{
				BytesSent:    100 << 20,
				BytesRetrans: 500 << 10, // 0.5%
				DeliveryRate: 100 * 1024,
				PacingRate:   120 * 1024,
				BusyTimeUS:   600_000_000,
			},
			want: false,
		},
		{
			name:    "too little data sent does not judge socket yet",
			wallAge: 10 * time.Second,
			info: tcpConnInfo{
				BytesSent:    100 << 10, // < 256 KiB
				BytesRetrans: 30 << 10,  // 30%
				DeliveryRate: 30 * 1024,
				PacingRate:   40 * 1024,
				BusyTimeUS:   8_000_000,
			},
			want: false,
		},
		{
			name:    "lossy WAN fresh fast BBR startup socket stays alive",
			wallAge: 10 * time.Second,
			info: tcpConnInfo{
				BytesSent:    32 << 20,
				BytesRetrans: 5 << 20, // ~15.6%
				DeliveryRate: 40 * 1024, // trailing app-limited packet
				PacingRate:   4_000 * 1024,
				BusyTimeUS:   10_000_000,
			},
			want: false,
		},
		{
			name:    "lossy WAN degraded bad-ECMP socket retires promptly after 5s busy",
			wallAge: 7 * time.Second,
			info: tcpConnInfo{
				BytesSent:    1 << 20,
				BytesRetrans: 280 << 10, // ~27%
				DeliveryRate: 25 * 1024,
				PacingRate:   40 * 1024,
				BusyTimeUS:   6_000_000,
			},
			want: true,
		},
		{
			name:    "lossy WAN aged BBR-ratcheted socket past 35s retires when below 700 KiB/s",
			wallAge: 42 * time.Second,
			info: tcpConnInfo{
				BytesSent:    22 << 20,
				BytesRetrans: 3600 << 10, // ~16%
				DeliveryRate: 450 * 1024,
				PacingRate:   550 * 1024,
				BusyTimeUS:   40_000_000,
			},
			want: true,
		},
		{
			name:    "lossy WAN aged golden socket sustaining >= 700 KiB/s stays alive",
			wallAge: 42 * time.Second,
			info: tcpConnInfo{
				BytesSent:    40 << 20,
				BytesRetrans: 6 << 20, // 15%
				DeliveryRate: 750 * 1024,
				PacingRate:   900 * 1024,
				BusyTimeUS:   40_000_000,
			},
			want: false,
		},
		{
			name:    "non-BBR UINT64_MAX pacing rate falls back to delivery rate",
			wallAge: 12 * time.Second,
			info: tcpConnInfo{
				BytesSent:    2 << 20,
				BytesRetrans: 350 << 10, // ~17%
				DeliveryRate: 80 * 1024,
				PacingRate:   math.MaxUint64,
				BusyTimeUS:   12_000_000,
			},
			want: true,
		},
		{
			name:    "non-BBR zero delivery and pacing falls back to avgGoodput",
			wallAge: 15 * time.Second,
			info: tcpConnInfo{
				BytesSent:    1 << 20,
				BytesRetrans: 200 << 10,
				BusyTimeUS:   12_000_000, // ~68 KiB/s goodput
			},
			want: true,
		},
		{
			name:    "sticky golden CGNAT socket sustaining >=700 KiB/s NEVER retires even at 15% loss and 180s age",
			wallAge: 3 * time.Minute,
			info: tcpConnInfo{
				BytesSent:    500 << 20,
				BytesRetrans: 75 << 20, // 15% loss
				DeliveryRate: 5 << 20,  // 5 MiB/s
				PacingRate:   6 << 20,
				BusyTimeUS:   180_000_000,
			},
			sticky: true,
			want:   false,
		},
		{
			name:    "sticky socket with moderate 450 KiB/s survives 40s (would retire in non-sticky mode)",
			wallAge: 42 * time.Second,
			info: tcpConnInfo{
				BytesSent:    22 << 20,
				BytesRetrans: 3600 << 10, // ~16% loss
				DeliveryRate: 450 * 1024,
				PacingRate:   550 * 1024,
				BusyTimeUS:   40_000_000,
			},
			sticky: true,
			want:   false,
		},
		{
			name:    "sticky truly dead/collapsed socket (<256 KiB/s for >=15s) STILL retires",
			wallAge: 22 * time.Second,
			info: tcpConnInfo{
				BytesSent:    2 << 20,
				BytesRetrans: 400 << 10, // 20% loss
				DeliveryRate: 50 * 1024,
				PacingRate:   60 * 1024,
				BusyTimeUS:   20_000_000,
			},
			sticky: true,
			want:   true,
		},
		{
			name:    "sticky aged zombie socket (>=120s and <512 KiB/s) retires",
			wallAge: 130 * time.Second,
			info: tcpConnInfo{
				BytesSent:    30 << 20,
				BytesRetrans: 5 << 20,
				DeliveryRate: 300 * 1024,
				PacingRate:   350 * 1024,
				BusyTimeUS:   125_000_000,
			},
			sticky: true,
			want:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldRetireStreamConn(tc.wallAge, tc.info, tc.sticky); got != tc.want {
				t.Fatalf("shouldRetireStreamConn(%v, %+v, sticky=%v) = %v, want %v", tc.wallAge, tc.info, tc.sticky, got, tc.want)
			}
		})
	}
}

func TestStreamConnRetiresDegradedSocketAndPreservesControlSockets(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := pki.InitCA(caCert, caKey, "agenta-retire-ca", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	aCert := filepath.Join(dir, "a-retire.crt")
	aKey := filepath.Join(dir, "a-retire.key")
	if err := pki.IssueCert(caCert, caKey, aCert, aKey, "a-retire", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}

	getFreeAddr := func() string {
		ln, lErr := net.Listen("tcp", "127.0.0.1:0")
		if lErr != nil {
			t.Fatalf("net.Listen: %v", lErr)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		return addr
	}
	localListen := getFreeAddr()
	publicListen := getFreeAddr()

	cfg := &Config{
		NodeID:               "a-retire",
		NodeName:             "a-retire",
		PublicListen:         publicListen,
		LocalListen:          localListen,
		PublicAddr:           "https://" + publicListen,
		CenterURL:            "https://127.0.0.1:1",
		CenterToken:          "center-tok",
		CenterSecret:         "center-secret-123456",
		LocalToken:           "local-tok",
		JWTSecret:            "jwt-secret-123456",
		CACert:               caCert,
		TLSCert:              aCert,
		TLSKey:               aKey,
		DataDir:              filepath.Join(dir, "data"),
		MaxDiskUsagePct:      99,
		MaxConcurrentStreams: 32,
	}
	ag, err := New(cfg, slog.Default())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var degraded atomic.Bool
	var flipDegradedOnChunk atomic.Bool
	ag.StreamChunkHook = func(string, int64) error {
		if flipDegradedOnChunk.CompareAndSwap(true, false) {
			degraded.Store(true)
		}
		return nil
	}
	ag.tcpInfoHook = func(net.Conn) (tcpConnInfo, bool) {
		if !degraded.Load() {
			return tcpConnInfo{
				BytesSent:    10 << 20,
				BytesRetrans: 0,
				DeliveryRate: 5 << 20,
				PacingRate:   6 << 20,
				BusyTimeUS:   2_000_000,
			}, true
		}
		return tcpConnInfo{
			BytesSent:    4 << 20,
			BytesRetrans: 800 << 10, // ~20% loss
			DeliveryRate: 60 * 1024,
			PacingRate:   70 * 1024,
			BusyTimeUS:   12_000_000,
		}, true
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- ag.Start(ctx)
	}()
	defer func() {
		cancel()
		shCtx, shCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shCancel()
		_ = ag.Shutdown(shCtx)
		select {
		case <-startErrCh:
		case <-time.After(3 * time.Second):
		}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		stReq, _ := http.NewRequest(http.MethodGet, "http://"+localListen+"/local/v1/status", nil)
		stReq.Header.Set(protocol.HeaderLocalToken, "local-tok")
		if stResp, stErr := http.DefaultClient.Do(stReq); stErr == nil {
			_ = stResp.Body.Close()
			if stResp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for agent-a listeners")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Upload a file via local HTTP API and claim it so we have a valid lease token.
	payload := bytes.Repeat([]byte("relay-stream-payload-"), 2048)
	sum := sha256.Sum256(payload)
	upURL := "http://" + localListen + "/local/v1/upload"
	upReq, _ := http.NewRequest(http.MethodPost, upURL, bytes.NewReader(payload))
	upReq.Header.Set(protocol.HeaderLocalToken, "local-tok")
	upReq.Header.Set(protocol.HeaderProject, "proj-1")
	upReq.Header.Set(protocol.HeaderFilename, "sample.m4a")
	upReq.Header.Set(protocol.HeaderExpectedSHA256, hex.EncodeToString(sum[:]))
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil || upResp.StatusCode != http.StatusOK {
		t.Fatalf("local upload failed: resp=%v err=%v", upResp, err)
	}
	_ = upResp.Body.Close()

	jwtTok, err := auth.SignAccessJWT("jwt-secret-123456", auth.AccessClaims{
		BNodeID:   "b-1",
		ProjectID: "proj-1",
		ANodeID:   "a-retire",
		IssuedAt:  time.Now().Unix(),
		ExpiresAt: time.Now().Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignAccessJWT: %v", err)
	}

	cTLS, err := pki.ClientTLSConfig(caCert)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	cTLS.NextProtos = []string{"http/1.1"}
	cli := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   cTLS,
			ForceAttemptHTTP2: false,
			TLSNextProto:      make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
		},
	}

	pubBase := "https://" + publicListen
	claimBody, _ := json.Marshal(protocol.ClaimBatchReq{
		ProjectID:          "proj-1",
		BNodeID:            "b-1",
		AvailableDiskBytes: 1 << 30,
		LeaseTTLSec:        300,
		MaxCount:           1,
	})
	claimReq, _ := http.NewRequest(http.MethodPost, pubBase+"/api/v1/claim-batch", bytes.NewReader(claimBody))
	claimReq.Header.Set("Authorization", "Bearer "+jwtTok)
	claimReq.Header.Set("Content-Type", "application/json")
	claimResp, err := cli.Do(claimReq)
	if err != nil || claimResp.StatusCode != http.StatusOK {
		t.Fatalf("claim-batch failed: resp=%v err=%v", claimResp, err)
	}
	var claimed protocol.ClaimBatchResp
	if err := json.NewDecoder(claimResp.Body).Decode(&claimed); err != nil || len(claimed.Items) != 1 {
		t.Fatalf("decode claim-batch: items=%d err=%v", len(claimed.Items), err)
	}
	_ = claimResp.Body.Close()
	item := claimed.Items[0]

	fetchStream := func(connHint string) (localAddr string, reused bool) {
		var mu sync.Mutex
		trace := &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				mu.Lock()
				reused = info.Reused
				if info.Conn != nil {
					localAddr = info.Conn.LocalAddr().String()
				}
				mu.Unlock()
			},
		}
		req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, pubBase+"/api/v1/files/"+item.FileID+"/stream", nil)
		req.Header.Set(protocol.HeaderLeaseToken, item.LeaseToken)
		if connHint != "" {
			req.Header.Set(protocol.HeaderConnHint, connHint)
		}
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatalf("stream GET failed: %v", err)
		}
		defer resp.Body.Close()
		got, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read stream body failed: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("stream body mismatch: got %d bytes want %d", len(got), len(payload))
		}
		mu.Lock()
		defer mu.Unlock()
		return localAddr, reused
	}

	// 1. Clean WAN: two consecutive GET /stream requests reuse the exact same keep-alive socket.
	addr1, _ := fetchStream("")
	addr2, reused2 := fetchStream("")
	if !reused2 || addr2 != addr1 {
		t.Fatalf("clean WAN must reuse keep-alive socket: addr1=%s addr2=%s reused=%v", addr1, addr2, reused2)
	}

	// 1b. Sticky hint keeps a moderately-degraded (12s, 60 KiB/s? <15s grace!) socket alive on /stream.
	degraded.Store(true)
	addrS1, reusedS1 := fetchStream(protocol.ConnHintSticky)
	if !reusedS1 || addrS1 != addr2 {
		t.Fatalf("sticky hint must keep socket alive within 15s grace: prev=%s next=%s reused=%v", addr2, addrS1, reusedS1)
	}
	time.Sleep(30 * time.Millisecond)
	addrS2, reusedS2 := fetchStream(protocol.ConnHintSticky)
	if !reusedS2 || addrS2 != addrS1 {
		t.Fatalf("sticky hint must NOT retire socket at StateIdle during 15s grace: prev=%s next=%s reused=%v", addrS1, addrS2, reusedS2)
	}
	// Dropping the sticky hint on the SAME reused socket clears meta.sticky and retires it cleanly.
	addrDrop, reusedDrop := fetchStream("")
	if !reusedDrop || addrDrop != addrS2 {
		t.Fatalf("expected request dropping sticky hint to start on existing socket %s, got %s", addrS2, addrDrop)
	}
	degraded.Store(false)
	time.Sleep(30 * time.Millisecond)
	addrFresh, reusedFresh := fetchStream("")
	if reusedFresh || addrFresh == addrDrop {
		t.Fatalf("after dropping sticky hint, degraded socket must retire and dial fresh: prev=%s next=%s reused=%v", addrDrop, addrFresh, reusedFresh)
	}

	// 2. Degraded mid-stream (after WriteHeader): StateIdle retires socket cleanly with zero client error.
	flipDegradedOnChunk.Store(true)
	addr3, reused3 := fetchStream("")
	if !reused3 || addr3 != addrFresh {
		t.Fatalf("expected request starting on clean socket to reuse addrFresh=%s, got %s (reused=%v)", addrFresh, addr3, reused3)
	}
	// Wait briefly for StateIdle close_notify/FIN to reach client readLoop before next request.
	time.Sleep(30 * time.Millisecond)
	addr4, reused4 := fetchStream("")
	if reused4 || addr4 == addr3 {
		t.Fatalf("mid-stream degraded socket must be retired at StateIdle for fresh dial: prev=%s next=%s reused=%v", addr3, addr4, reused4)
	}

	// 3. Already-degraded socket at WriteHeader: Connection: close retires it cleanly so next GET dials fresh.
	addr5, reused5 := fetchStream("")
	if reused5 || addr5 == addr4 {
		t.Fatalf("pre-header degraded socket must be retired via Connection: close: prev=%s next=%s reused=%v", addr4, addr5, reused5)
	}

	// 4. Control-plane POST connection (never used for /stream) must NOT be closed at StateIdle even when degraded.
	ctrlCli := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   cTLS.Clone(),
			ForceAttemptHTTP2: false,
			TLSNextProto:      make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
		},
	}
	doCtrl := func() (reused bool) {
		var mu sync.Mutex
		trace := &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				mu.Lock()
				reused = info.Reused
				mu.Unlock()
			},
		}
		body, _ := json.Marshal(protocol.RenewReq{LeaseID: item.LeaseID, BNodeID: "b-1", LeaseTTLSec: 300})
		req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodPost, pubBase+"/api/v1/files/"+item.FileID+"/renew", bytes.NewReader(body))
		req.Header.Set(protocol.HeaderLeaseToken, item.LeaseToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := ctrlCli.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("renew failed: resp=%v err=%v", resp, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		mu.Lock()
		defer mu.Unlock()
		return reused
	}
	_ = doCtrl()
	if !doCtrl() {
		t.Fatalf("control-plane POST keep-alive socket must NOT be retired at StateIdle")
	}
}

func TestHandleStreamWriteTimeoutReapsStalledPeerAndClearsKeepAliveDeadline(t *testing.T) {
	oldTimeout := streamWriteTimeoutNs.Swap(int64(200 * time.Millisecond))
	t.Cleanup(func() { streamWriteTimeoutNs.Store(oldTimeout) })

	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	srvCert := filepath.Join(dir, "srv.crt")
	srvKey := filepath.Join(dir, "srv.key")
	if err := pki.InitCA(caCert, caKey, "test-ca", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	if err := pki.IssueCert(caCert, caKey, srvCert, srvKey, "a-wt", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}
	getFreeAddr := func() string {
		ln, lErr := net.Listen("tcp", "127.0.0.1:0")
		if lErr != nil {
			t.Fatalf("net.Listen: %v", lErr)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		return addr
	}
	localListen := getFreeAddr()
	publicListen := getFreeAddr()
	jwtKey := "wt-jwt-secret-123456"
	cfg := &Config{
		NodeID:               "a-wt",
		NodeName:             "a-wt",
		PublicListen:         publicListen,
		LocalListen:          localListen,
		PublicAddr:           "https://" + publicListen,
		CenterURL:            "https://127.0.0.1:1",
		CenterToken:          "center-tok",
		CenterSecret:         "center-secret-123456",
		LocalToken:           "local-tok",
		JWTSecret:            jwtKey,
		CACert:               caCert,
		TLSCert:              srvCert,
		TLSKey:               srvKey,
		DataDir:              filepath.Join(dir, "data"),
		MaxDiskUsagePct:      99,
		MaxConcurrentStreams: 8,
	}
	ag, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ag.Start(ctx) }()
	defer func() {
		cancel()
		shCtx, shCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shCancel()
		_ = ag.Shutdown(shCtx)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}()

	waitDeadline := time.Now().Add(5 * time.Second)
	for {
		stReq, _ := http.NewRequest(http.MethodGet, "http://"+localListen+"/local/v1/status", nil)
		stReq.Header.Set(protocol.HeaderLocalToken, "local-tok")
		if stResp, stErr := http.DefaultClient.Do(stReq); stErr == nil {
			_ = stResp.Body.Close()
			if stResp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(waitDeadline) {
			t.Fatalf("timed out waiting for agent-a listeners")
		}
		time.Sleep(20 * time.Millisecond)
	}

	if ag.publicSrv.IdleTimeout != 180*time.Second {
		t.Fatalf("expected publicSrv.IdleTimeout=180s to reap orphaned CGNAT sockets, got %v", ag.publicSrv.IdleTimeout)
	}
	if ag.publicSrv.HTTP2 == nil || ag.publicSrv.HTTP2.WriteByteTimeout != 45*time.Second || ag.publicSrv.HTTP2.SendPingTimeout != 30*time.Second {
		t.Fatalf("expected publicSrv.HTTP2 WriteByteTimeout=45s and SendPingTimeout=30s, got %+v", ag.publicSrv.HTTP2)
	}

	// Register a 24 MiB file large enough to fill loopback TCP send+recv buffers when client stops reading.
	payload := bytes.Repeat([]byte("W"), 24<<20)
	sum := sha256.Sum256(payload)
	upReq, _ := http.NewRequest(http.MethodPost, "http://"+localListen+"/local/v1/upload", bytes.NewReader(payload))
	upReq.Header.Set(protocol.HeaderLocalToken, "local-tok")
	upReq.Header.Set(protocol.HeaderProject, "p1")
	upReq.Header.Set(protocol.HeaderFilename, "big.bin")
	upReq.Header.Set(protocol.HeaderExpectedSHA256, hex.EncodeToString(sum[:]))
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil || upResp.StatusCode != http.StatusOK {
		t.Fatalf("upload failed: resp=%v err=%v", upResp, err)
	}
	_ = upResp.Body.Close()

	cTLS, err := pki.ClientTLSConfig(caCert)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	cTLS.NextProtos = []string{"http/1.1"}
	cli := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   cTLS,
			ForceAttemptHTTP2: false,
			TLSNextProto:      make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
		},
	}
	pubBase := "https://" + publicListen
	jwtTok, err := auth.SignAccessJWT(jwtKey, auth.AccessClaims{
		BNodeID:   "b-1",
		ProjectID: "p1",
		ANodeID:   "a-wt",
		IssuedAt:  time.Now().Unix(),
		ExpiresAt: time.Now().Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignAccessJWT: %v", err)
	}
	claimBody, _ := json.Marshal(protocol.ClaimBatchReq{ProjectID: "p1", BNodeID: "b-1", AvailableDiskBytes: 1 << 30, LeaseTTLSec: 300, MaxCount: 1})
	cReq, _ := http.NewRequest(http.MethodPost, pubBase+"/api/v1/claim-batch", bytes.NewReader(claimBody))
	cReq.Header.Set("Authorization", "Bearer "+jwtTok)
	cReq.Header.Set("Content-Type", "application/json")
	cResp, err := cli.Do(cReq)
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("claim failed: resp=%v err=%v", cResp, err)
	}
	var cOut protocol.ClaimBatchResp
	_ = json.NewDecoder(cResp.Body).Decode(&cOut)
	_, _ = io.Copy(io.Discard, cResp.Body)
	_ = cResp.Body.Close()
	item := cOut.Items[0]

	// 1. Healthy keep-alive transfer followed by an idle sleep > streamWriteTimeout (350ms > 200ms)
	//    MUST still reuse the exact same TCP socket without hitting any stale write deadline!
	fetch := func(rangeHdr string) (reused bool, n int64) {
		var mu sync.Mutex
		trace := &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				mu.Lock()
				reused = info.Reused
				mu.Unlock()
			},
		}
		req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, pubBase+"/api/v1/files/"+item.FileID+"/stream", nil)
		req.Header.Set(protocol.HeaderLeaseToken, item.LeaseToken)
		req.Header.Set(protocol.HeaderConnHint, protocol.ConnHintSticky)
		if rangeHdr != "" {
			req.Header.Set("Range", rangeHdr)
		}
		resp, err := cli.Do(req)
		if err != nil || (resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent) {
			t.Fatalf("stream failed: resp=%v err=%v", resp, err)
		}
		n, err = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("stream body read failed: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		return reused, n
	}
	_, n1 := fetch("bytes=0-2047") // <=6 KiB small buffered response exercises explicit rc.Flush() before disarm
	if n1 != 2048 {
		t.Fatalf("expected 2048 bytes, got %d", n1)
	}
	time.Sleep(350 * time.Millisecond) // strictly > streamWriteTimeout (200ms)
	reused2, n2 := fetch("bytes=0-65535")
	if !reused2 || n2 != 65536 {
		t.Fatalf("expected keep-alive reuse after >streamWriteTimeout idle with cleared deadline: reused=%v n=%d", reused2, n2)
	}

	// 2. Stalled client stops reading mid-stream -> server write deadline MUST abort handleStream
	//    and release activeStreams back to 0 within ~1s instead of hanging indefinitely.
	stallReq, _ := http.NewRequest(http.MethodGet, pubBase+"/api/v1/files/"+item.FileID+"/stream", nil)
	stallReq.Header.Set(protocol.HeaderLeaseToken, item.LeaseToken)
	stallResp, err := cli.Do(stallReq)
	if err != nil || stallResp.StatusCode != http.StatusOK {
		t.Fatalf("stalled stream start failed: resp=%v err=%v", stallResp, err)
	}
	// Do NOT read stallResp.Body (simulates dead half-open CGNAT peer that never reads or sends RST).
	defer stallResp.Body.Close()

	reapDeadline := time.Now().Add(3 * time.Second)
	for ag.activeStreams.Load() > 0 && time.Now().Before(reapDeadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if got := ag.activeStreams.Load(); got != 0 {
		t.Fatalf("expected stalled handleStream to abort via streamWriteTimeout and release activeStreams=0, still %d", got)
	}
}
