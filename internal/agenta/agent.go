package agenta

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"

	"relay-download/internal/auth"
	"relay-download/internal/pki"
	"relay-download/internal/protocol"
	"relay-download/internal/transfer"
	"relay-download/internal/updater"
	"relay-download/internal/version"
)

type Agent struct {
	cfg        *Config
	store      *Store
	logger     *slog.Logger
	httpClient *http.Client
	limiter    *transfer.RateLimiter

	readyDir string

	storageMu       sync.RWMutex
	storageDirs     []string
	disabledDisks   map[string]struct{}
	diskGen         int64
	maxDiskUsagePct float64
	diskHealth      *transfer.DiskHealthTracker
	diskRRIdx       atomic.Uint64

	hintMu       sync.RWMutex
	projectHints map[string]protocol.ProjectAutoHint

	localSrv  *http.Server
	publicSrv *http.Server
	pubConns  sync.Map // net.Conn -> *streamConnMeta

	localLn  net.Listener
	publicLn net.Listener

	streamSem     chan struct{}
	activeStreams atomic.Int32
	paused        atomic.Bool
	draining      atomic.Bool

	hbWakeCh     chan struct{}
	eventWakeCh  chan struct{}
	deleteWakeCh chan struct{}
	deleteMu     sync.Mutex
	deleteQueue  []deleteRetryItem
	updater      *updater.Updater

	// Optional test hooks (unused in production).
	StreamChunkHook    func(fileID string, sentTotal int64) error
	tcpInfoHook        func(c net.Conn) (tcpConnInfo, bool)
	UpgradeExePath     string
	UpgradeRestartHook func(targetVersion string)

	runMu     sync.Mutex
	runCancel context.CancelFunc
	bgWG      sync.WaitGroup
	closeOnce sync.Once
}

func New(cfg *Config, logger *slog.Logger) (*Agent, error) {
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}

	uploadDir := filepath.Join(cfg.DataDir, "uploading")
	readyDir := filepath.Join(cfg.DataDir, "ready")
	if err := os.MkdirAll(uploadDir, 0o755); err != nil {
		return nil, fmt.Errorf("create upload dir: %w", err)
	}
	if err := os.MkdirAll(readyDir, 0o755); err != nil {
		return nil, fmt.Errorf("create ready dir: %w", err)
	}

	store, err := OpenStore(filepath.Join(cfg.DataDir, "agent-a.db"))
	if err != nil {
		return nil, err
	}

	clientTLS, err := pki.ClientTLSConfig(cfg.CACert)
	if err != nil {
		_ = store.Close()
		return nil, err
	}

	var limiter *transfer.RateLimiter
	if cfg.RateLimitMBps > 0 {
		limiter = transfer.NewRateLimiter(int64(cfg.RateLimitMBps * 1024 * 1024))
	}

	diskHealth := transfer.NewDiskHealthTracker()
	initStorage := make([]string, 0, len(cfg.StorageDirs))
	for _, sd := range cfg.StorageDirs {
		sd = strings.TrimSpace(sd)
		if sd == "" {
			continue
		}
		clean := filepath.Clean(sd)
		_ = diskHealth.SafeMkdirAll(clean, filepath.Join(clean, "uploading"), true)
		_ = diskHealth.SafeMkdirAll(clean, filepath.Join(clean, "ready"), true)
		initStorage = append(initStorage, clean)
	}

	a := &Agent{
		cfg:             cfg,
		store:           store,
		logger:          logger.With("component", "agent-a", "node_id", cfg.NodeID),
		readyDir:        readyDir,
		storageDirs:     initStorage,
		disabledDisks:   make(map[string]struct{}),
		maxDiskUsagePct: transfer.NormalizeMaxDiskUsagePct(cfg.MaxDiskUsagePct),
		diskHealth:      diskHealth,
		projectHints:    make(map[string]protocol.ProjectAutoHint),
		limiter:       limiter,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:     clientTLS,
				ForceAttemptHTTP2:   true,
				MaxIdleConns:        16,
				IdleConnTimeout:     60 * time.Second,
				TLSHandshakeTimeout: 10 * time.Second,
			},
		},
		streamSem:    make(chan struct{}, cfg.MaxConcurrentStreams),
		hbWakeCh:     make(chan struct{}, 1),
		eventWakeCh:  make(chan struct{}, 1),
		deleteWakeCh: make(chan struct{}, 1),
	}

	if err := a.reconcileOnStartup(); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("startup reconcile: %w", err)
	}

	dlClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:     clientTLS.Clone(),
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: 10 * time.Second,
		},
	}
	a.updater = updater.New(updater.Options{
		Component:    "relay-agent-a",
		NodeID:       cfg.NodeID,
		CenterURL:    cfg.CenterURL,
		CenterToken:  cfg.CenterToken,
		HTTPClient:   dlClient,
		Logger:       a.logger,
		OnStatusSync: a.triggerHeartbeat,
		OnRestart: func(targetVer string) {
			if a.UpgradeRestartHook != nil {
				a.UpgradeRestartHook(targetVer)
				return
			}
			a.runMu.Lock()
			cancel := a.runCancel
			a.runMu.Unlock()
			if cancel != nil {
				cancel()
			}
		},
	})
	return a, nil
}

func (a *Agent) Start(ctx context.Context) error {
	serverTLS, err := pki.ServerTLSConfig(a.cfg.TLSCert, a.cfg.TLSKey)
	if err != nil {
		return err
	}

	if !isLoopbackHost(a.cfg.LocalListen) {
		return fmt.Errorf("local_listen must bind strictly to localhost/loopback (got %q)", a.cfg.LocalListen)
	}
	localLn, err := net.Listen("tcp", a.cfg.LocalListen)
	if err != nil {
		return fmt.Errorf("listen local %s: %w", a.cfg.LocalListen, err)
	}
	if tcpAddr, ok := localLn.Addr().(*net.TCPAddr); !ok || tcpAddr.IP == nil || !tcpAddr.IP.IsLoopback() {
		_ = localLn.Close()
		return fmt.Errorf("local_listen resolved to non-loopback address %q", localLn.Addr().String())
	}
	rawPubLn, err := net.Listen("tcp", a.cfg.PublicListen)
	if err != nil {
		_ = localLn.Close()
		return fmt.Errorf("listen public %s: %w", a.cfg.PublicListen, err)
	}
	pubLn := tls.NewListener(rawPubLn, serverTLS)

	a.localLn = localLn
	a.publicLn = pubLn

	a.localSrv = &http.Server{
		Handler:           a.localRoutes(),
		ReadHeaderTimeout: 30 * time.Second,
	}
	a.publicSrv = &http.Server{
		Handler:           a.publicRoutes(),
		TLSConfig:         serverTLS,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       180 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			meta := &streamConnMeta{
				createdAt: time.Now(),
				conn:      c,
			}
			a.pubConns.Store(c, meta)
			return context.WithValue(ctx, streamConnMetaKey{}, meta)
		},
		ConnState: func(c net.Conn, state http.ConnState) {
			switch state {
			case http.StateClosed, http.StateHijacked:
				a.pubConns.Delete(c)
			case http.StateIdle:
				v, ok := a.pubConns.Load(c)
				if !ok {
					return
				}
				meta := v.(*streamConnMeta)
				if !meta.isStream.Load() || meta.protoMajor.Load() != 1 || meta.retired.Load() {
					return
				}
				if info, ok := a.readConnTCPInfo(c); ok && shouldRetireStreamConn(time.Since(meta.createdAt), info, meta.sticky.Load()) {
					if meta.retired.CompareAndSwap(false, true) {
						// Gracefully retire loss-degraded HTTP/1.1 data-plane sockets right after
						// finishRequest() flushes the current file so the next GET dials a fresh
						// 5-tuple & BBR STARTUP flow without waiting for another slow file transfer.
						_ = c.Close()
					}
				}
			}
		},
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          1024,
			MaxReadFrameSize:              1 << 20,
			MaxReceiveBufferPerConnection: 3 << 20,
			MaxReceiveBufferPerStream:     3 << 20,
			WriteByteTimeout:              45 * time.Second,
			SendPingTimeout:               30 * time.Second,
			PingTimeout:                   15 * time.Second,
		},
	}

	errCh := make(chan error, 2)
	go func() {
		a.logger.Info("local upload server listening", "addr", localLn.Addr().String())
		if err := a.localSrv.Serve(localLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("local server: %w", err)
		}
	}()
	go func() {
		a.logger.Info("public transfer server listening (TLS)", "addr", pubLn.Addr().String())
		if err := a.publicSrv.Serve(pubLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("public server: %w", err)
		}
	}()

	if a.UpgradeExePath != "" {
		a.updater = updater.New(updater.Options{
			Component:    "relay-agent-a",
			NodeID:       a.cfg.NodeID,
			CenterURL:    a.cfg.CenterURL,
			CenterToken:  a.cfg.CenterToken,
			HTTPClient:   a.httpClient,
			Logger:       a.logger,
			ExePath:      a.UpgradeExePath,
			OnStatusSync: a.triggerHeartbeat,
			OnRestart: func(targetVer string) {
				if a.UpgradeRestartHook != nil {
					a.UpgradeRestartHook(targetVer)
					return
				}
				a.runMu.Lock()
				cancel := a.runCancel
				a.runMu.Unlock()
				if cancel != nil {
					cancel()
				}
			},
		})
	}

	runCtx, runCancel := context.WithCancel(ctx)
	a.runMu.Lock()
	a.runCancel = runCancel
	a.runMu.Unlock()

	launchBG := func(fn func(context.Context)) {
		a.bgWG.Add(1)
		go func() {
			defer a.bgWG.Done()
			fn(runCtx)
		}()
	}
	launchBG(a.reapLoop)
	launchBG(a.heartbeatLoop)
	launchBG(a.eventFlushLoop)
	launchBG(a.deleteFlushLoop)

	select {
	case <-runCtx.Done():
		return a.Shutdown(context.Background())
	case err := <-errCh:
		_ = a.Shutdown(context.Background())
		return err
	}
}

func (a *Agent) LocalAddr() string {
	if a.localLn != nil {
		return a.localLn.Addr().String()
	}
	return a.cfg.LocalListen
}

func (a *Agent) PublicListenAddr() string {
	if a.publicLn != nil {
		return a.publicLn.Addr().String()
	}
	return a.cfg.PublicListen
}

func (a *Agent) notifyCenterOffline(ctx context.Context) {
	u := strings.TrimRight(a.cfg.CenterURL, "/") + "/api/v1/a/offline"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		return
	}
	req.Header.Set(protocol.HeaderNodeID, a.cfg.NodeID)
	req.Header.Set(protocol.HeaderNodeToken, a.cfg.CenterToken)
	resp, err := a.httpClient.Do(req)
	if err != nil {
		a.logger.Warn("graceful offline notify to center failed", "err", err)
		return
	}
	_ = resp.Body.Close()
}

func (a *Agent) Shutdown(ctx context.Context) error {
	var shutdownErr error
	a.closeOnce.Do(func() {
		// 1. Immediately stop accepting new claims, streams, and local uploads.
		a.draining.Store(true)
		a.logger.Info("dispatch node shutting down cleanly")

		// 2. Immediately notify Center so receivers stop discovering this node in <100ms
		//    instead of waiting for node_offline_sec.
		offCtx, cancelOff := context.WithTimeout(ctx, 1500*time.Millisecond)
		a.notifyCenterOffline(offCtx)
		cancelOff()

		// 3. Gracefully drain HTTP servers in parallel with a tight 5s cap so host poweroff
		//    or systemctl stop never hangs; any huge in-flight stream is safely interrupted
		//    and preserved on disk for future re-delivery ("没落盘的不准删").
		shCtx, cancelSh := context.WithTimeout(ctx, 5*time.Second)
		var srvWG sync.WaitGroup
		shutdownSrv := func(srv *http.Server) {
			if srv == nil {
				return
			}
			srvWG.Add(1)
			go func() {
				defer srvWG.Done()
				if err := srv.Shutdown(shCtx); err != nil {
					_ = srv.Close()
				}
			}()
		}
		shutdownSrv(a.localSrv)
		shutdownSrv(a.publicSrv)
		srvWG.Wait()
		cancelSh()

		// 4. Stop background loops cleanly.
		a.runMu.Lock()
		cancel := a.runCancel
		a.runMu.Unlock()
		if cancel != nil {
			cancel()
		}
		a.bgWG.Wait()

		// 5. Final best-effort flush of pending summary events & ACK-verified spool deletions
		//    before closing BoltDB cleanly.
		if a.store != nil {
			evCtx, cancelEv := context.WithTimeout(ctx, 2*time.Second)
			a.flushPendingEvents(evCtx)
			cancelEv()
			a.flushDeleteQueue()
			shutdownErr = a.store.Close()
		}
	})
	return shutdownErr
}

func (a *Agent) activeCacheDirs() []string {
	a.storageMu.RLock()
	dyn := append([]string(nil), a.storageDirs...)
	a.storageMu.RUnlock()
	if len(dyn) > 0 {
		return dyn
	}
	if a.cfg.AwaitDiskSelection {
		return nil
	}
	if a.cfg.DataDir != "" {
		return []string{a.cfg.DataDir}
	}
	return nil
}

func (a *Agent) awaitingDisk() bool {
	return len(a.activeCacheDirs()) == 0
}

func (a *Agent) isDiskDisabledLocked(root string) bool {
	if len(a.disabledDisks) == 0 {
		return false
	}
	_, ok := a.disabledDisks[filepath.Clean(strings.TrimSpace(root))]
	return ok
}

func (a *Agent) isDiskDisabled(root string) bool {
	a.storageMu.RLock()
	dis := a.isDiskDisabledLocked(root)
	a.storageMu.RUnlock()
	return dis
}

func (a *Agent) effectiveMaxDiskUsagePct() float64 {
	a.storageMu.RLock()
	pct := a.maxDiskUsagePct
	a.storageMu.RUnlock()
	if pct <= 0 {
		pct = a.cfg.MaxDiskUsagePct
	}
	return transfer.NormalizeMaxDiskUsagePct(pct)
}

func (a *Agent) applyDiskConfig(dirs, disabled []string, diskGen int64, maxDiskUsagePct float64) {
	disSet := make(map[string]struct{}, len(disabled))
	for _, d := range disabled {
		d = strings.TrimSpace(d)
		if d != "" {
			disSet[filepath.Clean(d)] = struct{}{}
		}
	}
	a.diskHealth.ApplyConfig(disabled, diskGen)

	clean := make([]string, 0, len(dirs))
	if len(dirs) > 0 {
		seen := make(map[string]struct{}, len(dirs))
		for _, raw := range dirs {
			raw = strings.TrimSpace(raw)
			if !transfer.IsSafeStorageDir(raw) {
				continue
			}
			p := filepath.Clean(raw)
			if _, dup := seen[p]; dup {
				continue
			}
			seen[p] = struct{}{}
			if _, isDis := disSet[p]; !isDis {
				_ = a.diskHealth.SafeMkdirAll(p, filepath.Join(p, "uploading"), true)
				_ = a.diskHealth.SafeMkdirAll(p, filepath.Join(p, "ready"), true)
			}
			clean = append(clean, p)
		}
	}

	// Identify genuinely newly-activated roots against ALL currently active cache dirs
	// (including DataDir fallback) and clean aged crash leftovers BEFORE exposing them in
	// a.storageDirs so cleanStaleOrphansInRoots can never race with live local registrations.
	prevActive := a.activeCacheDirs()
	prevSet := make(map[string]struct{}, len(prevActive))
	for _, sd := range prevActive {
		prevSet[filepath.Clean(sd)] = struct{}{}
	}
	var newlyActivated []string
	for _, sd := range clean {
		if _, existed := prevSet[sd]; !existed {
			if _, isDis := disSet[sd]; !isDis {
				newlyActivated = append(newlyActivated, sd)
			}
		}
	}
	if len(newlyActivated) > 0 {
		a.cleanStaleOrphansInRoots(newlyActivated, 5*time.Minute)
	}

	a.storageMu.Lock()
	changed := a.diskGen != diskGen || len(a.disabledDisks) != len(disSet)
	if maxDiskUsagePct > 0 {
		normPct := transfer.NormalizeMaxDiskUsagePct(maxDiskUsagePct)
		if a.maxDiskUsagePct != normPct {
			a.maxDiskUsagePct = normPct
			changed = true
		}
	}
	if !changed {
		for k := range disSet {
			if _, ok := a.disabledDisks[k]; !ok {
				changed = true
				break
			}
		}
	}
	if len(clean) > 0 || (diskGen > a.diskGen && a.cfg.AwaitDiskSelection) {
		if len(a.storageDirs) != len(clean) {
			changed = true
		} else {
			for i := range clean {
				if a.storageDirs[i] != clean[i] {
					changed = true
					break
				}
			}
		}
		a.storageDirs = clean
	}
	a.disabledDisks = disSet
	if diskGen > a.diskGen {
		a.diskGen = diskGen
	}
	effWM := a.maxDiskUsagePct
	a.storageMu.Unlock()
	if changed {
		a.logger.Info("updated dispatch cache disk config from center", "storage_dirs", a.activeCacheDirs(), "disabled_disks", len(disSet), "disk_gen", diskGen, "max_disk_usage_pct", effWM)
	}
}

// cleanStaleOrphansInRoots removes aged crash-leftover files in newly activated dynamic storage
// roots BEFORE those roots are exposed to live uploads/registrations.
func (a *Agent) cleanStaleOrphansInRoots(roots []string, minAge time.Duration) {
	cutoff := time.Now().Add(-minAge)
	maxPct := a.effectiveMaxDiskUsagePct()
	knownPaths := a.store.AllFilePaths()
	for _, root := range roots {
		probe := a.diskHealth.ProbeRoot(root, !a.isDiskDisabled(root), maxPct, a.cfg.MinFreeDiskBytes, 0)
		if probe.Detached || !probe.Mounted || probe.UnplugLatched || !probe.Writable {
			continue
		}
		uDir := filepath.Join(root, "uploading")
		if entries, err := os.ReadDir(uDir); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				if fi, err := e.Info(); err == nil && fi.ModTime().Before(cutoff) {
					_ = os.Remove(filepath.Join(uDir, e.Name()))
				}
			}
		}
		rDir := filepath.Join(root, "ready")
		if entries, err := os.ReadDir(rDir); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				id := strings.TrimSuffix(e.Name(), ".dat")
				if _, ok := knownPaths[id]; ok {
					continue
				}
				if _, err := a.store.Get(id); err == nil {
					continue
				}
				if fi, err := e.Info(); err == nil && fi.ModTime().Before(cutoff) {
					_ = os.Remove(filepath.Join(rDir, e.Name()))
				}
			}
		}
	}
}

func storageRootForDataPath(p string, roots []string) string {
	matched := transfer.MatchRootForPath(p, roots)
	cleanP := filepath.Clean(strings.TrimSpace(p))
	if matched != cleanP {
		return matched
	}
	parent := filepath.Dir(cleanP)
	if filepath.Base(parent) == "ready" || filepath.Base(parent) == "uploading" {
		return filepath.Dir(parent)
	}
	return parent
}

func (a *Agent) reconcileOnStartup() error {
	// Clean any incomplete uploads left from a prior crash across all mounted cache dirs.
	roots := a.activeCacheDirs()
	if len(roots) == 0 && a.cfg.DataDir != "" {
		roots = []string{a.cfg.DataDir}
	}
	detachedRoots := make(map[string]bool, len(roots))
	probedRoots := make(map[string]bool, len(roots))
	maxPct := a.effectiveMaxDiskUsagePct()
	for _, root := range roots {
		cleanRoot := filepath.Clean(root)
		probe := a.diskHealth.ProbeRoot(cleanRoot, !a.isDiskDisabled(cleanRoot), maxPct, a.cfg.MinFreeDiskBytes, 0)
		probedRoots[cleanRoot] = true
		if probe.Detached || !probe.Mounted {
			detachedRoots[cleanRoot] = true
			a.logger.Warn("skipping startup reconcile for detached cache disk", "root", cleanRoot, "reason", probe.StatusReason)
			continue
		}
		uDir := filepath.Join(cleanRoot, "uploading")
		if entries, err := os.ReadDir(uDir); err == nil {
			for _, e := range entries {
				if !e.IsDir() {
					_ = os.Remove(filepath.Join(uDir, e.Name()))
				}
			}
		}
	}

	knownPaths := a.store.AllFilePaths()
	// Remove DB records whose backing file is missing (ONLY when its backing disk is mounted!
	// For dynamic Center-assigned disks not yet in startup roots, probe the record's storage root
	// first so an unmounted external disk never loses its queued BoltDB metadata on restart).
	for id, dp := range knownPaths {
		p := dp
		if p == "" {
			p = a.readyFilePath(id)
		}
		root := filepath.Clean(storageRootForDataPath(p, roots))
		if !probedRoots[root] {
			probe := a.diskHealth.ProbeRoot(root, !a.isDiskDisabled(root), maxPct, a.cfg.MinFreeDiskBytes, 0)
			probedRoots[root] = true
			if probe.Detached || !probe.Mounted || probe.UnplugLatched {
				detachedRoots[root] = true
				a.logger.Warn("preserving records for detached dynamic cache disk at startup", "root", root, "reason", probe.StatusReason)
			}
		}
		if detachedRoots[root] {
			continue
		}
		if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
			_ = a.store.DeleteRecord(id)
			delete(knownPaths, id)
		}
	}
	// Remove orphaned files in mounted readyDir(s) not present in DB.
	for _, root := range roots {
		if detachedRoots[filepath.Clean(root)] {
			continue
		}
		rDir := filepath.Join(root, "ready")
		if entries, err := os.ReadDir(rDir); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				id := strings.TrimSuffix(e.Name(), ".dat")
				if _, ok := knownPaths[id]; !ok {
					_ = os.Remove(filepath.Join(rDir, e.Name()))
				}
			}
		}
	}
	return nil
}

func (a *Agent) readyFilePath(fileID string) string {
	return filepath.Join(a.readyDir, fileID+".dat")
}

func (a *Agent) filePathForID(fileID string) string {
	if p := a.store.DataPathFor(fileID); p != "" {
		return p
	}
	return a.readyFilePath(fileID)
}

func (a *Agent) readyPathForRecord(rec FileRecord) string {
	if rec.DataPath != "" {
		return rec.DataPath
	}
	return a.readyFilePath(rec.FileID)
}

func (a *Agent) checkSingleDiskWatermark(dir string, extraBytes uint64) (total, free, usable uint64, usedPct float64, alarm bool, err error) {
	enabled := !a.isDiskDisabled(dir)
	maxPct := a.effectiveMaxDiskUsagePct()
	probe := a.diskHealth.ProbeRoot(dir, enabled, maxPct, a.cfg.MinFreeDiskBytes, 0)
	if probe.Detached || probe.UnplugLatched || !probe.Mounted || !probe.Writable {
		return 0, 0, 0, 0, true, fmt.Errorf("cache disk %s unavailable: %s", dir, probe.StatusReason)
	}
	usable, overWM := transfer.MandatoryWatermarkFree(probe.TotalBytes, probe.FreeBytes, maxPct, a.cfg.MinFreeDiskBytes)
	if overWM || (extraBytes > 0 && usable < extraBytes) {
		alarm = true
	}
	return probe.TotalBytes, probe.FreeBytes, usable, probe.UsedPct, alarm, nil
}

// pickCacheDir selects a healthy, mounted, enabled cache disk below the mandatory disk watermark,
// spreading concurrent writes across multiple selected disks and sending large files to the freest disk.
func (a *Agent) pickCacheDir(extraBytes uint64) (root string, awaiting bool, alarm bool, err error) {
	roots := a.activeCacheDirs()
	if len(roots) == 0 {
		return "", true, false, nil
	}
	type cand struct {
		root   string
		usable uint64
	}
	healthy := make([]cand, 0, len(roots))
	var lastErr error
	for _, r := range roots {
		if a.isDiskDisabled(r) || a.diskHealth.IsBlocked(r) {
			continue
		}
		_, _, usable, _, over, dErr := a.checkSingleDiskWatermark(r, extraBytes)
		if dErr != nil {
			lastErr = dErr
			continue
		}
		if !over {
			healthy = append(healthy, cand{root: r, usable: usable})
		}
	}
	if len(healthy) == 0 {
		if lastErr != nil {
			a.triggerHeartbeat()
			return "", false, true, lastErr
		}
		return "", false, true, nil
	}
	chosen := healthy[0].root
	if len(healthy) > 1 {
		if extraBytes >= 64<<20 {
			// Large files go to the disk with the most usable headroom above watermark.
			best := healthy[0]
			for _, c := range healthy[1:] {
				if c.usable > best.usable {
					best = c
				}
			}
			chosen = best.root
		} else {
			idx := (a.diskRRIdx.Add(1) - 1) % uint64(len(healthy))
			chosen = healthy[idx].root
		}
	}
	if err := a.diskHealth.SafeMkdirAll(chosen, filepath.Join(chosen, "uploading"), true); err != nil {
		a.triggerHeartbeat()
		return "", false, true, err
	}
	if err := a.diskHealth.SafeMkdirAll(chosen, filepath.Join(chosen, "ready"), true); err != nil {
		a.triggerHeartbeat()
		return "", false, true, err
	}
	return chosen, false, false, nil
}

func (a *Agent) diskWatermarkStatus(extraBytes uint64) (total, free uint64, usedPct float64, alarm bool, err error) {
	roots := a.activeCacheDirs()
	if len(roots) == 0 {
		return 0, 0, 0, false, nil
	}
	seenDev := make(map[uint64]struct{}, len(roots))
	healthyCount := 0
	var lastErr error
	maxPct := a.effectiveMaxDiskUsagePct()
	for _, r := range roots {
		enabled := !a.isDiskDisabled(r)
		probe := a.diskHealth.ProbeRoot(r, enabled, maxPct, a.cfg.MinFreeDiskBytes, 0)
		if probe.Detached || !probe.Mounted {
			lastErr = fmt.Errorf("cache disk %s: %s", r, probe.StatusReason)
			continue
		}
		if enabled && !probe.UnplugLatched && probe.Writable {
			usable, overWM := transfer.MandatoryWatermarkFree(probe.TotalBytes, probe.FreeBytes, maxPct, a.cfg.MinFreeDiskBytes)
			if !overWM && (extraBytes == 0 || usable >= extraBytes) {
				healthyCount++
			}
		}
		if probe.HasDev {
			if _, dup := seenDev[probe.DevID]; dup {
				continue
			}
			seenDev[probe.DevID] = struct{}{}
		}
		total += probe.TotalBytes
		free += probe.FreeBytes
	}
	if total == 0 && lastErr != nil {
		return 0, 0, 0, true, lastErr
	}
	if total > 0 {
		usedPct = (float64(total-free) / float64(total)) * 100.0
	}
	alarm = healthyCount == 0
	return total, free, usedPct, alarm, nil
}

func (a *Agent) collectActiveDiskStatuses() []protocol.DiskStatus {
	roots := a.activeCacheDirs()
	out := make([]protocol.DiskStatus, 0, len(roots))
	maxPct := a.effectiveMaxDiskUsagePct()
	for _, r := range roots {
		enabled := !a.isDiskDisabled(r)
		queued := 0
		if !enabled {
			queued = a.store.CountFilesInRoot(r, a.readyDir)
		}
		probe := a.diskHealth.ProbeRoot(r, enabled, maxPct, a.cfg.MinFreeDiskBytes, queued)
		out = append(out, protocol.DiskStatus{
			Path:          r,
			TotalBytes:    probe.TotalBytes,
			FreeBytes:     probe.FreeBytes,
			UsedPct:       probe.UsedPct,
			Enabled:       enabled && !probe.UnplugLatched,
			LowSpace:      probe.LowSpace,
			Writable:      probe.Writable,
			Detached:      probe.Detached,
			UnplugLatched: probe.UnplugLatched,
			LatchedGen:    probe.LatchedGen,
			InFlight:      probe.InFlight,
			SafeToEject:   probe.SafeToEject,
			StatusReason:  probe.StatusReason,
		})
	}
	return out
}

func (a *Agent) reportDiskWriteErr(root string, err error) {
	if a.diskHealth.ReportIOError(root, err) {
		a.logger.Error("dispatch cache disk I/O fault detected, auto-locking disk", "root", root, "err", err)
		a.triggerHeartbeat()
	}
}

func (a *Agent) triggerHeartbeat() {
	select {
	case a.hbWakeCh <- struct{}{}:
	default:
	}
}

func (a *Agent) triggerEventFlush() {
	select {
	case a.eventWakeCh <- struct{}{}:
	default:
	}
}

func (a *Agent) localRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /local/v1/upload", a.requireLocalAuth(a.handleLocalUpload))
	mux.HandleFunc("PUT /local/v1/upload", a.requireLocalAuth(a.handleLocalUpload))
	mux.HandleFunc("PUT /local/v1/files/{project}/{filename...}", a.requireLocalAuth(a.handleLocalPutFile))
	mux.HandleFunc("POST /local/v1/register", a.requireLocalRegisterAuth(a.handleLocalRegister))
	mux.HandleFunc("POST /local/v1/register-batch", a.requireLocalRegisterAuth(a.handleLocalRegisterBatch))
	mux.HandleFunc("GET /local/v1/status", a.requireLocalAuth(a.handleLocalStatus))
	return mux
}

func (a *Agent) publicRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/claim", a.handleClaim)
	mux.HandleFunc("POST /api/v1/claim-batch", a.handleClaimBatch)
	mux.HandleFunc("GET /api/v1/files/{id}/stream", a.handleStream)
	mux.HandleFunc("POST /api/v1/files/{id}/renew", a.handleRenew)
	mux.HandleFunc("POST /api/v1/files/{id}/ack", a.handleAck)
	mux.HandleFunc("POST /api/v1/files/batch-ack", a.handleBatchAck)
	mux.HandleFunc("POST /api/v1/files/{id}/nack", a.handleNack)
	return mux
}

const (
	maxDeleteQueueLen = 50000
	maxDeleteRetries  = 10
)

type deleteRetryItem struct {
	path    string
	retries int
}

func (a *Agent) enqueueDeletePaths(paths ...string) {
	if len(paths) == 0 {
		return
	}
	if a.cfg.DeleteBatchIntervalSec <= 0 {
		var failed []deleteRetryItem
		for _, p := range paths {
			if rmErr := os.Remove(p); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				a.reportDiskWriteErr(transfer.MatchRootForPath(p, a.activeCacheDirs()), rmErr)
				a.logger.Warn("remove verified spool file failed, queuing retry", "path", p, "err", rmErr)
				failed = append(failed, deleteRetryItem{path: p, retries: 1})
			}
		}
		if len(failed) > 0 {
			a.appendDeleteQueue(failed)
		}
		return
	}
	items := make([]deleteRetryItem, len(paths))
	for i, p := range paths {
		items[i] = deleteRetryItem{path: p}
	}
	a.appendDeleteQueue(items)
}

func (a *Agent) appendDeleteQueue(items []deleteRetryItem) {
	if len(items) == 0 {
		return
	}
	a.deleteMu.Lock()
	space := maxDeleteQueueLen - len(a.deleteQueue)
	if space > 0 {
		if len(items) > space {
			items = items[:space]
		}
		a.deleteQueue = append(a.deleteQueue, items...)
	}
	shouldWake := a.cfg.DeleteBatchIntervalSec > 0 && len(a.deleteQueue) >= a.cfg.DeleteBatchSize
	a.deleteMu.Unlock()
	if shouldWake {
		select {
		case a.deleteWakeCh <- struct{}{}:
		default:
		}
	}
}

func (a *Agent) flushDeleteQueue() {
	a.deleteMu.Lock()
	if len(a.deleteQueue) == 0 {
		a.deleteMu.Unlock()
		return
	}
	batch := a.deleteQueue
	a.deleteQueue = nil
	a.deleteMu.Unlock()

	var retry []deleteRetryItem
	removed := 0
	for _, it := range batch {
		if err := os.Remove(it.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			a.reportDiskWriteErr(transfer.MatchRootForPath(it.path, a.activeCacheDirs()), err)
			it.retries++
			if it.retries < maxDeleteRetries {
				a.logger.Warn("batched spool unlink failed, will retry", "path", it.path, "attempt", it.retries, "err", err)
				retry = append(retry, it)
			} else {
				a.logger.Error("batched spool unlink exceeded max retries, dropping from queue", "path", it.path, "err", err)
			}
		} else {
			removed++
		}
	}
	if len(retry) > 0 {
		a.deleteMu.Lock()
		avail := maxDeleteQueueLen - len(a.deleteQueue)
		if avail > 0 {
			if len(retry) > avail {
				retry = retry[:avail]
			}
			a.deleteQueue = append(retry, a.deleteQueue...)
		}
		a.deleteMu.Unlock()
	}
	if removed > 0 {
		a.logger.Debug("flushed verified spool deletions", "count", removed)
	}
}

func (a *Agent) deleteFlushLoop(ctx context.Context) {
	interval := 5 * time.Second
	if a.cfg.DeleteBatchIntervalSec > 0 {
		interval = time.Duration(a.cfg.DeleteBatchIntervalSec) * time.Second
		if interval < 200*time.Millisecond {
			interval = 200 * time.Millisecond
		}
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			a.flushDeleteQueue()
			return
		case <-ticker.C:
			a.flushDeleteQueue()
		case <-a.deleteWakeCh:
			a.flushDeleteQueue()
		}
	}
}

func isLoopbackHost(hostport string) bool {
	s := strings.TrimSpace(hostport)
	if s == "" {
		return false
	}
	host := s
	if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isNonLoopbackOrigin(origin string) bool {
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return true
	}
	return !isLoopbackHost(u.Hostname())
}

func (a *Agent) requireLocalAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Strictly localhost-only: unconditionally reject non-loopback peers, DNS-rebinding Host headers,
		// cross-origin browser requests, and reverse-proxied requests.
		if !isLoopbackHost(r.RemoteAddr) {
			protocol.WriteError(w, http.StatusForbidden, "local endpoint only accepts localhost connections")
			return
		}
		if r.Host != "" && !isLoopbackHost(r.Host) {
			protocol.WriteError(w, http.StatusForbidden, "local endpoint only accepts localhost Host header")
			return
		}
		if isNonLoopbackOrigin(r.Header.Get("Origin")) {
			protocol.WriteError(w, http.StatusForbidden, "cross-origin local request forbidden")
			return
		}
		if r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Forwarded") != "" || r.Header.Get("X-Real-IP") != "" {
			protocol.WriteError(w, http.StatusForbidden, "proxied requests to local endpoint are forbidden")
			return
		}
		if a.cfg.RequireLocalToken {
			tok := r.Header.Get(protocol.HeaderLocalToken)
			if a.cfg.LocalToken == "" || !auth.EqualConstantTime(tok, a.cfg.LocalToken) {
				protocol.WriteError(w, http.StatusUnauthorized, "invalid local token")
				return
			}
		}
		next(w, r)
	}
}

// requireLocalRegisterAuth hardens /local/v1/register{,-batch} (which reads/moves arbitrary local
// host paths) beyond requireLocalAuth: even when require_local_token is false for loopback PUT
// uploads, register endpoints ALWAYS require X-Local-Token (if configured) or explicit
// allowed_register_dirs so unauthenticated loopback callers cannot exfiltrate host files.
func (a *Agent) requireLocalRegisterAuth(next http.HandlerFunc) http.HandlerFunc {
	return a.requireLocalAuth(func(w http.ResponseWriter, r *http.Request) {
		if a.cfg.LocalToken != "" {
			tok := r.Header.Get(protocol.HeaderLocalToken)
			if !auth.EqualConstantTime(tok, a.cfg.LocalToken) {
				protocol.WriteError(w, http.StatusUnauthorized, "local register requires valid X-Local-Token")
				return
			}
		} else if len(a.cfg.AllowedRegisterDirs) == 0 {
			protocol.WriteError(w, http.StatusForbidden, "local register disabled without local_token or allowed_register_dirs")
			return
		}
		next(w, r)
	})
}

var forbiddenRegisterPrefixes = []string{
	"/etc", "/root", "/proc", "/sys", "/dev", "/boot",
	"/usr", "/bin", "/sbin", "/lib", "/lib64", "/run",
	"/var/lib/systemd", "/var/spool", "/var/run",
}

func resolveEvalOrClean(p string) string {
	abs, err := filepath.Abs(strings.TrimSpace(p))
	if err != nil {
		return filepath.Clean(strings.TrimSpace(p))
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	if parentResolved, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		return filepath.Join(parentResolved, filepath.Base(abs))
	}
	return abs
}

func pathMatchesOrInside(target, dir string) bool {
	if target == "" || dir == "" {
		return false
	}
	return target == dir || strings.HasPrefix(target, dir+string(filepath.Separator))
}

// checkRegisterPathPolicy enforces forbidden system prefixes, Agent A's own spool/cache/TLS files,
// and AllowedRegisterDirs against candidatePath (when resolveTargets is true, compares against
// symlink-resolved versions of configured dirs/secrets as well).
func (a *Agent) checkRegisterPathPolicy(candidatePath string, resolveTargets bool) error {
	for _, pfx := range forbiddenRegisterPrefixes {
		if pathMatchesOrInside(candidatePath, pfx) {
			return fmt.Errorf("local_path inside forbidden system directory %s", pfx)
		}
		if resolveTargets {
			if rpfx, err := filepath.EvalSymlinks(pfx); err == nil && rpfx != pfx && pathMatchesOrInside(candidatePath, rpfx) {
				return fmt.Errorf("local_path resolves into forbidden system directory %s", pfx)
			}
		}
	}
	// Never allow registering Agent A's own data_dir, active cache roots, or TLS credentials.
	ownDirs := append([]string{a.cfg.DataDir}, a.activeCacheDirs()...)
	for _, d := range ownDirs {
		if strings.TrimSpace(d) == "" {
			continue
		}
		absDir, err := filepath.Abs(d)
		if err == nil && pathMatchesOrInside(candidatePath, absDir) {
			return errors.New("local_path cannot reside inside agent-a spool/data directory")
		}
		if resolveTargets {
			if rDir := resolveEvalOrClean(d); pathMatchesOrInside(candidatePath, rDir) {
				return errors.New("local_path cannot resolve into agent-a spool/data directory")
			}
		}
	}
	for _, secretPath := range []string{a.cfg.TLSCert, a.cfg.TLSKey, a.cfg.CACert} {
		if strings.TrimSpace(secretPath) == "" {
			continue
		}
		if absSecret, err := filepath.Abs(secretPath); err == nil && candidatePath == absSecret {
			return errors.New("local_path cannot reference agent-a TLS material")
		}
		if resolveTargets && candidatePath == resolveEvalOrClean(secretPath) {
			return errors.New("local_path cannot resolve to agent-a TLS material")
		}
	}
	if len(a.cfg.AllowedRegisterDirs) > 0 {
		allowed := false
		for _, dir := range a.cfg.AllowedRegisterDirs {
			dir = strings.TrimSpace(dir)
			if dir == "" {
				continue
			}
			checkDir, err := filepath.Abs(dir)
			if err != nil {
				continue
			}
			if resolveTargets {
				checkDir = resolveEvalOrClean(checkDir)
			}
			rel, err := filepath.Rel(checkDir, candidatePath)
			if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				allowed = true
				break
			}
		}
		if !allowed {
			return errors.New("local_path is outside allowed_register_dirs")
		}
	}
	return nil
}

// validateLocalRegisterPath validates both the lexical local_path and its symlink-resolved parent
// directory so intermediate directory symlinks (e.g. /data/incoming/sub -> /etc) can never bypass
// forbiddenRegisterPrefixes, agent-a spool/TLS protection, or allowed_register_dirs.
func (a *Agent) validateLocalRegisterPath(rawPath string) (string, error) {
	if rawPath == "" || strings.ContainsRune(rawPath, 0) {
		return "", errors.New("valid local_path is required")
	}
	if !filepath.IsAbs(rawPath) {
		return "", errors.New("local_path must be an absolute path")
	}
	for _, seg := range strings.Split(filepath.ToSlash(rawPath), "/") {
		if seg == ".." {
			return "", errors.New("local_path must not contain '..'")
		}
	}
	clean := filepath.Clean(rawPath)
	if err := a.checkRegisterPathPolicy(clean, false); err != nil {
		return "", err
	}
	realParent, err := filepath.EvalSymlinks(filepath.Dir(clean))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return clean, nil
		}
		return "", fmt.Errorf("resolve local_path parent: %w", err)
	}
	realPath := filepath.Join(realParent, filepath.Base(clean))
	if err := a.checkRegisterPathPolicy(realPath, true); err != nil {
		return "", err
	}
	return realPath, nil
}

func isValidProjectID(id string) bool {
	return protocol.IsValidID(id)
}

func parseCustomerIDList(raws ...string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, raw := range raws {
		for _, part := range strings.Split(raw, ",") {
			id := strings.TrimSpace(part)
			if id == "" || !isValidProjectID(id) {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, id)
			if len(out) >= 16 {
				return out
			}
		}
	}
	return out
}

func sanitizeHintName(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if r := []rune(s); len(r) > 128 {
		s = string(r[:128])
	}
	return s
}

func extractProjectHintFromRequest(r *http.Request) (projName string, customers []string) {
	q := r.URL.Query()
	projName = sanitizeHintName(r.Header.Get(protocol.HeaderProjectName))
	if projName == "" {
		projName = sanitizeHintName(q.Get("project_name"))
	}
	customers = parseCustomerIDList(
		r.Header.Get(protocol.HeaderCustomer),
		r.Header.Get("X-Account"),
		q.Get("customer"),
		q.Get("account"),
	)
	return projName, customers
}

func (a *Agent) recordProjectHint(projectID, projName string, customers []string) {
	if projectID == "" || (projName == "" && len(customers) == 0) {
		return
	}
	a.hintMu.Lock()
	defer a.hintMu.Unlock()
	if a.projectHints == nil {
		a.projectHints = make(map[string]protocol.ProjectAutoHint)
	}
	if len(a.projectHints) >= 4096 {
		if _, exists := a.projectHints[projectID]; !exists {
			// Clear stale cache once upper bound is hit; active projects re-populate on next upload.
			a.projectHints = make(map[string]protocol.ProjectAutoHint)
		}
	}
	cur := a.projectHints[projectID]
	if cur.Name == "" && projName != "" {
		cur.Name = projName
	}
	if len(cur.CustomerIDs) == 0 && len(customers) > 0 {
		cur.CustomerIDs = append([]string(nil), customers...)
	}
	a.projectHints[projectID] = cur
}

func (a *Agent) snapshotProjectHints(avail []protocol.ProjectAvailability) map[string]protocol.ProjectAutoHint {
	if len(avail) == 0 {
		return nil
	}
	a.hintMu.RLock()
	defer a.hintMu.RUnlock()
	if len(a.projectHints) == 0 {
		return nil
	}
	var out map[string]protocol.ProjectAutoHint
	for _, av := range avail {
		h, ok := a.projectHints[av.ProjectID]
		if !ok || (h.Name == "" && len(h.CustomerIDs) == 0) {
			continue
		}
		if out == nil {
			out = make(map[string]protocol.ProjectAutoHint)
		}
		out[av.ProjectID] = protocol.ProjectAutoHint{
			Name:        h.Name,
			CustomerIDs: append([]string(nil), h.CustomerIDs...),
		}
	}
	return out
}

func (a *Agent) handleLocalPutFile(w http.ResponseWriter, r *http.Request) {
	projectID := strings.TrimSpace(r.PathValue("project"))
	filename := strings.TrimSpace(r.PathValue("filename"))
	expectedSHA256 := strings.TrimSpace(r.Header.Get(protocol.HeaderExpectedSHA256))
	projName, customers := extractProjectHintFromRequest(r)
	a.ingestRawBody(w, r, projectID, filename, expectedSHA256, projName, customers)
}

func (a *Agent) ingestRawBody(w http.ResponseWriter, r *http.Request, projectID, filename, expectedSHA256, projName string, customers []string) {
	if a.draining.Load() {
		w.Header().Set(protocol.HeaderDraining, "1")
		protocol.WriteError(w, http.StatusServiceUnavailable, "dispatch node is shutting down")
		return
	}
	var extraBytes uint64
	if r.ContentLength > 0 {
		extraBytes = uint64(r.ContentLength)
	}
	cacheRoot, awaiting, alarm, err := a.pickCacheDir(extraBytes)
	if awaiting {
		protocol.WriteError(w, http.StatusServiceUnavailable, "dispatch node awaiting data disk selection in console")
		return
	}
	if alarm {
		a.triggerHeartbeat()
		protocol.WriteError(w, http.StatusInsufficientStorage, "disk watermark exceeded on agent-a")
		return
	}
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "disk check failed: "+err.Error())
		return
	}
	if !isValidProjectID(projectID) {
		protocol.WriteError(w, http.StatusBadRequest, "invalid project id: only [A-Za-z0-9._-] (1-64 chars) allowed")
		return
	}
	if !a.cfg.AllowsProject(projectID) {
		protocol.WriteError(w, http.StatusForbidden, "project not allowed on this node")
		return
	}
	cleanName, err := transfer.SanitizeRelativePath(filename)
	if err != nil {
		protocol.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	fileID := uuid.NewString()
	a.diskHealth.BeginIO(cacheRoot)
	defer a.diskHealth.EndIO(cacheRoot)
	tmpPath := filepath.Join(cacheRoot, "uploading", fileID+".tmp")
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		a.reportDiskWriteErr(cacheRoot, err)
		protocol.WriteError(w, http.StatusInternalServerError, "create temp file: "+err.Error())
		return
	}
	written, actualSHA, copyErr := transfer.CopyStream(r.Context(), f, r.Body, nil, nil)
	syncErr := f.Sync()
	closeErr := f.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		a.reportDiskWriteErr(cacheRoot, copyErr)
		a.reportDiskWriteErr(cacheRoot, syncErr)
		a.reportDiskWriteErr(cacheRoot, closeErr)
		_ = os.Remove(tmpPath)
		protocol.WriteError(w, http.StatusInternalServerError, fmt.Sprintf("upload write failed: %v %v %v", copyErr, syncErr, closeErr))
		return
	}
	if expectedSHA256 != "" && !strings.EqualFold(expectedSHA256, actualSHA) {
		_ = os.Remove(tmpPath)
		protocol.WriteError(w, http.StatusBadRequest, fmt.Sprintf("sha256 mismatch: expected %s got %s", expectedSHA256, actualSHA))
		return
	}
	if _, _, _, _, postAlarm, err := a.checkSingleDiskWatermark(cacheRoot, 0); err != nil || postAlarm {
		_ = os.Remove(tmpPath)
		a.triggerHeartbeat()
		if err != nil {
			protocol.WriteError(w, http.StatusServiceUnavailable, "disk unavailable after upload: "+err.Error())
		} else {
			protocol.WriteError(w, http.StatusInsufficientStorage, "disk watermark exceeded after upload")
		}
		return
	}

	readyPath := filepath.Join(cacheRoot, "ready", fileID+".dat")
	if err := os.Rename(tmpPath, readyPath); err != nil {
		a.reportDiskWriteErr(cacheRoot, err)
		_ = os.Remove(tmpPath)
		protocol.WriteError(w, http.StatusInternalServerError, "commit file: "+err.Error())
		return
	}

	rec := FileRecord{
		FileID:     fileID,
		ProjectID:  projectID,
		Filename:   cleanName,
		DataPath:   readyPath,
		Size:       written,
		SHA256:     actualSHA,
		Status:     protocol.FileStatusReady,
		UploadedAt: time.Now().UTC(),
	}
	uplEv := &protocol.SummaryEvent{
		EventID:     "upl-" + fileID,
		ProjectID:   projectID,
		ProjectName: projName,
		CustomerIDs: customers,
		ANodeID:     a.cfg.NodeID,
		EventType:   protocol.EventUploaded,
		Bytes:       written,
		Timestamp:   rec.UploadedAt,
	}
	if err := a.store.PutReady(rec, uplEv); err != nil {
		_ = os.Remove(readyPath)
		protocol.WriteError(w, http.StatusInternalServerError, "persist file metadata: "+err.Error())
		return
	}
	a.recordProjectHint(projectID, projName, customers)

	a.triggerEventFlush()
	a.triggerHeartbeat()

	a.logger.Info("local file uploaded via PUT and verified READY", "file_id", fileID, "project", projectID, "filename", cleanName, "size", written, "customers", customers)
	protocol.WriteJSON(w, http.StatusOK, protocol.LocalUploadResp{
		FileID:      fileID,
		ProjectID:   projectID,
		Filename:    cleanName,
		Size:        written,
		SHA256:      actualSHA,
		Status:      protocol.FileStatusReady,
		CustomerIDs: customers,
	})
}

func (a *Agent) handleLocalUpload(w http.ResponseWriter, r *http.Request) {
	if a.draining.Load() {
		w.Header().Set(protocol.HeaderDraining, "1")
		protocol.WriteError(w, http.StatusServiceUnavailable, "dispatch node is shutting down")
		return
	}
	var extraBytes uint64
	if r.ContentLength > 0 {
		extraBytes = uint64(r.ContentLength)
	}
	cacheRoot, awaiting, alarm, err := a.pickCacheDir(extraBytes)
	if awaiting {
		protocol.WriteError(w, http.StatusServiceUnavailable, "dispatch node awaiting data disk selection in console")
		return
	}
	if alarm {
		a.triggerHeartbeat()
		protocol.WriteError(w, http.StatusInsufficientStorage, "disk watermark exceeded on agent-a")
		return
	}
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "disk check failed: "+err.Error())
		return
	}

	projName, customers := extractProjectHintFromRequest(r)
	var (
		projectID      = strings.TrimSpace(r.Header.Get(protocol.HeaderProject))
		filename       = strings.TrimSpace(r.Header.Get(protocol.HeaderFilename))
		expectedSHA256 = strings.TrimSpace(r.Header.Get(protocol.HeaderExpectedSHA256))
	)

	fileID := uuid.NewString()
	a.diskHealth.BeginIO(cacheRoot)
	defer a.diskHealth.EndIO(cacheRoot)
	tmpPath := filepath.Join(cacheRoot, "uploading", fileID+".tmp")
	var (
		written   int64
		actualSHA string
	)

	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "multipart/form-data") {
		mr, err := r.MultipartReader()
		if err != nil {
			protocol.WriteError(w, http.StatusBadRequest, "invalid multipart upload: "+err.Error())
			return
		}
		var (
			sawFile      bool
			partFilename string
		)
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				_ = os.Remove(tmpPath)
				protocol.WriteError(w, http.StatusBadRequest, "read multipart: "+err.Error())
				return
			}
			switch part.FormName() {
			case "project", "project_id":
				b, _ := io.ReadAll(io.LimitReader(part, 1024))
				projectID = strings.TrimSpace(string(b))
				_ = part.Close()
			case "filename":
				b, _ := io.ReadAll(io.LimitReader(part, 4096))
				filename = strings.TrimSpace(string(b))
				_ = part.Close()
			case "sha256", "expected_sha256":
				b, _ := io.ReadAll(io.LimitReader(part, 256))
				expectedSHA256 = strings.TrimSpace(string(b))
				_ = part.Close()
			case "customer", "customers", "account":
				b, _ := io.ReadAll(io.LimitReader(part, 1024))
				if cs := parseCustomerIDList(string(b)); len(cs) > 0 {
					customers = parseCustomerIDList(strings.Join(append(customers, cs...), ","))
				}
				_ = part.Close()
			case "project_name":
				b, _ := io.ReadAll(io.LimitReader(part, 512))
				if nm := sanitizeHintName(string(b)); nm != "" {
					projName = nm
				}
				_ = part.Close()
			case "file":
				if sawFile {
					_ = part.Close()
					_ = os.Remove(tmpPath)
					protocol.WriteError(w, http.StatusBadRequest, "multiple 'file' parts not supported")
					return
				}
				sawFile = true
				partFilename = strings.TrimSpace(part.FileName())
				f, createErr := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
				if createErr != nil {
					a.reportDiskWriteErr(cacheRoot, createErr)
					_ = part.Close()
					protocol.WriteError(w, http.StatusInternalServerError, "create temp file: "+createErr.Error())
					return
				}
				var copyErr error
				written, actualSHA, copyErr = transfer.CopyStream(r.Context(), f, part, nil, nil)
				syncErr := f.Sync()
				closeErr := f.Close()
				_ = part.Close()
				if copyErr != nil || syncErr != nil || closeErr != nil {
					a.reportDiskWriteErr(cacheRoot, copyErr)
					a.reportDiskWriteErr(cacheRoot, syncErr)
					a.reportDiskWriteErr(cacheRoot, closeErr)
					_ = os.Remove(tmpPath)
					errMsg := fmt.Sprintf("upload write failed: %v %v %v", copyErr, syncErr, closeErr)
					protocol.WriteError(w, http.StatusInternalServerError, errMsg)
					return
				}
			default:
				_ = part.Close()
			}
		}
		if !sawFile {
			_ = os.Remove(tmpPath)
			protocol.WriteError(w, http.StatusBadRequest, "missing multipart field 'file'")
			return
		}
		if filename == "" {
			filename = partFilename
		}
		if !isValidProjectID(projectID) {
			_ = os.Remove(tmpPath)
			protocol.WriteError(w, http.StatusBadRequest, "invalid project id: only [A-Za-z0-9._-] (1-64 chars) allowed")
			return
		}
		if !a.cfg.AllowsProject(projectID) {
			_ = os.Remove(tmpPath)
			protocol.WriteError(w, http.StatusForbidden, "project not allowed on this node")
			return
		}
	} else {
		if !isValidProjectID(projectID) {
			protocol.WriteError(w, http.StatusBadRequest, "invalid project id: only [A-Za-z0-9._-] (1-64 chars) allowed")
			return
		}
		if !a.cfg.AllowsProject(projectID) {
			protocol.WriteError(w, http.StatusForbidden, "project not allowed on this node")
			return
		}
		if _, err := transfer.SanitizeRelativePath(filename); err != nil {
			protocol.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			a.reportDiskWriteErr(cacheRoot, err)
			protocol.WriteError(w, http.StatusInternalServerError, "create temp file: "+err.Error())
			return
		}
		var copyErr error
		written, actualSHA, copyErr = transfer.CopyStream(r.Context(), f, r.Body, nil, nil)
		syncErr := f.Sync()
		closeErr := f.Close()
		if copyErr != nil || syncErr != nil || closeErr != nil {
			a.reportDiskWriteErr(cacheRoot, copyErr)
			a.reportDiskWriteErr(cacheRoot, syncErr)
			a.reportDiskWriteErr(cacheRoot, closeErr)
			_ = os.Remove(tmpPath)
			errMsg := fmt.Sprintf("upload write failed: %v %v %v", copyErr, syncErr, closeErr)
			protocol.WriteError(w, http.StatusInternalServerError, errMsg)
			return
		}
	}

	cleanName, err := transfer.SanitizeRelativePath(filename)
	if err != nil {
		_ = os.Remove(tmpPath)
		protocol.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Verify checksum BEFORE exposing the file as READY.
	if expectedSHA256 != "" && !strings.EqualFold(expectedSHA256, actualSHA) {
		_ = os.Remove(tmpPath)
		protocol.WriteError(w, http.StatusBadRequest, fmt.Sprintf("sha256 mismatch: expected %s got %s", expectedSHA256, actualSHA))
		return
	}

	// Re-check disk watermark post-write (in case chunked upload had no Content-Length).
	if _, _, _, _, postAlarm, err := a.checkSingleDiskWatermark(cacheRoot, 0); err != nil || postAlarm {
		_ = os.Remove(tmpPath)
		a.triggerHeartbeat()
		if err != nil {
			protocol.WriteError(w, http.StatusServiceUnavailable, "disk unavailable after upload: "+err.Error())
		} else {
			protocol.WriteError(w, http.StatusInsufficientStorage, "disk watermark exceeded after upload")
		}
		return
	}

	readyPath := filepath.Join(cacheRoot, "ready", fileID+".dat")
	if err := os.Rename(tmpPath, readyPath); err != nil {
		a.reportDiskWriteErr(cacheRoot, err)
		_ = os.Remove(tmpPath)
		protocol.WriteError(w, http.StatusInternalServerError, "commit file: "+err.Error())
		return
	}

	rec := FileRecord{
		FileID:     fileID,
		ProjectID:  projectID,
		Filename:   cleanName,
		DataPath:   readyPath,
		Size:       written,
		SHA256:     actualSHA,
		Status:     protocol.FileStatusReady,
		UploadedAt: time.Now().UTC(),
	}
	uplEv := &protocol.SummaryEvent{
		EventID:     "upl-" + fileID,
		ProjectID:   projectID,
		ProjectName: projName,
		CustomerIDs: customers,
		ANodeID:     a.cfg.NodeID,
		EventType:   protocol.EventUploaded,
		Bytes:       written,
		Timestamp:   rec.UploadedAt,
	}
	if err := a.store.PutReady(rec, uplEv); err != nil {
		_ = os.Remove(readyPath)
		protocol.WriteError(w, http.StatusInternalServerError, "persist file metadata: "+err.Error())
		return
	}
	a.recordProjectHint(projectID, projName, customers)

	a.triggerEventFlush()
	a.triggerHeartbeat()

	a.logger.Info("local file uploaded and verified READY", "file_id", fileID, "project", projectID, "filename", cleanName, "size", written, "customers", customers)
	protocol.WriteJSON(w, http.StatusOK, protocol.LocalUploadResp{
		FileID:      fileID,
		ProjectID:   projectID,
		Filename:    cleanName,
		Size:        written,
		SHA256:      actualSHA,
		Status:      protocol.FileStatusReady,
		CustomerIDs: customers,
	})
}

func (a *Agent) handleLocalRegister(w http.ResponseWriter, r *http.Request) {
	if a.draining.Load() {
		w.Header().Set(protocol.HeaderDraining, "1")
		protocol.WriteError(w, http.StatusServiceUnavailable, "dispatch node is shutting down")
		return
	}
	var req protocol.LocalRegisterReq
	if err := protocol.DecodeJSON(r.Body, &req); err != nil {
		protocol.WriteError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if !isValidProjectID(req.ProjectID) || req.LocalPath == "" || strings.ContainsRune(req.LocalPath, 0) {
		protocol.WriteError(w, http.StatusBadRequest, "valid project_id ([A-Za-z0-9._-]) and local_path are required")
		return
	}
	resolvedLocalPath, err := a.validateLocalRegisterPath(req.LocalPath)
	if err != nil {
		protocol.WriteError(w, http.StatusForbidden, err.Error())
		return
	}
	req.LocalPath = resolvedLocalPath
	if !a.cfg.AllowsProject(req.ProjectID) {
		protocol.WriteError(w, http.StatusForbidden, "project not allowed on this node")
		return
	}
	if req.Filename == "" {
		req.Filename = filepath.Base(req.LocalPath)
	}
	cleanName, err := transfer.SanitizeRelativePath(req.Filename)
	if err != nil {
		protocol.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "move"
	}
	if mode != "move" && mode != "hardlink" {
		protocol.WriteError(w, http.StatusBadRequest, "mode must be 'move' or 'hardlink'")
		return
	}

	st, err := os.Lstat(req.LocalPath)
	if err != nil || !st.Mode().IsRegular() {
		protocol.WriteError(w, http.StatusBadRequest, "local_path must exist and be a regular file (symlinks not allowed)")
		return
	}
	cacheRoot, awaiting, alarm, err := a.pickCacheDir(0)
	if awaiting {
		protocol.WriteError(w, http.StatusServiceUnavailable, "dispatch node awaiting data disk selection in console")
		return
	}
	if alarm {
		a.triggerHeartbeat()
		protocol.WriteError(w, http.StatusInsufficientStorage, "disk watermark exceeded on agent-a")
		return
	}
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "disk check failed: "+err.Error())
		return
	}

	a.diskHealth.BeginIO(cacheRoot)
	defer a.diskHealth.EndIO(cacheRoot)

	fileID := uuid.NewString()
	readyPath := filepath.Join(cacheRoot, "ready", fileID+".dat")
	var (
		size            int64
		actualSHA       string
		movedSameFS     bool
		crossDeviceCopy bool
	)
	rollbackStaged := func() {
		if movedSameFS {
			if rErr := os.Rename(readyPath, req.LocalPath); rErr != nil {
				a.logger.Error("failed to restore moved file after register rollback", "src", readyPath, "dst", req.LocalPath, "err", rErr)
			}
			return
		}
		_ = os.Remove(readyPath)
	}

	// Stage into readyPath BEFORE hashing to eliminate Lstat->HashFile->Rename/Link TOCTOU.
	if mode == "hardlink" {
		if err := os.Link(req.LocalPath, readyPath); err != nil {
			a.reportDiskWriteErr(cacheRoot, err)
			protocol.WriteError(w, http.StatusInternalServerError, "hardlink failed: "+err.Error())
			return
		}
		rst, rErr := os.Lstat(readyPath)
		if rErr != nil || !rst.Mode().IsRegular() {
			_ = os.Remove(readyPath)
			protocol.WriteError(w, http.StatusBadRequest, "local_path must be a regular file (symlinks not allowed)")
			return
		}
		size, actualSHA, err = transfer.HashFile(r.Context(), readyPath)
		if err != nil {
			a.reportDiskWriteErr(cacheRoot, err)
			_ = os.Remove(readyPath)
			protocol.WriteError(w, http.StatusInternalServerError, "hash local file: "+err.Error())
			return
		}
	} else {
		if err := os.Rename(req.LocalPath, readyPath); err == nil {
			movedSameFS = true
			rst, rErr := os.Lstat(readyPath)
			if rErr != nil || !rst.Mode().IsRegular() {
				rollbackStaged()
				protocol.WriteError(w, http.StatusBadRequest, "local_path must be a regular file (symlinks not allowed)")
				return
			}
			size, actualSHA, err = transfer.HashFile(r.Context(), readyPath)
			if err != nil {
				a.reportDiskWriteErr(cacheRoot, err)
				rollbackStaged()
				protocol.WriteError(w, http.StatusInternalServerError, "hash local file: "+err.Error())
				return
			}
		} else {
			// Cross-device fallback requires extra space on cache disk: fail closed on watermark/disk error.
			if _, _, _, _, xAlarm, wErr := a.checkSingleDiskWatermark(cacheRoot, uint64(st.Size())); wErr != nil || xAlarm {
				a.triggerHeartbeat()
				if wErr != nil {
					protocol.WriteError(w, http.StatusServiceUnavailable, "disk unavailable on agent-a: "+wErr.Error())
				} else {
					protocol.WriteError(w, http.StatusInsufficientStorage, "disk watermark exceeded on agent-a")
				}
				return
			}
			// Copy using O_NOFOLLOW + fstat regular check; source is NOT removed until BoltDB commits!
			size, actualSHA, err = a.copyFileNoFollow(r.Context(), cacheRoot, req.LocalPath, readyPath)
			if err != nil {
				protocol.WriteError(w, http.StatusInternalServerError, "move failed: "+err.Error())
				return
			}
			crossDeviceCopy = true
		}
	}

	if req.ExpectedSHA256 != "" && !strings.EqualFold(strings.TrimSpace(req.ExpectedSHA256), actualSHA) {
		rollbackStaged()
		protocol.WriteError(w, http.StatusBadRequest, fmt.Sprintf("sha256 mismatch: expected %s got %s", req.ExpectedSHA256, actualSHA))
		return
	}

	rec := FileRecord{
		FileID:     fileID,
		ProjectID:  req.ProjectID,
		Filename:   cleanName,
		DataPath:   readyPath,
		Size:       size,
		SHA256:     actualSHA,
		Status:     protocol.FileStatusReady,
		UploadedAt: time.Now().UTC(),
	}
	reqProjName, reqCustomers := extractProjectHintFromRequest(r)
	if nm := sanitizeHintName(req.ProjectName); nm != "" {
		reqProjName = nm
	}
	regCustomers := parseCustomerIDList(append(append([]string{req.Customer}, req.Customers...), reqCustomers...)...)
	uplEv := &protocol.SummaryEvent{
		EventID:     "upl-" + fileID,
		ProjectID:   req.ProjectID,
		ProjectName: reqProjName,
		CustomerIDs: regCustomers,
		ANodeID:     a.cfg.NodeID,
		EventType:   protocol.EventUploaded,
		Bytes:       size,
		Timestamp:   rec.UploadedAt,
	}
	if err := a.store.PutReady(rec, uplEv); err != nil {
		rollbackStaged()
		protocol.WriteError(w, http.StatusInternalServerError, "persist file metadata: "+err.Error())
		return
	}
	if crossDeviceCopy {
		_ = os.Remove(req.LocalPath)
	}
	a.recordProjectHint(req.ProjectID, reqProjName, regCustomers)

	a.triggerEventFlush()
	a.triggerHeartbeat()

	a.logger.Info("local file registered and verified READY", "file_id", fileID, "project", req.ProjectID, "filename", cleanName, "size", size, "mode", mode, "customers", regCustomers)
	protocol.WriteJSON(w, http.StatusOK, protocol.LocalUploadResp{
		FileID:      fileID,
		ProjectID:   req.ProjectID,
		Filename:    cleanName,
		Size:        size,
		SHA256:      actualSHA,
		Status:      protocol.FileStatusReady,
		CustomerIDs: regCustomers,
	})
}

// copyFileNoFollow opens srcPath with O_NOFOLLOW|O_NONBLOCK, verifies via fstat that it is a
// regular file, streams it to a temp file in dstPath's directory computing its SHA256, fsyncs,
// and atomically renames to dstPath WITHOUT deleting srcPath (callers remove srcPath only after
// durable DB commit). Source read errors never falsely latch cacheRoot as faulted.
func (a *Agent) copyFileNoFollow(ctx context.Context, cacheRoot, srcPath, dstPath string) (int64, string, error) {
	fd, err := unix.Open(srcPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return 0, "", err
	}
	src := os.NewFile(uintptr(fd), srcPath)
	defer src.Close()
	fi, err := src.Stat()
	if err != nil {
		return 0, "", err
	}
	if !fi.Mode().IsRegular() {
		return 0, "", errors.New("local_path must be a regular file (symlinks not allowed)")
	}
	tmpPath := dstPath + ".copy"
	dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		a.reportDiskWriteErr(cacheRoot, err)
		return 0, "", err
	}
	var dstWriteErr error
	dstTrack := writeErrTracker{w: dst, onErr: func(e error) { dstWriteErr = e }}
	written, sha, copyErr := transfer.CopyStream(ctx, &dstTrack, src, nil, nil)
	syncErr := dst.Sync()
	closeErr := dst.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		if dstWriteErr != nil {
			a.reportDiskWriteErr(cacheRoot, dstWriteErr)
		}
		a.reportDiskWriteErr(cacheRoot, syncErr)
		a.reportDiskWriteErr(cacheRoot, closeErr)
		_ = os.Remove(tmpPath)
		return 0, "", fmt.Errorf("cross-device copy failed: %v %v %v", copyErr, syncErr, closeErr)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		a.reportDiskWriteErr(cacheRoot, err)
		_ = os.Remove(tmpPath)
		return 0, "", err
	}
	return written, sha, nil
}

type writeErrTracker struct {
	w     io.Writer
	onErr func(error)
}

func (t *writeErrTracker) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	if err != nil && t.onErr != nil {
		t.onErr(err)
	}
	return n, err
}

func (a *Agent) handleLocalRegisterBatch(w http.ResponseWriter, r *http.Request) {
	if a.draining.Load() {
		w.Header().Set(protocol.HeaderDraining, "1")
		protocol.WriteError(w, http.StatusServiceUnavailable, "dispatch node is shutting down")
		return
	}
	var req protocol.LocalRegisterBatchReq
	if err := protocol.DecodeJSON(r.Body, &req); err != nil {
		protocol.WriteError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if len(req.Items) == 0 || len(req.Items) > 256 {
		protocol.WriteError(w, http.StatusBadRequest, "items must contain between 1 and 256 entries")
		return
	}
	if a.awaitingDisk() {
		protocol.WriteError(w, http.StatusServiceUnavailable, "dispatch node awaiting data disk selection in console")
		return
	}
	_, _, _, alarm, err := a.diskWatermarkStatus(0)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "disk check failed: "+err.Error())
		return
	}
	if alarm {
		a.triggerHeartbeat()
		protocol.WriteError(w, http.StatusInsufficientStorage, "disk watermark exceeded on agent-a")
		return
	}

	reqProjName, reqCustomers := extractProjectHintFromRequest(r)
	results := make([]protocol.LocalRegisterBatchItemResult, len(req.Items))
	type stagedBatchItem struct {
		readyPath       string
		srcPath         string
		movedSameFS     bool
		crossDeviceCopy bool
	}
	var (
		recs   []FileRecord
		evs    []*protocol.SummaryEvent
		staged []stagedBatchItem
		recIdx []int
	)

	for i, it := range req.Items {
		results[i].Index = i
		if !isValidProjectID(it.ProjectID) || it.LocalPath == "" || strings.ContainsRune(it.LocalPath, 0) {
			results[i].Error = "valid project_id ([A-Za-z0-9._-]) and local_path are required"
			continue
		}
		resolvedPath, err := a.validateLocalRegisterPath(it.LocalPath)
		if err != nil {
			results[i].Error = err.Error()
			continue
		}
		it.LocalPath = resolvedPath
		if !a.cfg.AllowsProject(it.ProjectID) {
			results[i].Error = "project not allowed on this node"
			continue
		}
		fname := it.Filename
		if fname == "" {
			fname = filepath.Base(it.LocalPath)
		}
		cleanName, err := transfer.SanitizeRelativePath(fname)
		if err != nil {
			results[i].Error = err.Error()
			continue
		}
		mode := strings.ToLower(strings.TrimSpace(it.Mode))
		if mode == "" {
			mode = "move"
		}
		if mode != "move" && mode != "hardlink" {
			results[i].Error = "mode must be 'move' or 'hardlink'"
			continue
		}
		st, err := os.Lstat(it.LocalPath)
		if err != nil || !st.Mode().IsRegular() {
			results[i].Error = "local_path must exist and be a regular file (symlinks not allowed)"
			continue
		}

		cacheRoot, cAwaiting, cAlarm, cErr := a.pickCacheDir(0)
		if cAwaiting {
			results[i].Error = "dispatch node awaiting data disk selection in console"
			continue
		}
		if cErr != nil || cAlarm {
			a.triggerHeartbeat()
			results[i].Error = "disk watermark exceeded on agent-a"
			continue
		}

		a.diskHealth.BeginIO(cacheRoot)
		fileID := uuid.NewString()
		readyPath := filepath.Join(cacheRoot, "ready", fileID+".dat")
		var (
			size            int64
			actualSHA       string
			movedSameFS     bool
			crossDeviceCopy bool
			stageErr        string
		)
		rollbackItem := func() {
			if movedSameFS {
				_ = os.Rename(readyPath, it.LocalPath)
			} else {
				_ = os.Remove(readyPath)
			}
		}
		if mode == "hardlink" {
			if err := os.Link(it.LocalPath, readyPath); err != nil {
				a.reportDiskWriteErr(cacheRoot, err)
				stageErr = "hardlink failed: " + err.Error()
			} else if rst, rErr := os.Lstat(readyPath); rErr != nil || !rst.Mode().IsRegular() {
				_ = os.Remove(readyPath)
				stageErr = "local_path must be a regular file (symlinks not allowed)"
			} else if sz, sha, hErr := transfer.HashFile(r.Context(), readyPath); hErr != nil {
				a.reportDiskWriteErr(cacheRoot, hErr)
				_ = os.Remove(readyPath)
				stageErr = "hash local file: " + hErr.Error()
			} else {
				size, actualSHA = sz, sha
			}
		} else {
			if err := os.Rename(it.LocalPath, readyPath); err == nil {
				movedSameFS = true
				if rst, rErr := os.Lstat(readyPath); rErr != nil || !rst.Mode().IsRegular() {
					rollbackItem()
					stageErr = "local_path must be a regular file (symlinks not allowed)"
				} else if sz, sha, hErr := transfer.HashFile(r.Context(), readyPath); hErr != nil {
					a.reportDiskWriteErr(cacheRoot, hErr)
					rollbackItem()
					stageErr = "hash local file: " + hErr.Error()
				} else {
					size, actualSHA = sz, sha
				}
			} else {
				if _, _, _, _, xAlarm, wErr := a.checkSingleDiskWatermark(cacheRoot, uint64(st.Size())); wErr != nil || xAlarm {
					a.triggerHeartbeat()
					if wErr != nil {
						stageErr = "disk unavailable on agent-a: " + wErr.Error()
					} else {
						stageErr = "disk watermark exceeded on agent-a"
					}
				} else if sz, sha, cpErr := a.copyFileNoFollow(r.Context(), cacheRoot, it.LocalPath, readyPath); cpErr != nil {
					stageErr = "move failed: " + cpErr.Error()
				} else {
					size, actualSHA = sz, sha
					crossDeviceCopy = true
				}
			}
		}
		a.diskHealth.EndIO(cacheRoot)
		if stageErr != "" {
			results[i].Error = stageErr
			continue
		}
		if it.ExpectedSHA256 != "" && !strings.EqualFold(strings.TrimSpace(it.ExpectedSHA256), actualSHA) {
			rollbackItem()
			results[i].Error = fmt.Sprintf("sha256 mismatch: expected %s got %s", it.ExpectedSHA256, actualSHA)
			continue
		}

		now := time.Now().UTC()
		rec := FileRecord{
			FileID:     fileID,
			ProjectID:  it.ProjectID,
			Filename:   cleanName,
			DataPath:   readyPath,
			Size:       size,
			SHA256:     actualSHA,
			Status:     protocol.FileStatusReady,
			UploadedAt: now,
		}
		itProjName := sanitizeHintName(it.ProjectName)
		if itProjName == "" {
			itProjName = reqProjName
		}
		itCustomers := parseCustomerIDList(append(append([]string{it.Customer}, it.Customers...), reqCustomers...)...)
		recs = append(recs, rec)
		evs = append(evs, &protocol.SummaryEvent{
			EventID:     "upl-" + fileID,
			ProjectID:   it.ProjectID,
			ProjectName: itProjName,
			CustomerIDs: itCustomers,
			ANodeID:     a.cfg.NodeID,
			EventType:   protocol.EventUploaded,
			Bytes:       size,
			Timestamp:   now,
		})
		a.recordProjectHint(it.ProjectID, itProjName, itCustomers)
		staged = append(staged, stagedBatchItem{
			readyPath:       readyPath,
			srcPath:         it.LocalPath,
			movedSameFS:     movedSameFS,
			crossDeviceCopy: crossDeviceCopy,
		})
		recIdx = append(recIdx, i)
	}

	if len(recs) > 0 {
		if err := a.store.PutReadyBatch(recs, evs); err != nil {
			for _, stItem := range staged {
				if stItem.movedSameFS {
					if rErr := os.Rename(stItem.readyPath, stItem.srcPath); rErr != nil {
						a.logger.Error("failed to restore moved batch file after rollback", "src", stItem.readyPath, "dst", stItem.srcPath, "err", rErr)
					}
				} else {
					_ = os.Remove(stItem.readyPath)
				}
			}
			protocol.WriteError(w, http.StatusInternalServerError, "persist batch metadata: "+err.Error())
			return
		}
		for _, stItem := range staged {
			if stItem.crossDeviceCopy {
				_ = os.Remove(stItem.srcPath)
			}
		}
		for k, rec := range recs {
			results[recIdx[k]].File = &protocol.LocalUploadResp{
				FileID:    rec.FileID,
				ProjectID: rec.ProjectID,
				Filename:  rec.Filename,
				Size:      rec.Size,
				SHA256:    rec.SHA256,
				Status:    protocol.FileStatusReady,
			}
		}
		a.triggerEventFlush()
		a.triggerHeartbeat()
	}

	protocol.WriteJSON(w, http.StatusOK, protocol.LocalRegisterBatchResp{Results: results})
}

func (a *Agent) handleLocalStatus(w http.ResponseWriter, r *http.Request) {
	total, free, pct, alarm, _ := a.diskWatermarkStatus(0)
	proj := r.URL.Query().Get("project")
	readyCnt, claimedCnt, readyBytes, claimedBytes, err := a.store.ComputeStats(proj)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if r.URL.Query().Get("summary") == "1" {
		protocol.WriteJSON(w, http.StatusOK, protocol.LiveFilesResp{
			ANodeID:      a.cfg.NodeID,
			AName:        a.cfg.NodeName,
			PublicAddr:   a.cfg.PublicAddr,
			Files:        []protocol.LiveFileItem{},
			TotalFiles:   readyCnt + claimedCnt,
			ReadyCount:   readyCnt,
			ClaimedCount: claimedCnt,
			ReadyBytes:   readyBytes,
			ClaimedBytes: claimedBytes,
			DiskTotal:    total,
			DiskFree:     free,
			DiskUsedPct:  pct,
			DiskAlarm:    alarm,
		})
		return
	}
	limit := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if v, pErr := strconv.Atoi(raw); pErr == nil && v > 0 {
			limit = v
		}
	}
	files, totalFiles, truncated, err := a.store.ListLiveLimit(proj, limit)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	protocol.WriteJSON(w, http.StatusOK, protocol.LiveFilesResp{
		ANodeID:      a.cfg.NodeID,
		AName:        a.cfg.NodeName,
		PublicAddr:   a.cfg.PublicAddr,
		Files:        files,
		TotalFiles:   totalFiles,
		Truncated:    truncated,
		ReadyCount:   readyCnt,
		ClaimedCount: claimedCnt,
		ReadyBytes:   readyBytes,
		ClaimedBytes: claimedBytes,
		DiskTotal:    total,
		DiskFree:     free,
		DiskUsedPct:  pct,
		DiskAlarm:    alarm,
	})
}

func (a *Agent) validateLeaseTTL(requestedSec int) (time.Duration, error) {
	if requestedSec == 0 {
		return a.cfg.DefaultLeaseTTL(), nil
	}
	maxSec := 3600
	if a.cfg.LeaseTTLSec > maxSec {
		maxSec = a.cfg.LeaseTTLSec
	}
	if requestedSec < 1 || requestedSec > maxSec {
		return 0, fmt.Errorf("lease_ttl_sec must be between 1 and %d", maxSec)
	}
	return time.Duration(requestedSec) * time.Second, nil
}

const publicJSONReadTimeout = 15 * time.Second

// decodePublicJSON bounds slowloris POST body reads on public :8443 without setting a global
// ReadTimeout that would break long-lived uploads or idle keep-alive sockets.
func decodePublicJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(publicJSONReadTimeout))
	err := protocol.DecodeJSON(r.Body, dst)
	if err == nil {
		_ = rc.SetReadDeadline(time.Time{})
	}
	return err
}

func (a *Agent) handleClaim(w http.ResponseWriter, r *http.Request) {
	tok := auth.ExtractBearer(r.Header.Get("Authorization"))
	claims, err := auth.VerifyAccessJWT(a.cfg.JWTSecret, tok)
	if err != nil {
		protocol.WriteError(w, http.StatusUnauthorized, err.Error())
		return
	}
	var req protocol.ClaimReq
	if err := decodePublicJSON(w, r, &req); err != nil {
		protocol.WriteError(w, http.StatusBadRequest, "invalid claim request")
		return
	}
	if claims.ANodeID != a.cfg.NodeID || claims.ProjectID != req.ProjectID || claims.BNodeID != req.BNodeID {
		protocol.WriteError(w, http.StatusForbidden, "token claims mismatch")
		return
	}
	if a.paused.Load() || a.draining.Load() {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	leaseTTL, err := a.validateLeaseTTL(req.LeaseTTLSec)
	if err != nil {
		protocol.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	rec, err := a.store.ClaimNext(req.ProjectID, req.BNodeID, req.AvailableDiskBytes, leaseTTL)
	if errors.Is(err, ErrNoReadyFile) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}

	a.triggerHeartbeat()
	a.logger.Info("file claimed", "file_id", rec.FileID, "project", rec.ProjectID, "b_node", req.BNodeID, "lease_id", rec.LeaseID)
	protocol.WriteJSON(w, http.StatusOK, protocol.ClaimResp{
		FileID:         rec.FileID,
		ProjectID:      rec.ProjectID,
		Filename:       rec.Filename,
		Size:           rec.Size,
		SHA256:         rec.SHA256,
		LeaseID:        rec.LeaseID,
		LeaseToken:     rec.LeaseToken,
		LeaseExpiresAt: *rec.LeaseExpiresAt,
		UploadedAt:     rec.UploadedAt,
	})
}

func (a *Agent) handleClaimBatch(w http.ResponseWriter, r *http.Request) {
	tok := auth.ExtractBearer(r.Header.Get("Authorization"))
	claims, err := auth.VerifyAccessJWT(a.cfg.JWTSecret, tok)
	if err != nil {
		protocol.WriteError(w, http.StatusUnauthorized, err.Error())
		return
	}
	var req protocol.ClaimBatchReq
	if err := decodePublicJSON(w, r, &req); err != nil {
		protocol.WriteError(w, http.StatusBadRequest, "invalid claim-batch request")
		return
	}
	if claims.ANodeID != a.cfg.NodeID || claims.ProjectID != req.ProjectID || claims.BNodeID != req.BNodeID {
		protocol.WriteError(w, http.StatusForbidden, "token claims mismatch")
		return
	}
	if a.paused.Load() || a.draining.Load() {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	leaseTTL, err := a.validateLeaseTTL(req.LeaseTTLSec)
	if err != nil {
		protocol.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	maxCount := req.MaxCount
	if maxCount <= 0 {
		maxCount = 16
	}
	if maxCount > 256 {
		maxCount = 256
	}
	recs, err := a.store.ClaimBatch(req.ProjectID, req.BNodeID, req.AvailableDiskBytes, leaseTTL, maxCount)
	if errors.Is(err, ErrNoReadyFile) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}

	items := make([]protocol.ClaimResp, 0, len(recs))
	for _, rec := range recs {
		items = append(items, protocol.ClaimResp{
			FileID:         rec.FileID,
			ProjectID:      rec.ProjectID,
			Filename:       rec.Filename,
			Size:           rec.Size,
			SHA256:         rec.SHA256,
			LeaseID:        rec.LeaseID,
			LeaseToken:     rec.LeaseToken,
			LeaseExpiresAt: *rec.LeaseExpiresAt,
			UploadedAt:     rec.UploadedAt,
		})
	}
	a.triggerHeartbeat()
	a.logger.Info("file batch claimed", "count", len(items), "project", req.ProjectID, "b_node", req.BNodeID)
	protocol.WriteJSON(w, http.StatusOK, protocol.ClaimBatchResp{Items: items})
}

// streamWriteTimeoutNs bounds how long handleStream's socket/stream writes (and final
// buffered flush) can block on a stalled client (HTTP/1.1 half-open socket or HTTP/2
// zero-window stalled stream) before aborting and releasing streamSem, activeStreams,
// file handle, and send-buffer memory. Stored atomically so tests can override safely under -race.
var streamWriteTimeoutNs atomic.Int64

func init() {
	streamWriteTimeoutNs.Store(int64(45 * time.Second))
}

func (a *Agent) handleStream(w http.ResponseWriter, r *http.Request) {
	if a.draining.Load() {
		w.Header().Set(protocol.HeaderDraining, "1")
		w.Header().Set("Retry-After", "5")
		protocol.WriteError(w, http.StatusServiceUnavailable, "dispatch node is shutting down")
		return
	}
	fileID := r.PathValue("id")
	leaseToken := r.Header.Get(protocol.HeaderLeaseToken)
	if leaseToken == "" {
		protocol.WriteError(w, http.StatusUnauthorized, "missing lease token")
		return
	}
	rec, err := a.store.VerifyActiveLease(fileID, leaseToken)
	if err != nil {
		if errors.Is(err, ErrFileNotFound) {
			protocol.WriteError(w, http.StatusNotFound, "file not found")
			return
		}
		protocol.WriteError(w, http.StatusConflict, "lease expired or invalid")
		return
	}

	select {
	case a.streamSem <- struct{}{}:
		a.activeStreams.Add(1)
		defer func() {
			<-a.streamSem
			a.activeStreams.Add(-1)
		}()
	default:
		w.Header().Set("Retry-After", "2")
		protocol.WriteError(w, http.StatusServiceUnavailable, "max concurrent streams reached")
		return
	}

	filePath := a.readyPathForRecord(*rec)
	diskRoot := transfer.MatchRootForPath(filePath, a.activeCacheDirs())
	a.diskHealth.BeginIO(diskRoot)
	defer a.diskHealth.EndIO(diskRoot)

	f, err := os.Open(filePath)
	if err != nil {
		a.reportDiskWriteErr(diskRoot, err)
		probe := a.diskHealth.ProbeRoot(diskRoot, !a.isDiskDisabled(diskRoot), a.effectiveMaxDiskUsagePct(), a.cfg.MinFreeDiskBytes, 0)
		if probe.Detached || !probe.Mounted || transfer.IsDiskIOError(err) {
			a.triggerHeartbeat()
			w.Header().Set("Retry-After", "5")
			protocol.WriteError(w, http.StatusServiceUnavailable, "backing cache disk detached/unavailable")
			return
		}
		protocol.WriteError(w, http.StatusNotFound, "backing file missing")
		return
	}
	defer f.Close()

	start, end, isRange, err := parseRangeHeader(r.Header.Get("Range"), rec.Size)
	if err != nil {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", rec.Size))
		protocol.WriteError(w, http.StatusRequestedRangeNotSatisfiable, err.Error())
		return
	}

	var length int64
	if rec.Size == 0 {
		length = 0
		isRange = false
	} else {
		length = end - start + 1
		if start > 0 {
			if _, err := f.Seek(start, io.SeekStart); err != nil {
				protocol.WriteError(w, http.StatusInternalServerError, "seek failed")
				return
			}
		}
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
	if r.ProtoMajor == 1 {
		if meta, ok := r.Context().Value(streamConnMetaKey{}).(*streamConnMeta); ok && meta != nil {
			meta.isStream.Store(true)
			meta.protoMajor.Store(int32(r.ProtoMajor))
			sticky := strings.EqualFold(strings.TrimSpace(r.Header.Get(protocol.HeaderConnHint)), protocol.ConnHintSticky)
			meta.sticky.Store(sticky)
			if info, ok := a.readConnTCPInfo(meta.conn); ok && shouldRetireStreamConn(time.Since(meta.createdAt), info, sticky) {
				w.Header().Set("Connection", "close")
				meta.retired.Store(true)
			}
		}
	}
	if isRange {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, rec.Size))
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}

	if length == 0 {
		return
	}

	bufPtr := transfer.GetBuf()
	defer transfer.PutBuf(bufPtr)
	buf := *bufPtr

	flusher, _ := w.(http.Flusher)
	remaining := length
	sentSinceStart := int64(0)
	lastRenew := time.Now()
	leaseTTL := a.cfg.DefaultLeaseTTL()
	if rec.LeaseTTLSec > 0 {
		leaseTTL = time.Duration(rec.LeaseTTLSec) * time.Second
	}
	renewEvery := leaseTTL / 3
	if renewEvery < time.Second {
		renewEvery = time.Second
	}
	if renewEvery > 15*time.Second {
		renewEvery = 15 * time.Second
	}

	rc := http.NewResponseController(w)
	writeTimeout := time.Duration(streamWriteTimeoutNs.Load())
	var deadlineRefresh time.Duration
	if writeTimeout > 0 {
		deadlineRefresh = writeTimeout / 4
		if deadlineRefresh < 10*time.Millisecond {
			deadlineRefresh = 10 * time.Millisecond
		}
		if deadlineRefresh > 5*time.Second {
			deadlineRefresh = 5 * time.Second
		}
	}
	var lastDeadlineSet time.Time
	armWriteDeadline := func(force bool) {
		if writeTimeout <= 0 {
			return
		}
		if force || lastDeadlineSet.IsZero() || time.Since(lastDeadlineSet) >= deadlineRefresh {
			now := time.Now()
			_ = rc.SetWriteDeadline(now.Add(writeTimeout))
			lastDeadlineSet = now
		}
	}

	const streamWriteSubChunk = 128 << 10 // 128 KiB sub-chunks keep false-abort floor at ~2.8 KiB/s
	for remaining > 0 {
		if r.Context().Err() != nil {
			return
		}
		toRead := len(buf)
		if int64(toRead) > remaining {
			toRead = int(remaining)
		}
		nr, rErr := f.Read(buf[:toRead])
		if nr > 0 {
			if a.limiter != nil {
				if err := a.limiter.Wait(r.Context(), nr); err != nil {
					return
				}
			}
			for off := 0; off < nr; {
				endOff := off + streamWriteSubChunk
				if endOff > nr {
					endOff = nr
				}
				armWriteDeadline(false)
				nw, wErr := w.Write(buf[off:endOff])
				if nw > 0 {
					remaining -= int64(nw)
					sentSinceStart += int64(nw)
					off += nw
				}
				if wErr != nil {
					return
				}
				if nw == 0 {
					return
				}
			}
			if a.StreamChunkHook != nil {
				if flusher != nil {
					flusher.Flush()
				}
				if err := a.StreamChunkHook(fileID, start+sentSinceStart); err != nil {
					// Force-abort stream to simulate mid-stream network drop in tests.
					if hj, ok := w.(http.Hijacker); ok {
						if conn, _, hErr := hj.Hijack(); hErr == nil {
							_ = conn.Close()
						}
					}
					return
				}
			}
			// Auto-renew lease periodically while streaming so large files never expire mid-transfer.
			if remaining > 0 && time.Since(lastRenew) >= renewEvery {
				if _, err := a.store.RenewLease(fileID, rec.LeaseID, leaseToken, rec.ClaimedBy, leaseTTL); err != nil {
					return
				}
				lastRenew = time.Now()
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			a.reportDiskWriteErr(diskRoot, rErr)
			return
		}
	}

	// Only disarm the HTTP/1.1 write deadline AFTER explicitly flushing all buffered bytes
	// (including <=6 KiB small files still in net/http's bufio) under the active deadline.
	// On any early/error exit (remaining > 0 or flush failure), net/http closes the connection
	// and keeping the deadline armed ensures finishRequest() cannot hang on a dead socket.
	if writeTimeout > 0 && remaining == 0 {
		armWriteDeadline(true)
		if err := rc.Flush(); err == nil || errors.Is(err, http.ErrNotSupported) {
			_ = rc.SetWriteDeadline(time.Time{})
		}
	}
}

func (a *Agent) handleRenew(w http.ResponseWriter, r *http.Request) {
	fileID := r.PathValue("id")
	leaseToken := r.Header.Get(protocol.HeaderLeaseToken)
	if leaseToken == "" {
		protocol.WriteError(w, http.StatusUnauthorized, "missing lease token")
		return
	}
	var req protocol.RenewReq
	if err := decodePublicJSON(w, r, &req); err != nil {
		protocol.WriteError(w, http.StatusBadRequest, "invalid renew request")
		return
	}
	ttl, err := a.validateLeaseTTL(req.LeaseTTLSec)
	if err != nil {
		protocol.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	exp, err := a.store.RenewLease(fileID, req.LeaseID, leaseToken, req.BNodeID, ttl)
	if err != nil {
		if errors.Is(err, ErrFileNotFound) {
			protocol.WriteError(w, http.StatusNotFound, "file not found")
			return
		}
		protocol.WriteError(w, http.StatusConflict, err.Error())
		return
	}
	protocol.WriteJSON(w, http.StatusOK, protocol.RenewResp{LeaseExpiresAt: exp})
}

func (a *Agent) handleAck(w http.ResponseWriter, r *http.Request) {
	fileID := r.PathValue("id")
	leaseToken := r.Header.Get(protocol.HeaderLeaseToken)
	if leaseToken == "" {
		protocol.WriteError(w, http.StatusUnauthorized, "missing lease token")
		return
	}
	var req protocol.AckReq
	if err := decodePublicJSON(w, r, &req); err != nil {
		protocol.WriteError(w, http.StatusBadRequest, "invalid ack request")
		return
	}
	if req.LeaseID == "" || req.BNodeID == "" {
		protocol.WriteError(w, http.StatusBadRequest, "lease_id and b_node_id are required")
		return
	}

	// Commit BoltDB record deletion FIRST so filesystem os.Remove never runs inside BoltDB's
	// exclusive write lock (and a failed DB commit never orphans/deletes a live spool file).
	rec, alreadyDeleted, err := a.store.AckAndRemove(fileID, req.LeaseID, leaseToken, req.BNodeID, req.SHA256, nil, func(r FileRecord) *protocol.SummaryEvent {
		return &protocol.SummaryEvent{
			EventID:    "cmp-" + fileID,
			ProjectID:  r.ProjectID,
			ANodeID:    a.cfg.NodeID,
			BNodeID:    req.BNodeID,
			EventType:  protocol.EventCompleted,
			Bytes:      r.Size,
			DurationMs: req.DurationMs,
			Timestamp:  time.Now().UTC(),
		}
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrFileNotFound):
			protocol.WriteError(w, http.StatusNotFound, "file not found")
		case errors.Is(err, ErrChecksumFailed):
			protocol.WriteError(w, http.StatusBadRequest, "sha256 mismatch on ack")
		case errors.Is(err, ErrLeaseInvalid):
			protocol.WriteError(w, http.StatusConflict, err.Error())
		default:
			protocol.WriteError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	if alreadyDeleted {
		protocol.WriteJSON(w, http.StatusOK, protocol.AckResp{Status: "already_deleted"})
		return
	}
	a.enqueueDeletePaths(a.readyPathForRecord(*rec))

	a.triggerEventFlush()
	a.triggerHeartbeat()

	a.logger.Info("file ACK verified and deleted", "file_id", fileID, "project", rec.ProjectID, "b_node", req.BNodeID, "size", rec.Size)
	protocol.WriteJSON(w, http.StatusOK, protocol.AckResp{Status: "deleted"})
}

func (a *Agent) handleBatchAck(w http.ResponseWriter, r *http.Request) {
	var req protocol.BatchAckReq
	if err := decodePublicJSON(w, r, &req); err != nil {
		protocol.WriteError(w, http.StatusBadRequest, "invalid batch-ack request")
		return
	}
	if strings.TrimSpace(req.BNodeID) == "" || len(req.Items) == 0 {
		protocol.WriteError(w, http.StatusBadRequest, "b_node_id and non-empty items are required")
		return
	}
	if len(req.Items) > 512 {
		protocol.WriteError(w, http.StatusBadRequest, "batch-ack accepts at most 512 items")
		return
	}

	results, deletedRecs, err := a.store.BatchAckAndRemove(req.BNodeID, req.Items, nil, func(rec FileRecord, durationMs int64) *protocol.SummaryEvent {
		return &protocol.SummaryEvent{
			EventID:    "cmp-" + rec.FileID,
			ProjectID:  rec.ProjectID,
			ANodeID:    a.cfg.NodeID,
			BNodeID:    req.BNodeID,
			EventType:  protocol.EventCompleted,
			Bytes:      rec.Size,
			DurationMs: durationMs,
			Timestamp:  time.Now().UTC(),
		}
	})
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if len(deletedRecs) > 0 {
		paths := make([]string, len(deletedRecs))
		for i, rec := range deletedRecs {
			paths[i] = a.readyPathForRecord(rec)
		}
		a.enqueueDeletePaths(paths...)
		a.triggerEventFlush()
		a.triggerHeartbeat()
		var totalBytes int64
		for _, rec := range deletedRecs {
			totalBytes += rec.Size
		}
		a.logger.Info("batch ACK verified", "b_node", req.BNodeID, "deleted", len(deletedRecs), "bytes", totalBytes, "delayed_unlink", a.cfg.DeleteBatchIntervalSec > 0)
	}

	protocol.WriteJSON(w, http.StatusOK, protocol.BatchAckResp{Results: results})
}

func (a *Agent) handleNack(w http.ResponseWriter, r *http.Request) {
	fileID := r.PathValue("id")
	leaseToken := r.Header.Get(protocol.HeaderLeaseToken)
	if leaseToken == "" {
		protocol.WriteError(w, http.StatusUnauthorized, "missing lease token")
		return
	}
	var req protocol.NackReq
	if err := decodePublicJSON(w, r, &req); err != nil {
		protocol.WriteError(w, http.StatusBadRequest, "invalid nack request")
		return
	}
	_, err := a.store.Nack(fileID, req.LeaseID, leaseToken, req.BNodeID, func(r FileRecord) *protocol.SummaryEvent {
		return &protocol.SummaryEvent{
			EventID:   fmt.Sprintf("fail-%s-%d", fileID, r.RetryCount),
			ProjectID: r.ProjectID,
			ANodeID:   a.cfg.NodeID,
			BNodeID:   req.BNodeID,
			EventType: protocol.EventFailed,
			Bytes:     r.Size,
			Timestamp: time.Now().UTC(),
		}
	})
	if err != nil {
		if errors.Is(err, ErrFileNotFound) {
			protocol.WriteError(w, http.StatusNotFound, "file not found")
			return
		}
		protocol.WriteError(w, http.StatusConflict, err.Error())
		return
	}
	a.triggerEventFlush()
	a.triggerHeartbeat()
	a.logger.Warn("file NACKed and returned to READY", "file_id", fileID, "b_node", req.BNodeID, "reason", req.Reason)
	w.WriteHeader(http.StatusOK)
}

func (a *Agent) reapLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reaped, err := a.store.ReapExpiredLeases(time.Now().UTC())
			if err != nil {
				a.logger.Warn("reap expired leases failed", "err", err)
				continue
			}
			if reaped > 0 {
				a.logger.Info("reaped expired leases back to READY", "count", reaped)
				a.triggerHeartbeat()
			}
		}
	}
}

func (a *Agent) heartbeatLoop(ctx context.Context) {
	a.sendHeartbeat(ctx)
	lastSent := time.Now()
	const minWakeSpacing = 400 * time.Millisecond

	ticker := time.NewTicker(a.cfg.HeartbeatInterval())
	defer ticker.Stop()
	var debounceTimer *time.Timer
	var debounceCh <-chan time.Time
	defer func() {
		if debounceTimer != nil {
			debounceTimer.Stop()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if debounceTimer != nil {
				debounceTimer.Stop()
				debounceTimer = nil
				debounceCh = nil
			}
			a.sendHeartbeat(ctx)
			lastSent = time.Now()
		case <-debounceCh:
			debounceTimer = nil
			debounceCh = nil
			a.sendHeartbeat(ctx)
			lastSent = time.Now()
		case <-a.hbWakeCh:
			since := time.Since(lastSent)
			if since >= minWakeSpacing {
				if debounceTimer != nil {
					debounceTimer.Stop()
					debounceTimer = nil
					debounceCh = nil
				}
				a.sendHeartbeat(ctx)
				lastSent = time.Now()
			} else if debounceTimer == nil {
				debounceTimer = time.NewTimer(minWakeSpacing - since)
				debounceCh = debounceTimer.C
			}
		}
	}
}

func (a *Agent) sendHeartbeat(ctx context.Context) {
	total, free, pct, alarm, _ := a.diskWatermarkStatus(0)
	avail, err := a.store.ComputeAvailability()
	if err != nil {
		a.logger.Warn("compute availability failed", "err", err)
		return
	}
	upgAttempt, upgStatus, upgErr := "", "", ""
	if a.updater != nil {
		upgAttempt, upgStatus, upgErr = a.updater.Status()
	}
	payload := protocol.AgentAHeartbeatReq{
		NodeID:           a.cfg.NodeID,
		Name:             a.cfg.NodeName,
		PublicAddr:       a.cfg.PublicAddr,
		Projects:         a.cfg.Projects,
		Version:          version.Version,
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		UpgradeAttemptID: upgAttempt,
		UpgradeStatus:    upgStatus,
		UpgradeError:     upgErr,
		DiskTotalBytes:       total,
		DiskFreeBytes:        free,
		DiskUsedPct:          pct,
		DiskAlarm:            alarm,
		MaxDiskUsagePct:      a.effectiveMaxDiskUsagePct(),
		StorageDirs:          a.activeCacheDirs(),
		Disks:                a.collectActiveDiskStatuses(),
		HostDisks:            transfer.DiscoverHostDisks("relay-cache"),
		AwaitingDisk:         a.awaitingDisk(),
		Paused:               a.paused.Load(),
		ActiveStreams:        int(a.activeStreams.Load()),
		MaxConcurrentStreams: a.cfg.MaxConcurrentStreams,
		Availability:         avail,
		ProjectHints:         a.snapshotProjectHints(avail),
	}
	body, _ := json.Marshal(payload)
	url := strings.TrimRight(a.cfg.CenterURL, "/") + "/api/v1/a/heartbeat"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(protocol.HeaderNodeID, a.cfg.NodeID)
	req.Header.Set(protocol.HeaderNodeToken, a.cfg.CenterToken)

	resp, err := a.httpClient.Do(req)
	if err != nil {
		a.logger.Warn("center heartbeat failed", "err", err)
		return
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode >= 300 {
		a.logger.Warn("center heartbeat non-2xx", "status", resp.StatusCode)
		return
	}
	var hbResp protocol.HeartbeatResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&hbResp); err == nil {
		if prev := a.paused.Swap(hbResp.Paused); prev != hbResp.Paused {
			a.logger.Info("dispatch node pause state updated from center", "paused", hbResp.Paused)
		}
		if len(hbResp.StorageDirs) > 0 || hbResp.DiskGen > 0 || len(hbResp.DisabledDisks) > 0 || hbResp.MaxDiskUsagePct > 0 {
			a.applyDiskConfig(hbResp.StorageDirs, hbResp.DisabledDisks, hbResp.DiskGen, hbResp.MaxDiskUsagePct)
		}
		if hbResp.ActiveReceivers != nil || hbResp.ProjectAffinity != nil {
			a.store.SetRoutingState(hbResp.ActiveReceivers, hbResp.ProjectAffinity)
		}
		if hbResp.Upgrade != nil && a.updater != nil {
			a.updater.HandleDirective(ctx, hbResp.Upgrade)
		}
	}
}

func (a *Agent) eventFlushLoop(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.flushPendingEvents(ctx)
		case <-a.eventWakeCh:
			a.flushPendingEvents(ctx)
		}
	}
}

func (a *Agent) flushPendingEvents(ctx context.Context) {
	const batchSize = 500
	for {
		if ctx.Err() != nil {
			return
		}
		events, err := a.store.ListPendingEvents(batchSize)
		if err != nil || len(events) == 0 {
			return
		}
		body, _ := json.Marshal(protocol.SummaryEventsReq{Events: events})
		url := strings.TrimRight(a.cfg.CenterURL, "/") + "/api/v1/a/events"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(protocol.HeaderNodeID, a.cfg.NodeID)
		req.Header.Set(protocol.HeaderNodeToken, a.cfg.CenterToken)

		resp, err := a.httpClient.Do(req)
		if err != nil {
			a.logger.Warn("flush summary events failed", "err", err)
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			a.logger.Warn("flush summary events non-2xx", "status", resp.StatusCode, "count", len(events))
			return
		}
		ids := make([]string, len(events))
		for i, ev := range events {
			ids[i] = ev.EventID
		}
		_ = a.store.DeletePendingEvents(ids)
		if len(events) < batchSize {
			return
		}
	}
}

func parseRangeHeader(hdr string, totalSize int64) (start, end int64, isRange bool, err error) {
	if hdr == "" {
		if totalSize == 0 {
			return 0, 0, false, nil
		}
		return 0, totalSize - 1, false, nil
	}
	if !strings.HasPrefix(hdr, "bytes=") {
		return 0, 0, false, errors.New("unsupported range unit")
	}
	spec := strings.TrimPrefix(hdr, "bytes=")
	if strings.Contains(spec, ",") {
		return 0, 0, false, errors.New("multi-range not supported")
	}
	parts := strings.SplitN(spec, "-", 2)
	if len(parts) != 2 {
		return 0, 0, false, errors.New("invalid range syntax")
	}
	if totalSize == 0 {
		if parts[0] == "0" && (parts[1] == "" || parts[1] == "0") {
			return 0, 0, false, nil
		}
		return 0, 0, false, errors.New("range out of bounds for empty file")
	}
	s, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || s < 0 || s >= totalSize {
		return 0, 0, false, errors.New("invalid range start")
	}
	e := totalSize - 1
	if parts[1] != "" {
		parsedEnd, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || parsedEnd < s {
			return 0, 0, false, errors.New("invalid range end")
		}
		if parsedEnd < e {
			e = parsedEnd
		}
	}
	return s, e, true, nil
}
