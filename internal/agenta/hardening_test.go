package agenta

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"relay-download/internal/pki"
	"relay-download/internal/protocol"
	"relay-download/internal/transfer"
)

func newTestAgentAForHardening(t *testing.T, awaitDisk bool) (*Agent, string) {
	t.Helper()
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	srvCert := filepath.Join(dir, "a.crt")
	srvKey := filepath.Join(dir, "a.key")
	if err := pki.InitCA(caCert, caKey, "agenta-hardening-ca", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	if err := pki.IssueCert(caCert, caKey, srvCert, srvKey, "a-hard", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}
	cfg := &Config{
		NodeID:             "a-hard",
		PublicAddr:         "https://127.0.0.1:8443",
		CenterURL:          "https://127.0.0.1:1",
		CenterToken:        "tok-center",
		JWTSecret:          "jwt-secret",
		CenterSecret:       "center-secret",
		CACert:             caCert,
		TLSCert:            srvCert,
		TLSKey:             srvKey,
		DataDir:            filepath.Join(dir, "data"),
		LocalToken:         "local-tok",
		AwaitDiskSelection: awaitDisk,
		MaxDiskUsagePct:    99,
	}
	ag, err := New(cfg, slog.Default())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = ag.store.Close() })
	return ag, dir
}

func TestLocalRegisterMoveRestoresSourceOnSHAMismatch(t *testing.T) {
	ag, dir := newTestAgentAForHardening(t, false)
	srcPath := filepath.Join(dir, "important.bin")
	payload := []byte("do-not-lose-my-original-file")
	if err := os.WriteFile(srcPath, payload, 0o600); err != nil {
		t.Fatalf("write src: %v", err)
	}

	body, _ := json.Marshal(protocol.LocalRegisterReq{
		ProjectID:      "p1",
		LocalPath:      srcPath,
		Filename:       "important.bin",
		ExpectedSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
		Mode:           "move",
	})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/local/v1/register", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	ag.handleLocalRegister(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on sha mismatch, got %d body=%s", rec.Code, rec.Body.String())
	}

	got, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatalf("move-mode rollback MUST restore source file, read failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("restored file content mismatch: got %q", got)
	}
}

func TestStoreRAMPreValidationForAckBatchAckAndNack(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()

	if err := st.PutReady(FileRecord{
		FileID:    "f-1",
		ProjectID: "p1",
		Filename:  "a.bin",
		Size:      10,
		SHA256:    "abcd",
	}, nil); err != nil {
		t.Fatalf("PutReady: %v", err)
	}
	claimed, err := st.ClaimNext("p1", "b1", 1<<20, time.Minute)
	if err != nil {
		t.Fatalf("ClaimNext: %v", err)
	}

	// Forged token in BatchAckAndRemove -> rejected cleanly without deleting record.
	res, delRecs, err := st.BatchAckAndRemove("b1", []protocol.BatchAckItem{
		{FileID: "f-1", LeaseID: claimed.LeaseID, LeaseToken: "forged-token", SHA256: "abcd"},
		{FileID: "missing", LeaseID: "l", LeaseToken: "t", SHA256: "abcd"},
	}, nil, nil)
	if err != nil || len(delRecs) != 0 {
		t.Fatalf("expected 0 deletions for forged batch-ack, del=%d err=%v", len(delRecs), err)
	}
	if res[0].Status != "lease_invalid" || res[1].Status != "not_found" {
		t.Fatalf("unexpected batch-ack statuses: %+v", res)
	}

	// Forged token in AckAndRemove & Nack -> ErrLeaseInvalid.
	if _, _, err := st.AckAndRemove("f-1", claimed.LeaseID, "forged-token", "b1", "abcd", nil, nil); err != ErrLeaseInvalid {
		t.Fatalf("expected ErrLeaseInvalid on forged AckAndRemove, got %v", err)
	}
	if _, err := st.Nack("f-1", claimed.LeaseID, "forged-token", "b1", nil); err != ErrLeaseInvalid {
		t.Fatalf("expected ErrLeaseInvalid on forged Nack, got %v", err)
	}

	// Valid BatchAckAndRemove succeeds and removes record.
	res2, delRecs2, err := st.BatchAckAndRemove("b1", []protocol.BatchAckItem{
		{FileID: "f-1", LeaseID: claimed.LeaseID, LeaseToken: claimed.LeaseToken, SHA256: "abcd"},
	}, nil, nil)
	if err != nil || len(delRecs2) != 1 || res2[0].Status != "deleted" {
		t.Fatalf("expected valid batch-ack deletion, res=%+v del=%d err=%v", res2, len(delRecs2), err)
	}
}

func TestApplyDiskConfigClearsStorageDirsOnAwaitDiskSelection(t *testing.T) {
	ag, dir := newTestAgentAForHardening(t, true)
	disk1 := filepath.Join(dir, "cache1")
	if err := os.MkdirAll(disk1, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	ag.applyDiskConfig([]string{disk1}, nil, 1, 90)
	if ag.awaitingDisk() || len(ag.activeCacheDirs()) != 1 {
		t.Fatalf("expected disk1 active at gen=1, got %v", ag.activeCacheDirs())
	}
	// Operator clears all storage_dirs (diskGen advances 1 -> 2): node MUST return to awaiting standby.
	ag.applyDiskConfig(nil, nil, 2, 90)
	if !ag.awaitingDisk() || len(ag.activeCacheDirs()) != 0 {
		t.Fatalf("expected empty storageDirs to return AwaitDiskSelection node to standby, got %v", ag.activeCacheDirs())
	}
}

func TestReconcileOnStartupPreservesDetachedDynamicDiskRecords(t *testing.T) {
	ag, _ := newTestAgentAForHardening(t, true)
	// Insert a record whose backing file lives on a dynamic storage root /mnt/ext1/relay-cache
	// that is NOT yet in startup roots AND is latched/detached.
	dynRoot := "/mnt/ext1/relay-cache"
	ag.diskHealth.ReportIOError(dynRoot, transferErrEIO())
	if err := ag.store.PutReady(FileRecord{
		FileID:    "f-dyn-1",
		ProjectID: "p1",
		Filename:  "video.mp4",
		DataPath:  filepath.Join(dynRoot, "ready", "f-dyn-1.dat"),
		Size:      1234,
		SHA256:    "abcd",
	}, nil); err != nil {
		t.Fatalf("PutReady: %v", err)
	}
	if err := ag.reconcileOnStartup(); err != nil {
		t.Fatalf("reconcileOnStartup: %v", err)
	}
	if _, err := ag.store.Get("f-dyn-1"); err != nil {
		t.Fatalf("reconcileOnStartup MUST NOT delete records on detached dynamic disk: %v", err)
	}
}

func transferErrEIO() error {
	// Ensure ReportIOError latches the root across both macOS and Linux.
	return &os.PathError{Op: "stat", Path: "/mnt/ext1", Err: unix.EIO}
}

func TestLocalRegisterAuthAndPathHardening(t *testing.T) {
	ag, dir := newTestAgentAForHardening(t, false)
	mux := ag.localRoutes()

	goodFile := filepath.Join(dir, "ok.bin")
	if err := os.WriteFile(goodFile, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Even with RequireLocalToken=false, /local/v1/register MUST require X-Local-Token when LocalToken is set.
	body, _ := json.Marshal(protocol.LocalRegisterReq{ProjectID: "p1", LocalPath: goodFile, Filename: "ok.bin", Mode: "hardlink"})
	reqNoTok := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18081/local/v1/register", bytes.NewReader(body))
	reqNoTok.RemoteAddr = "127.0.0.1:54321"
	recNoTok := httptest.NewRecorder()
	mux.ServeHTTP(recNoTok, reqNoTok)
	if recNoTok.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without X-Local-Token on /local/v1/register, got %d body=%s", recNoTok.Code, recNoTok.Body.String())
	}

	// 2. Even WITH X-Local-Token, forbidden system paths and Agent A's own TLS key / DataDir MUST be rejected (403).
	for _, forbidden := range []string{"/etc/hosts", "/root/.ssh/id_rsa", ag.cfg.TLSKey, filepath.Join(ag.cfg.DataDir, "agent-a.db")} {
		fb, _ := json.Marshal(protocol.LocalRegisterReq{ProjectID: "p1", LocalPath: forbidden, Filename: "x.bin", Mode: "hardlink"})
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18081/local/v1/register", bytes.NewReader(fb))
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set(protocol.HeaderLocalToken, "local-tok")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for forbidden local_path %q, got %d body=%s", forbidden, rec.Code, rec.Body.String())
		}
	}

	// 3. AllowedRegisterDirs restricts registration strictly to configured directories,
	//    AND directory symlinks inside AllowedRegisterDirs cannot escape to /etc or agent-a secrets!
	allowedDir := filepath.Join(dir, "allowed")
	if err := os.MkdirAll(allowedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ag.cfg.AllowedRegisterDirs = []string{allowedDir}
	reqOutside := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18081/local/v1/register", bytes.NewReader(body))
	reqOutside.RemoteAddr = "127.0.0.1:54321"
	reqOutside.Header.Set(protocol.HeaderLocalToken, "local-tok")
	recOutside := httptest.NewRecorder()
	mux.ServeHTTP(recOutside, reqOutside)
	if recOutside.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for path outside AllowedRegisterDirs, got %d body=%s", recOutside.Code, recOutside.Body.String())
	}

	// Directory symlink escape: allowed/escape-etc -> /etc, allowed/escape-data -> ag.cfg.DataDir
	escEtc := filepath.Join(allowedDir, "escape-etc")
	_ = os.Symlink("/etc", escEtc)
	escData := filepath.Join(allowedDir, "escape-data")
	_ = os.Symlink(ag.cfg.DataDir, escData)
	for _, symPath := range []string{filepath.Join(escEtc, "hosts"), filepath.Join(escData, "agent-a.db")} {
		sb, _ := json.Marshal(protocol.LocalRegisterReq{ProjectID: "p1", LocalPath: symPath, Filename: "x.bin", Mode: "hardlink"})
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18081/local/v1/register", bytes.NewReader(sb))
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set(protocol.HeaderLocalToken, "local-tok")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for directory symlink traversal %q, got %d body=%s", symPath, rec.Code, rec.Body.String())
		}
	}

	// 4. applyDiskConfig receiving already-active DataDir MUST NOT delete aged ready/*.dat files!
	ag2, _ := newTestAgentAForHardening(t, false)
	agedReady := filepath.Join(ag2.cfg.DataDir, "ready", "in-flight-register.dat")
	if err := os.WriteFile(agedReady, []byte("staged-from-old-mtime-source"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-30 * time.Minute)
	_ = os.Chtimes(agedReady, oldTime, oldTime)
	ag2.applyDiskConfig([]string{ag2.cfg.DataDir}, nil, 1, 90)
	if _, err := os.Stat(agedReady); err != nil {
		t.Fatalf("applyDiskConfig must not treat already-active DataDir as newlyActivated and delete aged files: %v", err)
	}
}

var _ = transfer.BufSize
