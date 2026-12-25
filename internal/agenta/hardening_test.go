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

var _ = transfer.BufSize
