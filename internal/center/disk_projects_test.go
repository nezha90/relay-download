package center

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"relay-download/internal/pki"
	"relay-download/internal/protocol"
)

func TestCenterDiskProjectsPersistenceDirectiveAndRBAC(t *testing.T) {
	tmp := t.TempDir()
	caPath := filepath.Join(tmp, "ca.crt")
	caKeyPath := filepath.Join(tmp, "ca.key")
	if err := pki.InitCA(caPath, caKeyPath, "relay-disk-proj-ca", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	srvCert := filepath.Join(tmp, "center.crt")
	srvKey := filepath.Join(tmp, "center.key")
	if err := pki.IssueCert(caPath, caKeyPath, srvCert, srvKey, "center", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}
	srv, err := New(&Config{
		Listen:       "127.0.0.1:0",
		TLSCert:      srvCert,
		TLSKey:       srvKey,
		CACert:       caPath,
		PublicURL:    "https://center.test:8440",
		ReleasesDir:  filepath.Join(tmp, "releases"),
		DBPath:       filepath.Join(tmp, "center.db"),
		AdminToken:   "admin-secret",
		JWTSecret:    "jwt-secret-1234567890",
		CenterSecret: "center-secret-123456",
	}, nil)
	if err != nil {
		t.Fatalf("new center: %v", err)
	}
	defer srv.Store().Close()

	ctx := context.Background()
	if err := srv.Store().CreateAccount(ctx, protocol.AccountRecord{
		ID:        "cust-1",
		Name:      "Customer 1",
		Role:      protocol.AccountRoleCustomer,
		Projects:  []string{"proj-a"},
		Enabled:   true,
		CreatedAt: time.Now().UTC(),
	}, "cust-token"); err != nil {
		t.Fatalf("create account: %v", err)
	}
	if err := srv.Store().UpsertNode(ctx, protocol.NodeRecord{
		ID:             "b-nas",
		Name:           "NAS",
		Role:           protocol.RoleAgentB,
		OwnerAccountID: "cust-1",
		Projects:       []string{"proj-a"},
		StorageDirs:    []string{"/vol00/disk1/relay-delivery", "/vol00/disk2/relay-delivery"},
	}, "b-token"); err != nil {
		t.Fatalf("upsert b node: %v", err)
	}

	h := srv.routes()
	doJSON := func(method, target, token string, body any) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, target, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Admin assigns two exclusive disks.
	rec := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "admin-secret", map[string]any{
		"storage_dirs": []string{"/vol00/disk1/relay-delivery", "/vol00/disk2/relay-delivery"},
		"disk_projects": map[string]string{
			"/vol00/disk1/relay-delivery": "proj-a",
			"/vol00/disk2/relay-delivery": "proj-b",
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin update disk_projects status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Verify persistence in /api/v1/admin/nodes and /api/v1/admin/nodes/{id}/disks.
	listRec := doJSON(http.MethodGet, "/api/v1/admin/nodes", "admin-secret", nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list nodes status=%d", listRec.Code)
	}
	var nodes []protocol.LiveNodeView
	if err := json.Unmarshal(listRec.Body.Bytes(), &nodes); err != nil {
		t.Fatalf("decode nodes: %v", err)
	}
	if len(nodes) != 1 || nodes[0].DiskProjects["/vol00/disk1/relay-delivery"] != "proj-a" || nodes[0].DiskProjects["/vol00/disk2/relay-delivery"] != "proj-b" {
		t.Fatalf("unexpected LiveNodeView disk_projects: %+v", nodes)
	}

	disksRec := doJSON(http.MethodGet, "/api/v1/admin/nodes/b-nas/disks", "admin-secret", nil)
	if disksRec.Code != http.StatusOK {
		t.Fatalf("get node disks status=%d", disksRec.Code)
	}
	var disksResp struct {
		DiskProjects map[string]string `json:"disk_projects"`
	}
	if err := json.Unmarshal(disksRec.Body.Bytes(), &disksResp); err != nil {
		t.Fatalf("decode disks resp: %v", err)
	}
	if disksResp.DiskProjects["/vol00/disk1/relay-delivery"] != "proj-a" || disksResp.DiskProjects["/vol00/disk2/relay-delivery"] != "proj-b" {
		t.Fatalf("unexpected /disks disk_projects: %+v", disksResp.DiskProjects)
	}

	// 3. Verify heartbeat directive pushes ONLY authorized disk_projects to agent-b (never leaking revoked/unauthorized proj-b).
	hbPayload, _ := json.Marshal(protocol.AgentBHeartbeatReq{
		NodeID:      "b-nas",
		Name:        "NAS",
		StorageDirs: []string{"/vol00/disk1/relay-delivery", "/vol00/disk2/relay-delivery"},
	})
	hbReq := httptest.NewRequest(http.MethodPost, "/api/v1/b/heartbeat", bytes.NewReader(hbPayload))
	hbReq.Header.Set(protocol.HeaderNodeID, "b-nas")
	hbReq.Header.Set(protocol.HeaderNodeToken, "b-token")
	hbRec := httptest.NewRecorder()
	h.ServeHTTP(hbRec, hbReq)
	if hbRec.Code != http.StatusOK {
		t.Fatalf("b heartbeat status=%d body=%s", hbRec.Code, hbRec.Body.String())
	}
	var hbResp protocol.HeartbeatResp
	if err := json.Unmarshal(hbRec.Body.Bytes(), &hbResp); err != nil {
		t.Fatalf("decode hb resp: %v", err)
	}
	if hbResp.Directive == nil || hbResp.Directive.DiskProjects["/vol00/disk1/relay-delivery"] != "proj-a" || hbResp.Directive.DiskProjects["/vol00/disk2/relay-delivery"] != "" {
		t.Fatalf("unexpected directive disk_projects (unauthorized proj-b must be filtered out): %+v", hbResp.Directive)
	}

	// 4. Reject invalid disk path (not in storage_dirs) and invalid project id.
	badDirRec := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "admin-secret", map[string]any{
		"disk_projects": map[string]string{
			"/vol00/unknown/relay-delivery": "proj-a",
		},
	})
	if badDirRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for disk not in storage_dirs, got %d body=%s", badDirRec.Code, badDirRec.Body.String())
	}
	badProjRec := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "admin-secret", map[string]any{
		"disk_projects": map[string]string{
			"/vol00/disk1/relay-delivery": "../evil",
		},
	})
	if badProjRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid project id, got %d body=%s", badProjRec.Code, badProjRec.Body.String())
	}

	// 5. Scoped customer cannot pin an unauthorized project, but can pin their own project.
	forbidRec := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "cust-token", map[string]any{
		"disk_projects": map[string]string{
			"/vol00/disk1/relay-delivery": "proj-unauthorized",
		},
	})
	if forbidRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized project in disk_projects, got %d body=%s", forbidRec.Code, forbidRec.Body.String())
	}
	custOkRec := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "cust-token", map[string]any{
		"disk_projects": map[string]string{
			"/vol00/disk1/relay-delivery": "proj-a",
		},
	})
	if custOkRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for customer authorized project, got %d body=%s", custOkRec.Code, custOkRec.Body.String())
	}

	// 6. Updating storage_dirs to remove disk1 without sending disk_projects auto-prunes disk1.
	pruneRec := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "admin-secret", map[string]any{
		"storage_dirs": []string{"/vol00/disk2/relay-delivery"},
	})
	if pruneRec.Code != http.StatusOK {
		t.Fatalf("prune storage_dirs status=%d body=%s", pruneRec.Code, pruneRec.Body.String())
	}
	gotNode, err := srv.Store().GetNode(ctx, "b-nas")
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if len(gotNode.DiskProjects) != 0 {
		t.Fatalf("expected stale disk1 entry pruned from disk_projects, got %+v", gotNode.DiskProjects)
	}
}
