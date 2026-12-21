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

func TestCenterProjectWeightsPersistenceDirectiveAndRBAC(t *testing.T) {
	tmp := t.TempDir()
	caPath := filepath.Join(tmp, "ca.crt")
	caKeyPath := filepath.Join(tmp, "ca.key")
	if err := pki.InitCA(caPath, caKeyPath, "relay-proj-weights-ca", 365); err != nil {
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
		Projects:  []string{"proj-a", "proj-b"},
		Enabled:   true,
		CreatedAt: time.Now().UTC(),
	}, "cust-token"); err != nil {
		t.Fatalf("create account: %v", err)
	}
	if err := srv.Store().UpsertNode(ctx, protocol.NodeRecord{
		ID:              "b-nas",
		Name:            "NAS",
		Role:            protocol.RoleAgentB,
		OwnerAccountID:  "cust-1",
		Projects:        []string{"proj-a", "proj-b"},
		ProjectSchedule: protocol.ScheduleFair,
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

	// 1. Admin sets explicit 50:50 project_weights.
	rec := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "admin-secret", map[string]any{
		"project_schedule": "fair",
		"project_weights": map[string]int{
			"proj-a": 50,
			"proj-b": 50,
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin update project_weights status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Verify persistence in /api/v1/admin/nodes.
	listRec := doJSON(http.MethodGet, "/api/v1/admin/nodes", "admin-secret", nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list nodes status=%d", listRec.Code)
	}
	var nodes []protocol.LiveNodeView
	if err := json.Unmarshal(listRec.Body.Bytes(), &nodes); err != nil {
		t.Fatalf("decode nodes: %v", err)
	}
	if len(nodes) != 1 || nodes[0].ProjectWeights["proj-a"] != 50 || nodes[0].ProjectWeights["proj-b"] != 50 {
		t.Fatalf("unexpected LiveNodeView project_weights: %+v", nodes)
	}

	// 3. Verify heartbeat directive pushes project_weights to agent-b.
	hbPayload, _ := json.Marshal(protocol.AgentBHeartbeatReq{
		NodeID: "b-nas",
		Name:   "NAS",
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
	if hbResp.Directive == nil || hbResp.Directive.ProjectWeights["proj-a"] != 50 || hbResp.Directive.ProjectWeights["proj-b"] != 50 {
		t.Fatalf("unexpected directive project_weights: %+v", hbResp.Directive)
	}

	// 4. Validation: reject negative, oversized, or invalid project ID.
	if r := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "admin-secret", map[string]any{
		"project_weights": map[string]int{"proj-a": -5},
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative weight, got %d (%s)", r.Code, r.Body.String())
	}
	if r := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "admin-secret", map[string]any{
		"project_weights": map[string]int{"proj-a": 10001},
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >10000 weight, got %d (%s)", r.Code, r.Body.String())
	}
	if r := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "admin-secret", map[string]any{
		"project_weights": map[string]int{"../evil": 50},
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid project id, got %d (%s)", r.Code, r.Body.String())
	}
	if r := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "admin-secret", map[string]any{
		"project_weights": map[string]int{"..": 50},
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for dotdot project id, got %d (%s)", r.Code, r.Body.String())
	}

	// 5. Customer RBAC: forbid unauthorized project, allow authorized projects, prune stale on projects update, and allow clearing to auto ({}).
	if r := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "cust-token", map[string]any{
		"project_weights": map[string]int{"proj-secret": 50},
	}); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized project_weights, got %d (%s)", r.Code, r.Body.String())
	}
	if r := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "cust-token", map[string]any{
		"project_weights": map[string]int{"proj-a": 70, "proj-b": 30},
	}); r.Code != http.StatusOK {
		t.Fatalf("expected 200 for customer authorized project_weights, got %d (%s)", r.Code, r.Body.String())
	}
	// Updating projects to drop proj-b without sending project_weights must prune proj-b cleanly.
	if r := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "cust-token", map[string]any{
		"projects": []string{"proj-a"},
	}); r.Code != http.StatusOK {
		t.Fatalf("expected 200 when narrowing projects, got %d (%s)", r.Code, r.Body.String())
	}
	prunedNode, err := srv.Store().GetNode(ctx, "b-nas")
	if err != nil {
		t.Fatalf("GetNode after prune: %v", err)
	}
	if len(prunedNode.ProjectWeights) != 1 || prunedNode.ProjectWeights["proj-a"] != 70 {
		t.Fatalf("expected proj-b pruned from project_weights, got %+v", prunedNode.ProjectWeights)
	}
	// Sending both narrowed projects AND stale project_weights in the same PUT must also prune out-of-scope weights.
	if r := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "cust-token", map[string]any{
		"projects":        []string{"proj-a"},
		"project_weights": map[string]int{"proj-a": 60, "proj-b": 40},
	}); r.Code != http.StatusOK {
		t.Fatalf("expected 200 when sending projects + project_weights together, got %d (%s)", r.Code, r.Body.String())
	}
	prunedBoth, err := srv.Store().GetNode(ctx, "b-nas")
	if err != nil {
		t.Fatalf("GetNode after combined prune: %v", err)
	}
	if len(prunedBoth.ProjectWeights) != 1 || prunedBoth.ProjectWeights["proj-a"] != 60 {
		t.Fatalf("expected out-of-scope proj-b pruned when sent with projects, got %+v", prunedBoth.ProjectWeights)
	}
	// Admin sets disk_projects including an unauthorized project; customer views must filter it out.
	if r := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "admin-secret", map[string]any{
		"storage_dirs": []string{"/vol00/disk1/relay-delivery", "/vol00/disk2/relay-delivery"},
		"disk_projects": map[string]string{
			"/vol00/disk1/relay-delivery": "proj-a",
			"/vol00/disk2/relay-delivery": "proj-secret",
		},
	}); r.Code != http.StatusOK {
		t.Fatalf("admin set disk_projects status=%d (%s)", r.Code, r.Body.String())
	}
	custList := doJSON(http.MethodGet, "/api/v1/admin/nodes", "cust-token", nil)
	if custList.Code != http.StatusOK {
		t.Fatalf("cust list nodes status=%d", custList.Code)
	}
	var custNodes []protocol.LiveNodeView
	if err := json.Unmarshal(custList.Body.Bytes(), &custNodes); err != nil {
		t.Fatalf("decode cust nodes: %v", err)
	}
	if len(custNodes) != 1 || custNodes[0].DiskProjects["/vol00/disk1/relay-delivery"] != "proj-a" || custNodes[0].DiskProjects["/vol00/disk2/relay-delivery"] != "" {
		t.Fatalf("expected unauthorized disk_projects filtered from customer list view, got %+v", custNodes)
	}
	custDisks := doJSON(http.MethodGet, "/api/v1/admin/nodes/b-nas/disks", "cust-token", nil)
	if custDisks.Code != http.StatusOK {
		t.Fatalf("cust get node disks status=%d", custDisks.Code)
	}
	var custDiskResp struct {
		DiskProjects map[string]string `json:"disk_projects"`
	}
	if err := json.Unmarshal(custDisks.Body.Bytes(), &custDiskResp); err != nil {
		t.Fatalf("decode cust disks: %v", err)
	}
	if custDiskResp.DiskProjects["/vol00/disk1/relay-delivery"] != "proj-a" || custDiskResp.DiskProjects["/vol00/disk2/relay-delivery"] != "" {
		t.Fatalf("expected unauthorized disk_projects filtered from customer /disks view, got %+v", custDiskResp.DiskProjects)
	}
	// Customer PUT response must also filter out unauthorized disk_projects.
	custPut := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "cust-token", map[string]any{})
	if custPut.Code != http.StatusOK {
		t.Fatalf("cust PUT empty status=%d body=%s", custPut.Code, custPut.Body.String())
	}
	var custPutResp protocol.NodeRecord
	if err := json.Unmarshal(custPut.Body.Bytes(), &custPutResp); err != nil {
		t.Fatalf("decode cust PUT resp: %v", err)
	}
	if custPutResp.DiskProjects["/vol00/disk1/relay-delivery"] != "proj-a" || custPutResp.DiskProjects["/vol00/disk2/relay-delivery"] != "" {
		t.Fatalf("expected unauthorized disk_projects filtered from customer PUT response, got %+v", custPutResp.DiskProjects)
	}
	if r := doJSON(http.MethodPut, "/api/v1/admin/nodes/b-nas", "cust-token", map[string]any{
		"projects":        []string{"proj-a", "proj-b"},
		"project_weights": map[string]int{},
	}); r.Code != http.StatusOK {
		t.Fatalf("expected 200 for clearing project_weights back to auto, got %d (%s)", r.Code, r.Body.String())
	}
	gotNode, err := srv.Store().GetNode(ctx, "b-nas")
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if len(gotNode.ProjectWeights) != 0 {
		t.Fatalf("expected cleared project_weights to be empty (auto mode), got %+v", gotNode.ProjectWeights)
	}
}
