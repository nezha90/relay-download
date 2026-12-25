package center

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"relay-download/internal/pki"
	"relay-download/internal/protocol"
)

func newSSOTestServer(t *testing.T, mutateCfg func(*Config)) (*Server, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := pki.InitCA(caCert, caKey, "Test CA", 365); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	srvCert := filepath.Join(dir, "center.crt")
	srvKey := filepath.Join(dir, "center.key")
	if err := pki.IssueCert(caCert, caKey, srvCert, srvKey, "center", []string{"127.0.0.1"}, nil, 365); err != nil {
		t.Fatalf("IssueCert: %v", err)
	}
	cfg := &Config{
		Listen:               "127.0.0.1:0",
		TLSCert:              srvCert,
		TLSKey:               srvKey,
		CACert:               caCert,
		PublicURL:            "https://117.55.199.204:8440",
		DBPath:               filepath.Join(dir, "center.db"),
		ReleasesDir:          filepath.Join(dir, "releases"),
		JWTSecret:            "jwt-secret",
		CenterSecret:         "center-secret",
		AdminToken:           "legacy-static-admin-token",
		AdminTrustedCIDRs:    []string{"10.0.0.9/32"},
		InternalTrustedCIDRs: []string{"117.55.199.205/32"},
		SSOProxyCIDRs:        []string{"117.55.199.205/32"},
		SSOProxySecret:       "proxy-shared-secret-xyz",
		SSOOnlyAdminConsole:  true,
		SSOLoginURL:          "https://www.encaqad653.com/relay/",
	}
	if mutateCfg != nil {
		mutateCfg(cfg)
	}
	srv, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	return srv, srv.routes()
}

func TestConfigValidation_SSOOnlyFailClosed(t *testing.T) {
	cfg := &Config{
		TLSCert:             "c.crt",
		TLSKey:              "c.key",
		JWTSecret:           "j",
		CenterSecret:        "s",
		AdminToken:          "a",
		SSOOnlyAdminConsole: true,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected validation error when sso_only_admin_console=true without proxy CIDRs/secret")
	}

	cfg2 := &Config{
		TLSCert:       "c.crt",
		TLSKey:        "c.key",
		JWTSecret:     "j",
		CenterSecret:  "s",
		AdminToken:    "a",
		PublicURL:     "https://117.55.199.204:8440",
		SSOProxyCIDRs: []string{"117.55.199.205/32"},
	}
	if err := cfg2.Validate(); err == nil {
		t.Fatalf("expected validation error when sso_proxy_cidrs set without sso_proxy_secret")
	}

	// Overlapping sso_proxy_cidrs & admin_trusted_cidrs MUST fail closed (P1-3).
	cfg3 := &Config{
		TLSCert:           "c.crt",
		TLSKey:            "c.key",
		JWTSecret:         "j",
		CenterSecret:      "s",
		AdminToken:        "a",
		PublicURL:         "https://117.55.199.204:8440",
		AdminTrustedCIDRs: []string{"117.55.199.205/32"},
		SSOProxyCIDRs:     []string{"117.55.199.205/32"},
		SSOProxySecret:    "sec",
	}
	if err := cfg3.Validate(); err == nil {
		t.Fatalf("expected validation error when sso_proxy_cidrs overlaps admin_trusted_cidrs")
	}

	// Plaintext http:// sso_login_url or missing public_url MUST fail validation (P2-2).
	cfg4 := &Config{
		TLSCert:        "c.crt",
		TLSKey:         "c.key",
		JWTSecret:      "j",
		CenterSecret:   "s",
		AdminToken:     "a",
		PublicURL:      "https://117.55.199.204:8440",
		SSOProxyCIDRs:  []string{"117.55.199.205/32"},
		SSOProxySecret: "sec",
		SSOLoginURL:    "http://www.encaqad653.com/relay/",
	}
	if err := cfg4.Validate(); err == nil {
		t.Fatalf("expected validation error on non-HTTPS sso_login_url")
	}

	// Reusing admin_token as internal_token under sso_only_admin_console MUST fail closed.
	cfg5 := &Config{
		TLSCert:             "c.crt",
		TLSKey:              "c.key",
		JWTSecret:           "j",
		CenterSecret:        "s",
		AdminToken:          "same-secret-token",
		InternalToken:       "same-secret-token",
		PublicURL:           "https://117.55.199.204:8440",
		SSOProxyCIDRs:       []string{"117.55.199.205/32"},
		SSOProxySecret:      "sec",
		SSOOnlyAdminConsole: true,
	}
	if err := cfg5.Validate(); err == nil {
		t.Fatalf("expected validation error when internal_token reuses admin_token under sso_only_admin_console")
	}
}

func TestSSOProxyAuth_AdminViewerSpoofingCustomerAndInternalIsolation(t *testing.T) {
	srv, h := newSSOTestServer(t, nil)

	// 1. Verified SSO proxy super_admin can GET overview and receives SSO metadata + CenterPublicURL.
	reqOv := httptest.NewRequest(http.MethodGet, "/api/v1/admin/overview", nil)
	reqOv.Host = "www.encaqad653.com"
	reqOv.RemoteAddr = "117.55.199.205:54321"
	reqOv.Header.Set(protocol.HeaderSSOProxySecret, "proxy-shared-secret-xyz")
	reqOv.Header.Set(protocol.HeaderTitanAuthEmail, "boss@example.com")
	reqOv.Header.Set(protocol.HeaderTitanAuthRole, "super_admin")
	reqOv.Header.Set(protocol.HeaderTitanAuthName, "Boss")
	recOv := httptest.NewRecorder()
	h.ServeHTTP(recOv, reqOv)
	if recOv.Code != http.StatusOK {
		t.Fatalf("SSO overview expected 200, got %d body=%s", recOv.Code, recOv.Body.String())
	}
	var ov protocol.OverviewResp
	if err := json.Unmarshal(recOv.Body.Bytes(), &ov); err != nil {
		t.Fatalf("unmarshal overview: %v", err)
	}
	if !ov.AuthSSO || ov.AuthReadOnly || ov.AuthSSORole != "super_admin" || ov.AuthAccountName != "Boss" || ov.CenterPublicURL != "https://117.55.199.204:8440" {
		t.Fatalf("unexpected SSO overview metadata: %+v", ov)
	}

	// 2. SSO proxy mutation requires matching Origin header (strict HTTPS allowed origin).
	reqMutNoOrigin := httptest.NewRequest(http.MethodPost, "/api/v1/admin/projects", strings.NewReader(`{"id":"p1","name":"P1"}`))
	reqMutNoOrigin.Host = "www.encaqad653.com"
	reqMutNoOrigin.RemoteAddr = "117.55.199.205:54322"
	reqMutNoOrigin.Header.Set("Content-Type", "application/json")
	reqMutNoOrigin.Header.Set(protocol.HeaderSSOProxySecret, "proxy-shared-secret-xyz")
	reqMutNoOrigin.Header.Set(protocol.HeaderTitanAuthEmail, "boss@example.com")
	reqMutNoOrigin.Header.Set(protocol.HeaderTitanAuthRole, "admin")
	recNoOrigin := httptest.NewRecorder()
	h.ServeHTTP(recNoOrigin, reqMutNoOrigin)
	if recNoOrigin.Code != http.StatusForbidden {
		t.Fatalf("SSO mutation without Origin expected 403, got %d body=%s", recNoOrigin.Code, recNoOrigin.Body.String())
	}

	reqMutDowngrade := httptest.NewRequest(http.MethodPost, "/api/v1/admin/projects", strings.NewReader(`{"id":"p1","name":"P1"}`))
	reqMutDowngrade.Host = "www.encaqad653.com"
	reqMutDowngrade.RemoteAddr = "117.55.199.205:54322"
	reqMutDowngrade.Header.Set("Content-Type", "application/json")
	reqMutDowngrade.Header.Set("Origin", "http://www.encaqad653.com")
	reqMutDowngrade.Header.Set(protocol.HeaderSSOProxySecret, "proxy-shared-secret-xyz")
	reqMutDowngrade.Header.Set(protocol.HeaderTitanAuthEmail, "boss@example.com")
	reqMutDowngrade.Header.Set(protocol.HeaderTitanAuthRole, "admin")
	recDowngrade := httptest.NewRecorder()
	h.ServeHTTP(recDowngrade, reqMutDowngrade)
	if recDowngrade.Code != http.StatusForbidden {
		t.Fatalf("SSO mutation http:// downgrade expected 403, got %d", recDowngrade.Code)
	}

	// 3. Same-origin SSO admin POST succeeds.
	reqMutOK := httptest.NewRequest(http.MethodPost, "/api/v1/admin/projects", strings.NewReader(`{"id":"p1","name":"P1"}`))
	reqMutOK.Host = "www.encaqad653.com"
	reqMutOK.RemoteAddr = "117.55.199.205:54323"
	reqMutOK.Header.Set("Content-Type", "application/json")
	reqMutOK.Header.Set("Origin", "https://www.encaqad653.com")
	reqMutOK.Header.Set(protocol.HeaderSSOProxySecret, "proxy-shared-secret-xyz")
	reqMutOK.Header.Set(protocol.HeaderTitanAuthEmail, "boss@example.com")
	reqMutOK.Header.Set(protocol.HeaderTitanAuthRole, "admin")
	recMutOK := httptest.NewRecorder()
	h.ServeHTTP(recMutOK, reqMutOK)
	if recMutOK.Code != http.StatusOK {
		t.Fatalf("same-origin SSO admin POST expected 200, got %d body=%s", recMutOK.Code, recMutOK.Body.String())
	}

	// 4. SSO viewer can GET overview/accounts, but is strictly blocked (403) on POST/PUT/DELETE.
	reqViewerGet := httptest.NewRequest(http.MethodGet, "/api/v1/admin/overview", nil)
	reqViewerGet.Host = "www.encaqad653.com"
	reqViewerGet.RemoteAddr = "117.55.199.205:54324"
	reqViewerGet.Header.Set(protocol.HeaderSSOProxySecret, "proxy-shared-secret-xyz")
	reqViewerGet.Header.Set(protocol.HeaderTitanAuthEmail, "viewer@example.com")
	reqViewerGet.Header.Set(protocol.HeaderTitanAuthRole, "viewer")
	recViewerGet := httptest.NewRecorder()
	h.ServeHTTP(recViewerGet, reqViewerGet)
	if recViewerGet.Code != http.StatusOK {
		t.Fatalf("SSO viewer GET expected 200, got %d", recViewerGet.Code)
	}
	var ovViewer protocol.OverviewResp
	_ = json.Unmarshal(recViewerGet.Body.Bytes(), &ovViewer)
	if !ovViewer.AuthReadOnly || ovViewer.AuthSSORole != "viewer" {
		t.Fatalf("expected AuthReadOnly=true for viewer, got %+v", ovViewer)
	}

	reqViewerMut := httptest.NewRequest(http.MethodPost, "/api/v1/admin/projects", strings.NewReader(`{"id":"p2","name":"P2"}`))
	reqViewerMut.Host = "www.encaqad653.com"
	reqViewerMut.RemoteAddr = "117.55.199.205:54324"
	reqViewerMut.Header.Set("Content-Type", "application/json")
	reqViewerMut.Header.Set("Origin", "https://www.encaqad653.com")
	reqViewerMut.Header.Set(protocol.HeaderSSOProxySecret, "proxy-shared-secret-xyz")
	reqViewerMut.Header.Set(protocol.HeaderTitanAuthEmail, "viewer@example.com")
	reqViewerMut.Header.Set(protocol.HeaderTitanAuthRole, "viewer")
	recViewerMut := httptest.NewRecorder()
	h.ServeHTTP(recViewerMut, reqViewerMut)
	if recViewerMut.Code != http.StatusForbidden {
		t.Fatalf("SSO viewer POST expected 403, got %d body=%s", recViewerMut.Code, recViewerMut.Body.String())
	}

	// 5. Spoofed SSO headers from untrusted IP OR wrong proxy secret MUST be rejected with 401.
	reqSpoofIP := httptest.NewRequest(http.MethodGet, "/api/v1/admin/overview", nil)
	reqSpoofIP.RemoteAddr = "203.0.113.55:12345"
	reqSpoofIP.Header.Set(protocol.HeaderSSOProxySecret, "proxy-shared-secret-xyz")
	reqSpoofIP.Header.Set(protocol.HeaderTitanAuthEmail, "boss@example.com")
	reqSpoofIP.Header.Set(protocol.HeaderTitanAuthRole, "super_admin")
	recSpoofIP := httptest.NewRecorder()
	h.ServeHTTP(recSpoofIP, reqSpoofIP)
	if recSpoofIP.Code != http.StatusUnauthorized {
		t.Fatalf("spoofed untrusted IP expected 401, got %d", recSpoofIP.Code)
	}

	reqWrongSec := httptest.NewRequest(http.MethodGet, "/api/v1/admin/overview", nil)
	reqWrongSec.RemoteAddr = "117.55.199.205:54325"
	reqWrongSec.Header.Set(protocol.HeaderSSOProxySecret, "wrong-secret")
	reqWrongSec.Header.Set(protocol.HeaderTitanAuthEmail, "boss@example.com")
	reqWrongSec.Header.Set(protocol.HeaderTitanAuthRole, "super_admin")
	recWrongSec := httptest.NewRecorder()
	h.ServeHTTP(recWrongSec, reqWrongSec)
	if recWrongSec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong proxy secret expected 401, got %d", recWrongSec.Code)
	}

	// 6. sso_only_admin_console disables BOTH legacy static admin_token AND passwordless admin_trusted_cidrs on /api/v1/admin/*.
	reqLegacyTok := httptest.NewRequest(http.MethodGet, "/api/v1/admin/overview", nil)
	reqLegacyTok.RemoteAddr = "10.0.0.9:40000"
	reqLegacyTok.Header.Set(protocol.HeaderAdminToken, "legacy-static-admin-token")
	recLegacyTok := httptest.NewRecorder()
	h.ServeHTTP(recLegacyTok, reqLegacyTok)
	if recLegacyTok.Code != http.StatusUnauthorized {
		t.Fatalf("legacy static admin_token expected 401 under sso_only_admin_console, got %d", recLegacyTok.Code)
	}

	reqTrustedIP := httptest.NewRequest(http.MethodGet, "/api/v1/admin/overview", nil)
	reqTrustedIP.RemoteAddr = "10.0.0.9:40001"
	recTrustedIP := httptest.NewRecorder()
	h.ServeHTTP(recTrustedIP, reqTrustedIP)
	if recTrustedIP.Code != http.StatusUnauthorized {
		t.Fatalf("legacy admin_trusted_cidrs expected 401 under sso_only_admin_console, got %d", recTrustedIP.Code)
	}

	// 7. Customer accounts (rcust_...) STILL work directly on /api/v1/admin/* with strict customer scoping!
	err := srv.Store().CreateAccount(context.Background(), protocol.AccountRecord{
		ID:       "cust-sf",
		Name:     "Shenfei",
		Role:     protocol.AccountRoleCustomer,
		Projects: []string{"p1"},
		Enabled:  true,
	}, "rcust_secret_customer_token_1234")
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	reqCust := httptest.NewRequest(http.MethodGet, "/api/v1/admin/overview", nil)
	reqCust.RemoteAddr = "203.0.113.99:55555"
	reqCust.Header.Set(protocol.HeaderAdminToken, "rcust_secret_customer_token_1234")
	recCust := httptest.NewRecorder()
	h.ServeHTTP(recCust, reqCust)
	if recCust.Code != http.StatusOK {
		t.Fatalf("customer token expected 200, got %d body=%s", recCust.Code, recCust.Body.String())
	}
	var ovCust protocol.OverviewResp
	_ = json.Unmarshal(recCust.Body.Bytes(), &ovCust)
	if ovCust.AuthRole != protocol.AccountRoleCustomer || ovCust.AuthSSO {
		t.Fatalf("expected customer principal, got %+v", ovCust)
	}

	// 8. Internal service-to-service API (/api/v1/internal/backlog) STILL works from internal_trusted_cidrs (205).
	reqInt := httptest.NewRequest(http.MethodGet, "/api/v1/internal/backlog", nil)
	reqInt.RemoteAddr = "117.55.199.205:54330"
	recInt := httptest.NewRecorder()
	h.ServeHTTP(recInt, reqInt)
	if recInt.Code != http.StatusOK {
		t.Fatalf("internal backlog from internal_trusted_cidrs expected 200, got %d body=%s", recInt.Code, recInt.Body.String())
	}
	// Untrusted IP on /api/v1/internal/backlog still rejected with 401.
	reqIntBad := httptest.NewRequest(http.MethodGet, "/api/v1/internal/backlog", nil)
	reqIntBad.RemoteAddr = "10.0.0.9:54331"
	recIntBad := httptest.NewRecorder()
	h.ServeHTTP(recIntBad, reqIntBad)
	if recIntBad.Code != http.StatusUnauthorized {
		t.Fatalf("untrusted IP on /api/v1/internal/backlog expected 401, got %d", recIntBad.Code)
	}

	// 9. Public /api/v1/console/auth-info reports SSO-only capability and URL cleanly.
	reqInfo := httptest.NewRequest(http.MethodGet, "/api/v1/console/auth-info", nil)
	recInfo := httptest.NewRecorder()
	h.ServeHTTP(recInfo, reqInfo)
	if recInfo.Code != http.StatusOK || !strings.Contains(recInfo.Body.String(), `"sso_only_admin_console":true`) {
		t.Fatalf("unexpected auth-info response: %d %s", recInfo.Code, recInfo.Body.String())
	}

	// 10. Defense-in-depth on /api/v1/internal/*: proxied browser request from sso_proxy_cidrs with X-Forwarded-For/Origin is blocked 403 (P0-1).
	reqIntProxied := httptest.NewRequest(http.MethodPost, "/api/v1/internal/projects/sync", strings.NewReader(`{"id":"hijack"}`))
	reqIntProxied.RemoteAddr = "117.55.199.205:54332"
	reqIntProxied.Header.Set("X-Forwarded-For", "1.2.3.4")
	recIntProxied := httptest.NewRecorder()
	h.ServeHTTP(recIntProxied, reqIntProxied)
	if recIntProxied.Code != http.StatusForbidden {
		t.Fatalf("proxied browser request on internal API expected 403, got %d body=%s", recIntProxied.Code, recIntProxied.Body.String())
	}

	// 11. SSO mutation works even when upstream r.Host is $proxy_host (117.55.199.204:8440) as long as Origin matches sso_login_url (P1-1).
	reqMutProxyHost := httptest.NewRequest(http.MethodPost, "/api/v1/admin/projects", strings.NewReader(`{"id":"p3","name":"P3"}`))
	reqMutProxyHost.Host = "117.55.199.204:8440"
	reqMutProxyHost.RemoteAddr = "117.55.199.205:54333"
	reqMutProxyHost.Header.Set("Content-Type", "application/json")
	reqMutProxyHost.Header.Set("Origin", "https://www.encaqad653.com")
	reqMutProxyHost.Header.Set(protocol.HeaderSSOProxySecret, "proxy-shared-secret-xyz")
	reqMutProxyHost.Header.Set(protocol.HeaderTitanAuthEmail, "boss@example.com")
	reqMutProxyHost.Header.Set(protocol.HeaderTitanAuthRole, "admin")
	recMutProxyHost := httptest.NewRecorder()
	h.ServeHTTP(recMutProxyHost, reqMutProxyHost)
	if recMutProxyHost.Code != http.StatusOK {
		t.Fatalf("SSO admin POST with upstream proxy_host expected 200, got %d body=%s", recMutProxyHost.Code, recMutProxyHost.Body.String())
	}

	// 12. Read-only SSO viewer cannot extract DeployTask.LocalToken via GET /api/v1/admin/deploy/tasks/{id} (P1-2).
	srv.deployMu.Lock()
	srv.deployTasks["task-secret"] = &protocol.DeployTask{ID: "task-secret", LocalToken: "top-secret-local-tok"}
	srv.deployOrder = append(srv.deployOrder, "task-secret")
	srv.deployMu.Unlock()
	reqViewerTask := httptest.NewRequest(http.MethodGet, "/api/v1/admin/deploy/tasks/task-secret", nil)
	reqViewerTask.RemoteAddr = "117.55.199.205:54334"
	reqViewerTask.Header.Set(protocol.HeaderSSOProxySecret, "proxy-shared-secret-xyz")
	reqViewerTask.Header.Set(protocol.HeaderTitanAuthEmail, "viewer@example.com")
	reqViewerTask.Header.Set(protocol.HeaderTitanAuthRole, "viewer")
	recViewerTask := httptest.NewRecorder()
	h.ServeHTTP(recViewerTask, reqViewerTask)
	if recViewerTask.Code != http.StatusOK || strings.Contains(recViewerTask.Body.String(), "top-secret-local-tok") {
		t.Fatalf("viewer deploy task leaked LocalToken: %d %s", recViewerTask.Code, recViewerTask.Body.String())
	}

	// 13. Under sso_only_admin_console, legacy static admin_token MUST NOT authenticate /api/v1/internal/* when internal_token is unset.
	reqIntLegacyTok := httptest.NewRequest(http.MethodGet, "/api/v1/internal/backlog", nil)
	reqIntLegacyTok.RemoteAddr = "203.0.113.55:54335"
	reqIntLegacyTok.Header.Set(protocol.HeaderInternalToken, "legacy-static-admin-token")
	recIntLegacyTok := httptest.NewRecorder()
	h.ServeHTTP(recIntLegacyTok, reqIntLegacyTok)
	if recIntLegacyTok.Code != http.StatusUnauthorized {
		t.Fatalf("legacy admin_token on /api/v1/internal/* under sso_only_admin_console expected 401, got %d", recIntLegacyTok.Code)
	}

	// 14. Regular SSO admin (non-super_admin) CANNOT mutate high-risk super_admin routes (accounts/releases/deploy/*) or read DeployTask.LocalToken.
	reqAdminAcct := httptest.NewRequest(http.MethodPost, "/api/v1/admin/accounts", strings.NewReader(`{"id":"cust-sneaky","name":"Sneaky"}`))
	reqAdminAcct.Host = "www.encaqad653.com"
	reqAdminAcct.RemoteAddr = "117.55.199.205:54336"
	reqAdminAcct.Header.Set("Content-Type", "application/json")
	reqAdminAcct.Header.Set("Origin", "https://www.encaqad653.com")
	reqAdminAcct.Header.Set(protocol.HeaderSSOProxySecret, "proxy-shared-secret-xyz")
	reqAdminAcct.Header.Set(protocol.HeaderTitanAuthEmail, "regular-admin@example.com")
	reqAdminAcct.Header.Set(protocol.HeaderTitanAuthRole, "admin")
	recAdminAcct := httptest.NewRecorder()
	h.ServeHTTP(recAdminAcct, reqAdminAcct)
	if recAdminAcct.Code != http.StatusForbidden {
		t.Fatalf("regular SSO admin POST /accounts expected 403, got %d body=%s", recAdminAcct.Code, recAdminAcct.Body.String())
	}

	reqAdminTask := httptest.NewRequest(http.MethodGet, "/api/v1/admin/deploy/tasks/task-secret", nil)
	reqAdminTask.RemoteAddr = "117.55.199.205:54337"
	reqAdminTask.Header.Set(protocol.HeaderSSOProxySecret, "proxy-shared-secret-xyz")
	reqAdminTask.Header.Set(protocol.HeaderTitanAuthEmail, "regular-admin@example.com")
	reqAdminTask.Header.Set(protocol.HeaderTitanAuthRole, "admin")
	recAdminTask := httptest.NewRecorder()
	h.ServeHTTP(recAdminTask, reqAdminTask)
	if recAdminTask.Code != http.StatusOK || strings.Contains(recAdminTask.Body.String(), "top-secret-local-tok") {
		t.Fatalf("regular SSO admin deploy task leaked LocalToken: %d %s", recAdminTask.Code, recAdminTask.Body.String())
	}

	// 15. SSO super_admin mutation persists an audit log entry in SQLite with channel="sso" and sets Cache-Control: no-store.
	reqSuperAcct := httptest.NewRequest(http.MethodPost, "/api/v1/admin/accounts", strings.NewReader(`{"id":"cust-audited","name":"Audited"}`))
	reqSuperAcct.Host = "www.encaqad653.com"
	reqSuperAcct.RemoteAddr = "117.55.199.205:54338"
	reqSuperAcct.Header.Set("Content-Type", "application/json")
	reqSuperAcct.Header.Set("Origin", "https://www.encaqad653.com")
	reqSuperAcct.Header.Set(protocol.HeaderSSOProxySecret, "proxy-shared-secret-xyz")
	reqSuperAcct.Header.Set(protocol.HeaderTitanAuthEmail, "boss@example.com")
	reqSuperAcct.Header.Set(protocol.HeaderTitanAuthRole, "super_admin")
	recSuperAcct := httptest.NewRecorder()
	h.ServeHTTP(recSuperAcct, reqSuperAcct)
	if recSuperAcct.Code != http.StatusOK {
		t.Fatalf("super_admin POST /accounts expected 200, got %d body=%s", recSuperAcct.Code, recSuperAcct.Body.String())
	}
	if recSuperAcct.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on admin API response, got %q", recSuperAcct.Header().Get("Cache-Control"))
	}
	auditLogs, err := srv.Store().ListAdminAuditLogs(context.Background(), 10)
	if err != nil || len(auditLogs) == 0 {
		t.Fatalf("expected persisted SSO audit log, got len=%d err=%v", len(auditLogs), err)
	}
	if auditLogs[0].Channel != "sso" || auditLogs[0].Actor != "boss@example.com" || auditLogs[0].Role != "super_admin" || auditLogs[0].Path != "/api/v1/admin/accounts" {
		t.Fatalf("unexpected SSO audit log entry: %+v", auditLogs[0])
	}

	// 16. Regular SSO admin MUST NOT bypass super_admin RBAC via PUT /projects/{id}/accounts or POST /nodes (agent_a / existing node overwrite).
	reqAdminProjAcc := httptest.NewRequest(http.MethodPut, "/api/v1/admin/projects/p3/accounts", strings.NewReader(`{"account_ids":["cust-audited"]}`))
	reqAdminProjAcc.Host = "www.encaqad653.com"
	reqAdminProjAcc.RemoteAddr = "117.55.199.205:54339"
	reqAdminProjAcc.Header.Set("Content-Type", "application/json")
	reqAdminProjAcc.Header.Set("Origin", "https://www.encaqad653.com")
	reqAdminProjAcc.Header.Set(protocol.HeaderSSOProxySecret, "proxy-shared-secret-xyz")
	reqAdminProjAcc.Header.Set(protocol.HeaderTitanAuthEmail, "regular-admin@example.com")
	reqAdminProjAcc.Header.Set(protocol.HeaderTitanAuthRole, "admin")
	recAdminProjAcc := httptest.NewRecorder()
	h.ServeHTTP(recAdminProjAcc, reqAdminProjAcc)
	if recAdminProjAcc.Code != http.StatusForbidden {
		t.Fatalf("regular SSO admin PUT /projects/{id}/accounts expected 403, got %d body=%s", recAdminProjAcc.Code, recAdminProjAcc.Body.String())
	}

	reqAdminAgentA := httptest.NewRequest(http.MethodPost, "/api/v1/admin/nodes", strings.NewReader(`{"id":"a-hijack","name":"Hijack","role":"agent_a","public_addr":"https://evil.example:8443"}`))
	reqAdminAgentA.Host = "www.encaqad653.com"
	reqAdminAgentA.RemoteAddr = "117.55.199.205:54340"
	reqAdminAgentA.Header.Set("Content-Type", "application/json")
	reqAdminAgentA.Header.Set("Origin", "https://www.encaqad653.com")
	reqAdminAgentA.Header.Set(protocol.HeaderSSOProxySecret, "proxy-shared-secret-xyz")
	reqAdminAgentA.Header.Set(protocol.HeaderTitanAuthEmail, "regular-admin@example.com")
	reqAdminAgentA.Header.Set(protocol.HeaderTitanAuthRole, "admin")
	recAdminAgentA := httptest.NewRecorder()
	h.ServeHTTP(recAdminAgentA, reqAdminAgentA)
	if recAdminAgentA.Code != http.StatusForbidden {
		t.Fatalf("regular SSO admin POST /nodes agent_a expected 403, got %d body=%s", recAdminAgentA.Code, recAdminAgentA.Body.String())
	}

	// 17. Denied SSO viewer mutation MUST be recorded in admin_audit_logs.
	reqViewerDel := httptest.NewRequest(http.MethodPost, "/api/v1/admin/projects", strings.NewReader(`{"id":"p-denied","name":"Denied"}`))
	reqViewerDel.Host = "www.encaqad653.com"
	reqViewerDel.RemoteAddr = "117.55.199.205:54341"
	reqViewerDel.Header.Set("Content-Type", "application/json")
	reqViewerDel.Header.Set("Origin", "https://www.encaqad653.com")
	reqViewerDel.Header.Set(protocol.HeaderSSOProxySecret, "proxy-shared-secret-xyz")
	reqViewerDel.Header.Set(protocol.HeaderTitanAuthEmail, "viewer@example.com")
	reqViewerDel.Header.Set(protocol.HeaderTitanAuthRole, "viewer")
	recViewerDel := httptest.NewRecorder()
	h.ServeHTTP(recViewerDel, reqViewerDel)
	if recViewerDel.Code != http.StatusForbidden {
		t.Fatalf("viewer POST /projects expected 403, got %d", recViewerDel.Code)
	}
	auditAfterViewer, _ := srv.Store().ListAdminAuditLogs(context.Background(), 5)
	if len(auditAfterViewer) == 0 || auditAfterViewer[0].Actor != "viewer@example.com" || auditAfterViewer[0].Status != http.StatusForbidden {
		t.Fatalf("denied SSO viewer mutation must be audited, got %+v", auditAfterViewer)
	}
}
