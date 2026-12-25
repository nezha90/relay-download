package center

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"relay-download/internal/auth"
	"relay-download/internal/protocol"
)

type principalCtxKey struct{}

// consolePrincipal identifies the authenticated operator or customer calling the console API.
type consolePrincipal struct {
	Role        string   // protocol.AccountRoleAdmin | protocol.AccountRoleCustomer
	AccountID   string
	AccountName string
	Projects    []string // empty = all projects (only restricts when Role == customer)
	TrustedIP   bool
	SSOAuth     bool
	ReadOnly    bool
	SSORole     string // viewer | admin | super_admin
	SSOEmail    string
	Channel     string // "sso" | "ops_unix" | "customer" | "token" | "trusted_ip"
}

func (p consolePrincipal) IsAdmin() bool {
	return p.Role == protocol.AccountRoleAdmin
}

func (p consolePrincipal) AllowsProject(projectID string) bool {
	if p.IsAdmin() {
		return true
	}
	// Default-deny for customer accounts: empty Projects grants ZERO access.
	if len(p.Projects) == 0 {
		return false
	}
	return nodeAllowsProject(p.Projects, projectID)
}

func (p consolePrincipal) AllowsAllProjects(projects []string) bool {
	if p.IsAdmin() {
		return true
	}
	// Default-deny: customers cannot access wildcard/all-project scopes or unassigned projects.
	if len(p.Projects) == 0 || len(projects) == 0 {
		return false
	}
	for _, pid := range projects {
		if !nodeAllowsProject(p.Projects, pid) {
			return false
		}
	}
	return true
}

func (p consolePrincipal) CanAccessNode(n protocol.NodeRecord) bool {
	if p.IsAdmin() {
		return true
	}
	// Strict multi-tenant isolation: customers can ONLY view/control receiver (agent_b) nodes
	// explicitly owned by their own account (never dispatch nodes, never other customers' receivers).
	if n.Role != protocol.RoleAgentB {
		return false
	}
	return p.AccountID != "" && n.OwnerAccountID == p.AccountID
}

func principalFromRequest(r *http.Request) consolePrincipal {
	if p, ok := r.Context().Value(principalCtxKey{}).(consolePrincipal); ok {
		return p
	}
	return consolePrincipal{}
}

func (s *Server) authenticateSSOProxy(r *http.Request) (consolePrincipal, bool) {
	expectedSecret := strings.TrimSpace(s.cfg.SSOProxySecret)
	if len(s.ssoProxy) == 0 || expectedSecret == "" {
		return consolePrincipal{}, false
	}
	if !remoteAddrInPrefixes(r.RemoteAddr, s.ssoProxy) {
		return consolePrincipal{}, false
	}
	secret := strings.TrimSpace(r.Header.Get(protocol.HeaderSSOProxySecret))
	if secret == "" || !auth.EqualConstantTime(secret, expectedSecret) {
		return consolePrincipal{}, false
	}
	email := strings.ToLower(strings.TrimSpace(r.Header.Get(protocol.HeaderTitanAuthEmail)))
	ssoRole := strings.ToLower(strings.TrimSpace(r.Header.Get(protocol.HeaderTitanAuthRole)))
	if email == "" {
		return consolePrincipal{}, false
	}
	switch ssoRole {
	case "viewer", "admin", "super_admin":
	default:
		return consolePrincipal{}, false
	}
	displayName := sanitizeSingleLine(r.Header.Get(protocol.HeaderTitanAuthName), 128)
	if displayName == "" {
		displayName = email
	}
	return consolePrincipal{
		Role:        protocol.AccountRoleAdmin,
		AccountID:   email,
		AccountName: displayName,
		TrustedIP:   false,
		SSOAuth:     true,
		ReadOnly:    ssoRole == "viewer",
		SSORole:     ssoRole,
		SSOEmail:    email,
		Channel:     "sso",
	}, true
}

func (s *Server) authenticateConsole(r *http.Request) (consolePrincipal, bool) {
	// 1. Verified reverse-proxy SSO identity (from Nginx auth_request -> titan-auth).
	if p, ok := s.authenticateSSOProxy(r); ok {
		return p, true
	}

	tok := strings.TrimSpace(r.Header.Get(protocol.HeaderAdminToken))
	if tok == "" {
		tok = auth.ExtractBearer(r.Header.Get("Authorization"))
	}
	// 2. Explicit token header: customer tokens always work; legacy static admin_token is
	// disabled when sso_only_admin_console is enabled.
	if tok != "" {
		if !s.cfg.SSOOnlyAdminConsole && auth.EqualConstantTime(tok, s.cfg.AdminToken) {
			return consolePrincipal{
				Role:        protocol.AccountRoleAdmin,
				AccountName: "管理员",
				TrustedIP:   s.isTrustedAdminRequest(r),
				Channel:     "token",
			}, true
		}
		if acc, err := s.store.AuthenticateAccount(r.Context(), tok); err == nil && acc != nil {
			return consolePrincipal{
				Role:        protocol.AccountRoleCustomer,
				AccountID:   acc.ID,
				AccountName: acc.Name,
				Projects:    append([]string(nil), acc.Projects...),
				TrustedIP:   false,
				Channel:     "customer",
			}, true
		}
		return consolePrincipal{}, false
	}
	// 3. Legacy passwordless trusted workstation IP (disabled when sso_only_admin_console is true,
	// and never allowed from an SSO reverse-proxy host even in dual mode).
	if !s.cfg.SSOOnlyAdminConsole && !remoteAddrInPrefixes(r.RemoteAddr, s.ssoProxy) && s.isTrustedAdminRequest(r) {
		return consolePrincipal{
			Role:        protocol.AccountRoleAdmin,
			AccountName: "管理员",
			TrustedIP:   true,
			Channel:     "trusted_ip",
		}, true
	}
	return consolePrincipal{}, false
}

// isSafeHTTPMethod uses a strict allowlist (fail-closed) so any non-read HTTP method is treated as mutating.
func isSafeHTTPMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

// requireConsole allows both admin/super_admin (or SSO viewer on GET) and enabled customer accounts,
// injecting consolePrincipal into context and auditing all mutations and sensitive reads.
func (s *Server) requireConsole(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		p, ok := s.authenticateConsole(r)
		if !ok {
			if err := checkAdminCSRF(r); err != nil {
				protocol.WriteError(w, http.StatusForbidden, err.Error())
				return
			}
			protocol.WriteError(w, http.StatusUnauthorized, "invalid access token")
			return
		}
		if p.SSOAuth {
			if !isSafeHTTPMethod(r.Method) {
				if err := checkAdminMutationHeaders(r); err != nil {
					protocol.WriteError(w, http.StatusForbidden, err.Error())
					return
				}
				if err := s.checkSSOMutationOrigin(r); err != nil {
					protocol.WriteError(w, http.StatusForbidden, err.Error())
					return
				}
				if p.ReadOnly {
					denyViewer := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						protocol.WriteError(w, http.StatusForbidden, "只读管理员无权执行写操作")
					})
					actor := p.SSOEmail
					if actor == "" {
						actor = p.AccountID
					}
					s.serveAndAuditAdmin(w, r, denyViewer, p, "sso", actor, "viewer_write_denied", r.RemoteAddr)
					return
				}
			}
		} else {
			if err := checkAdminCSRF(r); err != nil {
				protocol.WriteError(w, http.StatusForbidden, err.Error())
				return
			}
		}
		ctx := context.WithValue(r.Context(), principalCtxKey{}, p)
		actor := p.SSOEmail
		if actor == "" {
			actor = p.AccountID
		}
		if actor == "" {
			actor = p.AccountName
		}
		channel := p.Channel
		if channel == "" {
			channel = "console"
		}
		s.serveAndAuditAdmin(w, r.WithContext(ctx), next, p, channel, actor, "", r.RemoteAddr)
	}
}

// requireAdmin strictly permits only admin principals (SSO admin/super_admin, or viewer on GET);
// customer accounts always receive 403 Forbidden, and SSO viewers are blocked on mutations by requireConsole.
func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireConsole(func(w http.ResponseWriter, r *http.Request) {
		p := principalFromRequest(r)
		if !p.IsAdmin() {
			protocol.WriteError(w, http.StatusForbidden, "admin privileges required")
			return
		}
		next(w, r)
	})
}

// requireStrictSuperAdmin guards high-blast-radius endpoints (account management, release uploads/deletes,
// SSH deployment, and secret-bearing install script generation): under SSO authentication, only super_admin
// may mutate (regular SSO admin receives 403).
func (s *Server) requireStrictSuperAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		p := principalFromRequest(r)
		if p.SSOAuth && !isSafeHTTPMethod(r.Method) && p.SSORole != "super_admin" {
			protocol.WriteError(w, http.StatusForbidden, "需要超级管理员权限")
			return
		}
		next(w, r)
	})
}

type createAccountReq struct {
	ID       string   `json:"id,omitempty"`
	Name     string   `json:"name"`
	Projects []string `json:"projects,omitempty"`
	Token    string   `json:"token,omitempty"`
}

type updateAccountReq struct {
	Name     string    `json:"name,omitempty"`
	Projects *[]string `json:"projects,omitempty"`
	Enabled  *bool     `json:"enabled,omitempty"`
}

func (s *Server) handleAdminListAccounts(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListAccounts(r.Context())
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	protocol.WriteJSON(w, http.StatusOK, list)
}

func (s *Server) handleAdminCreateAccount(w http.ResponseWriter, r *http.Request) {
	var req createAccountReq
	if err := s.decodeAdminJSON(r, &req); err != nil {
		s.writeAdminDecodeError(w, r, err)
		return
	}
	req.ID = strings.TrimSpace(req.ID)
	if req.ID == "" {
		req.ID = "cust-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:8]
	}
	if !protocol.IsValidID(req.ID) {
		protocol.WriteError(w, http.StatusBadRequest, "invalid account id: only [A-Za-z0-9._-] (1-64 chars) allowed")
		return
	}
	req.Name = sanitizeSingleLine(req.Name, 128)
	if req.Name == "" {
		req.Name = req.ID
	}
	cleanProjects, err := cleanProjectIDList(req.Projects)
	if err != nil {
		protocol.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	rawToken := strings.TrimSpace(req.Token)
	if rawToken == "" {
		rawToken = "rcust_" + auth.GenerateRandomToken(24)
	} else if len(rawToken) < 16 {
		protocol.WriteError(w, http.StatusBadRequest, "custom token must be at least 16 characters")
		return
	}
	for _, reserved := range []string{
		s.cfg.AdminToken,
		s.cfg.InternalToken,
		s.cfg.OpsToken,
		s.cfg.SSOProxySecret,
		s.cfg.JWTSecret,
		s.cfg.CenterSecret,
	} {
		if o := strings.TrimSpace(reserved); o != "" && auth.EqualConstantTime(rawToken, o) {
			protocol.WriteError(w, http.StatusBadRequest, "customer token cannot reuse a server secret")
			return
		}
	}

	rec := protocol.AccountRecord{
		ID:        req.ID,
		Name:      req.Name,
		Role:      protocol.AccountRoleCustomer,
		Projects:  cleanProjects,
		Enabled:   true,
		CreatedAt: time.Now().UTC(),
	}
	if err := s.store.CreateAccount(r.Context(), rec, rawToken); err != nil {
		if errors.Is(err, ErrConflict) {
			protocol.WriteError(w, http.StatusConflict, "account id already exists")
			return
		}
		protocol.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.invalidateInternalMetaCache()
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"account": rec,
		"token":   rawToken,
	})
}

func (s *Server) handleAdminUpdateAccount(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	existing, err := s.store.GetAccount(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			protocol.WriteError(w, http.StatusNotFound, "account not found")
			return
		}
		protocol.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var req updateAccountReq
	if err := s.decodeAdminJSON(r, &req); err != nil {
		s.writeAdminDecodeError(w, r, err)
		return
	}
	rec := *existing
	if name := sanitizeSingleLine(req.Name, 128); name != "" {
		rec.Name = name
	}
	if req.Projects != nil {
		cleanProjects, err := cleanProjectIDList(*req.Projects)
		if err != nil {
			protocol.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		rec.Projects = cleanProjects
	}
	if req.Enabled != nil {
		rec.Enabled = *req.Enabled
	}
	if err := s.store.UpdateAccount(r.Context(), rec); err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.disconnectCustomerNodesSSE(r.Context(), rec.ID)
	s.invalidateInternalMetaCache()
	protocol.WriteJSON(w, http.StatusOK, rec)
}

func (s *Server) disconnectCustomerNodesSSE(ctx context.Context, accountIDs ...string) {
	if len(accountIDs) == 0 {
		return
	}
	accSet := make(map[string]struct{}, len(accountIDs))
	for _, id := range accountIDs {
		if id != "" {
			accSet[id] = struct{}{}
		}
	}
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return
	}
	for _, n := range nodes {
		if n.Role == protocol.RoleAgentB && n.OwnerAccountID != "" {
			if _, ok := accSet[n.OwnerAccountID]; ok {
				s.hub.DisconnectSSE(n.ID)
			}
		}
	}
}

func (s *Server) handleAdminAssignProjectAccounts(w http.ResponseWriter, r *http.Request) {
	projectID := strings.TrimSpace(r.PathValue("id"))
	if _, err := s.store.GetProject(r.Context(), projectID); err != nil {
		if errors.Is(err, ErrNotFound) {
			protocol.WriteError(w, http.StatusNotFound, "project not found")
			return
		}
		protocol.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var req struct {
		AccountIDs []string `json:"account_ids"`
	}
	if err := s.decodeAdminJSON(r, &req); err != nil {
		s.writeAdminDecodeError(w, r, err)
		return
	}
	cleanAccountIDs := make([]string, 0, len(req.AccountIDs))
	seenAcc := make(map[string]struct{}, len(req.AccountIDs))
	for _, raw := range req.AccountIDs {
		aid := strings.TrimSpace(raw)
		if aid == "" {
			continue
		}
		if _, dup := seenAcc[aid]; dup {
			continue
		}
		seenAcc[aid] = struct{}{}
		cleanAccountIDs = append(cleanAccountIDs, aid)
	}
	if len(cleanAccountIDs) > 0 {
		allAccounts, err := s.store.ListAccounts(r.Context())
		if err != nil {
			protocol.WriteError(w, http.StatusInternalServerError, err.Error())
			return
		}
		validAcc := make(map[string]struct{}, len(allAccounts))
		for _, a := range allAccounts {
			if a.Role == protocol.AccountRoleCustomer {
				validAcc[a.ID] = struct{}{}
			}
		}
		var missing []string
		for _, aid := range cleanAccountIDs {
			if _, ok := validAcc[aid]; !ok {
				missing = append(missing, aid)
			}
		}
		if len(missing) > 0 {
			protocol.WriteError(w, http.StatusBadRequest, "unknown customer account id: "+strings.Join(missing, ", "))
			return
		}
	}
	changed, err := s.store.SetProjectCustomerAccounts(r.Context(), projectID, cleanAccountIDs)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.disconnectCustomerNodesSSE(r.Context(), changed...)
	s.invalidateInternalMetaCache()
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"project_id":       projectID,
		"account_ids":      cleanAccountIDs,
		"changed_accounts": changed,
	})
}

func (s *Server) handleAdminRotateAccountToken(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	newToken := "rcust_" + auth.GenerateRandomToken(24)
	rec, err := s.store.RotateAccountToken(r.Context(), id, newToken)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			protocol.WriteError(w, http.StatusNotFound, "account not found")
			return
		}
		protocol.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"account": rec,
		"token":   newToken,
	})
}

func (s *Server) handleAdminDeleteAccount(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.DeleteAccount(r.Context(), id); err != nil {
		if errors.Is(err, ErrNotFound) {
			protocol.WriteError(w, http.StatusNotFound, "account not found")
			return
		}
		protocol.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.disconnectCustomerNodesSSE(r.Context(), id)
	s.invalidateInternalMetaCache()
	w.WriteHeader(http.StatusNoContent)
}
