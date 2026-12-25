package center

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"relay-download/internal/auth"
	"relay-download/internal/protocol"
)

const internalMetaCacheTTL = 30 * time.Second

type internalMetaSnapshot struct {
	fetchedAt       time.Time
	projectNames    map[string]string
	projectAccounts map[string][]string
	aNodes          map[string]protocol.NodeRecord
}

// requireInternalAuth authenticates internal service-to-service API requests.
// It extracts the token from X-Internal-Token first, falling back to Authorization: Bearer,
// and compares in constant time against cfg.InternalToken (or cfg.AdminToken when unset).
// When no token is provided, requests directly from internal_trusted_cidrs (falling back to
// admin_trusted_cidrs when unset) are permitted, UNLESS the request came from an sso_proxy_cidrs
// host carrying browser/reverse-proxy forwarding headers (defense-in-depth against Nginx misrouting).
// An explicit wrong token is always rejected with 401 even from a whitelisted IP.
// Browser Origin/CSRF checks are intentionally skipped for genuine internal service calls.
func hasBrowserOrProxyHeaders(r *http.Request) bool {
	for _, hdr := range []string{
		"X-Forwarded-For",
		"X-Real-IP",
		"Forwarded",
		"Origin",
		"Referer",
		"Sec-Fetch-Site",
		"Cookie",
		protocol.HeaderSSOProxySecret,
		protocol.HeaderTitanAuthEmail,
		protocol.HeaderTitanAuthRole,
	} {
		if strings.TrimSpace(r.Header.Get(hdr)) != "" {
			return true
		}
	}
	return false
}

func (s *Server) requireInternalAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		provided := strings.TrimSpace(r.Header.Get(protocol.HeaderInternalToken))
		if provided == "" {
			provided = auth.ExtractBearer(r.Header.Get("Authorization"))
		}
		if provided == "" {
			if s.isTrustedInternalRequest(r) {
				if remoteAddrInPrefixes(r.RemoteAddr, s.ssoProxy) && hasBrowserOrProxyHeaders(r) {
					protocol.WriteError(w, http.StatusForbidden, "proxied browser request forbidden on internal API")
					return
				}
				next(w, r)
				return
			}
			protocol.WriteError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		expected := strings.TrimSpace(s.cfg.InternalToken)
		if expected == "" && !s.cfg.SSOOnlyAdminConsole {
			expected = strings.TrimSpace(s.cfg.AdminToken)
		}
		if expected == "" || !auth.EqualConstantTime(provided, expected) {
			protocol.WriteError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}

func (s *Server) invalidateInternalMetaCache() {
	s.internalMetaMu.Lock()
	s.internalMeta = nil
	s.internalMetaMu.Unlock()
}

func (s *Server) getInternalMetaSnapshot(ctx context.Context, now time.Time) *internalMetaSnapshot {
	s.internalMetaMu.RLock()
	cached := s.internalMeta
	s.internalMetaMu.RUnlock()
	if cached != nil && now.Sub(cached.fetchedAt) < internalMetaCacheTTL {
		return cached
	}

	snap := &internalMetaSnapshot{
		fetchedAt:       now,
		projectNames:    make(map[string]string),
		projectAccounts: make(map[string][]string),
		aNodes:          make(map[string]protocol.NodeRecord),
	}
	if projs, err := s.store.ListProjects(ctx); err == nil {
		for _, p := range projs {
			snap.projectNames[p.ID] = p.Name
		}
	}
	if accs, err := s.store.ListAccounts(ctx); err == nil {
		for _, a := range accs {
			for _, pid := range a.Projects {
				snap.projectAccounts[pid] = append(snap.projectAccounts[pid], a.ID)
			}
		}
		for pid := range snap.projectAccounts {
			sort.Strings(snap.projectAccounts[pid])
		}
	}
	if nodes, err := s.store.ListNodes(ctx); err == nil {
		for _, n := range nodes {
			if n.Role == protocol.RoleAgentA {
				snap.aNodes[n.ID] = n
			}
		}
	}

	s.internalMetaMu.Lock()
	s.internalMeta = snap
	s.internalMetaMu.Unlock()
	return snap
}

// handleInternalSyncProject handles POST /api/v1/internal/projects/sync.
// Strictly idempotent: creates or updates a project and optionally updates customer account
// bindings (triggering affected Agent B SSE reconnects) without clearing existing files/history.
func (s *Server) handleInternalSyncProject(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req protocol.InternalProjectSyncReq
	if err := protocol.DecodeJSON(r.Body, &req); err != nil {
		protocol.WriteError(w, http.StatusBadRequest, "invalid json")
		return
	}

	projID := strings.TrimSpace(req.ProjectID)
	if projID == "" {
		protocol.WriteError(w, http.StatusBadRequest, "project_id required")
		return
	}
	if !validIDRe.MatchString(projID) {
		protocol.WriteError(w, http.StatusBadRequest, "invalid project id: only [A-Za-z0-9._-] (1-64 chars) allowed")
		return
	}

	cleanName := sanitizeSingleLine(req.Name, 128)
	cleanDesc := sanitizeSingleLine(req.Description, 512)
	cleanSource := sanitizeSingleLine(req.Source, 64)
	cleanPolicy := strings.TrimSpace(req.ConflictPolicy)
	if cleanPolicy != "" {
		switch cleanPolicy {
		case protocol.ConflictOverwrite, protocol.ConflictAutoRename, protocol.ConflictSkip:
		default:
			protocol.WriteError(w, http.StatusBadRequest, "conflict_policy must be overwrite, auto_rename, or skip")
			return
		}
	}

	// Deduplicate requested account IDs while ignoring blank strings.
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

	// Load accounts once so we can both validate requested account_ids (400 on unknown)
	// and return currently bound account_ids when req.AccountIDs is omitted/empty.
	allAccounts, err := s.store.ListAccounts(ctx)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "internal error")
		return
	}
	validCustomerAcc := make(map[string]struct{}, len(allAccounts))
	existingBound := make([]string, 0)
	for _, a := range allAccounts {
		if a.Role == protocol.AccountRoleCustomer {
			validCustomerAcc[a.ID] = struct{}{}
		}
		for _, pid := range a.Projects {
			if pid == projID {
				existingBound = append(existingBound, a.ID)
				break
			}
		}
	}
	sort.Strings(existingBound)

	if len(cleanAccountIDs) > 0 {
		var missing []string
		for _, aid := range cleanAccountIDs {
			if _, ok := validCustomerAcc[aid]; !ok {
				missing = append(missing, aid)
			}
		}
		if len(missing) > 0 {
			protocol.WriteError(w, http.StatusBadRequest, fmt.Sprintf("unknown customer account id: %s", strings.Join(missing, ", ")))
			return
		}
	}

	existing, err := s.store.GetProject(ctx, projID)
	created := false
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			created = true
		} else {
			protocol.WriteError(w, http.StatusInternalServerError, "internal error")
			return
		}
	}

	var p protocol.Project
	if created {
		name := cleanName
		if name == "" {
			name = projID
		}
		policy := cleanPolicy
		if policy == "" {
			policy = protocol.ConflictOverwrite
		}
		p = protocol.Project{
			ID:             projID,
			Name:           name,
			Description:    cleanDesc,
			ConflictPolicy: policy,
			LeaseTTLSec:    300,
			CreatedAt:      time.Now().UTC(),
		}
	} else {
		p = *existing
		if cleanName != "" {
			p.Name = cleanName
		} else if p.Name == "" {
			p.Name = p.ID
		}
		if cleanDesc != "" {
			p.Description = cleanDesc
		}
		if cleanPolicy != "" {
			p.ConflictPolicy = cleanPolicy
		} else if p.ConflictPolicy == "" {
			p.ConflictPolicy = protocol.ConflictOverwrite
		}
		if p.LeaseTTLSec <= 0 {
			p.LeaseTTLSec = 300
		}
	}

	if err := s.store.UpsertProject(ctx, p); err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.knownProjects.Store(p.ID, struct{}{})

	finalAccountIDs := existingBound
	changedAccounts := []string{}
	if len(cleanAccountIDs) > 0 {
		changed, err := s.store.SetProjectCustomerAccounts(ctx, p.ID, cleanAccountIDs)
		if err != nil {
			protocol.WriteError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if len(changed) > 0 {
			sort.Strings(changed)
			changedAccounts = changed
			s.disconnectCustomerNodesSSE(ctx, changed...)
		}
		finalAccountIDs = append([]string(nil), cleanAccountIDs...)
		sort.Strings(finalAccountIDs)
	}
	s.invalidateInternalMetaCache()

	s.logger.Info("internal project synced",
		"project_id", p.ID,
		"name", p.Name,
		"created", created,
		"account_ids", finalAccountIDs,
		"changed_accounts", changedAccounts,
		"source", cleanSource,
	)

	protocol.WriteJSON(w, http.StatusOK, protocol.InternalProjectSyncResp{
		ProjectID:       p.ID,
		Name:            p.Name,
		Created:         created,
		AccountIDs:      finalAccountIDs,
		ChangedAccounts: changedAccounts,
	})
}

// handleInternalBacklog handles GET /api/v1/internal/backlog.
// Aggregates purely in-memory Hub state (availability + 60s live speeds) enriched with a 30s
// cached metadata snapshot so hot-path polling stays sub-millisecond with zero SQLite table scans.
func (s *Server) handleInternalBacklog(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	aStates, _ := s.hub.Snapshot()
	speed := s.hub.LiveSpeedSnapshot(now, false, nil, "")
	meta := s.getInternalMetaSnapshot(r.Context(), now)

	// Union of DB-registered A nodes and live hub A states so offline registered A nodes are visible.
	nodeIDSet := make(map[string]struct{}, len(aStates)+len(meta.aNodes))
	for id := range aStates {
		nodeIDSet[id] = struct{}{}
	}
	for id := range meta.aNodes {
		nodeIDSet[id] = struct{}{}
	}
	nodeIDs := make([]string, 0, len(nodeIDSet))
	for id := range nodeIDSet {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)

	var summary protocol.InternalBacklogSummary
	summary.LiveSpeedBps = speed.TotalBps
	summary.TotalANodes = len(nodeIDs)

	byProj := make(map[string]*protocol.InternalProjectBacklog)
	ensureProj := func(pid string) *protocol.InternalProjectBacklog {
		pb, ok := byProj[pid]
		if !ok {
			accs := meta.projectAccounts[pid]
			if accs == nil {
				accs = []string{}
			} else {
				accs = append([]string(nil), accs...)
			}
			pb = &protocol.InternalProjectBacklog{
				ProjectID:    pid,
				ProjectName:  meta.projectNames[pid],
				AccountIDs:   accs,
				LiveSpeedBps: speed.ByProject[pid],
				Nodes:        []protocol.InternalProjectNodeBacklog{},
			}
			byProj[pid] = pb
		}
		return pb
	}

	aNodes := make([]protocol.InternalANodeBacklog, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		st := aStates[id]
		dbNode, hasDB := meta.aNodes[id]
		online := st != nil && s.hub.IsOnline(st.LastSeen)

		name := id
		if hasDB && strings.TrimSpace(dbNode.Name) != "" {
			name = dbNode.Name
		} else if st != nil && strings.TrimSpace(st.Name) != "" {
			name = st.Name
		}

		view := protocol.InternalANodeBacklog{
			NodeID:       id,
			Name:         name,
			Online:       online,
			Paused:       (hasDB && dbNode.Paused) || (st != nil && st.Paused),
			LiveSpeedBps: speed.ByA[id],
		}
		if st != nil {
			view.DiskAlarm = st.DiskAlarm
			view.DiskUsedPct = st.DiskUsedPct
			view.DiskFreeBytes = st.DiskFreeBytes
			view.DiskTotalBytes = st.DiskTotalBytes
		}

		if online {
			summary.OnlineANodes++
			if st.DiskUsedPct > summary.MaxDiskUsedPct {
				summary.MaxDiskUsedPct = st.DiskUsedPct
			}
			for pid, av := range st.Availability {
				if av.ReadyBytes <= 0 && av.ReadyCount <= 0 && av.ClaimedCount <= 0 {
					continue
				}
				view.ReadyBytes += av.ReadyBytes
				view.ReadyCount += av.ReadyCount
				summary.TotalReadyBytes += av.ReadyBytes
				summary.TotalReadyCount += av.ReadyCount
				summary.TotalClaimedCount += av.ClaimedCount

				pb := ensureProj(pid)
				pb.ReadyBytes += av.ReadyBytes
				pb.ReadyCount += av.ReadyCount
				pb.ClaimedCount += av.ClaimedCount
				pb.Nodes = append(pb.Nodes, protocol.InternalProjectNodeBacklog{
					NodeID:       id,
					ReadyBytes:   av.ReadyBytes,
					ReadyCount:   av.ReadyCount,
					ClaimedCount: av.ClaimedCount,
				})
			}
		}
		aNodes = append(aNodes, view)
	}

	// Also include any project with live throughput > 0 even if its queue just drained to 0.
	for pid, bps := range speed.ByProject {
		if bps > 0 {
			ensureProj(pid)
		}
	}

	projects := make([]protocol.InternalProjectBacklog, 0, len(byProj))
	for _, pb := range byProj {
		sort.Slice(pb.Nodes, func(i, j int) bool {
			return pb.Nodes[i].NodeID < pb.Nodes[j].NodeID
		})
		projects = append(projects, *pb)
	}
	sort.Slice(projects, func(i, j int) bool {
		if projects[i].ReadyBytes != projects[j].ReadyBytes {
			return projects[i].ReadyBytes > projects[j].ReadyBytes
		}
		if projects[i].ReadyCount != projects[j].ReadyCount {
			return projects[i].ReadyCount > projects[j].ReadyCount
		}
		return projects[i].ProjectID < projects[j].ProjectID
	})

	protocol.WriteJSON(w, http.StatusOK, protocol.InternalBacklogResp{
		GeneratedAt: now,
		Summary:     summary,
		Projects:    projects,
		ANodes:      aNodes,
	})
}
