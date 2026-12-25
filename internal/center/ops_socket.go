package center

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"relay-download/internal/auth"
	"relay-download/internal/protocol"
	"relay-download/internal/version"
)

const (
	opsMaxBodyBytes = 32 << 20 // 32 MiB default cap (release uploads enforce their own 256 MiB cap)
)

type opsPeerCtxKey int

const opsPeerContextKey = opsPeerCtxKey(0)

type opsPeerInfo struct {
	Label      string
	UID        uint32
	HasUID     bool
	CredFailed bool
}

func getOpsPeerInfo(ctx context.Context) opsPeerInfo {
	if v, ok := ctx.Value(opsPeerContextKey).(opsPeerInfo); ok && v.Label != "" {
		return v
	}
	return opsPeerInfo{Label: "unix"}
}

func isForbiddenSharedOpsSocketParentDir(parentDir string) bool {
	switch filepath.Clean(parentDir) {
	case "/", "/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/dev/shm",
		"/run", "/var/run", "/private/var/run", "/var", "/etc", "/root", "/home", "/usr", "/opt", ".":
		return true
	default:
		return false
	}
}

func containsControlChars(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// OpsSocketConfig configures the dedicated local-only Unix socket ops server.
type OpsSocketConfig struct {
	SocketPath           string
	Token                string
	ForbiddenReuseTokens map[string]string
	SocketMode           os.FileMode
}

// OpsSocketServer wraps an isolated HTTP-over-Unix-socket server for local ops.
type OpsSocketServer struct {
	Server     *http.Server
	Listener   net.Listener
	SocketPath string
	socketStat os.FileInfo
}

// ValidateOpsSocketConfig enforces fail-closed token, path, and secret-separation invariants.
func ValidateOpsSocketConfig(cfg OpsSocketConfig) (enabled bool, err error) {
	sock := strings.TrimSpace(cfg.SocketPath)
	tok := strings.TrimSpace(cfg.Token)
	if sock == "" && tok == "" {
		return false, nil
	}
	if sock == "" {
		return false, errors.New("ops_token is set but ops_socket_path is empty")
	}
	if tok == "" {
		return false, errors.New("ops_socket_path is set but ops_token is empty (refusing unauthenticated ops socket)")
	}
	if len(tok) < 16 {
		return false, errors.New("ops_token must be at least 16 characters")
	}
	cleanSock := filepath.Clean(sock)
	if !filepath.IsAbs(cleanSock) {
		return false, fmt.Errorf("ops_socket_path %q must be an absolute path", sock)
	}
	parentDir := filepath.Dir(cleanSock)
	if isForbiddenSharedOpsSocketParentDir(parentDir) {
		return false, fmt.Errorf("ops socket parent dir %q must be a dedicated subdirectory (never a shared system directory)", parentDir)
	}
	if len(cfg.ForbiddenReuseTokens) > 0 {
		names := make([]string, 0, len(cfg.ForbiddenReuseTokens))
		for k := range cfg.ForbiddenReuseTokens {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			other := strings.TrimSpace(cfg.ForbiddenReuseTokens[name])
			if other != "" && auth.EqualConstantTime(tok, other) {
				return false, fmt.Errorf("ops_token must not reuse %s", name)
			}
		}
	}
	return true, nil
}

// StartOpsUnixSocketServer binds an isolated Unix domain socket with restrictive
// permissions (0700 real directory + 0600 socket by default) and returns a ready server.
func StartOpsUnixSocketServer(cfg OpsSocketConfig, handler http.Handler) (*OpsSocketServer, error) {
	enabled, err := ValidateOpsSocketConfig(cfg)
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	if handler == nil {
		return nil, errors.New("ops socket handler is required")
	}
	sockPath := filepath.Clean(strings.TrimSpace(cfg.SocketPath))
	sockMode := cfg.SocketMode
	if sockMode == 0 {
		sockMode = 0o600
	}

	parentDir := filepath.Dir(sockPath)
	if isForbiddenSharedOpsSocketParentDir(parentDir) {
		return nil, fmt.Errorf("ops socket parent dir %q must be a dedicated subdirectory (never a shared system directory)", parentDir)
	}
	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return nil, fmt.Errorf("create ops socket dir %q: %w", parentDir, err)
	}
	dirFI, err := os.Lstat(parentDir)
	if err != nil {
		return nil, fmt.Errorf("lstat ops socket dir %q: %w", parentDir, err)
	}
	if dirFI.Mode()&os.ModeSymlink != 0 || !dirFI.IsDir() {
		return nil, fmt.Errorf("ops socket dir %q must be a real directory, not a symlink", parentDir)
	}
	if statT, ok := dirFI.Sys().(*syscall.Stat_t); ok {
		euid := uint32(os.Geteuid())
		if statT.Uid != euid && statT.Uid != 0 {
			return nil, fmt.Errorf("ops socket dir %q is owned by uid %d (expected %d or 0)", parentDir, statT.Uid, euid)
		}
	}
	// Enforce 0700 even if parentDir already existed (e.g. systemd RuntimeDirectory default 0755)
	// so there is zero bind-to-chmod permission window for non-root users.
	if err := os.Chmod(parentDir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod ops socket dir %q to 0700: %w", parentDir, err)
	}

	// Never blindly delete a symlink, regular file, or actively-listening/temporarily-busy socket.
	if fi, statErr := os.Lstat(sockPath); statErr == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to overwrite non-socket path %q (mode=%s)", sockPath, fi.Mode())
		}
		if probeConn, dialErr := net.DialTimeout("unix", sockPath, 200*time.Millisecond); dialErr == nil {
			_ = probeConn.Close()
			return nil, fmt.Errorf("ops socket %q is already in use by another live process", sockPath)
		} else if !errors.Is(dialErr, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("ops socket %q probe returned %v (refusing to unlink unless ECONNREFUSED)", sockPath, dialErr)
		}
		if err := os.Remove(sockPath); err != nil {
			return nil, fmt.Errorf("remove stale ops socket %q: %w", sockPath, err)
		}
	} else if !os.IsNotExist(statErr) {
		return nil, fmt.Errorf("stat ops socket %q: %w", sockPath, statErr)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %q: %w", sockPath, err)
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		// Prevent automatic blind unlink on Close so Shutdown can verify os.SameFile first.
		ul.SetUnlinkOnClose(false)
	}
	if err := os.Chmod(sockPath, sockMode); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod ops socket %q: %w", sockPath, err)
	}
	sockFI, err := os.Lstat(sockPath)
	if err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("lstat bound ops socket %q: %w", sockPath, err)
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      180 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return context.WithValue(ctx, opsPeerContextKey, extractUnixPeerCred(conn))
		},
	}

	return &OpsSocketServer{
		Server:     srv,
		Listener:   ln,
		SocketPath: sockPath,
		socketStat: sockFI,
	}, nil
}

// Serve runs the Unix socket server loop until closed.
func (s *OpsSocketServer) Serve() error {
	if s == nil || s.Server == nil || s.Listener == nil {
		return nil
	}
	return s.Server.Serve(s.Listener)
}

// Shutdown gracefully stops the Unix socket server and removes the socket file
// only if it still refers to the exact same inode we bound.
func (s *OpsSocketServer) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	var shutdownErr error
	if s.Server != nil {
		shutdownErr = s.Server.Shutdown(ctx)
	}
	if s.SocketPath != "" && s.socketStat != nil {
		if fi, err := os.Lstat(s.SocketPath); err == nil && fi.Mode()&os.ModeSocket != 0 && os.SameFile(s.socketStat, fi) {
			_ = os.Remove(s.SocketPath)
		}
	}
	return shutdownErr
}

type opsStatusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (r *opsStatusRecorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.status = code
		r.wroteHeader = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *opsStatusRecorder) Write(b []byte) (int, error) {
	if !r.wroteHeader {
		r.status = http.StatusOK
		r.wroteHeader = true
	}
	return r.ResponseWriter.Write(b)
}

func (r *opsStatusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

// opsRoutes mounts ONLY local admin ops endpoints on the Unix socket listener.
// Every /api/v1/admin/* route reuses the exact same SSOT handlers as the HTTPS console.
func (s *Server) opsRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ops/health", s.handleOpsHealth)
	passthrough := func(next http.HandlerFunc) http.HandlerFunc { return next }
	s.registerAdminRoutes(mux, passthrough, passthrough, passthrough)
	return s.opsAuthMiddleware(mux)
}

func (s *Server) decodeAdminJSON(r *http.Request, dst any) error {
	if principalFromRequest(r).Channel == "ops_unix" {
		return protocol.DecodeJSONStrict(r.Body, dst)
	}
	return protocol.DecodeJSON(r.Body, dst)
}

func (s *Server) writeAdminDecodeError(w http.ResponseWriter, r *http.Request, err error) {
	if principalFromRequest(r).Channel == "ops_unix" && err != nil {
		protocol.WriteError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	protocol.WriteError(w, http.StatusBadRequest, "invalid json")
}

func shouldAuditAdminRequest(r *http.Request, p consolePrincipal) bool {
	if !isSafeHTTPMethod(r.Method) {
		return true
	}
	// Audit sensitive GETs that can return one-time secrets (DeployTask.LocalToken).
	if r.Method == http.MethodGet &&
		strings.HasPrefix(r.URL.Path, "/api/v1/admin/deploy/tasks/") &&
		!p.ReadOnly && (!p.SSOAuth || p.SSORole == "super_admin") {
		return true
	}
	return false
}

func (s *Server) serveAndAuditAdmin(w http.ResponseWriter, r *http.Request, next http.Handler, p consolePrincipal, channel, actor, reason, peer string) {
	if !shouldAuditAdminRequest(r, p) {
		next.ServeHTTP(w, r)
		return
	}
	start := time.Now()
	rec := &opsStatusRecorder{ResponseWriter: w, status: http.StatusOK}
	next.ServeHTTP(rec, r)
	durMs := time.Since(start).Milliseconds()

	role := p.Role
	if p.SSORole != "" {
		role = p.SSORole
	}
	s.logger.Info("admin api audit",
		"channel", channel,
		"method", r.Method,
		"path", r.URL.Path,
		"actor", actor,
		"role", role,
		"reason", reason,
		"peer", peer,
		"status", rec.status,
		"duration_ms", durMs,
	)
	auditCtx, auditCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer auditCancel()
	if err := s.store.RecordAdminAuditLog(auditCtx, protocol.AdminAuditLogRecord{
		CreatedAt:  time.Now().UTC(),
		Channel:    channel,
		Actor:      actor,
		Role:       role,
		Reason:     reason,
		Peer:       peer,
		Method:     r.Method,
		Path:       r.URL.Path,
		Status:     rec.status,
		DurationMs: durMs,
	}); err != nil {
		s.logger.Warn("persist admin audit log failed", "channel", channel, "path", r.URL.Path, "actor", actor, "err", err)
	}
}

func (s *Server) opsAuthMiddleware(next http.Handler) http.Handler {
	expectedToken := strings.TrimSpace(s.cfg.OpsToken)
	euid := uint32(os.Geteuid())
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")

		peer := getOpsPeerInfo(r.Context())
		if peer.CredFailed || (peer.HasUID && peer.UID != 0 && peer.UID != euid) {
			protocol.WriteError(w, http.StatusForbidden, "peer uid not authorized for ops Unix socket")
			return
		}

		gotTok := strings.TrimSpace(r.Header.Get(protocol.HeaderOpsToken))
		if expectedToken == "" || gotTok == "" || !auth.EqualConstantTime(gotTok, expectedToken) {
			protocol.WriteError(w, http.StatusUnauthorized, "invalid or missing X-Ops-Token")
			return
		}

		rawActor := strings.TrimSpace(r.Header.Get(protocol.HeaderOpsActor))
		rawReason := strings.TrimSpace(r.Header.Get(protocol.HeaderOpsReason))
		safeMethod := isSafeHTTPMethod(r.Method)

		var actor string
		if safeMethod {
			if rawActor != "" {
				n := utf8.RuneCountInString(rawActor)
				if n < 2 || n > 128 || containsControlChars(rawActor) {
					protocol.WriteError(w, http.StatusBadRequest, "invalid X-Ops-Actor header (2..128 printable UTF-8 chars)")
					return
				}
				actor = rawActor
			} else {
				actor = peer.Label
			}
		} else {
			actorRunes := utf8.RuneCountInString(rawActor)
			if actorRunes < 2 || actorRunes > 128 || containsControlChars(rawActor) {
				protocol.WriteError(w, http.StatusBadRequest, "X-Ops-Actor header is required for mutations (2..128 printable UTF-8 chars)")
				return
			}
			reasonRunes := utf8.RuneCountInString(rawReason)
			if reasonRunes < 3 || reasonRunes > 256 || containsControlChars(rawReason) {
				protocol.WriteError(w, http.StatusBadRequest, "X-Ops-Reason header is required for mutations (3..256 printable UTF-8 chars)")
				return
			}
			actor = rawActor
			if r.URL.Path != "/api/v1/admin/releases" {
				r.Body = http.MaxBytesReader(w, r.Body, opsMaxBodyBytes)
			}
		}

		principal := consolePrincipal{
			Role:        protocol.AccountRoleAdmin,
			AccountID:   "ops:" + actor,
			AccountName: "ops:" + actor,
			TrustedIP:   false,
			SSOAuth:     false,
			ReadOnly:    false,
			SSORole:     "super_admin",
			Channel:     "ops_unix",
		}
		ctx := context.WithValue(r.Context(), principalCtxKey{}, principal)
		s.serveAndAuditAdmin(w, r.WithContext(ctx), next, principal, "ops_unix", actor, rawReason, peer.Label)
	})
}

type OpsHealthResp struct {
	Status              string `json:"status"`
	Version             string `json:"version"`
	OnlineANodes        int    `json:"online_a_nodes"`
	TotalANodes         int    `json:"total_a_nodes"`
	OnlineBNodes        int    `json:"online_b_nodes"`
	TotalBNodes         int    `json:"total_b_nodes"`
	NodeOfflineSec      int    `json:"node_offline_sec"`
	SSOOnlyAdminConsole bool   `json:"sso_only_admin_console"`
	OpsActor            string `json:"ops_actor"`
	OpsPeer             string `json:"ops_peer"`
}

func (s *Server) handleOpsHealth(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		protocol.WriteError(w, http.StatusServiceUnavailable, "store unavailable")
		return
	}
	aSnap, bSnap := s.hub.Snapshot()
	var totalA, onlineA, totalB, onlineB int
	for _, n := range nodes {
		switch n.Role {
		case protocol.RoleAgentA:
			totalA++
			if st, ok := aSnap[n.ID]; ok && s.hub.IsOnline(st.LastSeen) {
				onlineA++
			}
		case protocol.RoleAgentB:
			totalB++
			if st, ok := bSnap[n.ID]; ok && s.hub.IsOnline(st.LastSeen) {
				onlineB++
			}
		}
	}
	p := principalFromRequest(r)
	peer := getOpsPeerInfo(r.Context())
	protocol.WriteJSON(w, http.StatusOK, OpsHealthResp{
		Status:              "ok",
		Version:             version.Version,
		OnlineANodes:        onlineA,
		TotalANodes:         totalA,
		OnlineBNodes:        onlineB,
		TotalBNodes:         totalB,
		NodeOfflineSec:      s.cfg.NodeOfflineSec,
		SSOOnlyAdminConsole: s.cfg.SSOOnlyAdminConsole,
		OpsActor:            p.AccountName,
		OpsPeer:             peer.Label,
	})
}
