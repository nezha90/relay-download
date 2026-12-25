package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"relay-download/internal/protocol"
)

const (
	defaultOpsSocketPath = "/run/relay-center/ops.sock"
	defaultOpsEnvFile    = "/etc/relay/relay-ops.env"
)

type OpsClient struct {
	SocketPath string
	Token      string
	Actor      string
	Reason     string
	HTTPClient *http.Client
}

func NewOpsClient(socketPath, token, actor, reason string, timeout time.Duration) *OpsClient {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	return &OpsClient{
		SocketPath: socketPath,
		Token:      strings.TrimSpace(token),
		Actor:      strings.TrimSpace(actor),
		Reason:     strings.TrimSpace(reason),
		HTTPClient: &http.Client{
			Transport: tr,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// DoRaw sends an HTTP request over the local Unix domain socket and returns the status code and raw response body.
func (c *OpsClient) DoRaw(ctx context.Context, method, reqPath string, body []byte) (int, []byte, error) {
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://unix"+reqPath, bodyReader)
	if err != nil {
		return 0, nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set(protocol.HeaderOpsToken, c.Token)
	if c.Actor != "" {
		req.Header.Set(protocol.HeaderOpsActor, c.Actor)
	}
	if c.Reason != "" {
		req.Header.Set(protocol.HeaderOpsReason, c.Reason)
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("request %s %s via %s: %w", method, reqPath, c.SocketPath, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 400 {
		var errBody protocol.ErrorResp
		if json.Unmarshal(respBytes, &errBody) == nil && strings.TrimSpace(errBody.Error) != "" {
			return resp.StatusCode, respBytes, fmt.Errorf("HTTP %d: %s", resp.StatusCode, errBody.Error)
		}
		return resp.StatusCode, respBytes, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	return resp.StatusCode, respBytes, nil
}

// loadOpsToken resolves the ops token from explicit flag, env var, or env file
// (default /etc/relay/relay-ops.env) so operators never pass secrets on argv.
func loadOpsToken(flagToken, envFile string) (string, error) {
	if tok := strings.TrimSpace(flagToken); tok != "" {
		return tok, nil
	}
	if tok := strings.TrimSpace(os.Getenv("RELAY_OPS_INTERNAL_TOKEN")); tok != "" {
		return tok, nil
	}
	p := strings.TrimSpace(envFile)
	if p == "" {
		p = strings.TrimSpace(os.Getenv("RELAY_OPS_ENV_FILE"))
	}
	if p == "" {
		p = defaultOpsEnvFile
	}
	return parseKeyFromEnvFile(p, "RELAY_OPS_INTERNAL_TOKEN")
}

// loadOpsSocketPath resolves the Unix socket path from explicit flag, env var,
// or env file (RELAY_OPS_SOCKET_PATH), falling back to /run/relay-center/ops.sock.
func loadOpsSocketPath(flagSocket, envFile string) string {
	if s := strings.TrimSpace(flagSocket); s != "" {
		return s
	}
	if s := strings.TrimSpace(os.Getenv("RELAY_OPS_SOCKET_PATH")); s != "" {
		return s
	}
	p := strings.TrimSpace(envFile)
	if p == "" {
		p = strings.TrimSpace(os.Getenv("RELAY_OPS_ENV_FILE"))
	}
	if p == "" {
		p = defaultOpsEnvFile
	}
	if s, err := parseKeyFromEnvFile(p, "RELAY_OPS_SOCKET_PATH"); err == nil && s != "" {
		return s
	}
	return defaultOpsSocketPath
}

func parseKeyFromEnvFile(filePath, key string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", fmt.Errorf("open ops env file %q: %w", filePath, err)
	}
	defer f.Close()

	if fi, statErr := f.Stat(); statErr == nil {
		if !fi.Mode().IsRegular() {
			return "", fmt.Errorf("ops env file %q must be a regular file", filePath)
		}
		if perm := fi.Mode().Perm(); perm&0o077 != 0 {
			return "", fmt.Errorf("ops env file %q has insecure permissions %04o (must not be group/world accessible; chmod 600)", filePath, perm)
		}
	}

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if v != "" {
			return v, nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", fmt.Errorf("read ops env file %q: %w", filePath, err)
	}
	return "", fmt.Errorf("%s not found in %q", key, filePath)
}

func defaultActorName() string {
	if a := strings.TrimSpace(os.Getenv("RELAY_OPS_ACTOR")); a != "" {
		return a
	}
	if su := strings.TrimSpace(os.Getenv("SUDO_USER")); su != "" && su != "root" {
		return "sudo:" + su
	}
	if u := strings.TrimSpace(os.Getenv("USER")); u != "" {
		return "ssh:" + u
	}
	return fmt.Sprintf("uid:%d", os.Geteuid())
}

func validateOpsAPIPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", fmt.Errorf("--path is required")
	}
	if !utf8.ValidString(p) {
		return "", fmt.Errorf("invalid UTF-8 in --path")
	}
	if strings.ContainsAny(p, "#\\") || strings.HasPrefix(p, "//") {
		return "", fmt.Errorf("--path contains forbidden fragment, backslash, or scheme-relative prefix: %q", raw)
	}
	for _, r := range p {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", fmt.Errorf("invalid control or whitespace character in --path %q", raw)
		}
	}
	u, err := url.ParseRequestURI(p)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Fragment != "" {
		return "", fmt.Errorf("--path must be a relative API path without scheme/host/fragment, got %q", raw)
	}
	if !strings.HasPrefix(u.Path, "/") {
		return "", fmt.Errorf("--path must start with '/', got %q", raw)
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == ".." {
			return "", fmt.Errorf("--path must not contain '..' segments: %q", raw)
		}
	}
	cleanPath := path.Clean(u.Path)
	if !strings.HasPrefix(cleanPath, "/api/v1/admin/") && cleanPath != "/ops/health" {
		return "", fmt.Errorf("--path must target /api/v1/admin/* or /ops/health, got %q", raw)
	}
	if u.RawQuery != "" {
		return cleanPath + "?" + u.RawQuery, nil
	}
	return cleanPath, nil
}
