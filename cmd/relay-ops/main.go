package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"relay-download/internal/protocol"
	"relay-download/internal/version"
)

type globalFlags struct {
	Socket    string
	Token     string
	TokenFile string
	Actor     string
	Reason    string
	Timeout   time.Duration
}

func addGlobalFlags(fs *flag.FlagSet, g *globalFlags) {
	fs.StringVar(&g.Socket, "socket", "", "Path to relay-center ops Unix socket (defaults to RELAY_OPS_SOCKET_PATH or /run/relay-center/ops.sock)")
	fs.StringVar(&g.Token, "token", "", "Ops token (prefer RELAY_OPS_INTERNAL_TOKEN or --token-file)")
	fs.StringVar(&g.TokenFile, "token-file", "", "Env file containing RELAY_OPS_INTERNAL_TOKEN (default /etc/relay/relay-ops.env)")
	fs.StringVar(&g.Actor, "actor", defaultActorName(), "Caller identity for X-Ops-Actor audit header")
	fs.StringVar(&g.Reason, "reason", "", "Operator reason for X-Ops-Reason audit header (required for mutations)")
	fs.DurationVar(&g.Timeout, "timeout", 60*time.Second, "Per-request HTTP timeout")
}

func main() {
	if err := runCLI(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		os.Exit(1)
	}
}

func runCLI(args []string, out io.Writer) error {
	if len(args) < 1 {
		printUsage(os.Stderr)
		return fmt.Errorf("missing command")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch args[0] {
	case "version", "-version", "--version":
		fmt.Fprintln(out, version.String("relay-ops"))
		return nil
	case "-h", "--help", "help":
		printUsage(out)
		return nil
	case "ping":
		return runSimpleGET(ctx, "ping", "/ops/health", args[1:], out)
	case "overview":
		return runOverview(ctx, args[1:], out)
	case "nodes":
		return runNodes(ctx, args[1:], out)
	case "disks":
		return runDisks(ctx, args[1:], out)
	case "projects":
		return runSimpleGET(ctx, "projects", "/api/v1/admin/projects", args[1:], out)
	case "accounts":
		return runSimpleGET(ctx, "accounts", "/api/v1/admin/accounts", args[1:], out)
	case "releases":
		return runSimpleGET(ctx, "releases", "/api/v1/admin/releases", args[1:], out)
	case "audit":
		return runAudit(ctx, args[1:], out)
	case "stats":
		if len(args) < 2 {
			printUsage(os.Stderr)
			return fmt.Errorf("missing stats subcommand (intervals|daily)")
		}
		switch args[1] {
		case "intervals":
			return runStatsIntervals(ctx, args[2:], out)
		case "daily":
			return runStatsDaily(ctx, args[2:], out)
		default:
			return fmt.Errorf("unknown stats subcommand %q (expected intervals|daily)", args[1])
		}
	case "api":
		return runRawAPI(ctx, args[1:], out)
	default:
		printUsage(os.Stderr)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `relay-ops — Local Unix Socket admin ops CLI for relay-center

Commands:
  relay-ops version
  relay-ops ping
  relay-ops overview [--hours 24] [--bucket-minutes 30] [--project-id <id>] [--a-node-id <id>] [--b-node-id <id>]
  relay-ops nodes [--hours 24] [--role agent_a|agent_b]
  relay-ops disks --node-id <id>
  relay-ops projects
  relay-ops accounts
  relay-ops releases
  relay-ops audit [--limit 50]
  relay-ops stats intervals [--hours 24] [--bucket-minutes 30] [--project-id <id>] [--a-node-id <id>] [--b-node-id <id>]
  relay-ops stats daily [--days 14] [--project-id <id>]
  relay-ops api [--method GET|POST|PUT|DELETE] --path </api/v1/admin/...> [--data '<json>' | --data-file <path>] [--reason <text>]`)
}

func rejectExtraArgs(fs *flag.FlagSet) error {
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %s (all options must use --flag syntax)", strings.Join(fs.Args(), " "))
	}
	return nil
}

func makeClient(g globalFlags, requireReason bool) (*OpsClient, error) {
	if strings.TrimSpace(g.Token) != "" {
		fmt.Fprintln(os.Stderr, "WARN: passing --token on command line exposes secrets in process argv; prefer --token-file or RELAY_OPS_INTERNAL_TOKEN")
	}
	tok, err := loadOpsToken(g.Token, g.TokenFile)
	if err != nil {
		return nil, err
	}
	if requireReason && strings.TrimSpace(g.Reason) == "" {
		return nil, fmt.Errorf("--reason is required for mutating operations")
	}
	sockPath := loadOpsSocketPath(g.Socket, g.TokenFile)
	return NewOpsClient(sockPath, tok, g.Actor, g.Reason, g.Timeout), nil
}

func writePrettyJSON(w io.Writer, status int, raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		fmt.Fprintf(w, "{\"status\": %d}\n", status)
		return nil
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, trimmed, "", "  "); err == nil {
		_, err = fmt.Fprintln(w, buf.String())
		return err
	}
	_, err := fmt.Fprintln(w, string(trimmed))
	return err
}

func runSimpleGET(ctx context.Context, name, endpoint string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	var g globalFlags
	addGlobalFlags(fs, &g)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}
	c, err := makeClient(g, false)
	if err != nil {
		return err
	}
	status, body, err := c.DoRaw(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	return writePrettyJSON(out, status, body)
}

func buildIntervalQueryPath(base string, hours, bucketMinutes int, projectID, aNodeID, bNodeID string) string {
	q := url.Values{}
	if hours > 0 {
		q.Set("hours", strconv.Itoa(hours))
	}
	if bucketMinutes > 0 {
		q.Set("bucket_min", strconv.Itoa(bucketMinutes))
	}
	if s := strings.TrimSpace(projectID); s != "" {
		q.Set("project", s)
	}
	if s := strings.TrimSpace(aNodeID); s != "" {
		q.Set("a_node", s)
	}
	if s := strings.TrimSpace(bNodeID); s != "" {
		q.Set("b_node", s)
	}
	if enc := q.Encode(); enc != "" {
		return base + "?" + enc
	}
	return base
}

func runOverview(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("overview", flag.ContinueOnError)
	var g globalFlags
	var hours, bucketMinutes int
	var projectID, aNodeID, bNodeID string
	addGlobalFlags(fs, &g)
	fs.IntVar(&hours, "hours", 0, "Stats window in hours")
	fs.IntVar(&bucketMinutes, "bucket-minutes", 0, "Interval bucket size in minutes")
	fs.StringVar(&projectID, "project-id", "", "Filter by project ID")
	fs.StringVar(&aNodeID, "a-node-id", "", "Filter by Agent A node ID")
	fs.StringVar(&bNodeID, "b-node-id", "", "Filter by Agent B node ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}
	c, err := makeClient(g, false)
	if err != nil {
		return err
	}
	endpoint := buildIntervalQueryPath("/api/v1/admin/overview", hours, bucketMinutes, projectID, aNodeID, bNodeID)
	status, body, err := c.DoRaw(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	return writePrettyJSON(out, status, body)
}

func runNodes(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("nodes", flag.ContinueOnError)
	var g globalFlags
	var hours int
	var role string
	addGlobalFlags(fs, &g)
	fs.IntVar(&hours, "hours", 0, "Stats window in hours")
	fs.StringVar(&role, "role", "", "Optional role filter (agent_a or agent_b)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}
	role = strings.TrimSpace(role)
	if role != "" && role != protocol.RoleAgentA && role != protocol.RoleAgentB {
		return fmt.Errorf("--role must be %q or %q, got %q", protocol.RoleAgentA, protocol.RoleAgentB, role)
	}
	c, err := makeClient(g, false)
	if err != nil {
		return err
	}
	endpoint := "/api/v1/admin/nodes"
	if hours > 0 {
		endpoint += "?hours=" + strconv.Itoa(hours)
	}
	status, body, err := c.DoRaw(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	if role != "" {
		var items []json.RawMessage
		if err := json.Unmarshal(body, &items); err != nil {
			return fmt.Errorf("decode nodes list: %w", err)
		}
		filtered := make([]json.RawMessage, 0, len(items))
		for _, raw := range items {
			var meta struct {
				Role string `json:"role"`
			}
			if json.Unmarshal(raw, &meta) == nil && meta.Role == role {
				filtered = append(filtered, raw)
			}
		}
		body, err = json.Marshal(filtered)
		if err != nil {
			return err
		}
	}
	return writePrettyJSON(out, status, body)
}

func runDisks(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("disks", flag.ContinueOnError)
	var g globalFlags
	var nodeID string
	addGlobalFlags(fs, &g)
	fs.StringVar(&nodeID, "node-id", "", "Node ID to inspect disks for (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" || strings.Contains(nodeID, "/") || nodeID == "." || nodeID == ".." {
		return fmt.Errorf("--node-id is required and must be a valid node ID")
	}
	c, err := makeClient(g, false)
	if err != nil {
		return err
	}
	endpoint := "/api/v1/admin/nodes/" + url.PathEscape(nodeID) + "/disks"
	status, body, err := c.DoRaw(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	return writePrettyJSON(out, status, body)
}

func runAudit(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	var g globalFlags
	var limit int
	addGlobalFlags(fs, &g)
	fs.IntVar(&limit, "limit", 50, "Maximum number of audit entries to return (1..500)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}
	c, err := makeClient(g, false)
	if err != nil {
		return err
	}
	endpoint := "/api/v1/admin/audit-logs"
	if limit > 0 {
		endpoint += "?limit=" + strconv.Itoa(limit)
	}
	status, body, err := c.DoRaw(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	return writePrettyJSON(out, status, body)
}

func runStatsIntervals(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("stats intervals", flag.ContinueOnError)
	var g globalFlags
	var hours, bucketMinutes int
	var projectID, aNodeID, bNodeID string
	addGlobalFlags(fs, &g)
	fs.IntVar(&hours, "hours", 0, "Stats window in hours")
	fs.IntVar(&bucketMinutes, "bucket-minutes", 0, "Interval bucket size in minutes")
	fs.StringVar(&projectID, "project-id", "", "Filter by project ID")
	fs.StringVar(&aNodeID, "a-node-id", "", "Filter by Agent A node ID")
	fs.StringVar(&bNodeID, "b-node-id", "", "Filter by Agent B node ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}
	c, err := makeClient(g, false)
	if err != nil {
		return err
	}
	endpoint := buildIntervalQueryPath("/api/v1/admin/stats/intervals", hours, bucketMinutes, projectID, aNodeID, bNodeID)
	status, body, err := c.DoRaw(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	return writePrettyJSON(out, status, body)
}

func runStatsDaily(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("stats daily", flag.ContinueOnError)
	var g globalFlags
	var days int
	var projectID string
	addGlobalFlags(fs, &g)
	fs.IntVar(&days, "days", 0, "Number of days to return")
	fs.StringVar(&projectID, "project-id", "", "Filter by project ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}
	c, err := makeClient(g, false)
	if err != nil {
		return err
	}
	q := url.Values{}
	if days > 0 {
		q.Set("days", strconv.Itoa(days))
	}
	if s := strings.TrimSpace(projectID); s != "" {
		q.Set("project", s)
	}
	endpoint := "/api/v1/admin/stats/daily"
	if enc := q.Encode(); enc != "" {
		endpoint += "?" + enc
	}
	status, body, err := c.DoRaw(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	return writePrettyJSON(out, status, body)
}

func runRawAPI(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("api", flag.ContinueOnError)
	var g globalFlags
	var method, reqPath, data, dataFile string
	addGlobalFlags(fs, &g)
	fs.StringVar(&method, "method", http.MethodGet, "HTTP method (GET, HEAD, POST, PUT, DELETE)")
	fs.StringVar(&reqPath, "path", "", "API path under /api/v1/admin/* or /ops/health (query string allowed)")
	fs.StringVar(&data, "data", "", "Inline JSON request body")
	fs.StringVar(&dataFile, "data-file", "", "Path to JSON request body file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete:
	default:
		return fmt.Errorf("unsupported --method %q (allowed: GET, HEAD, POST, PUT, DELETE)", method)
	}
	cleanPath, err := validateOpsAPIPath(reqPath)
	if err != nil {
		return err
	}
	if strings.TrimSpace(data) != "" && strings.TrimSpace(dataFile) != "" {
		return fmt.Errorf("--data and --data-file are mutually exclusive")
	}
	isMutating := method != http.MethodGet && method != http.MethodHead
	if !isMutating && (strings.TrimSpace(data) != "" || strings.TrimSpace(dataFile) != "") {
		return fmt.Errorf("--data / --data-file cannot be used with %s (did you forget --method POST|PUT?)", method)
	}
	var payload []byte
	if strings.TrimSpace(dataFile) != "" {
		payload, err = os.ReadFile(strings.TrimSpace(dataFile))
		if err != nil {
			return fmt.Errorf("read --data-file: %w", err)
		}
	} else if data != "" {
		payload = []byte(data)
	}
	c, err := makeClient(g, isMutating)
	if err != nil {
		return err
	}
	status, body, err := c.DoRaw(ctx, method, cleanPath, payload)
	if err != nil {
		return err
	}
	return writePrettyJSON(out, status, body)
}
