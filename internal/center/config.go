package center

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"relay-download/internal/auth"
)

type Config struct {
	Listen            string   `yaml:"listen"`
	TLSCert           string   `yaml:"tls_cert"`
	TLSKey            string   `yaml:"tls_key"`
	CACert            string   `yaml:"ca_cert"`
	CAKey             string   `yaml:"ca_key"`              // optional: required for one-click A node TLS cert issuance
	PublicURL         string   `yaml:"public_url"`          // optional: e.g. "https://5.6.7.8:8440", written into deployed agents
	ReleasesDir       string   `yaml:"releases_dir"`        // directory storing uploaded agent binaries
	SSHKeyPath        string   `yaml:"ssh_key_path"`        // optional: default SSH private key path on Center host
	DBPath            string   `yaml:"db_path"`
	JWTSecret         string   `yaml:"jwt_secret"`
	CenterSecret      string   `yaml:"center_secret"`
	AdminToken           string   `yaml:"admin_token"`
	InternalToken        string   `yaml:"internal_token"`          // optional: shared secret for /api/v1/internal/* (falls back to admin_token when empty)
	AdminTrustedCIDRs    []string `yaml:"admin_trusted_cidrs"`     // optional: direct client IPs or CIDRs granted passwordless admin console access
	InternalTrustedCIDRs []string `yaml:"internal_trusted_cidrs"`  // optional: IPs/CIDRs permitted for /api/v1/internal/* without token (defaults to admin_trusted_cidrs when empty)
	SSOProxyCIDRs        []string `yaml:"sso_proxy_cidrs"`         // optional: reverse-proxy IPs trusted to pass X-Titan-Auth-* headers with X-Relay-SSO-Secret
	SSOProxySecret       string   `yaml:"sso_proxy_secret"`        // required when sso_proxy_cidrs is set: shared secret sent by SSO reverse proxy
	SSOOnlyAdminConsole  bool     `yaml:"sso_only_admin_console"`  // when true, disables legacy static admin_token & admin_trusted_cidrs on /api/v1/admin/* (customer tokens & /api/v1/internal/* unaffected)
	SSOLoginURL          string   `yaml:"sso_login_url"`           // optional: public SSO URL (e.g. "https://www.encaqad653.com/relay/") used for strict origin check & direct-access hint
	OpsSocketPath        string   `yaml:"ops_socket_path"`         // optional: dedicated local-only Unix socket path (also loaded from RELAY_OPS_SOCKET_PATH)
	OpsToken             string   `yaml:"ops_token"`               // required when ops_socket_path is set (also loaded from RELAY_OPS_INTERNAL_TOKEN); must be >=16 chars and distinct from all other secrets
	NodeOfflineSec       int      `yaml:"node_offline_sec"`
	JWTTTLSec            int      `yaml:"jwt_ttl_sec"`
}

func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse center config: %w", err)
	}
	cfg.ApplyEnvDefaults()
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ApplyEnvDefaults populates optional local ops Unix socket settings from environment
// variables when omitted from center.yaml, keeping ops credentials isolated in a
// dedicated 0600 env file (e.g. /etc/relay/relay-ops.env).
func (c *Config) ApplyEnvDefaults() {
	if strings.TrimSpace(c.OpsSocketPath) == "" {
		c.OpsSocketPath = strings.TrimSpace(os.Getenv("RELAY_OPS_SOCKET_PATH"))
	}
	if strings.TrimSpace(c.OpsToken) == "" {
		c.OpsToken = strings.TrimSpace(os.Getenv("RELAY_OPS_INTERNAL_TOKEN"))
	}
}

func (c *Config) ApplyDefaults() {
	if c.Listen == "" {
		c.Listen = "0.0.0.0:8440"
	}
	if c.DBPath == "" {
		c.DBPath = "./data-center/center.db"
	}
	if c.ReleasesDir == "" {
		c.ReleasesDir = "./data-center/releases"
	}
	if c.NodeOfflineSec <= 0 {
		c.NodeOfflineSec = 20
	}
	if c.JWTTTLSec <= 0 {
		c.JWTTTLSec = 900 // 15 minutes
	}
}

func (c *Config) Validate() error {
	if c.TLSCert == "" || c.TLSKey == "" {
		return errors.New("tls_cert and tls_key are required")
	}
	if c.JWTSecret == "" {
		return errors.New("jwt_secret is required")
	}
	if c.CenterSecret == "" {
		return errors.New("center_secret is required")
	}
	if c.AdminToken == "" {
		return errors.New("admin_token is required")
	}
	adminPrefixes, err := c.ParseAdminTrustedPrefixes()
	if err != nil {
		return err
	}
	if _, err := c.ParseInternalTrustedPrefixes(); err != nil {
		return err
	}
	ssoPrefixes, err := c.ParseSSOProxyPrefixes()
	if err != nil {
		return err
	}
	if len(ssoPrefixes) > 0 && strings.TrimSpace(c.SSOProxySecret) == "" {
		return errors.New("sso_proxy_secret is required when sso_proxy_cidrs is configured")
	}
	if c.SSOOnlyAdminConsole && (len(ssoPrefixes) == 0 || strings.TrimSpace(c.SSOProxySecret) == "") {
		return errors.New("sso_only_admin_console requires both sso_proxy_cidrs and sso_proxy_secret")
	}
	for _, sp := range ssoPrefixes {
		for _, ap := range adminPrefixes {
			if sp.Overlaps(ap) {
				return fmt.Errorf("sso_proxy_cidrs entry %q must not overlap admin_trusted_cidrs entry %q", sp.String(), ap.String())
			}
		}
	}
	if rawSSOURL := strings.TrimSpace(c.SSOLoginURL); rawSSOURL != "" {
		u, uerr := url.Parse(rawSSOURL)
		if uerr != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil {
			return fmt.Errorf("sso_login_url must be a valid https:// URL without userinfo")
		}
	}
	if len(ssoPrefixes) > 0 {
		rawPub := strings.TrimSpace(c.PublicURL)
		u, uerr := url.Parse(rawPub)
		if rawPub == "" || uerr != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil {
			return fmt.Errorf("public_url must be a valid https:// URL when sso_proxy_cidrs is configured")
		}
	}
	if intTok := strings.TrimSpace(c.InternalToken); intTok != "" {
		if c.SSOOnlyAdminConsole && auth.EqualConstantTime(intTok, strings.TrimSpace(c.AdminToken)) {
			return errors.New("internal_token must not reuse admin_token when sso_only_admin_console is enabled")
		}
		for name, other := range map[string]string{
			"sso_proxy_secret": c.SSOProxySecret,
			"jwt_secret":       c.JWTSecret,
			"center_secret":    c.CenterSecret,
		} {
			if o := strings.TrimSpace(other); o != "" && auth.EqualConstantTime(intTok, o) {
				return fmt.Errorf("internal_token must not reuse %s", name)
			}
		}
	}
	if _, err := ValidateOpsSocketConfig(c.opsSocketConfig()); err != nil {
		return err
	}
	return nil
}

func (c *Config) opsSocketConfig() OpsSocketConfig {
	return OpsSocketConfig{
		SocketPath: c.OpsSocketPath,
		Token:      c.OpsToken,
		ForbiddenReuseTokens: map[string]string{
			"admin_token":      c.AdminToken,
			"internal_token":   c.InternalToken,
			"center_secret":    c.CenterSecret,
			"jwt_secret":       c.JWTSecret,
			"sso_proxy_secret": c.SSOProxySecret,
		},
	}
}

func parseCIDRList(rawList []string, fieldName string) ([]netip.Prefix, error) {
	if len(rawList) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(rawList))
	for _, raw := range rawList {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid %s entry %q: %w", fieldName, raw, err)
			}
			out = append(out, pfx.Masked())
		} else {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("invalid %s entry %q: %w", fieldName, raw, err)
			}
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out, nil
}

func (c *Config) ParseAdminTrustedPrefixes() ([]netip.Prefix, error) {
	return parseCIDRList(c.AdminTrustedCIDRs, "admin_trusted_cidrs")
}

func (c *Config) ParseInternalTrustedPrefixes() ([]netip.Prefix, error) {
	return parseCIDRList(c.InternalTrustedCIDRs, "internal_trusted_cidrs")
}

func (c *Config) ParseSSOProxyPrefixes() ([]netip.Prefix, error) {
	return parseCIDRList(c.SSOProxyCIDRs, "sso_proxy_cidrs")
}

func (c *Config) NodeOfflineTimeout() time.Duration {
	return time.Duration(c.NodeOfflineSec) * time.Second
}

func (c *Config) JWTTTL() time.Duration {
	return time.Duration(c.JWTTTLSec) * time.Second
}
