package config

import (
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultUpstreamForbiddenCIDRs blocks loopback, private RFC1918, link-local, and unique-local ranges
// when TrustedProxyMode is enabled.
var DefaultUpstreamForbiddenCIDRs = []string{
	"127.0.0.0/8",
	"::1/128",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
	"fc00::/7",
	"fe80::/10",
	"0.0.0.0/8",
}

// Config holds runtime configuration for GitGateway services.
type Config struct {
	ProxyAddr                  string
	SSHAddr                    string
	AdminAddr                  string
	PublicHost                 string
	DataDir                    string
	WebDistDir                 string
	CorpDomains                []string
	MaxInspectBytes            int64
	UpstreamInsecureSkipVerify bool
	UpstreamSSHFallbackKey     string
	TrustedProxyMode           bool
	UpstreamForbiddenCIDRs     []string
	AdminAllowedOrigin         string
}

// Default returns a Config populated with defaults and environment overrides.
func Default() *Config {
	trustedProxy := envBoolOr("GITGW_TRUSTED_PROXY_MODE", false)
	cfg := &Config{
		ProxyAddr:                  envOr("GITGW_PROXY_ADDR", ":8080"),
		SSHAddr:                    envOr("GITGW_SSH_ADDR", ":2222"),
		AdminAddr:                  envOr("GITGW_ADMIN_ADDR", ":9090"),
		PublicHost:                 envOr("GITGW_PUBLIC_HOST", "127.0.0.1"),
		DataDir:                    envOr("GITGW_DATA_DIR", "./data"),
		WebDistDir:                 envOr("GITGW_WEB_DIST", "./web/dist"),
		CorpDomains:                splitCSV(envOr("GITGW_CORP_DOMAINS", "corp.com,company.com,internal.local")),
		MaxInspectBytes:            envInt64Or("GITGW_MAX_INSPECT_BYTES", 64*1024*1024),
		UpstreamInsecureSkipVerify: envBoolOr("GITGW_UPSTREAM_INSECURE", false),
		UpstreamSSHFallbackKey:     envOr("GITGW_UPSTREAM_SSH_FALLBACK_KEY", ""),
		TrustedProxyMode:           trustedProxy,
		UpstreamForbiddenCIDRs:     resolveForbiddenCIDRs(trustedProxy, envOr("GITGW_UPSTREAM_FORBIDDEN_CIDRS", "")),
		AdminAllowedOrigin:         envOr("GITGW_ADMIN_ALLOWED_ORIGIN", ""),
	}
	return cfg
}

// ParseFlags binds CLI flags to a Default config and parses os.Args[1:].
func ParseFlags(args []string) (*Config, error) {
	cfg := Default()
	fs := flag.NewFlagSet("gitgw", flag.ContinueOnError)
	var corpDomainsStr string
	upstreamForbiddenStr := envOr("GITGW_UPSTREAM_FORBIDDEN_CIDRS", "")
	fs.StringVar(&cfg.ProxyAddr, "proxy-addr", cfg.ProxyAddr, "HTTPS MITM explicit proxy listen address")
	fs.StringVar(&cfg.SSHAddr, "ssh-addr", cfg.SSHAddr, "SSH Git bastion listen address")
	fs.StringVar(&cfg.AdminAddr, "admin-addr", cfg.AdminAddr, "Management console & API listen address")
	fs.StringVar(&cfg.PublicHost, "public-host", cfg.PublicHost, "Gateway host/IP advertised in endpoint rollout scripts")
	fs.StringVar(&cfg.DataDir, "data-dir", cfg.DataDir, "Directory for SQLite database and generated certificates")
	fs.StringVar(&cfg.WebDistDir, "web-dist", cfg.WebDistDir, "Directory containing built React web console assets")
	fs.StringVar(&corpDomainsStr, "corp-domains", strings.Join(cfg.CorpDomains, ","), "Comma-separated corporate email domains")
	fs.Int64Var(&cfg.MaxInspectBytes, "max-inspect-bytes", cfg.MaxInspectBytes, "Max push body bytes captured for packfile inspection")
	fs.BoolVar(&cfg.UpstreamInsecureSkipVerify, "upstream-insecure-skip-verify", cfg.UpstreamInsecureSkipVerify, "Skip TLS verification to upstream servers (local tests only)")
	fs.StringVar(&cfg.UpstreamSSHFallbackKey, "upstream-ssh-fallback-key", cfg.UpstreamSSHFallbackKey, "Optional SSH private key path when client has no SSH agent")
	fs.BoolVar(&cfg.TrustedProxyMode, "trusted-proxy-mode", cfg.TrustedProxyMode, "Enable trusted linkage proxy mode (for isolated ssserver loopback/VPC entry only)")
	fs.StringVar(&upstreamForbiddenStr, "upstream-forbidden-cidrs", upstreamForbiddenStr, "Comma-separated forbidden upstream CIDRs in trusted proxy mode (or 'none')")
	fs.StringVar(&cfg.AdminAllowedOrigin, "admin-allowed-origin", cfg.AdminAllowedOrigin, "Optional explicit CORS origin for management API (disabled by default)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	cfg.CorpDomains = splitCSV(corpDomainsStr)
	cfg.UpstreamForbiddenCIDRs = resolveForbiddenCIDRs(cfg.TrustedProxyMode, upstreamForbiddenStr)
	return cfg, nil
}

func resolveForbiddenCIDRs(trustedProxy bool, raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if strings.EqualFold(trimmed, "none") {
		return nil
	}
	if trimmed != "" {
		return splitCSV(trimmed)
	}
	if trustedProxy {
		return append([]string(nil), DefaultUpstreamForbiddenCIDRs...)
	}
	return nil
}

// CertsDir returns the subdirectory storing CA and SSH host keys.
func (c *Config) CertsDir() string {
	return filepath.Join(c.DataDir, "certs")
}

// DBPath returns the SQLite database file path.
func (c *Config) DBPath() string {
	return filepath.Join(c.DataDir, "gitgw.db")
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt64Or(key string, fallback int64) int64 {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}

func envBoolOr(key string, fallback bool) bool {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return fallback
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		p := strings.TrimSpace(strings.ToLower(part))
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
