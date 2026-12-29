package config

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

const (
	DefaultRecordType      = "A"
	DefaultWarnLatencyMs   = 300
	DefaultTimeoutSeconds  = 5
	DefaultCooldownMinutes = 30
	MaxResolvers           = 20
	MaxDomains             = 50
	MaxProbePairs          = 100
)

// ResolverTarget represents a validated DNS resolver endpoint.
type ResolverTarget struct {
	Raw     string `json:"raw"`
	Host    string `json:"host"`
	Port    string `json:"port"`
	Address string `json:"address"`
}

// Config is the validated plugin configuration.
type Config struct {
	Resolvers             []ResolverTarget
	Domains               []string
	RecordType            string
	WarnLatencyMs         int
	TimeoutSeconds        int
	CooldownMinutes       int
	NotifyOnAlert         bool
	AllowPrivateResolvers bool
}

// ParseAndValidate converts a raw JSON config map into a validated Config.
func ParseAndValidate(raw map[string]any) (Config, error) {
	cfg := Config{
		RecordType:            DefaultRecordType,
		WarnLatencyMs:         DefaultWarnLatencyMs,
		TimeoutSeconds:        DefaultTimeoutSeconds,
		CooldownMinutes:       DefaultCooldownMinutes,
		NotifyOnAlert:         true,
		AllowPrivateResolvers: false,
	}

	if raw == nil {
		return cfg, errors.New("config is required: resolvers and domains must not be empty")
	}

	resolversRaw, ok := raw["resolvers"].(string)
	if !ok || strings.TrimSpace(resolversRaw) == "" {
		return cfg, errors.New("resolvers is required and must be a non-empty string")
	}
	resolvers, err := ParseResolvers(resolversRaw)
	if err != nil {
		return cfg, err
	}
	cfg.Resolvers = resolvers

	domainsRaw, ok := raw["domains"].(string)
	if !ok || strings.TrimSpace(domainsRaw) == "" {
		return cfg, errors.New("domains is required and must be a non-empty string")
	}
	domains, err := ParseDomains(domainsRaw)
	if err != nil {
		return cfg, err
	}
	cfg.Domains = domains

	if len(cfg.Resolvers)*len(cfg.Domains) > MaxProbePairs {
		return cfg, fmt.Errorf("too many resolver/domain combinations (%d, max %d)", len(cfg.Resolvers)*len(cfg.Domains), MaxProbePairs)
	}

	if v, exists := raw["record_type"]; exists && v != nil {
		s, ok := v.(string)
		if !ok {
			return cfg, errors.New("record_type must be a string")
		}
		rt := strings.ToUpper(strings.TrimSpace(s))
		switch rt {
		case "A", "AAAA", "BOTH":
			cfg.RecordType = rt
		default:
			return cfg, fmt.Errorf("record_type must be one of A, AAAA, BOTH (got %q)", s)
		}
	}

	if v, exists := raw["warn_latency_ms"]; exists && v != nil {
		n, err := toInt(v, "warn_latency_ms")
		if err != nil {
			return cfg, err
		}
		cfg.WarnLatencyMs = n
	}
	if cfg.WarnLatencyMs < 10 || cfg.WarnLatencyMs > 10000 {
		return cfg, fmt.Errorf("warn_latency_ms must be between 10 and 10000 (got %d)", cfg.WarnLatencyMs)
	}

	if v, exists := raw["timeout_seconds"]; exists && v != nil {
		n, err := toInt(v, "timeout_seconds")
		if err != nil {
			return cfg, err
		}
		cfg.TimeoutSeconds = n
	}
	if cfg.TimeoutSeconds < 1 || cfg.TimeoutSeconds > 15 {
		return cfg, fmt.Errorf("timeout_seconds must be between 1 and 15 (got %d)", cfg.TimeoutSeconds)
	}

	if v, exists := raw["cooldown_minutes"]; exists && v != nil {
		n, err := toInt(v, "cooldown_minutes")
		if err != nil {
			return cfg, err
		}
		cfg.CooldownMinutes = n
	}
	if cfg.CooldownMinutes < 0 || cfg.CooldownMinutes > 10080 {
		return cfg, fmt.Errorf("cooldown_minutes must be between 0 and 10080 (got %d)", cfg.CooldownMinutes)
	}

	if v, exists := raw["notify_on_alert"]; exists && v != nil {
		b, ok := v.(bool)
		if !ok {
			return cfg, errors.New("notify_on_alert must be a boolean")
		}
		cfg.NotifyOnAlert = b
	}

	if v, exists := raw["allow_private_resolvers"]; exists && v != nil {
		b, ok := v.(bool)
		if !ok {
			return cfg, errors.New("allow_private_resolvers must be a boolean")
		}
		cfg.AllowPrivateResolvers = b
	}

	// Accept Core-managed secret handoff field plugin_token without storing or logging its value.
	if v, exists := raw["plugin_token"]; exists && v != nil {
		if _, ok := v.(string); !ok {
			return cfg, errors.New("plugin_token must be a string")
		}
	}

	return cfg, nil
}

// ParseResolvers splits and validates a comma/newline-separated resolver list.
func ParseResolvers(input string) ([]ResolverTarget, error) {
	parts := strings.FieldsFunc(input, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	})

	seen := make(map[string]struct{}, len(parts))
	out := make([]ResolverTarget, 0, len(parts))
	for _, p := range parts {
		token := strings.TrimSpace(p)
		if token == "" {
			continue
		}
		r, err := parseSingleResolver(token)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[r.Address]; dup {
			continue
		}
		seen[r.Address] = struct{}{}
		out = append(out, r)
		if len(out) > MaxResolvers {
			return nil, fmt.Errorf("too many resolvers (max %d)", MaxResolvers)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("resolvers must contain at least one valid resolver")
	}
	return out, nil
}

func parseSingleResolver(token string) (ResolverTarget, error) {
	for _, r := range token {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ResolverTarget{}, errors.New("resolver contains illegal whitespace or control characters")
		}
	}
	if strings.Contains(token, "@") {
		return ResolverTarget{}, errors.New("resolver must not contain userinfo credentials")
	}
	if strings.Contains(token, "://") || strings.ContainsAny(token, "/?#\\") {
		return ResolverTarget{}, errors.New("resolver must be host[:port] or IP[:port] without scheme or path")
	}

	host, port, err := splitHostPortDefault(token, "53")
	if err != nil {
		return ResolverTarget{}, err
	}

	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return ResolverTarget{}, fmt.Errorf("invalid resolver port %q", port)
	}

	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if err := validateHostOrIP(host); err != nil {
		return ResolverTarget{}, err
	}

	addr := net.JoinHostPort(host, strconv.Itoa(portNum))
	return ResolverTarget{
		Raw:     token,
		Host:    host,
		Port:    strconv.Itoa(portNum),
		Address: addr,
	}, nil
}

// ParseDomains splits and validates a comma/newline-separated domain list.
func ParseDomains(input string) ([]string, error) {
	parts := strings.FieldsFunc(input, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	})

	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		token := strings.TrimSpace(p)
		if token == "" {
			continue
		}
		domain, err := parseSingleDomain(token)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[domain]; dup {
			continue
		}
		seen[domain] = struct{}{}
		out = append(out, domain)
		if len(out) > MaxDomains {
			return nil, fmt.Errorf("too many domains (max %d)", MaxDomains)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("domains must contain at least one valid domain")
	}
	return out, nil
}

func parseSingleDomain(token string) (string, error) {
	for _, r := range token {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", errors.New("domain contains illegal whitespace or control characters")
		}
	}
	if strings.Contains(token, "@") {
		return "", errors.New("domain must not contain userinfo credentials")
	}
	if strings.Contains(token, "://") || strings.ContainsAny(token, "/?#\\:") {
		return "", fmt.Errorf("invalid domain %q", token)
	}
	domain := strings.TrimSuffix(strings.ToLower(token), ".")
	if _, err := netip.ParseAddr(domain); err == nil {
		return "", fmt.Errorf("domain must be a hostname, not an IP address (%q)", token)
	}
	if err := validateHostname(domain); err != nil {
		return "", err
	}
	return domain, nil
}

func splitHostPortDefault(hostPort, defaultPort string) (string, string, error) {
	if strings.HasPrefix(hostPort, "[") {
		if strings.HasSuffix(hostPort, "]") {
			return strings.TrimSuffix(strings.TrimPrefix(hostPort, "["), "]"), defaultPort, nil
		}
		h, p, err := net.SplitHostPort(hostPort)
		if err != nil {
			return "", "", fmt.Errorf("invalid IPv6 host:port %q", hostPort)
		}
		if p == "" {
			return "", "", fmt.Errorf("empty port in %q", hostPort)
		}
		return h, p, nil
	}
	if strings.Count(hostPort, ":") == 1 {
		h, p, err := net.SplitHostPort(hostPort)
		if err != nil {
			return "", "", fmt.Errorf("invalid host:port %q", hostPort)
		}
		if p == "" {
			return "", "", fmt.Errorf("empty port in %q", hostPort)
		}
		return h, p, nil
	}
	if strings.Count(hostPort, ":") > 1 {
		if _, err := netip.ParseAddr(hostPort); err == nil {
			return hostPort, defaultPort, nil
		}
		return "", "", fmt.Errorf("invalid host:port %q", hostPort)
	}
	return hostPort, defaultPort, nil
}

func validateHostOrIP(host string) error {
	if host == "" || len(host) > 253 {
		return errors.New("invalid resolver host length")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	return validateHostname(host)
}

func validateHostname(host string) error {
	if host == "" || len(host) > 253 {
		return errors.New("invalid hostname length")
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("invalid hostname %q", host)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid hostname %q", host)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return fmt.Errorf("invalid hostname %q", host)
			}
		}
	}
	return nil
}

func toInt(v any, field string) (int, error) {
	switch n := v.(type) {
	case int:
		return n, nil
	case int64:
		return int(n), nil
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n {
			return 0, fmt.Errorf("%s must be an integer", field)
		}
		return int(n), nil
	default:
		return 0, fmt.Errorf("%s must be a number", field)
	}
}
