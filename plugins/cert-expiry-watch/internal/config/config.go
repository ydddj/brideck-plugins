package config

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

const (
	DefaultWarnDays        = 14
	DefaultCriticalDays    = 7
	DefaultTimeoutSeconds  = 8
	DefaultCooldownMinutes = 360
	MaxTargets             = 100
)

// Target represents a validated HTTPS/TLS monitoring target.
type Target struct {
	Raw     string `json:"raw"`
	Host    string `json:"host"`
	Port    string `json:"port"`
	Address string `json:"address"`
}

// Config is the validated plugin configuration.
type Config struct {
	Targets             []Target
	WarnDays            int
	CriticalDays        int
	TimeoutSeconds      int
	CooldownMinutes     int
	NotifyOnAlert       bool
	AllowPrivateTargets bool
}

// ParseAndValidate converts a raw JSON config map into a validated Config.
func ParseAndValidate(raw map[string]any) (Config, error) {
	cfg := Config{
		WarnDays:            DefaultWarnDays,
		CriticalDays:        DefaultCriticalDays,
		TimeoutSeconds:      DefaultTimeoutSeconds,
		CooldownMinutes:     DefaultCooldownMinutes,
		NotifyOnAlert:       true,
		AllowPrivateTargets: false,
	}

	if raw == nil {
		return cfg, errors.New("config is required: targets must not be empty")
	}

	targetsRaw, ok := raw["targets"].(string)
	if !ok || strings.TrimSpace(targetsRaw) == "" {
		return cfg, errors.New("targets is required and must be a non-empty string")
	}
	targets, err := ParseTargets(targetsRaw)
	if err != nil {
		return cfg, err
	}
	cfg.Targets = targets

	if v, exists := raw["warn_days"]; exists && v != nil {
		n, err := toInt(v, "warn_days")
		if err != nil {
			return cfg, err
		}
		cfg.WarnDays = n
	}
	if cfg.WarnDays < 1 || cfg.WarnDays > 180 {
		return cfg, fmt.Errorf("warn_days must be between 1 and 180 (got %d)", cfg.WarnDays)
	}

	if v, exists := raw["critical_days"]; exists && v != nil {
		n, err := toInt(v, "critical_days")
		if err != nil {
			return cfg, err
		}
		cfg.CriticalDays = n
	}
	if cfg.CriticalDays < 1 || cfg.CriticalDays > 90 {
		return cfg, fmt.Errorf("critical_days must be between 1 and 90 (got %d)", cfg.CriticalDays)
	}
	if cfg.CriticalDays > cfg.WarnDays {
		return cfg, fmt.Errorf("critical_days (%d) must be <= warn_days (%d)", cfg.CriticalDays, cfg.WarnDays)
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

	if v, exists := raw["allow_private_targets"]; exists && v != nil {
		b, ok := v.(bool)
		if !ok {
			return cfg, errors.New("allow_private_targets must be a boolean")
		}
		cfg.AllowPrivateTargets = b
	}

	// Accept Core-managed secret handoff field plugin_token without storing or logging its value.
	if v, exists := raw["plugin_token"]; exists && v != nil {
		if _, ok := v.(string); !ok {
			return cfg, errors.New("plugin_token must be a string")
		}
	}

	return cfg, nil
}

// ParseTargets splits and validates a comma/newline-separated target list.
func ParseTargets(input string) ([]Target, error) {
	parts := strings.FieldsFunc(input, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	})

	seen := make(map[string]struct{}, len(parts))
	out := make([]Target, 0, len(parts))
	for _, p := range parts {
		token := strings.TrimSpace(p)
		if token == "" {
			continue
		}
		t, err := parseSingleTarget(token)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[t.Address]; dup {
			continue
		}
		seen[t.Address] = struct{}{}
		out = append(out, t)
		if len(out) > MaxTargets {
			return nil, fmt.Errorf("too many targets (max %d)", MaxTargets)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("targets must contain at least one valid target")
	}
	return out, nil
}

func parseSingleTarget(token string) (Target, error) {
	for _, r := range token {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return Target{}, errors.New("target contains illegal whitespace or control characters")
		}
	}
	if strings.Contains(token, "@") {
		return Target{}, errors.New("target must not contain userinfo credentials")
	}

	var hostPort string
	if strings.Contains(token, "://") {
		u, err := url.Parse(token)
		if err != nil {
			return Target{}, errors.New("invalid target URL")
		}
		if !strings.EqualFold(u.Scheme, "https") {
			return Target{}, fmt.Errorf("unsupported target scheme %q (only https is allowed)", u.Scheme)
		}
		if u.User != nil {
			return Target{}, errors.New("target URL must not contain userinfo credentials")
		}
		if u.Host == "" {
			return Target{}, errors.New("target URL missing host")
		}
		hostPort = u.Host
	} else {
		if strings.ContainsAny(token, "/?#\\") {
			return Target{}, errors.New("target hostname contains illegal characters")
		}
		hostPort = token
	}

	host, port, err := splitHostPortDefault(hostPort, "443")
	if err != nil {
		return Target{}, err
	}

	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return Target{}, fmt.Errorf("invalid target port %q", port)
	}

	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if err := validateHost(host); err != nil {
		return Target{}, err
	}

	addr := net.JoinHostPort(host, strconv.Itoa(portNum))
	return Target{
		Raw:     token,
		Host:    host,
		Port:    strconv.Itoa(portNum),
		Address: addr,
	}, nil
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
		// Bare IPv6 address without port.
		if _, err := netip.ParseAddr(hostPort); err == nil {
			return hostPort, defaultPort, nil
		}
		return "", "", fmt.Errorf("invalid host:port %q", hostPort)
	}
	return hostPort, defaultPort, nil
}

func validateHost(host string) error {
	if host == "" || len(host) > 253 {
		return errors.New("invalid target host length")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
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
