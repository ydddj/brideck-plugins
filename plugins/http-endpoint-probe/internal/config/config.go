package config

import (
	"crypto/sha256"
	"encoding/hex"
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
	DefaultExpectedStatus  = 200
	DefaultWarnLatencyMs   = 1500
	DefaultTimeoutSeconds  = 8
	DefaultCooldownMinutes = 30
	MaxTargets             = 100
)

// Target represents a validated, credential-free HTTP/HTTPS endpoint target.
// StateKey is the SHA-256 hash of CanonicalURL so alert cooldown/recovery tracking
// is strictly decoupled from human-readable display strings and collision-free.
type Target struct {
	RawURL       string `json:"-"`
	CanonicalURL string `json:"-"`
	StateKey     string `json:"-"`
	DisplayURL   string `json:"display_url"`
	Scheme       string `json:"scheme"`
	Host         string `json:"host"`
	Port         string `json:"port"`
}

// Config is the validated plugin configuration.
type Config struct {
	Targets             []Target
	ExpectedStatus      int
	WarnLatencyMs       int
	TimeoutSeconds      int
	FollowRedirects     bool
	CooldownMinutes     int
	NotifyOnAlert       bool
	AllowPrivateTargets bool
}

// ParseAndValidate converts a raw JSON config map into a validated Config.
func ParseAndValidate(raw map[string]any) (Config, error) {
	cfg := Config{
		ExpectedStatus:      DefaultExpectedStatus,
		WarnLatencyMs:       DefaultWarnLatencyMs,
		TimeoutSeconds:      DefaultTimeoutSeconds,
		FollowRedirects:     false,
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

	if v, exists := raw["expected_status"]; exists && v != nil {
		n, err := toInt(v, "expected_status")
		if err != nil {
			return cfg, err
		}
		cfg.ExpectedStatus = n
	}
	if cfg.ExpectedStatus < 100 || cfg.ExpectedStatus > 599 {
		return cfg, fmt.Errorf("expected_status must be between 100 and 599 (got %d)", cfg.ExpectedStatus)
	}

	if v, exists := raw["warn_latency_ms"]; exists && v != nil {
		n, err := toInt(v, "warn_latency_ms")
		if err != nil {
			return cfg, err
		}
		cfg.WarnLatencyMs = n
	}
	if cfg.WarnLatencyMs < 50 || cfg.WarnLatencyMs > 15000 {
		return cfg, fmt.Errorf("warn_latency_ms must be between 50 and 15000 (got %d)", cfg.WarnLatencyMs)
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

	if v, exists := raw["follow_redirects"]; exists && v != nil {
		b, ok := v.(bool)
		if !ok {
			return cfg, errors.New("follow_redirects must be a boolean")
		}
		cfg.FollowRedirects = b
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

// ParseTargets splits and validates a comma/newline-separated HTTP/HTTPS URL list.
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
		if _, dup := seen[t.StateKey]; dup {
			continue
		}
		seen[t.StateKey] = struct{}{}
		out = append(out, t)
		if len(out) > MaxTargets {
			return nil, fmt.Errorf("too many targets (max %d)", MaxTargets)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("targets must contain at least one valid HTTP/HTTPS URL")
	}
	return out, nil
}

func parseSingleTarget(token string) (Target, error) {
	for _, r := range token {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return Target{}, errors.New("target URL contains illegal whitespace or control characters")
		}
	}
	if strings.Contains(token, "?") {
		return Target{}, errors.New("target URL must not contain query parameters")
	}
	if strings.Contains(token, "#") {
		return Target{}, errors.New("target URL must not contain URL fragments")
	}

	u, err := url.Parse(token)
	if err != nil {
		return Target{}, errors.New("invalid target URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Target{}, fmt.Errorf("unsupported target scheme %q (only http and https are allowed)", u.Scheme)
	}
	if u.User != nil {
		return Target{}, errors.New("target URL must not contain userinfo credentials")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return Target{}, errors.New("target URL must not contain query parameters")
	}
	if u.Fragment != "" {
		return Target{}, errors.New("target URL must not contain URL fragments")
	}
	if u.Host == "" {
		return Target{}, errors.New("target URL missing host")
	}

	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if err := validateHost(host); err != nil {
		return Target{}, err
	}

	explicitPort := u.Port()
	defaultPort := "80"
	if scheme == "https" {
		defaultPort = "443"
	}
	port := defaultPort
	if explicitPort != "" {
		portNum, err := strconv.Atoi(explicitPort)
		if err != nil || portNum < 1 || portNum > 65535 {
			return Target{}, fmt.Errorf("invalid target port %q", explicitPort)
		}
		port = strconv.Itoa(portNum)
	}

	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}

	canonicalHostPort := net.JoinHostPort(host, port)
	canonicalURL := scheme + "://" + canonicalHostPort + path

	displayHost := host
	if strings.Contains(host, ":") {
		displayHost = "[" + host + "]"
	}
	displayAuthority := displayHost
	if port != defaultPort {
		displayAuthority = net.JoinHostPort(host, port)
	}
	displayURL := scheme + "://" + displayAuthority + path

	sum := sha256.Sum256([]byte(canonicalURL))
	stateKey := hex.EncodeToString(sum[:])

	return Target{
		RawURL:       displayURL,
		CanonicalURL: canonicalURL,
		StateKey:     stateKey,
		DisplayURL:   displayURL,
		Scheme:       scheme,
		Host:         host,
		Port:         port,
	}, nil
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
