package config

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	DefaultPVEPort         = 8006
	DefaultStorageWarnPct  = 85
	DefaultStorageCritPct  = 95
	DefaultBackupMaxAgeHrs = 48
	MaxBackupMaxAgeHrs     = 8760
	DefaultTimeout         = 8
	MinTimeout             = 2
	MaxTimeout             = 15
	DefaultCooldown        = 60
	MaxCooldown            = 10080
)

var (
	validCredIDRe   = regexp.MustCompile(`^cred_[0-9a-f]{16}$`)
	validHostnameRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.?$`)

	awsIMDSv4      = netip.MustParseAddr("169.254.169.254")
	awsECSMetaV4   = netip.MustParseAddr("169.254.170.2")
	aliCloudMetaV4 = netip.MustParseAddr("100.100.100.200")
	broadcastV4    = netip.MustParseAddr("255.255.255.255")
	awsIMDSv6      = netip.MustParseAddr("fd00:ec2::254")
)

// ResolvedBaseURL is a strictly validated HTTPS PVE API base endpoint (zero path/query/userinfo).
type ResolvedBaseURL struct {
	URL       string // https://host:port
	Host      string // lowercased host or unmapped IP literal
	Port      int
	Authority string // net.JoinHostPort(Host, Port)
}

// Config holds validated runtime configuration for pve-node-health.
type Config struct {
	CredentialID          string
	BaseURL               string // raw optional override; validated if non-empty
	TLSInsecureSkipVerify bool
	StorageWarnPct        int
	StorageCritPct        int
	BackupMaxAgeHours     int
	TimeoutSeconds        int
	CooldownMinutes       int
	NotifyOnChange        bool
}

// ParseAndValidate validates the raw config map against the plugin contract.
func ParseAndValidate(raw map[string]any) (Config, error) {
	if raw == nil {
		return Config{}, errors.New("config is required")
	}

	credID := strings.TrimSpace(getString(raw, "credential_id"))
	if credID == "" {
		return Config{}, errors.New("credential_id is required")
	}
	if !validCredIDRe.MatchString(credID) {
		return Config{}, errors.New("credential_id must match cred_<16hex>")
	}

	rawBaseURL := strings.TrimSpace(getString(raw, "base_url"))
	if rawBaseURL != "" {
		if _, err := NormalizeBaseURL(rawBaseURL, DefaultPVEPort); err != nil {
			return Config{}, fmt.Errorf("invalid base_url: %w", err)
		}
	}

	tlsSkip, err := getBool(raw, "tls_insecure_skip_verify", false)
	if err != nil {
		return Config{}, err
	}
	notifyOnChange, err := getBool(raw, "notify_on_change", true)
	if err != nil {
		return Config{}, err
	}

	warnPct, err := getInt(raw, "storage_warn_pct", DefaultStorageWarnPct)
	if err != nil {
		return Config{}, err
	}
	if warnPct < 1 || warnPct > 99 {
		return Config{}, errors.New("storage_warn_pct must be between 1 and 99")
	}

	critPct, err := getInt(raw, "storage_crit_pct", DefaultStorageCritPct)
	if err != nil {
		return Config{}, err
	}
	if critPct < 2 || critPct > 100 {
		return Config{}, errors.New("storage_crit_pct must be between 2 and 100")
	}
	if warnPct >= critPct {
		return Config{}, fmt.Errorf("storage_warn_pct (%d) must be less than storage_crit_pct (%d)", warnPct, critPct)
	}

	backupMaxAge, err := getInt(raw, "backup_max_age_hours", DefaultBackupMaxAgeHrs)
	if err != nil {
		return Config{}, err
	}
	if backupMaxAge < 0 || backupMaxAge > MaxBackupMaxAgeHrs {
		return Config{}, fmt.Errorf("backup_max_age_hours must be between 0 and %d", MaxBackupMaxAgeHrs)
	}

	timeoutSec, err := getInt(raw, "timeout_seconds", DefaultTimeout)
	if err != nil {
		return Config{}, err
	}
	if timeoutSec < MinTimeout || timeoutSec > MaxTimeout {
		return Config{}, fmt.Errorf("timeout_seconds must be between %d and %d", MinTimeout, MaxTimeout)
	}

	cooldownMin, err := getInt(raw, "cooldown_minutes", DefaultCooldown)
	if err != nil {
		return Config{}, err
	}
	if cooldownMin < 0 || cooldownMin > MaxCooldown {
		return Config{}, fmt.Errorf("cooldown_minutes must be between 0 and %d", MaxCooldown)
	}

	return Config{
		CredentialID:          credID,
		BaseURL:               rawBaseURL,
		TLSInsecureSkipVerify: tlsSkip,
		StorageWarnPct:        warnPct,
		StorageCritPct:        critPct,
		BackupMaxAgeHours:     backupMaxAge,
		TimeoutSeconds:        timeoutSec,
		CooldownMinutes:       cooldownMin,
		NotifyOnChange:        notifyOnChange,
	}, nil
}

// NormalizeBaseURL strictly validates a PVE HTTPS base URL or bare host[:port].
// Defaults scheme to https:// and port to defaultPort (or 8006).
// Strictly forbids plaintext http://, userinfo (@), query (?), fragment (#), path injection,
// control characters, and SSRF-blocked IP literals.
func NormalizeBaseURL(raw string, defaultPort int) (ResolvedBaseURL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ResolvedBaseURL{}, errors.New("base_url / target_hint is empty")
	}
	if defaultPort <= 0 || defaultPort > 65535 {
		defaultPort = DefaultPVEPort
	}
	if hasControlOrSpace(s) {
		return ResolvedBaseURL{}, errors.New("endpoint contains forbidden whitespace or control characters")
	}
	if strings.ContainsAny(s, "@?#\\") {
		return ResolvedBaseURL{}, errors.New("endpoint must not contain userinfo, query, fragment, or backslashes")
	}

	var host string
	var port int

	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return ResolvedBaseURL{}, fmt.Errorf("malformed URL: %w", err)
		}
		if !strings.EqualFold(u.Scheme, "https") {
			return ResolvedBaseURL{}, fmt.Errorf("only https:// scheme is allowed (got %q)", u.Scheme)
		}
		if u.User != nil {
			return ResolvedBaseURL{}, errors.New("userinfo is forbidden in PVE endpoint URL")
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return ResolvedBaseURL{}, errors.New("query and fragment are forbidden in PVE endpoint URL")
		}
		if u.Path != "" && u.Path != "/" {
			return ResolvedBaseURL{}, fmt.Errorf("custom URL path %q is forbidden (path injection guard)", u.Path)
		}
		if u.Host == "" {
			return ResolvedBaseURL{}, errors.New("missing host in PVE endpoint URL")
		}
		host = u.Hostname()
		if pStr := u.Port(); pStr != "" {
			p, err := parsePort(pStr)
			if err != nil {
				return ResolvedBaseURL{}, err
			}
			port = p
		} else {
			port = defaultPort
		}
	} else {
		if strings.Contains(s, "/") {
			return ResolvedBaseURL{}, errors.New("bare host endpoint must not contain path separators")
		}
		h, p, err := splitHostOptionalPort(s, defaultPort)
		if err != nil {
			return ResolvedBaseURL{}, err
		}
		host = h
		port = p
	}

	host = strings.TrimSpace(host)
	if host == "" {
		return ResolvedBaseURL{}, errors.New("empty host")
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		if err := ValidateTargetIP(addr); err != nil {
			return ResolvedBaseURL{}, fmt.Errorf("target IP rejected: %w", err)
		}
		host = addr.Unmap().String()
	} else {
		if len(host) > 253 || !validHostnameRe.MatchString(host) {
			return ResolvedBaseURL{}, fmt.Errorf("invalid hostname %q", host)
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
	}

	authority := net.JoinHostPort(host, strconv.Itoa(port))
	return ResolvedBaseURL{
		URL:       "https://" + authority,
		Host:      host,
		Port:      port,
		Authority: authority,
	}, nil
}

// ValidateTargetIP allows private/homelab & routable IPs while unconditionally hard-blocking
// 0.0.0.0/::, link-local (169.254.0.0/16, fe80::/10), cloud metadata, broadcast, and multicast.
func ValidateTargetIP(raw netip.Addr) error {
	if !raw.IsValid() {
		return errors.New("invalid IP address")
	}
	if raw.Zone() != "" {
		return fmt.Errorf("IPv6 zone identifier in %s is forbidden", raw)
	}
	addr := raw.Unmap()
	if addr.IsUnspecified() {
		return fmt.Errorf("unspecified address %s is blocked", addr)
	}
	if addr == awsIMDSv4 || addr == awsECSMetaV4 || addr == aliCloudMetaV4 || addr == awsIMDSv6 {
		return fmt.Errorf("cloud metadata address %s is hard-blocked", addr)
	}
	if addr == broadcastV4 {
		return fmt.Errorf("broadcast address %s is hard-blocked", addr)
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return fmt.Errorf("link-local address %s is hard-blocked", addr)
	}
	if addr.IsMulticast() {
		return fmt.Errorf("multicast address %s is hard-blocked", addr)
	}
	return nil
}

func splitHostOptionalPort(s string, defaultPort int) (string, int, error) {
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String(), defaultPort, nil
	}
	if strings.HasPrefix(s, "[") {
		if strings.HasSuffix(s, "]") {
			inner := s[1 : len(s)-1]
			addr, err := netip.ParseAddr(inner)
			if err != nil || !addr.Is6() {
				return "", 0, fmt.Errorf("invalid IPv6 host %q", s)
			}
			return addr.Unmap().String(), defaultPort, nil
		}
		h, pStr, err := net.SplitHostPort(s)
		if err != nil {
			return "", 0, fmt.Errorf("invalid bracketed host:port %q: %w", s, err)
		}
		p, err := parsePort(pStr)
		if err != nil {
			return "", 0, err
		}
		return h, p, nil
	}
	if strings.Count(s, ":") == 1 {
		h, pStr, err := net.SplitHostPort(s)
		if err != nil {
			return "", 0, fmt.Errorf("invalid host:port %q: %w", s, err)
		}
		p, err := parsePort(pStr)
		if err != nil {
			return "", 0, err
		}
		return h, p, nil
	}
	if strings.Contains(s, ":") {
		return "", 0, fmt.Errorf("invalid IPv6 host %q (use [ipv6]:port)", s)
	}
	return s, defaultPort, nil
}

func parsePort(raw string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || p < 1 || p > 65535 {
		return 0, errors.New("port must be between 1 and 65535")
	}
	return p, nil
}

func hasControlOrSpace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func getString(raw map[string]any, key string) string {
	v, ok := raw[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

func getBool(raw map[string]any, key string, def bool) (bool, error) {
	v, ok := raw[key]
	if !ok || v == nil {
		return def, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("%s must be a boolean", key)
	}
	return b, nil
}

func getInt(raw map[string]any, key string, def int) (int, error) {
	v, ok := raw[key]
	if !ok || v == nil {
		return def, nil
	}
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n {
			return 0, fmt.Errorf("%s must be an integer", key)
		}
		return int(n), nil
	case int:
		return n, nil
	case int64:
		return int(n), nil
	default:
		return 0, fmt.Errorf("%s must be a number", key)
	}
}
