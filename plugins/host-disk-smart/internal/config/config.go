package config

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const (
	MaxTargets      = 16
	DefaultSSHPort  = 22
	DefaultSSHUser  = "root"
	DefaultDiskWarn = 85
	DefaultDiskCrit = 95
	DefaultTempWarn = 55
	DefaultTempCrit = 65
	DefaultTimeout  = 8
	MinTimeout      = 2
	MaxTimeout      = 15
	DefaultCooldown = 60
	MaxCooldown     = 10080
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

// Target represents a validated SSH host and optional explicit port.
type Target struct {
	Host            string
	Port            int
	HasExplicitPort bool
}

// ResolvedTarget is a Target with its effective SSH port resolved.
type ResolvedTarget struct {
	Host    string
	Port    int
	Address string // canonical net.JoinHostPort(host, port)
}

// Config holds validated runtime configuration for host-disk-smart.
type Config struct {
	CredentialID        string
	Targets             []Target
	ExpectedHostKeys    map[string]string // lower(host:port) or lower(host) -> normalized SHA256:<unpadded-b64>
	TOFUTrustOnFirstUse bool
	DiskWarnPct         int
	DiskCritPct         int
	TempWarnC           int
	TempCritC           int
	TimeoutSeconds      int
	CooldownMinutes     int
	NotifyOnChange      bool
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

	var targets []Target
	rawTargets := strings.TrimSpace(getString(raw, "targets"))
	if rawTargets != "" {
		var err error
		targets, err = ParseTargets(rawTargets)
		if err != nil {
			return Config{}, err
		}
	}

	expectedKeys, err := parseExpectedHostKeys(getString(raw, "expected_host_keys"))
	if err != nil {
		return Config{}, err
	}

	tofu, err := getBool(raw, "tofu_trust_on_first_use", true)
	if err != nil {
		return Config{}, err
	}
	notifyOnChange, err := getBool(raw, "notify_on_change", true)
	if err != nil {
		return Config{}, err
	}

	diskWarn, err := getInt(raw, "disk_warn_pct", DefaultDiskWarn)
	if err != nil {
		return Config{}, err
	}
	if diskWarn < 1 || diskWarn > 99 {
		return Config{}, errors.New("disk_warn_pct must be between 1 and 99")
	}
	diskCrit, err := getInt(raw, "disk_crit_pct", DefaultDiskCrit)
	if err != nil {
		return Config{}, err
	}
	if diskCrit < 2 || diskCrit > 100 {
		return Config{}, errors.New("disk_crit_pct must be between 2 and 100")
	}
	if diskWarn >= diskCrit {
		return Config{}, fmt.Errorf("disk_warn_pct (%d) must be less than disk_crit_pct (%d)", diskWarn, diskCrit)
	}

	tempWarn, err := getInt(raw, "temp_warn_c", DefaultTempWarn)
	if err != nil {
		return Config{}, err
	}
	if tempWarn < 20 || tempWarn > 110 {
		return Config{}, errors.New("temp_warn_c must be between 20 and 110")
	}
	tempCrit, err := getInt(raw, "temp_crit_c", DefaultTempCrit)
	if err != nil {
		return Config{}, err
	}
	if tempCrit < 25 || tempCrit > 120 {
		return Config{}, errors.New("temp_crit_c must be between 25 and 120")
	}
	if tempWarn >= tempCrit {
		return Config{}, fmt.Errorf("temp_warn_c (%d) must be less than temp_crit_c (%d)", tempWarn, tempCrit)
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
		CredentialID:        credID,
		Targets:             targets,
		ExpectedHostKeys:    expectedKeys,
		TOFUTrustOnFirstUse: tofu,
		DiskWarnPct:         diskWarn,
		DiskCritPct:         diskCrit,
		TempWarnC:           tempWarn,
		TempCritC:           tempCrit,
		TimeoutSeconds:      timeoutSec,
		CooldownMinutes:     cooldownMin,
		NotifyOnChange:      notifyOnChange,
	}, nil
}

// ParseTargets parses a comma/newline-separated list of host or host:port targets (max 16).
func ParseTargets(raw string) ([]Target, error) {
	items := splitList(raw)
	if len(items) == 0 {
		return nil, errors.New("targets list is empty")
	}
	if len(items) > MaxTargets {
		return nil, fmt.Errorf("too many targets (%d > max %d)", len(items), MaxTargets)
	}

	seen := make(map[string]struct{}, len(items))
	out := make([]Target, 0, len(items))
	for _, item := range items {
		t, err := parseSingleTarget(item)
		if err != nil {
			return nil, err
		}
		dedupKey := fmt.Sprintf("%s:%d:%t", strings.ToLower(t.Host), t.Port, t.HasExplicitPort)
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		seen[dedupKey] = struct{}{}
		out = append(out, t)
	}
	return out, nil
}

// ResolveTargets applies defaultPort (falling back to 22) and deduplicates by canonical host:port.
func ResolveTargets(targets []Target, defaultPort int) []ResolvedTarget {
	if defaultPort <= 0 || defaultPort > 65535 {
		defaultPort = DefaultSSHPort
	}
	seen := make(map[string]struct{}, len(targets))
	out := make([]ResolvedTarget, 0, len(targets))
	for _, t := range targets {
		p := defaultPort
		if t.HasExplicitPort && t.Port > 0 {
			p = t.Port
		}
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(t.Host), "."))
		if addrIP, err := netip.ParseAddr(host); err == nil {
			host = addrIP.Unmap().String()
		}
		addr := net.JoinHostPort(host, strconv.Itoa(p))
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, ResolvedTarget{
			Host:    host,
			Port:    p,
			Address: addr,
		})
	}
	return out
}

// HostKeyKVKey returns the BriDeck KV key for TOFU host key pinning: hk_<sha256(host:port)[:16]>.
func HostKeyKVKey(host string, port int) string {
	canonical := net.JoinHostPort(strings.ToLower(strings.TrimSpace(host)), strconv.Itoa(port))
	sum := sha256.Sum256([]byte(canonical))
	return "hk_" + hex.EncodeToString(sum[:])[:16]
}

// LookupExpectedHostKey looks up an explicit pinned fingerprint for host:port, then host.
func (c Config) LookupExpectedHostKey(host string, port int) (string, bool) {
	if len(c.ExpectedHostKeys) == 0 {
		return "", false
	}
	lowerHost := strings.ToLower(strings.TrimSpace(host))
	hostPort := net.JoinHostPort(lowerHost, strconv.Itoa(port))
	if fp, ok := c.ExpectedHostKeys[hostPort]; ok {
		return fp, true
	}
	if fp, ok := c.ExpectedHostKeys[lowerHost]; ok {
		return fp, true
	}
	return "", false
}

// ValidateTargetIP allows private/homelab & routable IPs while unconditionally hard-blocking
// IPv6 zone IDs, 0.0.0.0/::, link-local (169.254.0.0/16, fe80::/10), cloud metadata, broadcast, and multicast.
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

func parseSingleTarget(raw string) (Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Target{}, errors.New("empty target")
	}
	if hasControlOrSpace(s) {
		return Target{}, fmt.Errorf("target %q contains forbidden whitespace or control characters", s)
	}
	if strings.ContainsAny(s, "@/\\?#") || strings.Contains(s, "://") {
		return Target{}, fmt.Errorf("target %q must be host or host:port without scheme, userinfo, or path", s)
	}

	var host string
	var port int
	var hasPort bool

	if addr, err := netip.ParseAddr(s); err == nil {
		if err := ValidateTargetIP(addr); err != nil {
			return Target{}, fmt.Errorf("target %q rejected: %w", s, err)
		}
		return Target{Host: addr.Unmap().String()}, nil
	}

	if strings.HasPrefix(s, "[") {
		if strings.HasSuffix(s, "]") {
			inner := s[1 : len(s)-1]
			addr, err := netip.ParseAddr(inner)
			if err != nil || !addr.Is6() {
				return Target{}, fmt.Errorf("invalid IPv6 target %q", s)
			}
			if err := ValidateTargetIP(addr); err != nil {
				return Target{}, fmt.Errorf("target %q rejected: %w", s, err)
			}
			return Target{Host: addr.Unmap().String()}, nil
		}
		h, pStr, err := net.SplitHostPort(s)
		if err != nil {
			return Target{}, fmt.Errorf("invalid bracketed target %q: %w", s, err)
		}
		p, err := parsePort(pStr)
		if err != nil {
			return Target{}, fmt.Errorf("invalid port in target %q: %w", s, err)
		}
		addr, err := netip.ParseAddr(h)
		if err != nil {
			return Target{}, fmt.Errorf("invalid IPv6 host in target %q", s)
		}
		if err := ValidateTargetIP(addr); err != nil {
			return Target{}, fmt.Errorf("target %q rejected: %w", s, err)
		}
		return Target{Host: addr.Unmap().String(), Port: p, HasExplicitPort: true}, nil
	}

	if strings.Count(s, ":") == 1 {
		h, pStr, err := net.SplitHostPort(s)
		if err != nil {
			return Target{}, fmt.Errorf("invalid target %q: %w", s, err)
		}
		p, err := parsePort(pStr)
		if err != nil {
			return Target{}, fmt.Errorf("invalid port in target %q: %w", s, err)
		}
		host = h
		port = p
		hasPort = true
	} else if strings.Contains(s, ":") {
		return Target{}, fmt.Errorf("invalid IPv6 target %q (use [ipv6]:port when specifying a port)", s)
	} else {
		host = s
	}

	host = strings.TrimSpace(host)
	if host == "" {
		return Target{}, fmt.Errorf("empty host in target %q", s)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if err := ValidateTargetIP(addr); err != nil {
			return Target{}, fmt.Errorf("target %q rejected: %w", s, err)
		}
		return Target{Host: addr.Unmap().String(), Port: port, HasExplicitPort: hasPort}, nil
	}

	if len(host) > 253 || !validHostnameRe.MatchString(host) {
		return Target{}, fmt.Errorf("invalid hostname %q", host)
	}
	return Target{
		Host:            strings.ToLower(strings.TrimSuffix(host, ".")),
		Port:            port,
		HasExplicitPort: hasPort,
	}, nil
}

func parseExpectedHostKeys(raw string) (map[string]string, error) {
	items := splitList(raw)
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(items))
	for _, item := range items {
		hostPart, fpPart, ok := strings.Cut(item, "=")
		if !ok {
			return nil, fmt.Errorf("expected_host_keys entry %q must use host[:port]=SHA256:... format", item)
		}
		hostPart = strings.TrimSpace(hostPart)
		fpPart = strings.TrimSpace(fpPart)
		t, err := parseSingleTarget(hostPart)
		if err != nil {
			return nil, fmt.Errorf("invalid host in expected_host_keys %q: %w", item, err)
		}
		normFP, err := NormalizeSHA256Fingerprint(fpPart)
		if err != nil {
			return nil, fmt.Errorf("invalid fingerprint for %q: %w", hostPart, err)
		}
		key := strings.ToLower(t.Host)
		if t.HasExplicitPort {
			key = net.JoinHostPort(key, strconv.Itoa(t.Port))
		}
		out[key] = normFP
	}
	return out, nil
}

// NormalizeSHA256Fingerprint validates and normalizes a SHA256:<base64> SSH host key fingerprint.
func NormalizeSHA256Fingerprint(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "SHA256:") {
		return "", errors.New("fingerprint must start with SHA256:")
	}
	b64 := strings.TrimRight(strings.TrimPrefix(s, "SHA256:"), "=")
	if b64 == "" {
		return "", errors.New("empty SHA256 fingerprint body")
	}
	decoded, err := base64.RawStdEncoding.DecodeString(b64)
	if err != nil || len(decoded) != sha256.Size {
		return "", errors.New("invalid SHA256 base64 fingerprint (must decode to 32 bytes)")
	}
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(decoded), nil
}

func parsePort(raw string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || p < 1 || p > 65535 {
		return 0, errors.New("port must be between 1 and 65535")
	}
	return p, nil
}

func splitList(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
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
