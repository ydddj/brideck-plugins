package checker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/brideck/brideck-plugins/plugins/dns-resolver-watch/internal/config"
	"github.com/brideck/brideck-plugins/plugins/dns-resolver-watch/internal/redact"
)

const (
	StatusOK    = "ok"
	StatusWarn  = "warn"
	StatusError = "error"

	maxReturnedRecords = 16
)

var (
	cgnatPrefix      = netip.MustParsePrefix("100.64.0.0/10")
	limitedBroadcast = netip.MustParseAddr("255.255.255.255")
	cloudMetadataIPs = map[netip.Addr]struct{}{
		netip.MustParseAddr("fd00:ec2::254"):   {}, // AWS IMDSv2 IPv6
		netip.MustParseAddr("169.254.169.254"): {}, // AWS/GCP/Azure/OpenStack metadata
		netip.MustParseAddr("169.254.170.2"):   {}, // AWS ECS task metadata
		netip.MustParseAddr("100.100.100.200"): {}, // Alibaba Cloud metadata
	}
	// ErrBlockedAddress indicates an SSRF-disallowed resolver IP.
	ErrBlockedAddress = errors.New("resolver IP address is blocked by SSRF policy")
)

// ProbeResult holds the sanitized DNS probe result for a single (resolver, domain) pair.
type ProbeResult struct {
	Target      string   `json:"target"`
	Resolver    string   `json:"resolver"`
	ResolverIP  string   `json:"resolver_ip,omitempty"`
	Domain      string   `json:"domain"`
	RecordType  string   `json:"record_type"`
	Status      string   `json:"status"`
	Records     []string `json:"records,omitempty"`
	RecordCount int      `json:"record_count"`
	ErrorCode   string   `json:"error_code,omitempty"`
	Error       string   `json:"error,omitempty"`
	DurationMs  int64    `json:"duration_ms"`
}

// Checker performs controlled DNS resolution checks with SSRF validation.
type Checker struct {
	HostResolver *net.Resolver
}

// New creates a default Checker.
func New() *Checker {
	return &Checker{}
}

func (c *Checker) hostResolver() *net.Resolver {
	if c != nil && c.HostResolver != nil {
		return c.HostResolver
	}
	return net.DefaultResolver
}

// ValidateIP enforces SSRF IP rules for DNS resolvers.
// Cloud metadata (fd00:ec2::254, 169.254.169.254, 169.254.170.2, 100.100.100.200),
// link-local (169.254.0.0/16, fe80::/10), unspecified, broadcast, and multicast
// addresses are ALWAYS hard-blocked regardless of allowPrivate.
func ValidateIP(addr netip.Addr, allowPrivate bool) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP", ErrBlockedAddress)
	}
	addr = addr.Unmap()

	if _, isMetadata := cloudMetadataIPs[addr]; isMetadata {
		return fmt.Errorf("%w: cloud metadata address", ErrBlockedAddress)
	}
	if addr == limitedBroadcast {
		return fmt.Errorf("%w: broadcast address", ErrBlockedAddress)
	}
	if addr.IsUnspecified() {
		return fmt.Errorf("%w: unspecified address", ErrBlockedAddress)
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return fmt.Errorf("%w: link-local/metadata address", ErrBlockedAddress)
	}
	if addr.IsMulticast() || addr.IsInterfaceLocalMulticast() {
		return fmt.Errorf("%w: multicast address", ErrBlockedAddress)
	}

	if !allowPrivate {
		if addr.IsLoopback() {
			return fmt.Errorf("%w: loopback address", ErrBlockedAddress)
		}
		if addr.IsPrivate() || cgnatPrefix.Contains(addr) {
			return fmt.Errorf("%w: private network address", ErrBlockedAddress)
		}
	}
	return nil
}

// CheckPair queries domain against resolverCfg using controlled UDP/TCP timeouts and SSRF protection.
func (c *Checker) CheckPair(ctx context.Context, resolverCfg config.ResolverTarget, domain string, cfg config.Config) (res ProbeResult) {
	start := time.Now()
	res = ProbeResult{
		Target:     resolverCfg.Address + "|" + domain,
		Resolver:   resolverCfg.Address,
		Domain:     domain,
		RecordType: cfg.RecordType,
	}
	defer func() {
		res.DurationMs = time.Since(start).Milliseconds()
		if res.Error != "" {
			res.Error = redact.Sanitize(res.Error)
		}
	}()

	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addrs, err := c.resolveAndValidateResolver(tctx, resolverCfg.Host, cfg.AllowPrivateResolvers)
	if err != nil {
		res.Status = StatusError
		if errors.Is(err, ErrBlockedAddress) {
			res.ErrorCode = "ssrf_blocked"
		} else if errors.Is(err, context.DeadlineExceeded) || isTimeoutErr(err) {
			res.ErrorCode = "timeout"
		} else {
			res.ErrorCode = "resolver_lookup_failed"
		}
		res.Error = err.Error()
		return res
	}
	res.ResolverIP = addrs[0].Unmap().String()

	r := &net.Resolver{
		PreferGo:     true,
		StrictErrors: true,
		Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
			proto := normalizeDNSNetwork(network)
			if proto == "" {
				return nil, fmt.Errorf("unsupported DNS transport network %q", network)
			}
			dialer := &net.Dialer{Timeout: timeout}
			var lastErr error
			for _, addr := range addrs {
				unmapped := addr.Unmap()
				conn, dialErr := dialer.DialContext(dctx, proto, net.JoinHostPort(unmapped.String(), resolverCfg.Port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}

	fqdn := domain + "."
	records, err := lookupRecords(tctx, r, cfg.RecordType, fqdn)
	if err != nil {
		res.Status = StatusError
		res.ErrorCode = classifyDNSError(err)
		res.Error = err.Error()
		return res
	}
	if len(records) == 0 {
		res.Status = StatusError
		res.ErrorCode = "no_records"
		res.Error = fmt.Sprintf("no %s records returned for %s", cfg.RecordType, domain)
		return res
	}

	res.RecordCount = len(records)
	if len(records) > maxReturnedRecords {
		res.Records = records[:maxReturnedRecords]
	} else {
		res.Records = records
	}

	elapsedMs := time.Since(start).Milliseconds()
	if elapsedMs > int64(cfg.WarnLatencyMs) {
		res.Status = StatusWarn
	} else {
		res.Status = StatusOK
	}
	return res
}

func (c *Checker) resolveAndValidateResolver(ctx context.Context, host string, allowPrivate bool) ([]netip.Addr, error) {
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		resolved, err := c.hostResolver().LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("resolver host lookup failed: %w", err)
		}
		if len(resolved) == 0 {
			return nil, errors.New("resolver host lookup returned no IP addresses")
		}
		addrs = resolved
	}

	for _, addr := range addrs {
		if err := ValidateIP(addr, allowPrivate); err != nil {
			return nil, err
		}
	}
	return addrs, nil
}

func lookupRecords(ctx context.Context, r *net.Resolver, recordType, fqdn string) ([]string, error) {
	switch recordType {
	case "A":
		ips, err := r.LookupIP(ctx, "ip4", fqdn)
		if err != nil {
			return nil, err
		}
		return formatSortedIPs(ips), nil
	case "AAAA":
		ips, err := r.LookupIP(ctx, "ip6", fqdn)
		if err != nil {
			return nil, err
		}
		return formatSortedIPs(ips), nil
	case "BOTH":
		v4, err4 := r.LookupIP(ctx, "ip4", fqdn)
		if err4 != nil {
			return nil, fmt.Errorf("A lookup failed: %w", err4)
		}
		v6, err6 := r.LookupIP(ctx, "ip6", fqdn)
		if err6 != nil {
			return nil, fmt.Errorf("AAAA lookup failed: %w", err6)
		}
		all := append(v4, v6...)
		return formatSortedIPs(all), nil
	default:
		return nil, fmt.Errorf("unsupported record_type %q", recordType)
	}
}

func formatSortedIPs(ips []net.IP) []string {
	seen := make(map[string]struct{}, len(ips))
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		s := ip.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func normalizeDNSNetwork(network string) string {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "udp", "udp4", "udp6":
		return "udp"
	case "tcp", "tcp4", "tcp6":
		return "tcp"
	default:
		return ""
	}
}

func classifyDNSError(err error) string {
	if errors.Is(err, context.DeadlineExceeded) || isTimeoutErr(err) {
		return "timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return "timeout"
		}
		if dnsErr.IsNotFound {
			return "nxdomain"
		}
	}
	if strings.Contains(strings.ToLower(err.Error()), "no such host") {
		return "nxdomain"
	}
	return "dns_error"
}

func isTimeoutErr(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
