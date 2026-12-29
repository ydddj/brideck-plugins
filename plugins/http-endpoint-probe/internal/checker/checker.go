package checker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/brideck/brideck-plugins/plugins/http-endpoint-probe/internal/config"
	"github.com/brideck/brideck-plugins/plugins/http-endpoint-probe/internal/redact"
)

const (
	StatusOK    = "ok"
	StatusWarn  = "warn"
	StatusError = "error"

	MaxProbeBodyBytes = 64 << 10 // 64 KiB cap to prevent OOM
	MaxRedirects      = 3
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
	// ErrBlockedAddress indicates an SSRF-disallowed destination IP.
	ErrBlockedAddress = errors.New("target IP address is blocked by SSRF policy")
	// ErrTooManyRedirects indicates redirect hop limit was exceeded.
	ErrTooManyRedirects = errors.New("redirect hop limit exceeded (max 3)")
	// ErrBlockedRedirect indicates a disallowed redirect scheme or userinfo.
	ErrBlockedRedirect = errors.New("redirect target blocked by security policy")
)

// TargetResult holds the sanitized HTTP/HTTPS probe result for a single target.
type TargetResult struct {
	StateKey      string `json:"-"`
	Target        string `json:"target"`
	FinalURL      string `json:"final_url,omitempty"`
	Status        string `json:"status"`
	StatusCode    int    `json:"status_code,omitempty"`
	ExpectedCode  int    `json:"expected_status"`
	ResolvedIP    string `json:"resolved_ip,omitempty"`
	RedirectCount int    `json:"redirect_count,omitempty"`
	BytesRead     int64  `json:"bytes_read,omitempty"`
	BodyTruncated bool   `json:"body_truncated,omitempty"`
	ErrorCode     string `json:"error_code,omitempty"`
	Error         string `json:"error,omitempty"`
	DurationMs    int64  `json:"duration_ms"`
}

// Checker performs controlled HTTP/HTTPS GET probes with SSRF and redirect protection.
type Checker struct {
	RootCAs  *x509.CertPool
	Resolver *net.Resolver
}

// New creates a default Checker.
func New() *Checker {
	return &Checker{}
}

func (c *Checker) resolver() *net.Resolver {
	if c != nil && c.Resolver != nil {
		return c.Resolver
	}
	return net.DefaultResolver
}

// ValidateIP enforces SSRF IP rules.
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

// CheckTarget executes a GET probe with DNS-rebinding-safe DialContext, bounded redirects, and 64 KiB body cap.
func (c *Checker) CheckTarget(ctx context.Context, target config.Target, cfg config.Config) (res TargetResult) {
	start := time.Now()
	res = TargetResult{
		StateKey:     target.StateKey,
		Target:       target.DisplayURL,
		ExpectedCode: cfg.ExpectedStatus,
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

	var (
		ipMu       sync.Mutex
		lastIP     string
		redirCount int
	)

	transport := &http.Transport{
		Proxy:               nil, // Never honor ambient proxy env vars to avoid SSRF bypass.
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: timeout,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    c.RootCAs,
		},
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("invalid dial address: %w", err)
			}
			conn, resolvedIP, err := c.dialValidated(dctx, host, port, cfg.AllowPrivateTargets, timeout)
			if err != nil {
				return nil, err
			}
			ipMu.Lock()
			lastIP = resolvedIP.String()
			ipMu.Unlock()
			return conn, nil
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !cfg.FollowRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) > MaxRedirects {
				return ErrTooManyRedirects
			}
			scheme := strings.ToLower(req.URL.Scheme)
			if scheme != "http" && scheme != "https" {
				return fmt.Errorf("%w: unsupported redirect scheme %q", ErrBlockedRedirect, req.URL.Scheme)
			}
			if req.URL.User != nil {
				return fmt.Errorf("%w: redirect URL contains userinfo", ErrBlockedRedirect)
			}
			host := req.URL.Hostname()
			if host == "" {
				return fmt.Errorf("%w: redirect URL missing host", ErrBlockedRedirect)
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				if err := ValidateIP(ip, cfg.AllowPrivateTargets); err != nil {
					return err
				}
			}
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			redirCount = len(via)
			return nil
		},
	}

	req, err := http.NewRequestWithContext(tctx, http.MethodGet, target.RawURL, nil)
	if err != nil {
		res.Status = StatusError
		res.ErrorCode = "invalid_request"
		res.Error = err.Error()
		return res
	}
	req.Header.Set("User-Agent", "BriDeck-HTTP-Probe/1.0")
	req.Header.Set("Accept", "*/*")

	resp, err := client.Do(req)
	ipMu.Lock()
	res.ResolvedIP = lastIP
	ipMu.Unlock()
	res.RedirectCount = redirCount

	if err != nil {
		res.Status = StatusError
		switch {
		case errors.Is(err, ErrBlockedAddress):
			res.ErrorCode = "ssrf_blocked"
		case errors.Is(err, ErrTooManyRedirects):
			res.ErrorCode = "too_many_redirects"
		case errors.Is(err, ErrBlockedRedirect):
			res.ErrorCode = "redirect_blocked"
		case errors.Is(err, context.DeadlineExceeded) || isTimeoutErr(err):
			res.ErrorCode = "timeout"
		default:
			res.ErrorCode = "request_failed"
		}
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()

	n, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, MaxProbeBodyBytes+1))
	if n > MaxProbeBodyBytes {
		res.BodyTruncated = true
		res.BytesRead = MaxProbeBodyBytes
	} else {
		res.BytesRead = n
	}

	res.StatusCode = resp.StatusCode
	if resp.Request != nil && resp.Request.URL != nil {
		finalSanitized := redact.SanitizeURL(resp.Request.URL.String())
		if finalSanitized != target.DisplayURL {
			res.FinalURL = finalSanitized
		}
	}

	if readErr != nil && !errors.Is(readErr, io.EOF) {
		res.Status = StatusError
		if errors.Is(readErr, context.DeadlineExceeded) || isTimeoutErr(readErr) {
			res.ErrorCode = "timeout"
		} else {
			res.ErrorCode = "body_read_failed"
		}
		res.Error = readErr.Error()
		return res
	}

	if resp.StatusCode != cfg.ExpectedStatus {
		res.Status = StatusError
		res.ErrorCode = "unexpected_status"
		res.Error = fmt.Sprintf("unexpected HTTP status %d (expected %d)", resp.StatusCode, cfg.ExpectedStatus)
		return res
	}

	elapsedMs := time.Since(start).Milliseconds()
	if elapsedMs > int64(cfg.WarnLatencyMs) {
		res.Status = StatusWarn
	} else {
		res.Status = StatusOK
	}
	return res
}

func (c *Checker) dialValidated(ctx context.Context, host, port string, allowPrivate bool, timeout time.Duration) (net.Conn, netip.Addr, error) {
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		resolved, err := c.resolver().LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, netip.Addr{}, fmt.Errorf("DNS lookup failed: %w", err)
		}
		if len(resolved) == 0 {
			return nil, netip.Addr{}, errors.New("DNS lookup returned no IP addresses")
		}
		addrs = resolved
	}

	// Validate every resolved IP before dialing to prevent DNS-rebinding or mixed-record SSRF bypasses.
	for _, addr := range addrs {
		if err := ValidateIP(addr, allowPrivate); err != nil {
			return nil, netip.Addr{}, err
		}
	}

	dialer := &net.Dialer{Timeout: timeout}
	var lastErr error
	for _, addr := range addrs {
		unmapped := addr.Unmap()
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(unmapped.String(), port))
		if err == nil {
			return conn, unmapped, nil
		}
		lastErr = err
	}
	return nil, netip.Addr{}, lastErr
}

func isTimeoutErr(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
