package checker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"time"

	"github.com/brideck/brideck-plugins/plugins/cert-expiry-watch/internal/config"
	"github.com/brideck/brideck-plugins/plugins/cert-expiry-watch/internal/redact"
)

const (
	StatusOK       = "ok"
	StatusWarn     = "warn"
	StatusCritical = "critical"
	StatusExpired  = "expired"
	StatusError    = "error"
)

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	// ErrBlockedAddress indicates an SSRF-disallowed destination IP.
	ErrBlockedAddress = errors.New("target IP address is blocked by SSRF policy")
)

// TargetResult holds the sanitized TLS inspection result for a single target.
type TargetResult struct {
	Target        string `json:"target"`
	Host          string `json:"host"`
	Port          string `json:"port"`
	Status        string `json:"status"`
	DaysRemaining *int   `json:"days_remaining,omitempty"`
	NotBefore     string `json:"not_before,omitempty"`
	NotAfter      string `json:"not_after,omitempty"`
	Subject       string `json:"subject,omitempty"`
	Issuer        string `json:"issuer,omitempty"`
	ResolvedIP    string `json:"resolved_ip,omitempty"`
	ChainLength   int    `json:"chain_length,omitempty"`
	ErrorCode     string `json:"error_code,omitempty"`
	Error         string `json:"error,omitempty"`
	DurationMs    int64  `json:"duration_ms"`
}

// Checker performs TLS certificate chain and expiry checks with SSRF protection.
type Checker struct {
	RootCAs  *x509.CertPool
	Now      func() time.Time
	Resolver *net.Resolver
}

// New creates a default Checker using system roots and time.Now.
func New() *Checker {
	return &Checker{}
}

func (c *Checker) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Checker) resolver() *net.Resolver {
	if c != nil && c.Resolver != nil {
		return c.Resolver
	}
	return net.DefaultResolver
}

// ValidateIP enforces SSRF IP rules.
// Cloud metadata / link-local (169.254.0.0/16, fe80::/10), unspecified, and multicast
// addresses are ALWAYS hard-blocked regardless of allowPrivate.
func ValidateIP(addr netip.Addr, allowPrivate bool) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP", ErrBlockedAddress)
	}
	addr = addr.Unmap()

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

// CheckTarget dials the target with strict DNS-rebinding-safe IP validation and inspects its TLS chain.
func (c *Checker) CheckTarget(ctx context.Context, target config.Target, cfg config.Config) (res TargetResult) {
	start := time.Now()
	res = TargetResult{
		Target: target.Address,
		Host:   target.Host,
		Port:   target.Port,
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

	rawConn, resolvedIP, err := c.dialValidated(tctx, target.Host, target.Port, cfg.AllowPrivateTargets)
	if err != nil {
		res.Status = StatusError
		if errors.Is(err, ErrBlockedAddress) {
			res.ErrorCode = "ssrf_blocked"
		} else if errors.Is(err, context.DeadlineExceeded) || isTimeoutErr(err) {
			res.ErrorCode = "timeout"
		} else {
			res.ErrorCode = "dial_failed"
		}
		res.Error = err.Error()
		return res
	}
	defer rawConn.Close()
	res.ResolvedIP = resolvedIP.String()

	now := c.now().UTC()
	var (
		peerCerts      []*x509.Certificate
		verifiedChains [][]*x509.Certificate
		verifyErr      error
	)

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // Strictly paired with VerifyConnection below.
		VerifyConnection: func(cs tls.ConnectionState) error {
			peerCerts = cs.PeerCertificates
			if len(peerCerts) == 0 {
				verifyErr = errors.New("server presented no TLS certificates")
				return verifyErr
			}
			intermediates := x509.NewCertPool()
			for _, cert := range peerCerts[1:] {
				intermediates.AddCert(cert)
			}
			opts := x509.VerifyOptions{
				DNSName:       target.Host,
				Intermediates: intermediates,
				Roots:         c.RootCAs,
				CurrentTime:   now,
			}
			chains, err := peerCerts[0].Verify(opts)
			if err != nil {
				verifyErr = err
				return err
			}
			verifiedChains = chains
			return nil
		},
	}
	if _, err := netip.ParseAddr(target.Host); err != nil {
		tlsCfg.ServerName = target.Host
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	defer tlsConn.Close()

	handshakeErr := tlsConn.HandshakeContext(tctx)
	if len(peerCerts) > 0 {
		leaf := peerCerts[0]
		res.Subject = leaf.Subject.CommonName
		if res.Subject == "" {
			res.Subject = leaf.Subject.String()
		}
		res.Issuer = leaf.Issuer.CommonName
		if res.Issuer == "" {
			res.Issuer = leaf.Issuer.String()
		}
		res.ChainLength = len(peerCerts)
		res.NotBefore = leaf.NotBefore.UTC().Format(time.RFC3339)
	}

	if verifyErr != nil {
		return classifyVerifyError(res, peerCerts, verifyErr, now)
	}
	if handshakeErr != nil {
		res.Status = StatusError
		if errors.Is(handshakeErr, context.DeadlineExceeded) || isTimeoutErr(handshakeErr) {
			res.ErrorCode = "timeout"
		} else {
			res.ErrorCode = "tls_handshake_failed"
		}
		res.Error = handshakeErr.Error()
		return res
	}

	earliest := bestChainEarliestNotAfter(verifiedChains, peerCerts)
	days := int(math.Floor(earliest.Sub(now).Hours() / 24.0))
	res.NotAfter = earliest.UTC().Format(time.RFC3339)
	res.DaysRemaining = &days

	switch {
	case !earliest.After(now):
		res.Status = StatusExpired
	case days <= cfg.CriticalDays:
		res.Status = StatusCritical
	case days <= cfg.WarnDays:
		res.Status = StatusWarn
	default:
		res.Status = StatusOK
	}
	return res
}

func (c *Checker) dialValidated(ctx context.Context, host, port string, allowPrivate bool) (net.Conn, netip.Addr, error) {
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

	// Validate every resolved address to block DNS-rebinding or mixed-record SSRF bypasses.
	for _, addr := range addrs {
		if err := ValidateIP(addr, allowPrivate); err != nil {
			return nil, netip.Addr{}, err
		}
	}

	dialer := &net.Dialer{}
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

func classifyVerifyError(res TargetResult, peerCerts []*x509.Certificate, verifyErr error, now time.Time) TargetResult {
	if len(peerCerts) > 0 {
		earliest := earliestNotAfter(peerCerts)
		res.NotAfter = earliest.UTC().Format(time.RFC3339)
		days := int(math.Floor(earliest.Sub(now).Hours() / 24.0))
		res.DaysRemaining = &days
	}

	var certInvalid x509.CertificateInvalidError
	if errors.As(verifyErr, &certInvalid) && certInvalid.Reason == x509.Expired {
		if len(peerCerts) > 0 && !earliestNotAfter(peerCerts).After(now) {
			res.Status = StatusExpired
			res.ErrorCode = "certificate_expired"
			res.Error = "certificate chain has expired"
			return res
		}
		res.Status = StatusError
		res.ErrorCode = "certificate_not_yet_valid"
		res.Error = verifyErr.Error()
		return res
	}

	var hostErr x509.HostnameError
	if errors.As(verifyErr, &hostErr) {
		res.Status = StatusError
		res.ErrorCode = "hostname_mismatch"
		res.Error = verifyErr.Error()
		return res
	}

	res.Status = StatusError
	res.ErrorCode = "chain_verify_failed"
	res.Error = verifyErr.Error()
	return res
}

func bestChainEarliestNotAfter(chains [][]*x509.Certificate, fallback []*x509.Certificate) time.Time {
	if len(chains) == 0 {
		return earliestNotAfter(fallback)
	}
	best := earliestNotAfter(chains[0])
	for _, chain := range chains[1:] {
		candidate := earliestNotAfter(chain)
		if candidate.After(best) {
			best = candidate
		}
	}
	return best
}

func earliestNotAfter(certs []*x509.Certificate) time.Time {
	if len(certs) == 0 {
		return time.Time{}
	}
	minT := certs[0].NotAfter
	for _, cert := range certs[1:] {
		if cert.NotAfter.Before(minT) {
			minT = cert.NotAfter
		}
	}
	return minT
}

func isTimeoutErr(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
