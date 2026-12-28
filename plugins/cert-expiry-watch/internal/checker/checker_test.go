package checker

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/brideck/brideck-plugins/plugins/cert-expiry-watch/internal/config"
)

type testPKI struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	pool   *x509.CertPool
}

func newTestPKI(t *testing.T, now time.Time) *testPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ca key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "BriDeck Test Root CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testPKI{caCert: cert, caKey: key, pool: pool}
}

func (p *testPKI) startTLSServer(t *testing.T, notBefore, notAfter time.Time, dnsNames []string, ips []net.IP) string {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "test-leaf"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &leafKey.PublicKey, p.caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der, p.caCert.Raw},
		PrivateKey:  leafKey,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{tlsCert},
	})
	if err != nil {
		t.Fatalf("listen tls: %v", err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = ln.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Errorf("tls test listener did not stop within timeout")
		}
	})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestValidateIPSSRFPolicy(t *testing.T) {
	hardBlocked := []string{
		"169.254.169.254",
		"169.254.0.1",
		"fe80::1",
		"0.0.0.0",
		"::",
		"224.0.0.1",
		"ff02::1",
		"::ffff:169.254.169.254",
	}
	for _, s := range hardBlocked {
		addr := netip.MustParseAddr(s)
		if err := ValidateIP(addr, false); err == nil {
			t.Fatalf("expected %s to be blocked with allowPrivate=false", s)
		}
		if err := ValidateIP(addr, true); err == nil {
			t.Fatalf("expected %s to be HARD-BLOCKED even with allowPrivate=true", s)
		}
	}

	privateAddrs := []string{"127.0.0.1", "::1", "10.0.0.5", "172.16.1.2", "192.168.1.1", "100.64.0.10", "fc00::1"}
	for _, s := range privateAddrs {
		addr := netip.MustParseAddr(s)
		if err := ValidateIP(addr, false); err == nil {
			t.Fatalf("expected %s to be blocked with allowPrivate=false", s)
		}
		if err := ValidateIP(addr, true); err != nil {
			t.Fatalf("expected %s to be allowed with allowPrivate=true, got %v", s, err)
		}
	}

	publicAddrs := []string{"93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"}
	for _, s := range publicAddrs {
		addr := netip.MustParseAddr(s)
		if err := ValidateIP(addr, false); err != nil {
			t.Fatalf("expected public %s to be allowed, got %v", s, err)
		}
	}
}

func TestCheckTargetLifecycleStates(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pki := newTestPKI(t, now)
	chk := &Checker{
		RootCAs: pki.pool,
		Now:     func() time.Time { return now },
	}
	baseCfg := config.Config{
		WarnDays:            14,
		CriticalDays:        7,
		TimeoutSeconds:      5,
		AllowPrivateTargets: true,
	}

	cases := []struct {
		name         string
		notBefore    time.Time
		notAfter     time.Time
		ips          []net.IP
		dnsNames     []string
		wantStatus   string
		wantErrCode  string
		allowPrivate bool
	}{
		{
			name:         "ok certificate",
			notBefore:    now.Add(-24 * time.Hour),
			notAfter:     now.Add(45 * 24 * time.Hour),
			ips:          []net.IP{net.ParseIP("127.0.0.1")},
			wantStatus:   StatusOK,
			allowPrivate: true,
		},
		{
			name:         "warn certificate",
			notBefore:    now.Add(-24 * time.Hour),
			notAfter:     now.Add(10*24*time.Hour + time.Hour),
			ips:          []net.IP{net.ParseIP("127.0.0.1")},
			wantStatus:   StatusWarn,
			allowPrivate: true,
		},
		{
			name:         "critical certificate",
			notBefore:    now.Add(-24 * time.Hour),
			notAfter:     now.Add(3*24*time.Hour + time.Hour),
			ips:          []net.IP{net.ParseIP("127.0.0.1")},
			wantStatus:   StatusCritical,
			allowPrivate: true,
		},
		{
			name:         "expired certificate",
			notBefore:    now.Add(-48 * time.Hour),
			notAfter:     now.Add(-2 * time.Hour),
			ips:          []net.IP{net.ParseIP("127.0.0.1")},
			wantStatus:   StatusExpired,
			wantErrCode:  "certificate_expired",
			allowPrivate: true,
		},
		{
			name:         "hostname mismatch",
			notBefore:    now.Add(-24 * time.Hour),
			notAfter:     now.Add(60 * 24 * time.Hour),
			dnsNames:     []string{"other.example.com"},
			wantStatus:   StatusError,
			wantErrCode:  "hostname_mismatch",
			allowPrivate: true,
		},
		{
			name:         "loopback blocked when allow_private_targets is false",
			notBefore:    now.Add(-24 * time.Hour),
			notAfter:     now.Add(60 * 24 * time.Hour),
			ips:          []net.IP{net.ParseIP("127.0.0.1")},
			wantStatus:   StatusError,
			wantErrCode:  "ssrf_blocked",
			allowPrivate: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := pki.startTLSServer(t, tc.notBefore, tc.notAfter, tc.dnsNames, tc.ips)
			host, port, _ := net.SplitHostPort(addr)
			cfg := baseCfg
			cfg.AllowPrivateTargets = tc.allowPrivate

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			res := chk.CheckTarget(ctx, config.Target{
				Raw:     addr,
				Host:    host,
				Port:    port,
				Address: addr,
			}, cfg)

			if res.Status != tc.wantStatus {
				t.Fatalf("status=%q want=%q (errCode=%q err=%q)", res.Status, tc.wantStatus, res.ErrorCode, res.Error)
			}
			if tc.wantErrCode != "" && res.ErrorCode != tc.wantErrCode {
				t.Fatalf("errorCode=%q want=%q", res.ErrorCode, tc.wantErrCode)
			}
		})
	}
}

func TestCheckTargetTimeoutAndMetadataBlock(t *testing.T) {
	chk := New()

	t.Run("hard block cloud metadata even with allow_private_targets=true", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := chk.CheckTarget(ctx, config.Target{
			Raw:     "169.254.169.254:443",
			Host:    "169.254.169.254",
			Port:    "443",
			Address: "169.254.169.254:443",
		}, config.Config{
			WarnDays:            14,
			CriticalDays:        7,
			TimeoutSeconds:      2,
			AllowPrivateTargets: true,
		})
		if res.Status != StatusError || res.ErrorCode != "ssrf_blocked" {
			t.Fatalf("expected ssrf_blocked, got %+v", res)
		}
	})

	t.Run("handshake timeout on silent TCP listener", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen tcp: %v", err)
		}
		done := make(chan struct{})
		t.Cleanup(func() {
			_ = ln.Close()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Errorf("silent TCP listener did not stop within timeout")
			}
		})
		go func() {
			defer close(done)
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			time.Sleep(3 * time.Second)
		}()

		host, port, _ := net.SplitHostPort(ln.Addr().String())
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		res := chk.CheckTarget(ctx, config.Target{
			Raw:     ln.Addr().String(),
			Host:    host,
			Port:    port,
			Address: ln.Addr().String(),
		}, config.Config{
			WarnDays:            14,
			CriticalDays:        7,
			TimeoutSeconds:      1,
			AllowPrivateTargets: true,
		})
		if res.Status != StatusError || res.ErrorCode != "timeout" {
			t.Fatalf("expected timeout error, got %+v", res)
		}
		if res.DurationMs <= 0 {
			t.Fatalf("expected DurationMs > 0 on slow/timeout response, got %d", res.DurationMs)
		}
	})

	t.Run("defer redacts sensitive error text in returned TargetResult", func(t *testing.T) {
		redactingChk := &Checker{
			Resolver: &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
					return nil, errors.New("resolver failed for https://alice:topsecret@dns.local with Bearer tok_secret_999")
				},
			},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := redactingChk.CheckTarget(ctx, config.Target{
			Raw:     "dns.example.invalid:443",
			Host:    "dns.example.invalid",
			Port:    "443",
			Address: "dns.example.invalid:443",
		}, config.Config{
			WarnDays:       14,
			CriticalDays:   7,
			TimeoutSeconds: 2,
		})
		if res.Status != StatusError {
			t.Fatalf("expected error status, got %+v", res)
		}
		if strings.Contains(res.Error, "topsecret") || strings.Contains(res.Error, "tok_secret_999") {
			t.Fatalf("expected defer to redact sensitive info in res.Error, got: %q", res.Error)
		}
		if !strings.Contains(res.Error, "<redacted>") {
			t.Fatalf("expected <redacted> in res.Error, got: %q", res.Error)
		}
	})
}
