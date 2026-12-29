package checker

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/brideck/brideck-plugins/plugins/http-endpoint-probe/internal/config"
)

func TestValidateIPSSRFPolicy(t *testing.T) {
	cases := []struct {
		ip           string
		allowPrivate bool
		wantErr      bool
	}{
		{"93.184.216.34", false, false},
		{"127.0.0.1", false, true},
		{"127.0.0.1", true, false},
		{"::1", true, false},
		{"10.0.0.1", false, true},
		{"10.0.0.1", true, false},
		{"100.64.1.1", false, true},
		{"100.64.1.1", true, false},
		{"169.254.169.254", false, true},
		{"169.254.169.254", true, true},        // Always hard-blocked
		{"169.254.170.2", true, true},          // AWS ECS metadata hard-blocked
		{"100.100.100.200", true, true},        // Alibaba Cloud metadata hard-blocked
		{"fd00:ec2::254", false, true},         // AWS IMDSv2 IPv6 hard-blocked
		{"fd00:ec2::254", true, true},          // AWS IMDSv2 IPv6 hard-blocked even when allowPrivate=true
		{"::ffff:169.254.169.254", true, true}, // IPv4-mapped IPv6 metadata hard-blocked
		{"::ffff:100.100.100.200", true, true}, // IPv4-mapped IPv6 Alibaba metadata hard-blocked
		{"fe80::1", false, true},
		{"fe80::1", true, true},
		{"0.0.0.0", true, true},
		{"::", true, true},
		{"255.255.255.255", true, true},
		{"224.0.0.1", true, true},
	}

	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		err := ValidateIP(addr, tc.allowPrivate)
		if tc.wantErr && !errors.Is(err, ErrBlockedAddress) {
			t.Errorf("ValidateIP(%s, allowPrivate=%v) = %v, want ErrBlockedAddress", tc.ip, tc.allowPrivate, err)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("ValidateIP(%s, allowPrivate=%v) unexpected err: %v", tc.ip, tc.allowPrivate, err)
		}
	}
}

func TestCheckerHTTPAndHTTPSProbes(t *testing.T) {
	largeBody := bytes.Repeat([]byte("A"), 256<<10) // 256 KiB

	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("healthy"))
	})
	mux.HandleFunc("/fail503", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("unavailable"))
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(90 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("slow-ok"))
	})
	mux.HandleFunc("/large", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(largeBody)
	})
	mux.HandleFunc("/redir-1", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/redir-2", http.StatusFound)
	})
	mux.HandleFunc("/redir-2", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ok", http.StatusFound)
	})
	mux.HandleFunc("/redir-secret-query", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ok?token=leakedredirectsecret&view=1", http.StatusFound)
	})
	mux.HandleFunc("/redir-loop", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/redir-loop", http.StatusFound)
	})
	mux.HandleFunc("/redir-meta", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	})
	mux.HandleFunc("/redir-meta-v6", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://[fd00:ec2::254]/latest/meta-data/", http.StatusFound)
	})
	mux.HandleFunc("/redir-meta-aliyun", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://100.100.100.200/latest/meta-data/", http.StatusFound)
	})
	mux.HandleFunc("/redir-file", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
	})

	httpSrv := httptest.NewServer(mux)
	t.Cleanup(httpSrv.Close)

	tlsSrv := httptest.NewTLSServer(mux)
	t.Cleanup(tlsSrv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(tlsSrv.Certificate())

	chk := &Checker{RootCAs: pool}
	ctx := context.Background()

	mustTarget := func(u string) config.Target {
		t.Helper()
		ts, err := config.ParseTargets(u)
		if err != nil {
			t.Fatalf("ParseTargets(%q): %v", u, err)
		}
		return ts[0]
	}

	t.Run("HTTP 200 ok", func(t *testing.T) {
		cfg := config.Config{ExpectedStatus: 200, WarnLatencyMs: 1500, TimeoutSeconds: 5, AllowPrivateTargets: true}
		res := chk.CheckTarget(ctx, mustTarget(httpSrv.URL+"/ok"), cfg)
		if res.Status != StatusOK || res.StatusCode != 200 || res.BodyTruncated || res.StateKey == "" {
			t.Fatalf("unexpected HTTP ok result: %+v", res)
		}
	})

	t.Run("HTTPS TLS 200 ok", func(t *testing.T) {
		cfg := config.Config{ExpectedStatus: 200, WarnLatencyMs: 1500, TimeoutSeconds: 5, AllowPrivateTargets: true}
		res := chk.CheckTarget(ctx, mustTarget(tlsSrv.URL+"/ok"), cfg)
		if res.Status != StatusOK || res.StatusCode != 200 {
			t.Fatalf("unexpected HTTPS ok result: %+v", res)
		}
	})

	t.Run("unexpected status triggers error", func(t *testing.T) {
		cfg := config.Config{ExpectedStatus: 200, WarnLatencyMs: 1500, TimeoutSeconds: 5, AllowPrivateTargets: true}
		res := chk.CheckTarget(ctx, mustTarget(httpSrv.URL+"/fail503"), cfg)
		if res.Status != StatusError || res.ErrorCode != "unexpected_status" || res.StatusCode != 503 {
			t.Fatalf("expected unexpected_status error, got %+v", res)
		}
	})

	t.Run("slow response triggers warn", func(t *testing.T) {
		cfg := config.Config{ExpectedStatus: 200, WarnLatencyMs: 50, TimeoutSeconds: 5, AllowPrivateTargets: true}
		res := chk.CheckTarget(ctx, mustTarget(httpSrv.URL+"/slow"), cfg)
		if res.Status != StatusWarn || res.StatusCode != 200 {
			t.Fatalf("expected warn for slow response, got %+v", res)
		}
	})

	t.Run("oversized body truncated at 64 KiB", func(t *testing.T) {
		cfg := config.Config{ExpectedStatus: 200, WarnLatencyMs: 1500, TimeoutSeconds: 5, AllowPrivateTargets: true}
		res := chk.CheckTarget(ctx, mustTarget(httpSrv.URL+"/large"), cfg)
		if res.Status != StatusOK || !res.BodyTruncated || res.BytesRead != MaxProbeBodyBytes {
			t.Fatalf("expected truncated 64KiB body, got %+v", res)
		}
	})

	t.Run("redirects disabled by default returns 302 mismatch", func(t *testing.T) {
		cfg := config.Config{ExpectedStatus: 200, WarnLatencyMs: 1500, TimeoutSeconds: 5, FollowRedirects: false, AllowPrivateTargets: true}
		res := chk.CheckTarget(ctx, mustTarget(httpSrv.URL+"/redir-1"), cfg)
		if res.Status != StatusError || res.StatusCode != 302 || res.ErrorCode != "unexpected_status" {
			t.Fatalf("expected 302 mismatch when follow_redirects=false, got %+v", res)
		}
	})

	t.Run("redirects enabled follows up to 3 hops and redacts redirect query secrets", func(t *testing.T) {
		cfg := config.Config{ExpectedStatus: 200, WarnLatencyMs: 1500, TimeoutSeconds: 5, FollowRedirects: true, AllowPrivateTargets: true}
		res := chk.CheckTarget(ctx, mustTarget(httpSrv.URL+"/redir-1"), cfg)
		if res.Status != StatusOK || res.StatusCode != 200 || res.RedirectCount != 2 {
			t.Fatalf("expected 2-hop redirect success, got %+v", res)
		}

		resQ := chk.CheckTarget(ctx, mustTarget(httpSrv.URL+"/redir-secret-query"), cfg)
		if resQ.Status != StatusOK || strings.Contains(resQ.FinalURL, "leakedredirectsecret") || !strings.Contains(resQ.FinalURL, "token=<redacted>") {
			t.Fatalf("expected FinalURL query redaction, got %+v", resQ)
		}
	})

	t.Run("redirects exceeding 3 hops rejected", func(t *testing.T) {
		cfg := config.Config{ExpectedStatus: 200, WarnLatencyMs: 1500, TimeoutSeconds: 5, FollowRedirects: true, AllowPrivateTargets: true}
		res := chk.CheckTarget(ctx, mustTarget(httpSrv.URL+"/redir-loop"), cfg)
		if res.Status != StatusError || res.ErrorCode != "too_many_redirects" {
			t.Fatalf("expected too_many_redirects, got %+v", res)
		}
	})

	t.Run("redirect to IPv4/IPv6/Alibaba cloud metadata blocked by SSRF", func(t *testing.T) {
		cfg := config.Config{ExpectedStatus: 200, WarnLatencyMs: 1500, TimeoutSeconds: 5, FollowRedirects: true, AllowPrivateTargets: true}
		for _, path := range []string{"/redir-meta", "/redir-meta-v6", "/redir-meta-aliyun"} {
			res := chk.CheckTarget(ctx, mustTarget(httpSrv.URL+path), cfg)
			if res.Status != StatusError || res.ErrorCode != "ssrf_blocked" {
				t.Fatalf("expected ssrf_blocked on %s, got %+v", path, res)
			}
		}
	})

	t.Run("direct IPv6 and Alibaba metadata hard blocked even with allow_private_targets=true", func(t *testing.T) {
		cfg := config.Config{ExpectedStatus: 200, WarnLatencyMs: 1500, TimeoutSeconds: 5, AllowPrivateTargets: true}
		for _, rawURL := range []string{
			"http://[fd00:ec2::254]/latest/meta-data",
			"http://100.100.100.200/latest/meta-data",
			"http://[::ffff:169.254.169.254]/latest/meta-data",
		} {
			res := chk.CheckTarget(ctx, mustTarget(rawURL), cfg)
			if res.Status != StatusError || res.ErrorCode != "ssrf_blocked" {
				t.Fatalf("expected ssrf_blocked for %s, got %+v", rawURL, res)
			}
		}
	})

	t.Run("redirect to file scheme blocked", func(t *testing.T) {
		cfg := config.Config{ExpectedStatus: 200, WarnLatencyMs: 1500, TimeoutSeconds: 5, FollowRedirects: true, AllowPrivateTargets: true}
		res := chk.CheckTarget(ctx, mustTarget(httpSrv.URL+"/redir-file"), cfg)
		if res.Status != StatusError || res.ErrorCode != "redirect_blocked" {
			t.Fatalf("expected redirect_blocked on file scheme, got %+v", res)
		}
	})

	t.Run("loopback blocked when allow_private_targets=false", func(t *testing.T) {
		cfg := config.Config{ExpectedStatus: 200, WarnLatencyMs: 1500, TimeoutSeconds: 5, AllowPrivateTargets: false}
		res := chk.CheckTarget(ctx, mustTarget(httpSrv.URL+"/ok"), cfg)
		if res.Status != StatusError || res.ErrorCode != "ssrf_blocked" {
			t.Fatalf("expected ssrf_blocked on loopback, got %+v", res)
		}
	})
}
