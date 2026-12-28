package runner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brideck/brideck-plugins/plugins/cert-expiry-watch/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/cert-expiry-watch/internal/checker"
)

type mockCoreServer struct {
	mu           sync.Mutex
	expectedAuth string
	kv           map[string]string
	notifies     []bridge.NotifyMessage
	reports      []bridge.MonitorReport
	failAll      bool
}

func newMockCoreServer(t *testing.T, token string) (*mockCoreServer, *httptest.Server) {
	t.Helper()
	m := &mockCoreServer{
		expectedAuth: "Bearer " + token,
		kv:           map[string]string{},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if r.Header.Get("Authorization") != m.expectedAuth {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if m.failAll {
			http.Error(w, "upstream failure", http.StatusInternalServerError)
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/plugin/kv/"):
			key := strings.TrimPrefix(r.URL.Path, "/api/plugin/kv/")
			if err := bridge.ValidateKVKey(key); err != nil {
				http.Error(w, "invalid kv key", http.StatusBadRequest)
				return
			}
			if r.Method == http.MethodGet {
				val, ok := m.kv[key]
				if !ok {
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"value": val})
				return
			}
			if r.Method == http.MethodPut {
				var body struct {
					Value string `json:"value"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					http.Error(w, "bad json", http.StatusBadRequest)
					return
				}
				m.kv[key] = body.Value
				w.WriteHeader(http.StatusOK)
				return
			}
		case r.URL.Path == "/api/plugin/notify" && r.Method == http.MethodPost:
			var msg bridge.NotifyMessage
			if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			if strings.TrimSpace(msg.Title) == "" || len(msg.Title) > bridge.MaxNotifyTitleLen {
				http.Error(w, "invalid title", http.StatusBadRequest)
				return
			}
			if strings.TrimSpace(msg.Summary) == "" || len(msg.Summary) > bridge.MaxNotifySummary {
				http.Error(w, "invalid summary", http.StatusBadRequest)
				return
			}
			if msg.Severity != "info" && msg.Severity != "warn" && msg.Severity != "error" {
				http.Error(w, "invalid severity", http.StatusBadRequest)
				return
			}
			m.notifies = append(m.notifies, msg)
			w.WriteHeader(http.StatusOK)
			return
		case r.URL.Path == "/api/plugin/monitors/report" && r.Method == http.MethodPost:
			var rep bridge.MonitorReport
			if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			m.reports = append(m.reports, rep)
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return m, srv
}

func startLocalTLS(t *testing.T, now time.Time, validFor time.Duration) (string, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "Runner Test CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(validFor),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("leaf cert: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  leafKey,
		}},
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = ln.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Errorf("runner local tls listener did not stop within timeout")
		}
	})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	return ln.Addr().String(), pool
}

func TestRunnerCooldownRecoveryAndDryRun(t *testing.T) {
	currentNow := time.Now().UTC().Truncate(time.Second)
	warnAddr, pool := startLocalTLS(t, currentNow, 10*24*time.Hour+time.Hour)
	token := "test-scoped-token-abcdef123456"
	core, coreSrv := newMockCoreServer(t, token)

	r := &Runner{
		Checker: &checker.Checker{
			RootCAs: pool,
			Now:     func() time.Time { return currentNow },
		},
		Now:         func() time.Time { return currentNow },
		DefaultAPI:  coreSrv.URL + "/api/plugin",
		DefaultAuth: token,
	}

	cfg := map[string]any{
		"targets":               warnAddr,
		"warn_days":             float64(14),
		"critical_days":         float64(7),
		"timeout_seconds":       float64(5),
		"cooldown_minutes":      float64(360),
		"notify_on_alert":       true,
		"allow_private_targets": true,
	}

	// 1. Dry-run must NOT call KV, notify, or monitors/report.
	resDry := r.Execute(context.Background(), RunRequest{Trigger: "dry_run", DryRun: true, Config: cfg})
	if resDry.Status != "ok" {
		t.Fatalf("dry run status=%q summary=%q", resDry.Status, resDry.Summary)
	}
	if len(core.notifies) != 0 || len(core.reports) != 0 || len(core.kv) != 0 {
		t.Fatalf("dry_run must have zero side effects, got notifies=%d reports=%d kv=%d", len(core.notifies), len(core.reports), len(core.kv))
	}

	// 2. First real run -> triggers 1 warn notification + 1 monitor report + KV write.
	res1 := r.Execute(context.Background(), RunRequest{Trigger: "schedule", DryRun: false, Config: cfg})
	if res1.Status != "ok" {
		t.Fatalf("run1 failed: %+v", res1)
	}
	if len(core.notifies) != 1 || core.notifies[0].Severity != "warn" || core.notifies[0].Summary == "" {
		t.Fatalf("expected 1 warn notify with summary, got %+v", core.notifies)
	}
	if len(core.reports) != 1 || core.reports[0].OverallHealth != "warn" {
		t.Fatalf("expected 1 warn monitor report, got %+v", core.reports)
	}

	// 3. Second real run within cooldown (30m later) -> deduped (still 1 notify).
	currentNow = currentNow.Add(30 * time.Minute)
	res2 := r.Execute(context.Background(), RunRequest{Trigger: "schedule", DryRun: false, Config: cfg})
	if res2.Status != "ok" {
		t.Fatalf("run2 failed: %+v", res2)
	}
	if len(core.notifies) != 1 {
		t.Fatalf("expected cooldown to suppress duplicate notify, got %d", len(core.notifies))
	}

	// 4. Recovery: raise warn_days below remaining days (simulated healthy cert by moving clock back to 5 days warn threshold).
	cfgOK := map[string]any{
		"targets":               warnAddr,
		"warn_days":             float64(5),
		"critical_days":         float64(2),
		"timeout_seconds":       float64(5),
		"cooldown_minutes":      float64(360),
		"notify_on_alert":       true,
		"allow_private_targets": true,
	}
	res3 := r.Execute(context.Background(), RunRequest{Trigger: "schedule", DryRun: false, Config: cfgOK})
	if res3.Status != "ok" {
		t.Fatalf("run3 failed: %+v", res3)
	}
	if len(core.notifies) != 2 || core.notifies[1].Severity != "info" || core.notifies[1].Summary == "" {
		t.Fatalf("expected 1 recovery notify (total 2), got %+v", core.notifies)
	}

	// 5. Subsequent OK run does not re-send recovery.
	_ = r.Execute(context.Background(), RunRequest{Trigger: "schedule", DryRun: false, Config: cfgOK})
	if len(core.notifies) != 2 {
		t.Fatalf("expected no duplicate recovery notify, got %d", len(core.notifies))
	}
}

func TestRunnerCallbackFailureGracefulDegradation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	okAddr, pool := startLocalTLS(t, now, 60*24*time.Hour)
	token := "secret-bridge-token-99999"
	core, coreSrv := newMockCoreServer(t, token)
	core.failAll = true

	r := &Runner{
		Checker:     &checker.Checker{RootCAs: pool, Now: func() time.Time { return now }},
		Now:         func() time.Time { return now },
		DefaultAPI:  coreSrv.URL + "/api/plugin",
		DefaultAuth: token,
	}
	res := r.Execute(context.Background(), RunRequest{
		Trigger: "manual",
		DryRun:  false,
		Config: map[string]any{
			"targets":               okAddr,
			"allow_private_targets": true,
		},
	})
	if res.Status != "ok" {
		t.Fatalf("expected graceful degradation status=ok, got %+v", res)
	}
	warns, ok := res.Detail["callback_warnings"].([]string)
	if !ok || len(warns) == 0 {
		t.Fatalf("expected callback_warnings to be recorded, got %+v", res.Detail)
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), token) {
		t.Fatalf("token leaked in RunResult JSON!")
	}
}

func TestRunnerMissingPluginTokenReportsSkippedReasonAndRedactsConfigToken(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	okAddr, pool := startLocalTLS(t, now, 60*24*time.Hour)
	configToken := "cfg-secret-token-should-never-leak"

	r := &Runner{
		Checker:     &checker.Checker{RootCAs: pool, Now: func() time.Time { return now }},
		Now:         func() time.Time { return now },
		DefaultAPI:  "http://127.0.0.1:8080/api/plugin",
		DefaultAuth: "", // Missing BRIDECK_PLUGIN_TOKEN
	}
	res := r.Execute(context.Background(), RunRequest{
		Trigger: "manual",
		DryRun:  false,
		Config: map[string]any{
			"targets":               okAddr,
			"allow_private_targets": true,
			"plugin_token":          configToken,
		},
	})
	if res.Status != "ok" {
		t.Fatalf("expected status=ok, got %+v", res)
	}
	if reason, _ := res.Detail["callback_skipped_reason"].(string); reason != "missing_plugin_token" {
		t.Fatalf("expected callback_skipped_reason=missing_plugin_token, got %+v", res.Detail)
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), configToken) {
		t.Fatalf("plugin_token leaked in RunResult JSON!")
	}
}
