package server

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/brideck/brideck-plugins/plugins/pve-node-health/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/pve-node-health/internal/pve"
	"github.com/brideck/brideck-plugins/plugins/pve-node-health/internal/runner"
)

func TestServerAuthHealthzAndRun(t *testing.T) {
	const sidecarToken = "sidecar-secret-token-1234"
	const bridgeToken = "bridge-scoped-token-5678"
	const pveSecret = "pve-api-secret-9999"
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	pveSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "PVEAPIToken=mon@pam!ro="+pveSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.RequestURI() {
		case "/api2/json/nodes":
			_, _ = w.Write([]byte(`{"data":[{"node":"pve1","status":"online","cpu":0.1,"mem":100,"maxmem":1000}]}`))
		case "/api2/json/cluster/resources?type=storage":
			_, _ = w.Write([]byte(`{"data":[{"node":"pve1","storage":"local","status":"available","disk":200,"maxdisk":1000}]}`))
		case "/api2/json/cluster/tasks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"node": "pve1", "type": "vzdump", "status": "OK", "starttime": now.Add(-1 * time.Hour).Unix(), "endtime": now.Add(-30 * time.Minute).Unix()},
				},
			})
		}
	}))
	defer pveSrv.Close()

	bridgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+bridgeToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/plugin/credentials/cred_0123456789abcdef":
			_ = json.NewEncoder(w).Encode(bridge.CredentialSecret{
				ID:       "cred_0123456789abcdef",
				Name:     "pve-ro",
				Kind:     "pve_token",
				Username: "mon@pam!ro",
				Secret:   pveSecret,
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/plugin/kv/"):
			http.NotFound(w, r)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/plugin/kv/"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/plugin/monitors/report":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer bridgeSrv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(pveSrv.Certificate())

	r := &runner.Runner{
		Inspector:   &pve.Inspector{RootCAs: pool},
		Now:         func() time.Time { return now },
		DefaultAPI:  bridgeSrv.URL + "/api/plugin",
		DefaultAuth: bridgeToken,
	}

	// Empty token must fail-closed with 503
	emptySrv := &Server{Runner: r, Token: ""}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/run", strings.NewReader(`{}`))
	emptySrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for empty sidecar token, got %d", rec.Code)
	}

	srv := &Server{Runner: r, Token: sidecarToken}
	h := srv.Handler()

	// GET /healthz
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "pve-node-health") {
		t.Fatalf("unexpected healthz response: %d %s", rec.Code, rec.Body.String())
	}

	// Wrong token -> 401
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/run", strings.NewReader(`{}`))
	req.Header.Set(HeaderToken, "wrong-token")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong token, got %d", rec.Code)
	}

	// Oversized body -> 413
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(bytes.Repeat([]byte("a"), MaxBodyBytes+10)))
	req.Header.Set(HeaderToken, sidecarToken)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", rec.Code)
	}

	// Valid HTTP sidecar run end-to-end
	payload, _ := json.Marshal(runner.RunRequest{
		Trigger: "action",
		Config: map[string]any{
			"credential_id": "cred_0123456789abcdef",
			"base_url":      pveSrv.URL,
		},
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(payload))
	req.Header.Set(HeaderToken, sidecarToken)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid run, got %d %s", rec.Code, rec.Body.String())
	}
	bodyStr := rec.Body.String()
	for _, secret := range []string{pveSecret, bridgeToken, sidecarToken} {
		if strings.Contains(bodyStr, secret) {
			t.Fatalf("secret %q leaked in HTTP response", secret)
		}
	}
	var out runner.RunResult
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("failed to decode run response: %v", err)
	}
	if out.Status != "ok" || out.Detail["overall_health"] != "ok" || out.Detail["monitor_reported"] != true {
		t.Fatalf("unexpected HTTP run output: %+v", out)
	}
}
