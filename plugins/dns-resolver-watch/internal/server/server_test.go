package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/brideck/brideck-plugins/plugins/dns-resolver-watch/internal/runner"
)

func TestServerHealthzAndRunAuthAndLimits(t *testing.T) {
	srv := &Server{
		Runner: &runner.Runner{},
		Token:  "dns-sidecar-secret-token",
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	client := &http.Client{Timeout: 5 * time.Second}

	// 1. GET /healthz
	resp, err := client.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz status=%d want 200", resp.StatusCode)
	}
	var hz map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&hz); err != nil {
		t.Fatalf("decode healthz: %v", err)
	}
	if hz["ok"] != true || hz["plugin"] != runner.PluginID {
		t.Fatalf("unexpected healthz payload: %+v", hz)
	}

	// 2. POST /run without token -> 401
	respNoAuth, err := client.Post(ts.URL+"/run", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /run no auth: %v", err)
	}
	respNoAuth.Body.Close()
	if respNoAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token status=%d want 401", respNoAuth.StatusCode)
	}

	// 3. POST /run with wrong token -> 401
	reqBad, _ := http.NewRequest(http.MethodPost, ts.URL+"/run", strings.NewReader(`{}`))
	reqBad.Header.Set(HeaderToken, "wrong-token")
	respBad, err := client.Do(reqBad)
	if err != nil {
		t.Fatalf("POST /run bad token: %v", err)
	}
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token status=%d want 401", respBad.StatusCode)
	}

	// 4. POST /run with valid token + dry_run metadata blocked resolver -> 200 RunResult
	payload := `{"trigger":"dry_run","dry_run":true,"config":{"resolvers":"169.254.169.254:53","domains":"example.com","allow_private_resolvers":true}}`
	reqOK, _ := http.NewRequest(http.MethodPost, ts.URL+"/run", strings.NewReader(payload))
	reqOK.Header.Set(HeaderToken, "dns-sidecar-secret-token")
	reqOK.Header.Set(HeaderRequest, "trace-dns-123")
	respOK, err := client.Do(reqOK)
	if err != nil {
		t.Fatalf("POST /run ok: %v", err)
	}
	defer respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("valid token status=%d want 200", respOK.StatusCode)
	}
	var rr runner.RunResult
	if err := json.NewDecoder(respOK.Body).Decode(&rr); err != nil {
		t.Fatalf("decode run result: %v", err)
	}
	if rr.Status != "ok" || rr.Detail["overall_health"] != "error" {
		t.Fatalf("expected RunResult status=ok overall_health=error, got %+v", rr)
	}

	// 5. POST /run with oversized body (> 2 MiB) -> 413
	huge := bytes.Repeat([]byte("a"), MaxBodyBytes+10)
	reqHuge, _ := http.NewRequest(http.MethodPost, ts.URL+"/run", bytes.NewReader(huge))
	reqHuge.Header.Set(HeaderToken, "dns-sidecar-secret-token")
	respHuge, err := client.Do(reqHuge)
	if err != nil {
		t.Fatalf("POST /run huge: %v", err)
	}
	respHuge.Body.Close()
	if respHuge.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status=%d want 413", respHuge.StatusCode)
	}
}
