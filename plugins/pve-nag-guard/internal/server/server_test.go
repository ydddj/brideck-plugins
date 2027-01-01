package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/runner"
)

func TestHealthzAndAuthAndLimits(t *testing.T) {
	srv := &Server{
		Runner: &runner.Runner{},
		Token:  "shared-secret-token",
	}
	h := srv.Handler()

	// GET /healthz
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz status=%d", rec.Code)
	}
	var hz map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &hz); err != nil || hz["plugin"] != runner.PluginID {
		t.Fatalf("unexpected healthz body: %s", rec.Body.String())
	}

	// POST /run without token -> 401
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", strings.NewReader(`{}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// POST /run with oversized body (> 2 MiB) -> 413
	big := bytes.Repeat([]byte("a"), MaxBodyBytes+10)
	req := httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(big))
	req.Header.Set(HeaderToken, "shared-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", rec.Code)
	}

	// POST /run with invalid JSON -> 400
	req = httptest.NewRequest(http.MethodPost, "/run", strings.NewReader(`{bad-json`))
	req.Header.Set(HeaderToken, "shared-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}

	// POST /run with valid JSON but missing credential_id -> 200 with RunResult{status:"error"}
	req = httptest.NewRequest(http.MethodPost, "/run", strings.NewReader(`{"dry_run":true,"config":{}}`))
	req.Header.Set(HeaderToken, "shared-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var res runner.RunResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || res.Status != "error" {
		t.Fatalf("expected RunResult error, got %s", rec.Body.String())
	}
}

func TestHandleRunEmptyTokenFailClosed503(t *testing.T) {
	for _, tok := range []string{"", "   \t\n"} {
		srv := &Server{
			Runner: &runner.Runner{},
			Token:  tok,
		}
		h := srv.Handler()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", strings.NewReader(`{"dry_run":true,"config":{}}`)))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("token=%q: expected 503 Service Unavailable fail-closed, got %d (%s)", tok, rec.Code, rec.Body.String())
		}
	}
}
