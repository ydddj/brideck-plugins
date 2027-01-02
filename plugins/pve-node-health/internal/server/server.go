package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/brideck/brideck-plugins/plugins/pve-node-health/internal/runner"
)

const (
	MaxBodyBytes  = 2 << 20 // 2 MiB
	RunTimeout    = 14 * time.Second
	HeaderToken   = "X-BriDeck-Plugin-Token"
	HeaderRequest = "X-BriDeck-Request-Id"
)

// Server implements the BriDeck HTTP Sidecar runtime contract (GET /healthz, POST /run).
type Server struct {
	Runner *runner.Runner
	Token  string
}

// Handler returns the HTTP handler for the Sidecar server.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/run", s.handleRun)
	return mux
}

// NewHTTPServer builds an *http.Server with hardened timeouts.
func (s *Server) NewHTTPServer(addr string) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"plugin":  runner.PluginID,
		"version": runner.PluginVersion,
	})
}

func (s *Server) handleRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"status": "error", "summary": "method not allowed"})
		return
	}

	expectedToken := strings.TrimSpace(s.Token)
	if expectedToken == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":  "error",
			"summary": "sidecar inbound auth token is not configured (fail-closed)",
		})
		return
	}
	got := r.Header.Get(HeaderToken)
	if subtle.ConstantTimeCompare([]byte(got), []byte(expectedToken)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"status": "error", "summary": "unauthorized"})
		return
	}
	if s.Runner == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":  "error",
			"summary": "sidecar runner is not initialized",
		})
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"status": "error", "summary": "failed to read request body"})
		return
	}
	if len(body) > MaxBodyBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"status": "error", "summary": "request body exceeds 2 MiB limit"})
		return
	}

	var req runner.RunRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"status": "error", "summary": "invalid JSON request payload"})
		return
	}
	if req.TraceID == "" {
		req.TraceID = strings.TrimSpace(r.Header.Get(HeaderRequest))
	}
	if req.Trigger == "" {
		if req.DryRun {
			req.Trigger = "dry_run"
		} else {
			req.Trigger = "manual"
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), RunTimeout)
	defer cancel()

	res := s.Runner.Execute(ctx, req)
	writeJSON(w, http.StatusOK, res)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
