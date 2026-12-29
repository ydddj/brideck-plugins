package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseAndValidateValidCases(t *testing.T) {
	raw := map[string]any{
		"targets":               "https://Example.COM/healthz, https://example.com:443/healthz, http://10.1.1.10:8080/ready, http://10.1.1.10:8080/live",
		"expected_status":       float64(204),
		"warn_latency_ms":       float64(1000),
		"timeout_seconds":       float64(6),
		"follow_redirects":      true,
		"cooldown_minutes":      float64(15),
		"notify_on_alert":       true,
		"allow_private_targets": true,
		"plugin_token":          "handoff-token",
	}
	cfg, err := ParseAndValidate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Targets) != 3 {
		t.Fatalf("expected 3 deduplicated targets, got %d: %+v", len(cfg.Targets), cfg.Targets)
	}
	if cfg.Targets[0].DisplayURL != "https://example.com/healthz" {
		t.Fatalf("unexpected DisplayURL: %q", cfg.Targets[0].DisplayURL)
	}
	if len(cfg.Targets[0].StateKey) != 64 || cfg.Targets[1].StateKey == cfg.Targets[2].StateKey {
		t.Fatalf("expected distinct 64-char SHA-256 StateKey per target, got %+v", cfg.Targets)
	}
	b, _ := json.Marshal(cfg.Targets[0])
	if strings.Contains(string(b), cfg.Targets[0].StateKey) {
		t.Fatalf("StateKey should be omitted from JSON output: %s", string(b))
	}
	if cfg.ExpectedStatus != 204 || cfg.WarnLatencyMs != 1000 || !cfg.FollowRedirects {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
}

func TestParseAndValidateInvalidCases(t *testing.T) {
	cases := []struct {
		name string
		raw  map[string]any
	}{
		{"nil config", nil},
		{"missing targets", map[string]any{}},
		{"userinfo rejected", map[string]any{"targets": "https://admin:secret@example.com/health"}},
		{"query token rejected", map[string]any{"targets": "https://example.com/health?token=abc123"}},
		{"query param rejected", map[string]any{"targets": "https://example.com/health?foo=bar"}},
		{"empty query rejected", map[string]any{"targets": "https://example.com/health?"}},
		{"fragment rejected", map[string]any{"targets": "https://example.com/health#section"}},
		{"ftp scheme rejected", map[string]any{"targets": "ftp://example.com/file"}},
		{"file scheme rejected", map[string]any{"targets": "file:///etc/passwd"}},
		{"bare host without scheme rejected", map[string]any{"targets": "example.com/health"}},
		{"control char rejected", map[string]any{"targets": "https://example.com/\x00health"}},
		{"invalid port rejected", map[string]any{"targets": "https://example.com:99999/health"}},
		{"expected_status out of range", map[string]any{"targets": "https://example.com", "expected_status": float64(700)}},
		{"warn_latency_ms too low", map[string]any{"targets": "https://example.com", "warn_latency_ms": float64(10)}},
		{"timeout_seconds too high", map[string]any{"targets": "https://example.com", "timeout_seconds": float64(20)}},
		{"cooldown negative", map[string]any{"targets": "https://example.com", "cooldown_minutes": float64(-1)}},
		{"non-bool follow_redirects", map[string]any{"targets": "https://example.com", "follow_redirects": "yes"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAndValidate(tc.raw); err == nil {
				t.Fatalf("expected error for case %q, got nil", tc.name)
			}
		})
	}
}
