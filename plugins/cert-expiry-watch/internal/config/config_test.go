package config

import (
	"testing"
)

func TestParseAndValidateValid(t *testing.T) {
	cfg, err := ParseAndValidate(map[string]any{
		"targets":               "example.com, https://api.example.com:8443/health\nEXAMPLE.COM:443",
		"warn_days":             float64(20),
		"critical_days":         float64(5),
		"timeout_seconds":       float64(10),
		"cooldown_minutes":      float64(120),
		"notify_on_alert":       false,
		"allow_private_targets": true,
		"plugin_token":          "secret-handoff-token",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Targets) != 2 {
		t.Fatalf("expected 2 deduplicated targets, got %d: %+v", len(cfg.Targets), cfg.Targets)
	}
	if cfg.Targets[0].Address != "example.com:443" || cfg.Targets[1].Address != "api.example.com:8443" {
		t.Fatalf("unexpected targets: %+v", cfg.Targets)
	}
	if cfg.WarnDays != 20 || cfg.CriticalDays != 5 || cfg.TimeoutSeconds != 10 || cfg.CooldownMinutes != 120 {
		t.Fatalf("unexpected numeric config: %+v", cfg)
	}
	if cfg.NotifyOnAlert || !cfg.AllowPrivateTargets {
		t.Fatalf("unexpected bool config: %+v", cfg)
	}
}

func TestParseAndValidateRejections(t *testing.T) {
	cases := []struct {
		name string
		raw  map[string]any
	}{
		{
			name: "nil config",
			raw:  nil,
		},
		{
			name: "empty targets",
			raw:  map[string]any{"targets": "  , \n "},
		},
		{
			name: "userinfo in url",
			raw:  map[string]any{"targets": "https://user:pass@example.com"},
		},
		{
			name: "userinfo without scheme",
			raw:  map[string]any{"targets": "admin@example.com"},
		},
		{
			name: "http scheme rejected",
			raw:  map[string]any{"targets": "http://example.com"},
		},
		{
			name: "illegal hostname characters",
			raw:  map[string]any{"targets": "example.com;rm -rf /"},
		},
		{
			name: "illegal path without scheme",
			raw:  map[string]any{"targets": "example.com/foo"},
		},
		{
			name: "invalid port",
			raw:  map[string]any{"targets": "example.com:70000"},
		},
		{
			name: "critical greater than warn",
			raw: map[string]any{
				"targets":       "example.com",
				"warn_days":     float64(7),
				"critical_days": float64(14),
			},
		},
		{
			name: "timeout out of range",
			raw: map[string]any{
				"targets":         "example.com",
				"timeout_seconds": float64(30),
			},
		},
		{
			name: "warn_days out of range",
			raw: map[string]any{
				"targets":   "example.com",
				"warn_days": float64(365),
			},
		},
		{
			name: "non-string plugin_token rejected",
			raw: map[string]any{
				"targets":      "example.com",
				"plugin_token": float64(12345),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAndValidate(tc.raw); err == nil {
				t.Fatalf("expected error for case %q, got nil", tc.name)
			}
		})
	}
}
