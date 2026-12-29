package config

import "testing"

func TestParseAndValidateValidCases(t *testing.T) {
	raw := map[string]any{
		"resolvers":               "10.1.1.2, 10.1.1.2:53, [fd00::1]:53, fd00::2, dns.google:5353",
		"domains":                 "Example.COM., github.com\nexample.com",
		"record_type":             "both",
		"warn_latency_ms":         float64(250),
		"timeout_seconds":         float64(4),
		"cooldown_minutes":        float64(15),
		"notify_on_alert":         true,
		"allow_private_resolvers": true,
		"plugin_token":            "secret-handoff-token",
	}
	cfg, err := ParseAndValidate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Resolvers) != 4 {
		t.Fatalf("expected 4 deduplicated resolvers, got %d: %+v", len(cfg.Resolvers), cfg.Resolvers)
	}
	if cfg.Resolvers[0].Address != "10.1.1.2:53" || cfg.Resolvers[1].Address != "[fd00::1]:53" || cfg.Resolvers[2].Address != "[fd00::2]:53" {
		t.Fatalf("unexpected resolver normalization: %+v", cfg.Resolvers)
	}
	if len(cfg.Domains) != 2 || cfg.Domains[0] != "example.com" || cfg.Domains[1] != "github.com" {
		t.Fatalf("unexpected domains: %+v", cfg.Domains)
	}
	if cfg.RecordType != "BOTH" || cfg.WarnLatencyMs != 250 || cfg.TimeoutSeconds != 4 || cfg.CooldownMinutes != 15 {
		t.Fatalf("unexpected parsed fields: %+v", cfg)
	}
}

func TestParseAndValidateInvalidCases(t *testing.T) {
	cases := []struct {
		name string
		raw  map[string]any
	}{
		{"nil config", nil},
		{"missing resolvers", map[string]any{"domains": "example.com"}},
		{"missing domains", map[string]any{"resolvers": "1.1.1.1"}},
		{"resolver userinfo", map[string]any{"resolvers": "user:pass@1.1.1.1:53", "domains": "example.com"}},
		{"resolver with scheme", map[string]any{"resolvers": "udp://1.1.1.1:53", "domains": "example.com"}},
		{"resolver invalid port", map[string]any{"resolvers": "1.1.1.1:70000", "domains": "example.com"}},
		{"resolver control char", map[string]any{"resolvers": "1.1.1.1\x00:53", "domains": "example.com"}},
		{"domain is IP", map[string]any{"resolvers": "1.1.1.1", "domains": "1.1.1.1"}},
		{"domain with port", map[string]any{"resolvers": "1.1.1.1", "domains": "example.com:80"}},
		{"invalid record_type", map[string]any{"resolvers": "1.1.1.1", "domains": "example.com", "record_type": "MX"}},
		{"warn_latency_ms too low", map[string]any{"resolvers": "1.1.1.1", "domains": "example.com", "warn_latency_ms": float64(5)}},
		{"timeout_seconds too high", map[string]any{"resolvers": "1.1.1.1", "domains": "example.com", "timeout_seconds": float64(16)}},
		{"cooldown negative", map[string]any{"resolvers": "1.1.1.1", "domains": "example.com", "cooldown_minutes": float64(-1)}},
		{"non-integer number", map[string]any{"resolvers": "1.1.1.1", "domains": "example.com", "warn_latency_ms": float64(100.5)}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAndValidate(tc.raw); err == nil {
				t.Fatalf("expected error for case %q, got nil", tc.name)
			}
		})
	}
}
