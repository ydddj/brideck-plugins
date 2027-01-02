package config

import (
	"net/netip"
	"testing"
)

func TestParseAndValidateDefaultsAndOverrides(t *testing.T) {
	cfg, err := ParseAndValidate(map[string]any{
		"credential_id": "cred_0123456789abcdef",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.TLSInsecureSkipVerify {
		t.Fatalf("expected tls_insecure_skip_verify default false")
	}
	if cfg.StorageWarnPct != 85 || cfg.StorageCritPct != 95 || cfg.BackupMaxAgeHours != 48 {
		t.Fatalf("unexpected default thresholds: %+v", cfg)
	}
	if cfg.TimeoutSeconds != 8 || cfg.CooldownMinutes != 60 || !cfg.NotifyOnChange {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	// Custom valid overrides including backup_max_age_hours=0
	cfg2, err := ParseAndValidate(map[string]any{
		"credential_id":            "cred_abcdef0123456789",
		"base_url":                 "https://pve.lan:8006",
		"tls_insecure_skip_verify": true,
		"storage_warn_pct":         float64(70),
		"storage_crit_pct":         float64(90),
		"backup_max_age_hours":     float64(0),
		"timeout_seconds":          float64(5),
		"cooldown_minutes":         float64(0),
		"notify_on_change":         false,
	})
	if err != nil {
		t.Fatalf("unexpected error on valid override: %v", err)
	}
	if cfg2.BackupMaxAgeHours != 0 || !cfg2.TLSInsecureSkipVerify || cfg2.NotifyOnChange {
		t.Fatalf("unexpected parsed config: %+v", cfg2)
	}
}

func TestParseAndValidateRejectsInvalid(t *testing.T) {
	cases := []struct {
		name string
		raw  map[string]any
	}{
		{"missing cred", map[string]any{}},
		{"bad cred format", map[string]any{"credential_id": "cred_short"}},
		{"http base_url", map[string]any{"credential_id": "cred_0123456789abcdef", "base_url": "http://10.1.1.10:8006"}},
		{"userinfo base_url", map[string]any{"credential_id": "cred_0123456789abcdef", "base_url": "https://user:pass@10.1.1.10:8006"}},
		{"path injection base_url", map[string]any{"credential_id": "cred_0123456789abcdef", "base_url": "https://10.1.1.10:8006/api2/json"}},
		{"query injection base_url", map[string]any{"credential_id": "cred_0123456789abcdef", "base_url": "https://10.1.1.10:8006?x=1"}},
		{"warn >= crit", map[string]any{"credential_id": "cred_0123456789abcdef", "storage_warn_pct": 95, "storage_crit_pct": 95}},
		{"timeout out of range", map[string]any{"credential_id": "cred_0123456789abcdef", "timeout_seconds": 30}},
		{"negative backup age", map[string]any{"credential_id": "cred_0123456789abcdef", "backup_max_age_hours": -1}},
	}
	for _, tc := range cases {
		if _, err := ParseAndValidate(tc.raw); err == nil {
			t.Fatalf("case %s: expected validation error, got nil", tc.name)
		}
	}
}

func TestNormalizeBaseURL(t *testing.T) {
	valid := []struct {
		raw      string
		defPort  int
		wantURL  string
		wantHost string
		wantPort int
	}{
		{"10.1.1.10", 8006, "https://10.1.1.10:8006", "10.1.1.10", 8006},
		{"10.1.1.10:8443", 8006, "https://10.1.1.10:8443", "10.1.1.10", 8443},
		{"https://PVE01.LAN/", 8006, "https://pve01.lan:8006", "pve01.lan", 8006},
		{"https://127.0.0.1:18006", 8006, "https://127.0.0.1:18006", "127.0.0.1", 18006},
		{"[fd12:3456::1]:8006", 8006, "https://[fd12:3456::1]:8006", "fd12:3456::1", 8006},
		{"fd12:3456::1", 8006, "https://[fd12:3456::1]:8006", "fd12:3456::1", 8006},
	}
	for _, tc := range valid {
		got, err := NormalizeBaseURL(tc.raw, tc.defPort)
		if err != nil {
			t.Fatalf("NormalizeBaseURL(%q) failed: %v", tc.raw, err)
		}
		if got.URL != tc.wantURL || got.Host != tc.wantHost || got.Port != tc.wantPort {
			t.Fatalf("NormalizeBaseURL(%q) = %+v, want url=%s host=%s port=%d", tc.raw, got, tc.wantURL, tc.wantHost, tc.wantPort)
		}
	}

	invalid := []string{
		"",
		"http://10.1.1.10:8006",
		"https://root:secret@10.1.1.10:8006",
		"https://10.1.1.10:8006/evil",
		"https://10.1.1.10:8006?a=b",
		"https://10.1.1.10:8006#frag",
		"10.1.1.10/path",
		"https://169.254.169.254:8006",
		"https://[::ffff:169.254.169.254]:8006",
		"https://100.100.100.200:8006",
		"https://[fd00:ec2::254]:8006",
		"https://[fe80::1]:8006",
		"https://0.0.0.0:8006",
		"https://255.255.255.255:8006",
		"https://224.0.0.1:8006",
		"10.1.1.10:99999",
		"pve.lan\nnewline",
	}
	for _, raw := range invalid {
		if _, err := NormalizeBaseURL(raw, 8006); err == nil {
			t.Fatalf("expected NormalizeBaseURL(%q) to fail", raw)
		}
	}
}

func TestValidateTargetIPBlockedAndAllowed(t *testing.T) {
	blocked := []string{
		"0.0.0.0",
		"::",
		"169.254.169.254",
		"169.254.170.2",
		"100.100.100.200",
		"fd00:ec2::254",
		"::ffff:169.254.169.254",
		"::ffff:100.100.100.200",
		"255.255.255.255",
		"fe80::1",
		"fe80::1%eth0",
		"224.0.0.251",
		"ff02::1",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if err := ValidateTargetIP(addr); err == nil {
			t.Fatalf("expected %s to be blocked", raw)
		}
	}

	allowed := []string{"127.0.0.1", "10.1.1.10", "192.168.1.50", "fd12:3456::10"}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if err := ValidateTargetIP(addr); err != nil {
			t.Fatalf("expected %s to be allowed, got %v", raw, err)
		}
	}
}
