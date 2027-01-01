package config

import (
	"crypto/sha256"
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"
)

func sampleFP(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func TestParseAndValidateValidCases(t *testing.T) {
	fp1 := sampleFP("node1")
	fp2 := sampleFP("node2")

	cfg, err := ParseAndValidate(map[string]any{
		"credential_id":           "cred_0123456789abcdef",
		"targets":                 "10.1.1.10, pve2.lan:2222\n[::1]:2200",
		"mode":                    "patch",
		"reload_proxy":            true,
		"known_host_fingerprints": "10.1.1.10:22=" + fp1 + "=\npve2.lan=" + fp2,
		"tofu_trust_on_first_use": false,
		"timeout_seconds":         float64(10),
		"cooldown_minutes":        float64(30),
		"notify_on_change":        true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.CredentialID != "cred_0123456789abcdef" || len(cfg.Targets) != 3 || cfg.Mode != ModePatch {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
	resolved := ResolveTargets(cfg.Targets, 22)
	if len(resolved) != 3 || resolved[0].Address != "10.1.1.10:22" || resolved[1].Address != "pve2.lan:2222" || resolved[2].Address != "[::1]:2200" {
		t.Fatalf("unexpected resolved targets: %+v", resolved)
	}
	if got, ok := cfg.LookupKnownHostFingerprint("10.1.1.10", 22); !ok || got != fp1 {
		t.Fatalf("expected fp1 match, got %q ok=%v", got, ok)
	}
	if got, ok := cfg.LookupKnownHostFingerprint("pve2.lan", 2222); !ok || got != fp2 {
		t.Fatalf("expected fp2 host-level match, got %q ok=%v", got, ok)
	}

	kvKey := HostKeyKVKey("10.1.1.10", 22)
	if !strings.HasPrefix(kvKey, "hk_") || len(kvKey) != 19 {
		t.Fatalf("unexpected KV host key format: %q", kvKey)
	}

	// Empty targets allowed (falls back to credential target_hint in runner); default mode is read-only check_only.
	cfgEmptyTargets, err := ParseAndValidate(map[string]any{
		"credential_id": "cred_abcdef0123456789",
	})
	if err != nil || len(cfgEmptyTargets.Targets) != 0 || cfgEmptyTargets.Mode != ModeCheckOnly || !cfgEmptyTargets.TOFUTrustOnFirstUse {
		t.Fatalf("unexpected defaults: cfg=%+v err=%v", cfgEmptyTargets, err)
	}

	// Canonical target deduplication across default port, mapped IPv4, case, and trailing dot.
	dupTargets, err := ParseTargets("10.1.1.10, 10.1.1.10:22, [::ffff:10.1.1.10]:22, PVE1.LAN., pve1.lan:22")
	if err != nil {
		t.Fatalf("ParseTargets failed: %v", err)
	}
	deduped := ResolveTargets(dupTargets, 22)
	if len(deduped) != 2 || deduped[0].Address != "10.1.1.10:22" || deduped[1].Address != "pve1.lan:22" {
		t.Fatalf("expected 2 deduplicated canonical targets, got %+v", deduped)
	}
}

func TestParseAndValidateRejections(t *testing.T) {
	cases := []struct {
		name string
		raw  map[string]any
	}{
		{"nil_config", nil},
		{"missing_credential_id", map[string]any{"targets": "10.1.1.10"}},
		{"bad_credential_id", map[string]any{"credential_id": "cred_short"}},
		{"userinfo_in_target", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "root@10.1.1.10"}},
		{"scheme_in_target", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "ssh://10.1.1.10:22"}},
		{"path_in_target", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "10.1.1.10/etc"}},
		{"space_in_target", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "10.1.1.10 ; id"}},
		{"unspecified_v4", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "0.0.0.0"}},
		{"link_local_v4", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "169.254.169.254"}},
		{"ecs_meta_v4", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "169.254.170.2"}},
		{"alibaba_meta_v4", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "100.100.100.200"}},
		{"aws_imds_v6", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "[fd00:ec2::254]:22"}},
		{"link_local_v6", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "[fe80::1]:22"}},
		{"mapped_v4_meta", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "[::ffff:169.254.169.254]:22"}},
		{"broadcast_v4", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "255.255.255.255"}},
		{"bad_mode", map[string]any{"credential_id": "cred_0123456789abcdef", "mode": "delete"}},
		{"timeout_too_low", map[string]any{"credential_id": "cred_0123456789abcdef", "timeout_seconds": float64(1)}},
		{"timeout_too_high", map[string]any{"credential_id": "cred_0123456789abcdef", "timeout_seconds": float64(20)}},
		{"cooldown_negative", map[string]any{"credential_id": "cred_0123456789abcdef", "cooldown_minutes": float64(-1)}},
		{"bad_fingerprint_format", map[string]any{"credential_id": "cred_0123456789abcdef", "known_host_fingerprints": "10.1.1.10=MD5:aa:bb"}},
		{"bad_fingerprint_b64", map[string]any{"credential_id": "cred_0123456789abcdef", "known_host_fingerprints": "10.1.1.10=SHA256:not32bytes"}},
		{"too_many_targets", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5,10.0.0.6,10.0.0.7,10.0.0.8,10.0.0.9,10.0.0.10,10.0.0.11,10.0.0.12,10.0.0.13,10.0.0.14,10.0.0.15,10.0.0.16,10.0.0.17"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAndValidate(tc.raw); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestValidateTargetIPPolicy(t *testing.T) {
	allowed := []string{"10.1.1.10", "192.168.1.50", "172.16.0.10", "127.0.0.1", "::1", "fd00:1234::1"}
	for _, s := range allowed {
		if err := ValidateTargetIP(netip.MustParseAddr(s)); err != nil {
			t.Fatalf("expected %s allowed, got %v", s, err)
		}
	}

	blocked := []string{
		"0.0.0.0",
		"::",
		"169.254.169.254",
		"169.254.170.2",
		"169.254.1.1",
		"100.100.100.200",
		"255.255.255.255",
		"224.0.0.1",
		"fe80::1",
		"fd00:ec2::254",
		"::ffff:169.254.169.254",
		"::ffff:100.100.100.200",
		"ff02::1",
	}
	for _, s := range blocked {
		if err := ValidateTargetIP(netip.MustParseAddr(s)); err == nil {
			t.Fatalf("expected %s hard-blocked, got nil", s)
		}
	}
}
