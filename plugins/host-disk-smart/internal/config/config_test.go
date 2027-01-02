package config

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func sampleFP(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func TestParseAndValidateDefaultsAndThresholds(t *testing.T) {
	fp := sampleFP("host1")
	cfg, err := ParseAndValidate(map[string]any{
		"credential_id":      "cred_0123456789abcdef",
		"targets":            "10.1.1.10, 10.1.1.11:2222",
		"expected_host_keys": "10.1.1.10=" + fp,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.DiskWarnPct != 85 || cfg.DiskCritPct != 95 || cfg.TempWarnC != 55 || cfg.TempCritC != 65 {
		t.Fatalf("unexpected default thresholds: %+v", cfg)
	}
	if !cfg.TOFUTrustOnFirstUse || !cfg.NotifyOnChange || cfg.TimeoutSeconds != 8 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	gotFP, ok := cfg.LookupExpectedHostKey("10.1.1.10", 22)
	if !ok || gotFP != fp {
		t.Fatalf("expected fingerprint lookup hit, got ok=%v fp=%q", ok, gotFP)
	}
}

func TestParseAndValidateRejectsBadConfigAndTargets(t *testing.T) {
	seventeen := make([]string, 17)
	for i := range seventeen {
		seventeen[i] = fmt.Sprintf("10.1.1.%d", i+1)
	}
	cases := []struct {
		name string
		raw  map[string]any
	}{
		{"missing cred", map[string]any{}},
		{"too many targets", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": strings.Join(seventeen, ",")}},
		{"userinfo target", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "root@10.1.1.10"}},
		{"path target", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "10.1.1.10/etc"}},
		{"imds target", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "169.254.169.254"}},
		{"mapped ipv6 imds", map[string]any{"credential_id": "cred_0123456789abcdef", "targets": "[::ffff:169.254.169.254]:22"}},
		{"disk warn >= crit", map[string]any{"credential_id": "cred_0123456789abcdef", "disk_warn_pct": 95, "disk_crit_pct": 95}},
		{"temp warn >= crit", map[string]any{"credential_id": "cred_0123456789abcdef", "temp_warn_c": 65, "temp_crit_c": 65}},
		{"bad expected_host_keys", map[string]any{"credential_id": "cred_0123456789abcdef", "expected_host_keys": "10.1.1.10=MD5:aa:bb"}},
	}
	for _, tc := range cases {
		if _, err := ParseAndValidate(tc.raw); err == nil {
			t.Fatalf("case %s: expected error, got nil", tc.name)
		}
	}
}

func TestValidateTargetIPAndHostKeyKVKey(t *testing.T) {
	for _, raw := range []string{"0.0.0.0", "::", "169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254", "fe80::1", "fe80::1%eth0", "255.255.255.255", "224.0.0.1"} {
		if err := ValidateTargetIP(netip.MustParseAddr(raw)); err == nil {
			t.Fatalf("expected %s blocked", raw)
		}
	}
	k := HostKeyKVKey("10.1.1.10", 22)
	if !strings.HasPrefix(k, "hk_") || len(k) != 19 {
		t.Fatalf("unexpected HostKeyKVKey: %q", k)
	}
}
