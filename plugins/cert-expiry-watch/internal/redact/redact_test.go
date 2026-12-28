package redact

import (
	"strings"
	"testing"
)

func TestSanitize(t *testing.T) {
	secret := "super-secret-token-12345"
	raw := "failed calling https://admin:pass123@example.com with Authorization: Bearer abcdef987654 and token " + secret
	got := Sanitize(raw, secret)

	if strings.Contains(got, secret) {
		t.Fatalf("expected secret to be redacted, got: %s", got)
	}
	if strings.Contains(got, "abcdef987654") {
		t.Fatalf("expected bearer token to be redacted, got: %s", got)
	}
	if strings.Contains(got, "admin:pass123") {
		t.Fatalf("expected URL userinfo to be redacted, got: %s", got)
	}
	if !strings.Contains(got, "<redacted>") {
		t.Fatalf("expected <redacted> marker in output, got: %s", got)
	}
}
