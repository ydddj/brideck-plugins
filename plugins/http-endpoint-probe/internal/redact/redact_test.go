package redact

import (
	"strings"
	"testing"
)

func TestSanitizeAndSanitizeURL(t *testing.T) {
	secret := "probe-secret-token-9999"
	raw := "Get \"https://user:pass123@api.example.com/health?env=prod&api_key=abc987&token=" + secret + "\": Authorization: Bearer xyz12345"
	got := Sanitize(raw, secret)
	for _, leaked := range []string{secret, "pass123", "abc987", "xyz12345"} {
		if strings.Contains(got, leaked) {
			t.Fatalf("Sanitize leaked %q in %q", leaked, got)
		}
	}

	urlIn := "https://example.com/check?mode=fast&api_key=secretVal&access_token=tok123&ok=1"
	sanitizedURL := SanitizeURL(urlIn)
	if strings.Contains(sanitizedURL, "secretVal") || strings.Contains(sanitizedURL, "tok123") {
		t.Fatalf("SanitizeURL leaked query secret: %q", sanitizedURL)
	}
	if !strings.Contains(sanitizedURL, "mode=fast") || !strings.Contains(sanitizedURL, "ok=1") {
		t.Fatalf("SanitizeURL dropped non-sensitive params: %q", sanitizedURL)
	}
	if !strings.Contains(sanitizedURL, "api_key=<redacted>") || !strings.Contains(sanitizedURL, "access_token=<redacted>") {
		t.Fatalf("SanitizeURL missing redaction markers: %q", sanitizedURL)
	}
}
