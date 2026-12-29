package redact

import (
	"strings"
	"testing"
)

func TestSanitize(t *testing.T) {
	secret := "super-secret-dns-token-1234"
	in := "failed calling https://admin:pass123@10.1.1.2:8080/api with Authorization: Bearer abcdef123456 and token=" + secret
	got := Sanitize(in, secret)
	for _, leaked := range []string{secret, "pass123", "abcdef123456"} {
		if strings.Contains(got, leaked) {
			t.Fatalf("Sanitize leaked %q in %q", leaked, got)
		}
	}
	if !strings.Contains(got, "<redacted>") {
		t.Fatalf("expected <redacted> marker in %q", got)
	}
}
