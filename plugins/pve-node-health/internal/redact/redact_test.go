package redact

import (
	"strings"
	"testing"
)

func TestSanitize(t *testing.T) {
	in := "auth failed PVEAPIToken=monitor@pam!ro=SUPER-SECRET-UUID Bearer tok_abcdef123456 https://root:myPass@pve.lan:8006/api?api_token=xyz987&ok=1 raw=ExactSecret99"
	out := Sanitize(in, "ExactSecret99", "SUPER-SECRET-UUID")

	for _, forbidden := range []string{"SUPER-SECRET-UUID", "tok_abcdef123456", "myPass", "xyz987", "ExactSecret99"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("expected %q to be redacted in %q", forbidden, out)
		}
	}
	if !strings.Contains(out, "PVEAPIToken=<redacted>") {
		t.Fatalf("expected PVEAPIToken redaction, got %q", out)
	}
	if !strings.Contains(out, "Bearer <redacted>") {
		t.Fatalf("expected Bearer redaction, got %q", out)
	}
	if !strings.Contains(out, "https://<redacted>@pve.lan:8006/api?api_token=<redacted>&ok=1") {
		t.Fatalf("expected userinfo & query token redaction, got %q", out)
	}
}
