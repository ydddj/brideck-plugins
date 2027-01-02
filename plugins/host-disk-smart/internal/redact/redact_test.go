package redact

import (
	"strings"
	"testing"
)

func TestSanitize(t *testing.T) {
	pem := "-----BEGIN OPENSSH PRIVATE KEY-----\nSUPERSECRETKEYBODY\n-----END OPENSSH PRIVATE KEY-----"
	in := "ssh failed with key=" + pem + " Bearer tok_987654321 https://admin:pw123@10.0.0.1/?token=abc999 raw=MySSHPass!"
	out := Sanitize(in, "MySSHPass!")

	for _, forbidden := range []string{"SUPERSECRETKEYBODY", "tok_987654321", "pw123", "abc999", "MySSHPass!"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("expected %q to be redacted in %q", forbidden, out)
		}
	}
	if !strings.Contains(out, "<redacted-private-key>") {
		t.Fatalf("expected private key block redaction, got %q", out)
	}
}
