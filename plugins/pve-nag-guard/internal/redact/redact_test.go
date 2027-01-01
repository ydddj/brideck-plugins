package redact

import (
	"strings"
	"testing"
)

func TestSanitizeSecretsAndPrivateKeys(t *testing.T) {
	privKey := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHI=\n-----END OPENSSH PRIVATE KEY-----"
	raw := "auth failed with Bearer top-secret-tok, pass=superpass123, url=https://root:pw@10.1.1.10/x?token=abc, key=" + privKey
	got := Sanitize(raw, "superpass123", privKey)

	for _, leaked := range []string{"top-secret-tok", "superpass123", "root:pw@", "token=abc", "b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHI="} {
		if strings.Contains(got, leaked) {
			t.Fatalf("sanitized output still contains %q: %s", leaked, got)
		}
	}
	if !strings.Contains(got, "<redacted-private-key>") {
		t.Fatalf("expected private key placeholder, got: %s", got)
	}
}
