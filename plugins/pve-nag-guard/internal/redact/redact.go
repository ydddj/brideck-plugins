package redact

import (
	"regexp"
	"strings"
)

var (
	bearerRe        = regexp.MustCompile(`(?i)(bearer\s+)([^\s,;]+)`)
	userInfoRe      = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@]+)@`)
	pemPrivateKeyRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	sensitiveQParam = regexp.MustCompile(`(?i)([?&](?:[^=&\s#"]*(?:token|key|secret|pass|pwd|auth|sig|session|cookie|credential|jwt|code|bearer)[^=&\s#"]*)=)([^&\s#"]*)`)
)

// Sanitize removes known secrets, PEM/OpenSSH private key blocks, Bearer tokens,
// URL userinfo credentials, and sensitive query parameters from s.
func Sanitize(s string, secrets ...string) string {
	if s == "" {
		return ""
	}
	out := pemPrivateKeyRe.ReplaceAllString(s, "<redacted-private-key>")
	for _, secret := range secrets {
		if len(secret) >= 4 {
			out = strings.ReplaceAll(out, secret, "<redacted>")
		}
		// Also redact trimmed multiline lines from PEM keys if any fragment appeared.
		if strings.Contains(secret, "\n") {
			for _, line := range strings.Split(secret, "\n") {
				line = strings.TrimSpace(line)
				if len(line) >= 12 && !strings.HasPrefix(line, "-----") {
					out = strings.ReplaceAll(out, line, "<redacted>")
				}
			}
		}
	}
	out = bearerRe.ReplaceAllString(out, "${1}<redacted>")
	out = userInfoRe.ReplaceAllString(out, "${1}<redacted>@")
	out = sensitiveQParam.ReplaceAllString(out, "${1}<redacted>")
	return out
}
