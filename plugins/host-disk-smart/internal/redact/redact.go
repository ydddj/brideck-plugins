package redact

import (
	"regexp"
	"strings"
)

var (
	privateKeyBlockRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----.*?-----END [A-Z0-9 ]+PRIVATE KEY-----`)
	bearerRe          = regexp.MustCompile(`(?i)(bearer\s+)([^\s,;"]+)`)
	userInfoRe        = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@]+)@`)
	sensitiveQParam   = regexp.MustCompile(`(?i)([?&](?:[^=&\s#"]*(?:token|key|secret|pass|pwd|auth|sig|session|cookie|credential|jwt|code|bearer)[^=&\s#"]*)=)([^&\s#"]*)`)
)

// Sanitize removes known secrets, PEM private key blocks, Bearer tokens, URL userinfo,
// and sensitive query parameters from s.
func Sanitize(s string, secrets ...string) string {
	if s == "" {
		return ""
	}
	out := privateKeyBlockRe.ReplaceAllString(s, "<redacted-private-key>")
	for _, secret := range secrets {
		if len(secret) >= 4 {
			out = strings.ReplaceAll(out, secret, "<redacted>")
		}
	}
	out = bearerRe.ReplaceAllString(out, "${1}<redacted>")
	out = userInfoRe.ReplaceAllString(out, "${1}<redacted>@")
	out = sensitiveQParam.ReplaceAllString(out, "${1}<redacted>")
	return out
}
