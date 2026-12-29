package redact

import (
	"regexp"
	"strings"
)

var (
	bearerRe   = regexp.MustCompile(`(?i)(bearer\s+)([^\s,;]+)`)
	userInfoRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@]+)@`)
)

// Sanitize removes known secrets, Bearer tokens, and URL userinfo credentials from s.
func Sanitize(s string, secrets ...string) string {
	if s == "" {
		return ""
	}
	out := s
	for _, secret := range secrets {
		if len(secret) >= 4 {
			out = strings.ReplaceAll(out, secret, "<redacted>")
		}
	}
	out = bearerRe.ReplaceAllString(out, "${1}<redacted>")
	out = userInfoRe.ReplaceAllString(out, "${1}<redacted>@")
	return out
}
