package redact

import (
	"regexp"
	"strings"
)

var (
	pveTokenRe      = regexp.MustCompile(`(?i)(pveapitoken=)([^\s,;"]+)`)
	bearerRe        = regexp.MustCompile(`(?i)(bearer\s+)([^\s,;"]+)`)
	userInfoRe      = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@]+)@`)
	sensitiveQParam = regexp.MustCompile(`(?i)([?&](?:[^=&\s#"]*(?:token|key|secret|pass|pwd|auth|sig|session|cookie|credential|jwt|code|bearer)[^=&\s#"]*)=)([^&\s#"]*)`)
)

// Sanitize removes known secrets, PVE API tokens, Bearer tokens, URL userinfo credentials,
// and sensitive query parameters from s.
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
	out = pveTokenRe.ReplaceAllString(out, "${1}<redacted>")
	out = bearerRe.ReplaceAllString(out, "${1}<redacted>")
	out = userInfoRe.ReplaceAllString(out, "${1}<redacted>@")
	out = sensitiveQParam.ReplaceAllString(out, "${1}<redacted>")
	return out
}
