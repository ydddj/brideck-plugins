package redact

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	bearerRe        = regexp.MustCompile(`(?i)(bearer\s+)([^\s,;]+)`)
	userInfoRe      = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@]+)@`)
	sensitiveQParam = regexp.MustCompile(`(?i)([?&](?:[^=&\s#"]*(?:token|key|secret|pass|pwd|auth|sig|session|cookie|credential|jwt|code|bearer)[^=&\s#"]*)=)([^&\s#"]*)`)
)

var sensitiveKeywords = []string{
	"token", "key", "secret", "pass", "pwd", "auth",
	"sig", "session", "cookie", "credential", "jwt", "code", "bearer",
}

// Sanitize removes known secrets, Bearer tokens, URL userinfo credentials, and sensitive query parameters from s.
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
	out = sensitiveQParam.ReplaceAllString(out, "${1}<redacted>")
	return out
}

// SanitizeURL returns a display-safe URL with userinfo stripped and sensitive query parameter values redacted.
func SanitizeURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return Sanitize(rawURL)
	}
	u.User = nil
	if u.RawQuery == "" {
		return u.String()
	}

	parts := strings.Split(u.RawQuery, "&")
	sanitizedParts := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			continue
		}
		k, v, hasEq := strings.Cut(part, "=")
		decodedKey, err := url.QueryUnescape(k)
		if err != nil {
			decodedKey = k
		}
		if isSensitiveParam(decodedKey) {
			if hasEq {
				sanitizedParts = append(sanitizedParts, k+"=<redacted>")
			} else {
				sanitizedParts = append(sanitizedParts, k)
			}
		} else {
			if hasEq {
				sanitizedParts = append(sanitizedParts, k+"="+v)
			} else {
				sanitizedParts = append(sanitizedParts, k)
			}
		}
	}

	u.RawQuery = ""
	base := u.String()
	if len(sanitizedParts) > 0 {
		base += "?" + strings.Join(sanitizedParts, "&")
	}
	return base
}

func isSensitiveParam(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, kw := range sensitiveKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}
