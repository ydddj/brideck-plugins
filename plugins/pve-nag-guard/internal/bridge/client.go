package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/redact"
)

const (
	MaxResponseBytes   = 2 << 20 // 2 MiB
	DefaultTimeout     = 10 * time.Second
	MaxNotifyTitleLen  = 200
	MaxNotifySummary   = 2000
	MaxNotifyEventType = 64
)

var (
	validKVKeyRe  = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	validCredIDRe = regexp.MustCompile(`^cred_[0-9a-f]{16}$`)
)

// CredentialSecret matches BriDeck Core's M19 GET /api/plugin/credentials/{id} response.
// Secret and Passphrase must stay strictly in memory and never be logged or serialized into outputs.
type CredentialSecret struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	TargetHint string `json:"target_hint"`
	Username   string `json:"username"`
	Port       int    `json:"port"`
	Secret     string `json:"secret"`
	Passphrase string `json:"passphrase"`
}

// NotifyMessage is the Core-aligned payload for POST /api/plugin/notify.
type NotifyMessage struct {
	Title     string            `json:"title"`
	Summary   string            `json:"summary"`
	Severity  string            `json:"severity"` // info | warn | error
	EventType string            `json:"event_type,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// MonitorReport is the sanitized summary payload for POST /api/plugin/monitors/report.
type MonitorReport struct {
	PluginID      string         `json:"plugin_id"`
	OverallHealth string         `json:"overall_health"`
	Summary       string         `json:"summary"`
	CheckedAt     string         `json:"checked_at"`
	Counts        map[string]int `json:"counts"`
}

// Client abstracts BriDeck Core's /api/plugin/* callback API.
type Client interface {
	GetCredential(ctx context.Context, credID string) (CredentialSecret, error)
	GetKV(ctx context.Context, key string) (string, bool, error)
	PutKV(ctx context.Context, key, value string) error
	SendNotify(ctx context.Context, msg NotifyMessage) error
	ReportMonitor(ctx context.Context, report MonitorReport) error
}

// HTTPClient calls BriDeck Core's /api/plugin/* endpoints with Scoped Token auth.
type HTTPClient struct {
	baseURL string
	token   string
	client  *http.Client
}

// ValidateKVKey enforces BriDeck Core's KV key contract: ^[A-Za-z0-9._:-]{1,128}$ without "..".
func ValidateKVKey(key string) error {
	if !validKVKeyRe.MatchString(key) || strings.Contains(key, "..") {
		return fmt.Errorf("invalid KV key %q", key)
	}
	return nil
}

// ValidateCredentialID enforces BriDeck Core's M19 credential ID format: ^cred_[0-9a-f]{16}$.
func ValidateCredentialID(id string) error {
	if !validCredIDRe.MatchString(strings.TrimSpace(id)) {
		return errors.New("invalid credential_id format (expected cred_<16hex>)")
	}
	return nil
}

// CanonicalBaseURL validates and normalizes a BriDeck Core callback base URL.
func CanonicalBaseURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("BRIDECK_PLUGIN_API URL is empty")
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("invalid BRIDECK_PLUGIN_API URL")
	}
	if u.User != nil {
		return "", errors.New("BRIDECK_PLUGIN_API must not contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("BRIDECK_PLUGIN_API must not contain query or fragment")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u.String(), nil
}

// NewHTTPClient creates a callback client. Returns nil if baseURL or token is empty.
func NewHTTPClient(baseURL, token string) (*HTTPClient, error) {
	baseURL = strings.TrimSpace(baseURL)
	token = strings.TrimSpace(token)
	if baseURL == "" || token == "" {
		return nil, nil
	}
	canonURL, err := CanonicalBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	return &HTTPClient{
		baseURL: canonURL,
		token:   token,
		client: &http.Client{
			Timeout: DefaultTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *HTTPClient) GetCredential(ctx context.Context, credID string) (CredentialSecret, error) {
	credID = strings.TrimSpace(credID)
	if err := ValidateCredentialID(credID); err != nil {
		return CredentialSecret{}, err
	}
	endpoint := c.baseURL + "/credentials/" + url.PathEscape(credID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return CredentialSecret{}, errors.New(redact.Sanitize(err.Error(), c.token))
	}
	req.Header.Set("Authorization", "Bearer "+c.token)

	resp, err := c.client.Do(req)
	if err != nil {
		return CredentialSecret{}, errors.New(redact.Sanitize(err.Error(), c.token))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		return CredentialSecret{}, errors.New(redact.Sanitize(err.Error(), c.token))
	}
	if len(body) > MaxResponseBytes {
		return CredentialSecret{}, errors.New("credential response exceeded 2 MiB limit")
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		return CredentialSecret{}, errors.New("credential access forbidden (HTTP 403): check credentials:read scope and credential authorization")
	case http.StatusTooManyRequests:
		return CredentialSecret{}, errors.New("credential read rate limited (HTTP 429)")
	case http.StatusServiceUnavailable:
		return CredentialSecret{}, errors.New("credential read rejected due to audit failure (HTTP 503)")
	default:
		return CredentialSecret{}, fmt.Errorf("credential read failed with HTTP %d", resp.StatusCode)
	}

	var cred CredentialSecret
	if err := json.Unmarshal(body, &cred); err != nil {
		return CredentialSecret{}, errors.New("invalid credential response JSON")
	}
	return cred, nil
}

func (c *HTTPClient) GetKV(ctx context.Context, key string) (string, bool, error) {
	if err := ValidateKVKey(key); err != nil {
		return "", false, err
	}
	endpoint := c.baseURL + "/kv/" + url.PathEscape(key)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", false, errors.New(redact.Sanitize(err.Error(), c.token))
	}
	req.Header.Set("Authorization", "Bearer "+c.token)

	resp, err := c.client.Do(req)
	if err != nil {
		return "", false, errors.New(redact.Sanitize(err.Error(), c.token))
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return "", false, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		return "", false, errors.New(redact.Sanitize(err.Error(), c.token))
	}
	if len(body) > MaxResponseBytes {
		return "", false, errors.New("KV response exceeded 2 MiB limit")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", false, fmt.Errorf("KV read failed with HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", false, fmt.Errorf("invalid KV response JSON: %w", err)
	}
	return payload.Value, true, nil
}

func (c *HTTPClient) PutKV(ctx context.Context, key, value string) error {
	if err := ValidateKVKey(key); err != nil {
		return err
	}
	endpoint := c.baseURL + "/kv/" + url.PathEscape(key)
	return c.doJSON(ctx, http.MethodPut, endpoint, map[string]string{"value": value})
}

func (c *HTTPClient) SendNotify(ctx context.Context, msg NotifyMessage) error {
	msg.Title = truncateUTF8Bytes(strings.TrimSpace(msg.Title), MaxNotifyTitleLen)
	msg.Summary = truncateUTF8Bytes(strings.TrimSpace(msg.Summary), MaxNotifySummary)
	msg.EventType = truncateUTF8Bytes(strings.TrimSpace(msg.EventType), MaxNotifyEventType)
	if msg.Title == "" {
		return errors.New("notify title is required")
	}
	if msg.Summary == "" {
		return errors.New("notify summary is required")
	}
	switch msg.Severity {
	case "info", "warn", "error":
	default:
		return fmt.Errorf("invalid notify severity %q", msg.Severity)
	}

	endpoint := c.baseURL + "/notify"
	return c.doJSON(ctx, http.MethodPost, endpoint, msg)
}

func (c *HTTPClient) ReportMonitor(ctx context.Context, report MonitorReport) error {
	endpoint := c.baseURL + "/monitors/report"
	return c.doJSON(ctx, http.MethodPost, endpoint, report)
}

func (c *HTTPClient) doJSON(ctx context.Context, method, endpoint string, bodyObj any) error {
	raw, err := json.Marshal(bodyObj)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(raw))
	if err != nil {
		return errors.New(redact.Sanitize(err.Error(), c.token))
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return errors.New(redact.Sanitize(err.Error(), c.token))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		return errors.New(redact.Sanitize(err.Error(), c.token))
	}
	if len(body) > MaxResponseBytes {
		return errors.New("callback response exceeded 2 MiB limit")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("callback %s failed with HTTP %d", method, resp.StatusCode)
	}
	return nil
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	b := []byte(s[:maxBytes])
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}
