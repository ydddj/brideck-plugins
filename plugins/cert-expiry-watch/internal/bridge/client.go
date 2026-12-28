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
	"strings"
	"time"

	"github.com/brideck/brideck-plugins/plugins/cert-expiry-watch/internal/redact"
)

const (
	MaxResponseBytes = 2 << 20 // 2 MiB
	DefaultTimeout   = 10 * time.Second
)

// NotifyMessage is the payload for POST /api/plugin/notify.
type NotifyMessage struct {
	Title string `json:"title"`
	Body  string `json:"body"`
	Level string `json:"level"` // info | warn | critical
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

// NewHTTPClient creates a callback client. Returns nil if baseURL or token is empty.
func NewHTTPClient(baseURL, token string) (*HTTPClient, error) {
	baseURL = strings.TrimSpace(baseURL)
	token = strings.TrimSpace(token)
	if baseURL == "" || token == "" {
		return nil, nil
	}
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("invalid BRIDECK_PLUGIN_API URL")
	}
	if u.User != nil {
		return nil, errors.New("BRIDECK_PLUGIN_API must not contain userinfo")
	}
	return &HTTPClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		client: &http.Client{
			Timeout: DefaultTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *HTTPClient) GetKV(ctx context.Context, key string) (string, bool, error) {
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
	endpoint := c.baseURL + "/kv/" + url.PathEscape(key)
	return c.doJSON(ctx, http.MethodPut, endpoint, map[string]string{"value": value})
}

func (c *HTTPClient) SendNotify(ctx context.Context, msg NotifyMessage) error {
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

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxResponseBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("callback %s failed with HTTP %d", method, resp.StatusCode)
	}
	return nil
}
