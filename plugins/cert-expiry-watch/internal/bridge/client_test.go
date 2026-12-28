package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTTPClientCRUDAndValidation(t *testing.T) {
	const token = "scoped-token-unit-test-12345"
	kvStore := map[string]string{}
	var gotNotify NotifyMessage
	var gotReport MonitorReport

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/plugin/kv/"):
			key := strings.TrimPrefix(r.URL.Path, "/api/plugin/kv/")
			if err := ValidateKVKey(key); err != nil {
				http.Error(w, "invalid key", http.StatusBadRequest)
				return
			}
			if r.Method == http.MethodGet {
				v, ok := kvStore[key]
				if !ok {
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"value": v})
				return
			}
			if r.Method == http.MethodPut {
				var body struct {
					Value string `json:"value"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					http.Error(w, "bad json", http.StatusBadRequest)
					return
				}
				kvStore[key] = body.Value
				w.WriteHeader(http.StatusOK)
				return
			}
		case r.URL.Path == "/api/plugin/notify" && r.Method == http.MethodPost:
			if err := json.NewDecoder(r.Body).Decode(&gotNotify); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			if gotNotify.Title == "" || len(gotNotify.Title) > MaxNotifyTitleLen ||
				gotNotify.Summary == "" || len(gotNotify.Summary) > MaxNotifySummary ||
				(gotNotify.Severity != "info" && gotNotify.Severity != "warn" && gotNotify.Severity != "error") {
				http.Error(w, "invalid notify payload", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		case r.URL.Path == "/api/plugin/monitors/report" && r.Method == http.MethodPost:
			if err := json.NewDecoder(r.Body).Decode(&gotReport); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	client, err := NewHTTPClient(srv.URL+"/api/plugin", token)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// GetKV miss -> found=false, nil err
	if _, found, err := client.GetKV(ctx, "alert_state"); err != nil || found {
		t.Fatalf("expected miss, got found=%v err=%v", found, err)
	}

	// PutKV + GetKV hit
	if err := client.PutKV(ctx, "alert_state", `{"ok":true}`); err != nil {
		t.Fatalf("PutKV: %v", err)
	}
	val, found, err := client.GetKV(ctx, "alert_state")
	if err != nil || !found || val != `{"ok":true}` {
		t.Fatalf("GetKV got val=%q found=%v err=%v", val, found, err)
	}

	// Invalid KV keys rejected client-side
	for _, badKey := range []string{"", "../etc/passwd", "bad..key", "has space", "slash/key"} {
		if err := client.PutKV(ctx, badKey, "x"); err == nil {
			t.Fatalf("expected invalid KV key %q to fail", badKey)
		}
	}

	// SendNotify aligned payload
	if err := client.SendNotify(ctx, NotifyMessage{
		Title:     "[高危] TLS 证书告警",
		Summary:   "目标 example.com:443 剩余 3 天",
		Severity:  "error",
		EventType: "cert_expiry_alert",
		Metadata:  map[string]string{"target": "example.com:443"},
	}); err != nil {
		t.Fatalf("SendNotify: %v", err)
	}
	if gotNotify.Severity != "error" || gotNotify.Summary == "" || gotNotify.EventType != "cert_expiry_alert" {
		t.Fatalf("unexpected notify received: %+v", gotNotify)
	}

	// SendNotify invalid severity or missing summary rejected
	if err := client.SendNotify(ctx, NotifyMessage{Title: "t", Summary: "s", Severity: "critical"}); err == nil {
		t.Fatalf("expected non-canonical severity 'critical' to be rejected")
	}
	if err := client.SendNotify(ctx, NotifyMessage{Title: "t", Summary: "", Severity: "warn"}); err == nil {
		t.Fatalf("expected empty summary to be rejected")
	}

	// ReportMonitor
	if err := client.ReportMonitor(ctx, MonitorReport{
		PluginID:      "cert-expiry-watch",
		OverallHealth: "warn",
		Summary:       "1 warn",
		CheckedAt:     time.Now().UTC().Format(time.RFC3339),
		Counts:        map[string]int{"total": 1, "warn": 1},
	}); err != nil {
		t.Fatalf("ReportMonitor: %v", err)
	}
	if gotReport.PluginID != "cert-expiry-watch" || gotReport.OverallHealth != "warn" {
		t.Fatalf("unexpected report received: %+v", gotReport)
	}
}

func TestHTTPClientOversizedResponseRejected(t *testing.T) {
	const token = "oversize-test-token-12345"
	oversized := bytes.Repeat([]byte("A"), MaxResponseBytes+1) // 2,097,153 bytes

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(oversized)
	}))
	t.Cleanup(srv.Close)

	client, err := NewHTTPClient(srv.URL+"/api/plugin", token)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.PutKV(ctx, "alert_state", "{}"); err == nil || !strings.Contains(err.Error(), "2 MiB") {
		t.Fatalf("expected PutKV 2 MiB limit error, got: %v", err)
	}
	if err := client.SendNotify(ctx, NotifyMessage{Title: "t", Summary: "s", Severity: "info"}); err == nil || !strings.Contains(err.Error(), "2 MiB") {
		t.Fatalf("expected SendNotify 2 MiB limit error, got: %v", err)
	}
	if err := client.ReportMonitor(ctx, MonitorReport{PluginID: "cert-expiry-watch"}); err == nil || !strings.Contains(err.Error(), "2 MiB") {
		t.Fatalf("expected ReportMonitor 2 MiB limit error, got: %v", err)
	}
	if _, _, err := client.GetKV(ctx, "alert_state"); err == nil || !strings.Contains(err.Error(), "2 MiB") {
		t.Fatalf("expected GetKV 2 MiB limit error, got: %v", err)
	}
}
