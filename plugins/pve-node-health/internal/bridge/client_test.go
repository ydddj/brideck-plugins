package bridge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPClientCallbacksAndCredential(t *testing.T) {
	const token = "bridge-scoped-secret-token"
	var gotAuth string
	kvStore := map[string]string{}
	var notified NotifyMessage
	var monitored MonitorReport

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if gotAuth != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/plugin/credentials/cred_0123456789abcdef":
			_ = json.NewEncoder(w).Encode(CredentialSecret{
				ID:         "cred_0123456789abcdef",
				Name:       "pve-ro",
				Kind:       "pve_token",
				TargetHint: "10.1.1.10",
				Port:       8006,
				Username:   "monitor@pam!readonly",
				Secret:     "pve-secret-value-1234",
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/plugin/kv/"):
			key := strings.TrimPrefix(r.URL.Path, "/api/plugin/kv/")
			v, ok := kvStore[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"value": v})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/plugin/kv/"):
			key := strings.TrimPrefix(r.URL.Path, "/api/plugin/kv/")
			var body struct {
				Value string `json:"value"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			kvStore[key] = body.Value
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/plugin/notify":
			_ = json.NewDecoder(r.Body).Decode(&notified)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/plugin/monitors/report":
			_ = json.NewDecoder(r.Body).Decode(&monitored)
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cli, err := NewHTTPClient(srv.URL+"/api/plugin/", token)
	if err != nil || cli == nil {
		t.Fatalf("NewHTTPClient failed: %v", err)
	}

	ctx := context.Background()
	cred, err := cli.GetCredential(ctx, "cred_0123456789abcdef")
	if err != nil {
		t.Fatalf("GetCredential failed: %v", err)
	}
	if cred.Kind != "pve_token" || cred.Username != "monitor@pam!readonly" {
		t.Fatalf("unexpected credential: %+v", cred)
	}
	if _, err := cli.GetCredential(ctx, "../evil"); err == nil {
		t.Fatalf("expected invalid credential_id rejection")
	}

	if _, found, err := cli.GetKV(ctx, "alert_state"); err != nil || found {
		t.Fatalf("expected missing KV without error, got found=%v err=%v", found, err)
	}
	if err := cli.PutKV(ctx, "alert_state", `{"endpoints":{}}`); err != nil {
		t.Fatalf("PutKV failed: %v", err)
	}
	val, found, err := cli.GetKV(ctx, "alert_state")
	if err != nil || !found || val != `{"endpoints":{}}` {
		t.Fatalf("unexpected KV readback: val=%q found=%v err=%v", val, found, err)
	}
	if err := cli.PutKV(ctx, "../bad", "x"); err == nil {
		t.Fatalf("expected invalid KV key rejection")
	}

	if err := cli.SendNotify(ctx, NotifyMessage{
		Title:     "Test Alert",
		Summary:   "Storage high",
		Severity:  "warn",
		EventType: "pve_health_alert",
	}); err != nil {
		t.Fatalf("SendNotify failed: %v", err)
	}
	if notified.Title != "Test Alert" {
		t.Fatalf("unexpected notify payload: %+v", notified)
	}

	if err := cli.ReportMonitor(ctx, MonitorReport{
		PluginID:      "pve-node-health",
		OverallHealth: "ok",
		Summary:       "healthy",
		CheckedAt:     "2027-01-02T00:00:00Z",
		Counts:        map[string]int{"nodes_total": 1},
	}); err != nil {
		t.Fatalf("ReportMonitor failed: %v", err)
	}
	if monitored.PluginID != "pve-node-health" {
		t.Fatalf("unexpected monitor payload: %+v", monitored)
	}
}

func TestCanonicalBaseURLRejectsUnsafe(t *testing.T) {
	bad := []string{
		"",
		"ftp://127.0.0.1/api",
		"http://user:pass@127.0.0.1/api",
		"http://127.0.0.1/api?x=1",
		"http://127.0.0.1/api#frag",
	}
	for _, raw := range bad {
		if _, err := CanonicalBaseURL(raw); err == nil {
			t.Fatalf("expected CanonicalBaseURL to reject %q", raw)
		}
	}
}
