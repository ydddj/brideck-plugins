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
	const token = "bridge-scoped-secret-host-disk"
	kv := map[string]string{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/plugin/credentials/cred_0123456789abcdef":
			_ = json.NewEncoder(w).Encode(CredentialSecret{
				ID:         "cred_0123456789abcdef",
				Name:       "homelab-ssh",
				Kind:       "ssh_password",
				TargetHint: "10.1.1.20",
				Port:       22,
				Username:   "ops",
				Secret:     "ssh-pass-secret",
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/plugin/kv/"):
			k := strings.TrimPrefix(r.URL.Path, "/api/plugin/kv/")
			v, ok := kv[k]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"value": v})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/plugin/kv/"):
			k := strings.TrimPrefix(r.URL.Path, "/api/plugin/kv/")
			var body struct {
				Value string `json:"value"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			kv[k] = body.Value
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/plugin/notify":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/plugin/monitors/report":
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
	if err != nil || cred.Kind != "ssh_password" {
		t.Fatalf("GetCredential unexpected: cred=%+v err=%v", cred, err)
	}
	if err := cli.PutKV(ctx, "hk_0123456789abcdef", "SHA256:test"); err != nil {
		t.Fatalf("PutKV failed: %v", err)
	}
	val, found, err := cli.GetKV(ctx, "hk_0123456789abcdef")
	if err != nil || !found || val != "SHA256:test" {
		t.Fatalf("GetKV unexpected: val=%q found=%v err=%v", val, found, err)
	}
	if err := cli.SendNotify(ctx, NotifyMessage{Title: "Disk Alert", Summary: "/ 96%", Severity: "error"}); err != nil {
		t.Fatalf("SendNotify failed: %v", err)
	}
	if err := cli.ReportMonitor(ctx, MonitorReport{PluginID: "host-disk-smart", OverallHealth: "error", Summary: "disk crit", CheckedAt: "2027-01-02T00:00:00Z"}); err != nil {
		t.Fatalf("ReportMonitor failed: %v", err)
	}
}
