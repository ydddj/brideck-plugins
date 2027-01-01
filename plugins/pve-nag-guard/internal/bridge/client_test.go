package bridge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestHTTPClientCallbacksCredentialAndAuth(t *testing.T) {
	const wantToken = "tok-pve-guard-secret-123"
	const validCredID = "cred_0123456789abcdef"

	var (
		mu      sync.Mutex
		kvStore = map[string]string{}
		notifs  []NotifyMessage
		reports []MonitorReport
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/plugin/credentials/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/api/plugin/credentials/")
		if id == "cred_ffffffffffffffff" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if id == "cred_1111111111111111" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			return
		}
		if id != validCredID {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(CredentialSecret{
			ID:         validCredID,
			Name:       "Homelab PVE",
			Kind:       "ssh_password",
			TargetHint: "10.1.1.10",
			Username:   "root",
			Port:       22,
			Secret:     "super-secret-pass",
		})
	})
	mux.HandleFunc("/api/plugin/kv/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, "/api/plugin/kv/")
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			v, ok := kvStore[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"value": v})
		case http.MethodPut:
			var body struct {
				Value string `json:"value"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			kvStore[key] = body.Value
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/api/plugin/notify", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var msg NotifyMessage
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		notifs = append(notifs, msg)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/plugin/monitors/report", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var rep MonitorReport
		if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		reports = append(reports, rep)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	c, err := NewHTTPClient(ts.URL+"/api/plugin", wantToken)
	if err != nil || c == nil {
		t.Fatalf("NewHTTPClient failed: err=%v", err)
	}

	// Valid credential fetch
	cred, err := c.GetCredential(context.Background(), validCredID)
	if err != nil {
		t.Fatalf("GetCredential valid: %v", err)
	}
	if cred.Kind != "ssh_password" || cred.Secret != "super-secret-pass" || cred.Port != 22 {
		t.Fatalf("unexpected cred: %+v", cred)
	}

	// Forbidden credential returns clear 403 error
	if _, err := c.GetCredential(context.Background(), "cred_ffffffffffffffff"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 error, got %v", err)
	}

	// Redirect must not be followed (returns 302 error)
	if _, err := c.GetCredential(context.Background(), "cred_1111111111111111"); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("expected redirect rejected with 302, got %v", err)
	}

	// Malformed credential ID rejected locally
	if _, err := c.GetCredential(context.Background(), "../etc/passwd"); err == nil {
		t.Fatalf("expected malformed credential_id rejected")
	}

	// KV round-trip & invalid KV key rejected
	if _, found, err := c.GetKV(context.Background(), "hk_0123456789abcdef"); err != nil || found {
		t.Fatalf("expected missing KV key, got found=%v err=%v", found, err)
	}
	if err := c.PutKV(context.Background(), "hk_0123456789abcdef", "SHA256:abc"); err != nil {
		t.Fatalf("PutKV: %v", err)
	}
	val, found, err := c.GetKV(context.Background(), "hk_0123456789abcdef")
	if err != nil || !found || val != "SHA256:abc" {
		t.Fatalf("GetKV mismatch: val=%q found=%v err=%v", val, found, err)
	}
	if err := c.PutKV(context.Background(), "../bad", "x"); err == nil {
		t.Fatalf("expected invalid KV key rejected")
	}

	// Notify & MonitorReport
	if err := c.SendNotify(context.Background(), NotifyMessage{Title: "t", Summary: "s", Severity: "info"}); err != nil {
		t.Fatalf("SendNotify: %v", err)
	}
	if err := c.ReportMonitor(context.Background(), MonitorReport{PluginID: "pve-nag-guard", OverallHealth: "ok", Summary: "ok"}); err != nil {
		t.Fatalf("ReportMonitor: %v", err)
	}
	if len(notifs) != 1 || len(reports) != 1 {
		t.Fatalf("expected 1 notify and 1 report, got %d / %d", len(notifs), len(reports))
	}
}
