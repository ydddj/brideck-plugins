package bridge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestHTTPClientCallbacksAndAuth(t *testing.T) {
	const wantToken = "scoped-dns-token-xyz"
	var (
		mu      sync.Mutex
		kv      = map[string]string{}
		notifs  []NotifyMessage
		reports []MonitorReport
	)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/plugin/kv/alert_state":
			v, ok := kv["alert_state"]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"value": v})
		case r.Method == http.MethodPut && r.URL.Path == "/api/plugin/kv/alert_state":
			var body struct {
				Value string `json:"value"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			kv["alert_state"] = body.Value
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/plugin/notify":
			var msg NotifyMessage
			if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			notifs = append(notifs, msg)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/plugin/monitors/report":
			var rep MonitorReport
			if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			reports = append(reports, rep)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ts.Close)

	cli, err := NewHTTPClient(ts.URL+"/api/plugin", wantToken)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	ctx := context.Background()

	if _, found, err := cli.GetKV(ctx, "alert_state"); err != nil || found {
		t.Fatalf("expected not found on empty KV, got found=%v err=%v", found, err)
	}
	if err := cli.PutKV(ctx, "alert_state", `{"targets":{}}`); err != nil {
		t.Fatalf("PutKV: %v", err)
	}
	got, found, err := cli.GetKV(ctx, "alert_state")
	if err != nil || !found || got != `{"targets":{}}` {
		t.Fatalf("GetKV mismatch: got=%q found=%v err=%v", got, found, err)
	}
	if err := cli.SendNotify(ctx, NotifyMessage{Title: "t", Summary: "s", Severity: "warn"}); err != nil {
		t.Fatalf("SendNotify: %v", err)
	}
	if err := cli.ReportMonitor(ctx, MonitorReport{PluginID: "dns-resolver-watch", OverallHealth: "ok", Summary: "ok"}); err != nil {
		t.Fatalf("ReportMonitor: %v", err)
	}
	if err := ValidateKVKey("../evil"); err == nil {
		t.Fatalf("expected invalid KV key error")
	}
	if _, err := NewHTTPClient("http://user:pass@127.0.0.1:8080/api/plugin", wantToken); err == nil {
		t.Fatalf("expected userinfo rejection")
	}
	if len(notifs) != 1 || len(reports) != 1 {
		t.Fatalf("unexpected callback counts: notifs=%d reports=%d", len(notifs), len(reports))
	}
}
