package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/brideck/brideck-plugins/plugins/pve-node-health/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/pve-node-health/internal/runner"
)

func TestCLIVersionAndFailClosedHTTP(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"--version"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "pve-node-health 1.0.0") {
		t.Fatalf("unexpected --version: code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	t.Setenv("PVE_NODE_HEALTH_TOKEN", "")
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--mode", "http"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 || !strings.Contains(stderr.String(), "fail-closed") {
		t.Fatalf("expected exit 2 fail-closed for empty http token, got code=%d stderr=%q", code, stderr.String())
	}
}

func TestCLICommandModeEndToEnd(t *testing.T) {
	const bridgeToken = "cmd-bridge-secret-1234"
	const pveSecret = "cmd-pve-secret-5678"
	now := time.Now().UTC()

	pveSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "PVEAPIToken=mon@pam!ro="+pveSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.RequestURI() {
		case "/api2/json/nodes":
			_, _ = w.Write([]byte(`{"data":[{"node":"pve1","status":"online","cpu":0.1,"mem":100,"maxmem":1000}]}`))
		case "/api2/json/cluster/resources?type=storage":
			_, _ = w.Write([]byte(`{"data":[{"node":"pve1","storage":"local","status":"available","disk":100,"maxdisk":1000}]}`))
		case "/api2/json/cluster/tasks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"node": "pve1", "type": "vzdump", "status": "OK", "starttime": now.Add(-1 * time.Hour).Unix(), "endtime": now.Add(-30 * time.Minute).Unix()},
				},
			})
		}
	}))
	defer pveSrv.Close()

	bridgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+bridgeToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/plugin/credentials/cred_0123456789abcdef":
			_ = json.NewEncoder(w).Encode(bridge.CredentialSecret{
				ID:       "cred_0123456789abcdef",
				Name:     "pve-ro",
				Kind:     "pve_token",
				Username: "mon@pam!ro",
				Secret:   pveSecret,
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/plugin/kv/"):
			http.NotFound(w, r)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/plugin/kv/"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/plugin/monitors/report":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer bridgeSrv.Close()

	t.Setenv("BRIDECK_PLUGIN_API", bridgeSrv.URL+"/api/plugin")
	t.Setenv("BRIDECK_PLUGIN_TOKEN", bridgeToken)

	stdinJSON, _ := json.Marshal(runner.RunRequest{
		Trigger: "schedule",
		Config: map[string]any{
			"credential_id":            "cred_0123456789abcdef",
			"base_url":                 pveSrv.URL,
			"tls_insecure_skip_verify": true,
		},
	})

	var stdout, stderr bytes.Buffer
	code := run([]string{"--mode", "command"}, bytes.NewReader(stdinJSON), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("command mode failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	combined := stdout.String() + stderr.String()
	for _, secret := range []string{pveSecret, bridgeToken} {
		if strings.Contains(combined, secret) {
			t.Fatalf("secret %q leaked in command mode output", secret)
		}
	}
	var res runner.RunResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("failed to parse command stdout JSON: %v", err)
	}
	if res.Status != "ok" || res.Detail["overall_health"] != "ok" {
		t.Fatalf("unexpected command mode result: %+v", res)
	}
}
