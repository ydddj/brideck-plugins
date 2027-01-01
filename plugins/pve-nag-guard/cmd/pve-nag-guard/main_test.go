package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/runner"
)

func TestRunVersionAndInvalidMode(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"--version"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "pve-nag-guard 1.0.0") {
		t.Fatalf("unexpected --version: code=%d out=%q", code, stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--mode", "invalid"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit code 2 for invalid mode, got %d", code)
	}

	// #1219-R1-001: http Sidecar mode must refuse to start when inbound token is empty.
	t.Setenv("PVE_NAG_GUARD_TOKEN", "")
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--mode", "http", "--listen", "127.0.0.1:0"}, strings.NewReader(""), &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit code when http mode has no inbound auth token")
	}
	if !strings.Contains(stderr.String(), "PVE_NAG_GUARD_TOKEN") {
		t.Fatalf("expected clear error mentioning token requirement, got %q", stderr.String())
	}
}

func TestRunCommandInvalidConfigAndNoSecretLeak(t *testing.T) {
	t.Setenv("BRIDECK_PLUGIN_API", "")
	t.Setenv("BRIDECK_PLUGIN_TOKEN", "secret-env-token-xyz")
	t.Setenv("BRIDECK_PLUGIN_DRY_RUN", "true")

	var stdout, stderr bytes.Buffer
	input := `{"config":{"credential_id":"cred_0123456789abcdef","plugin_token":"secret-cfg-token-999"}}`
	code := run([]string{"--mode", "command"}, strings.NewReader(input), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit 1 when BRIDECK_PLUGIN_API missing, got %d (out=%s)", code, stdout.String())
	}
	var res runner.RunResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("stdout must be valid RunResult JSON: %v (raw=%q)", err, stdout.String())
	}
	if res.Status != "error" {
		t.Fatalf("expected status=error, got %+v", res)
	}
	combined := stdout.String() + stderr.String()
	if strings.Contains(combined, "secret-env-token-xyz") || strings.Contains(combined, "secret-cfg-token-999") {
		t.Fatalf("secret token leaked in stdout/stderr: %s", combined)
	}
}
