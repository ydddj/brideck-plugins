package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/brideck/brideck-plugins/plugins/dns-resolver-watch/internal/runner"
)

func TestCommandModeStdinStdoutE2E(t *testing.T) {
	t.Run("version flag", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"--version"}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 || !strings.Contains(stdout.String(), runner.PluginID) {
			t.Fatalf("unexpected version output: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})

	t.Run("dry_run command flow with SSRF-blocked resolver returns valid JSON", func(t *testing.T) {
		in := `{"trigger":"dry_run","dry_run":true,"config":{"resolvers":"127.0.0.1:53","domains":"example.com","allow_private_resolvers":false}}`
		var stdout, stderr bytes.Buffer
		code := run([]string{"--mode=command"}, strings.NewReader(in), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
		}
		var res runner.RunResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("stdout is not valid RunResult JSON: %v (raw=%q)", err, stdout.String())
		}
		if res.Status != "ok" {
			t.Fatalf("expected status=ok, got %+v", res)
		}
		if dry, _ := res.Detail["dry_run"].(bool); !dry {
			t.Fatalf("expected dry_run=true in detail, got %+v", res.Detail)
		}
	})

	t.Run("invalid JSON returns error status and exit 1", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"--mode=command"}, strings.NewReader("{bad-json"), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var res runner.RunResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("expected valid JSON error output, got: %q", stdout.String())
		}
		if res.Status != "error" {
			t.Fatalf("expected status=error, got %+v", res)
		}
	})

	t.Run("oversized stdin rejected", func(t *testing.T) {
		huge := bytes.Repeat([]byte("x"), maxStdinBytes+16)
		var stdout, stderr bytes.Buffer
		code := run([]string{"--mode=command"}, bytes.NewReader(huge), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1 for oversized stdin, got %d", code)
		}
	})
}
