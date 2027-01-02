package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/runner"
)

func TestCLIVersionAndFailClosedHTTP(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"--version"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "host-disk-smart 1.0.0") {
		t.Fatalf("unexpected --version: code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	t.Setenv("HOST_DISK_SMART_TOKEN", "")
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--mode", "http"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 || !strings.Contains(stderr.String(), "fail-closed") {
		t.Fatalf("expected exit 2 fail-closed for empty http token, got code=%d stderr=%q", code, stderr.String())
	}
}

func TestCLICommandModeEndToEnd(t *testing.T) {
	const bridgeTok = "cmd-bridge-secret-8888"
	const sshPass = "cmd-ssh-secret-9999"

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(priv)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				cfg := &ssh.ServerConfig{
					PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
						if string(p) == sshPass {
							return &ssh.Permissions{}, nil
						}
						return nil, http.ErrAbortHandler
					},
				}
				cfg.AddHostKey(hostSigner)
				sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, in, err := nc.Accept()
					if err != nil {
						continue
					}
					go func(ch ssh.Channel, in <-chan *ssh.Request) {
						defer ch.Close()
						for req := range in {
							if req.Type == "exec" {
								var p struct{ Command string }
								_ = ssh.Unmarshal(req.Payload, &p)
								_ = req.Reply(true, nil)
								switch p.Command {
								case "df -P -k -T":
									_, _ = ch.Write([]byte("Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 100000 35000 65000 35% /\n"))
								case "smartctl --scan-open":
									_, _ = ch.Write([]byte("/dev/sda -d sat\n"))
								case "smartctl -H -A -j /dev/sda":
									_, _ = ch.Write([]byte(`{"model_name":"CLI-SSD","device":{"protocol":"ATA"},"smart_status":{"passed":true},"temperature":{"current":34}}`))
								}
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
								return
							}
						}
					}(ch, in)
				}
			}(c)
		}
	}()

	bridgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+bridgeTok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/plugin/credentials/cred_0123456789abcdef":
			_ = json.NewEncoder(w).Encode(bridge.CredentialSecret{
				ID:         "cred_0123456789abcdef",
				Name:       "ops-ssh",
				Kind:       "ssh_password",
				TargetHint: ln.Addr().String(),
				Username:   "ops",
				Secret:     sshPass,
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
	t.Setenv("BRIDECK_PLUGIN_TOKEN", bridgeTok)

	stdinJSON, _ := json.Marshal(runner.RunRequest{
		Trigger: "schedule",
		Config: map[string]any{
			"credential_id":           "cred_0123456789abcdef",
			"tofu_trust_on_first_use": true,
		},
	})

	var stdout, stderr bytes.Buffer
	code := run([]string{"--mode", "command"}, bytes.NewReader(stdinJSON), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("command mode failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	combined := stdout.String() + stderr.String()
	for _, secret := range []string{sshPass, bridgeTok} {
		if strings.Contains(combined, secret) {
			t.Fatalf("secret %q leaked in command output", secret)
		}
	}
	var res runner.RunResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("parse command stdout JSON: %v", err)
	}
	if res.Status != "ok" || res.Detail["overall_health"] != "ok" {
		t.Fatalf("unexpected command output: %+v", res)
	}
}
