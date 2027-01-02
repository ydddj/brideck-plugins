package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/runner"
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/sshops"
)

func startSimpleSSH(t *testing.T, pass string) (string, string) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(priv)
	fp := ssh.FingerprintSHA256(hostSigner.PublicKey())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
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
						if string(p) == pass {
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
									_, _ = ch.Write([]byte("Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 100000 40000 60000 40% /\n"))
								case "smartctl --scan-open":
									_, _ = ch.Write([]byte("/dev/sda -d sat\n"))
								case "smartctl -H -A -j /dev/sda":
									_, _ = ch.Write([]byte(`{"model_name":"TestSSD","device":{"protocol":"ATA"},"smart_status":{"passed":true},"temperature":{"current":38}}`))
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
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String(), fp
}

func TestServerAuthHealthzAndHTTPModeEndToEnd(t *testing.T) {
	const sidecarToken = "sidecar-disk-secret-1111"
	const bridgeToken = "bridge-disk-secret-2222"
	const sshPass = "ssh-disk-secret-3333"

	sshAddr, sshFP := startSimpleSSH(t, sshPass)
	_, unusedPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = pem.EncodeToMemory(&pem.Block{Type: "UNUSED", Bytes: unusedPriv})

	bridgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+bridgeToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/plugin/credentials/cred_0123456789abcdef":
			_ = json.NewEncoder(w).Encode(bridge.CredentialSecret{
				ID:       "cred_0123456789abcdef",
				Name:     "ssh-pass-cred",
				Kind:     "ssh_password",
				Username: "ops",
				Secret:   sshPass,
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

	r := &runner.Runner{
		Operator:    sshops.NewOperator(),
		DefaultAPI:  bridgeSrv.URL + "/api/plugin",
		DefaultAuth: bridgeToken,
	}

	// Empty token -> 503 fail-closed
	rec := httptest.NewRecorder()
	(&Server{Runner: r, Token: ""}).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/run", strings.NewReader(`{}`)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for empty token, got %d", rec.Code)
	}

	h := (&Server{Runner: r, Token: sidecarToken}).Handler()

	// GET /healthz
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "host-disk-smart") {
		t.Fatalf("unexpected healthz: %d %s", rec.Code, rec.Body.String())
	}

	// Wrong token -> 401
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/run", strings.NewReader(`{}`))
	req.Header.Set(HeaderToken, "wrong")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// Valid full HTTP sidecar run
	payload, _ := json.Marshal(runner.RunRequest{
		Trigger: "action",
		Config: map[string]any{
			"credential_id":      "cred_0123456789abcdef",
			"targets":            sshAddr,
			"expected_host_keys": sshAddr + "=" + sshFP,
		},
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(payload))
	req.Header.Set(HeaderToken, sidecarToken)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{sshPass, bridgeToken, sidecarToken} {
		if strings.Contains(body, secret) {
			t.Fatalf("secret %q leaked in HTTP response", secret)
		}
	}
	var out runner.RunResult
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if out.Status != "ok" || out.Detail["overall_health"] != "ok" || out.Detail["monitor_reported"] != true {
		t.Fatalf("unexpected HTTP run output: %+v", out)
	}
}
