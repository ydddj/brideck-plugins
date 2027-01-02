package sshops

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/config"
)

type mockSSHExecFunc func(cmd string) (stdout string, stderr string, exitCode uint32)

type mockSSHServer struct {
	ln          net.Listener
	host        string
	port        int
	fingerprint string
	mu          sync.Mutex
	hostSigner  ssh.Signer
	execFn      mockSSHExecFunc
	commands    []string
	blackhole   bool
	closed      chan struct{}
}

func generateED25519KeyPair(t *testing.T, passphrase string) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	var block *pem.Block
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(priv, "")
	}
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	pemStr := string(pem.EncodeToMemory(block))
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return signer, pemStr
}

func startMockSSHServer(t *testing.T, allowedPub ssh.PublicKey, allowedPass string, execFn mockSSHExecFunc) *mockSSHServer {
	t.Helper()
	hostSigner, _ := generateED25519KeyPair(t, "")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	h, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)

	m := &mockSSHServer{
		ln:          ln,
		host:        h,
		port:        p,
		fingerprint: ssh.FingerprintSHA256(hostSigner.PublicKey()),
		hostSigner:  hostSigner,
		execFn:      execFn,
		closed:      make(chan struct{}),
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go m.handleConn(conn, allowedPub, allowedPass)
		}
	}()
	t.Cleanup(func() {
		close(m.closed)
		_ = ln.Close()
	})
	return m
}

func (m *mockSSHServer) rotateHostKey(t *testing.T) string {
	t.Helper()
	newSigner, _ := generateED25519KeyPair(t, "")
	m.mu.Lock()
	m.hostSigner = newSigner
	m.fingerprint = ssh.FingerprintSHA256(newSigner.PublicKey())
	fp := m.fingerprint
	m.mu.Unlock()
	return fp
}

func (m *mockSSHServer) handleConn(conn net.Conn, allowedPub ssh.PublicKey, allowedPass string) {
	defer conn.Close()
	m.mu.Lock()
	bh := m.blackhole
	signer := m.hostSigner
	m.mu.Unlock()

	if bh {
		select {
		case <-m.closed:
		case <-time.After(5 * time.Second):
		}
		return
	}

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if allowedPub != nil && string(pub.Marshal()) == string(allowedPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unknown public key")
		},
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if allowedPass != "" && string(pass) == allowedPass {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("bad password")
		},
	}
	cfg.AddHostKey(signer)

	sConn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer sConn.Close()
	go ssh.DiscardRequests(reqs)

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unknown")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		go func(ch ssh.Channel, in <-chan *ssh.Request) {
			defer ch.Close()
			for req := range in {
				if req.Type != "exec" {
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
					continue
				}
				var payload struct{ Command string }
				_ = ssh.Unmarshal(req.Payload, &payload)
				_ = req.Reply(true, nil)

				m.mu.Lock()
				m.commands = append(m.commands, payload.Command)
				fn := m.execFn
				m.mu.Unlock()

				stdout, stderr, code := fn(payload.Command)
				if stdout != "" {
					_, _ = ch.Write([]byte(stdout))
				}
				if stderr != "" {
					_, _ = ch.Stderr().Write([]byte(stderr))
				}
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
				return
			}
		}(ch, requests)
	}
}

const sampleHealthyDF = `Filesystem     Type      1024-blocks      Used Available Capacity Mounted on
tmpfs          tmpfs         1000000    990000     10000      99% /run
/dev/sda1      ext4        100000000  42000000  58000000      42% /
`

func TestBuildAuthMethodKindsAndPassphrase(t *testing.T) {
	_, plainPEM := generateED25519KeyPair(t, "")
	_, encPEM := generateED25519KeyPair(t, "pass123456")

	if _, err := BuildAuthMethod(bridge.CredentialSecret{Kind: "ssh_key", Secret: plainPEM}); err != nil {
		t.Fatalf("expected ssh_key plain valid, got %v", err)
	}
	if _, err := BuildAuthMethod(bridge.CredentialSecret{Kind: "ssh_key", Secret: encPEM, Passphrase: "pass123456"}); err != nil {
		t.Fatalf("expected encrypted ssh_key valid, got %v", err)
	}
	if _, err := BuildAuthMethod(bridge.CredentialSecret{Kind: "ssh_password", Secret: "pw1234"}); err != nil {
		t.Fatalf("expected ssh_password valid, got %v", err)
	}
	if _, err := BuildAuthMethod(bridge.CredentialSecret{Kind: "pve_token", Secret: "tok"}); err == nil {
		t.Fatalf("expected pve_token rejected")
	}
}

func TestInspectTargetHealthyTOFUAndMITMBlock(t *testing.T) {
	clientSigner, clientPEM := generateED25519KeyPair(t, "")
	auth, err := BuildAuthMethod(bridge.CredentialSecret{Kind: "ssh_key", Secret: clientPEM})
	if err != nil {
		t.Fatalf("BuildAuthMethod: %v", err)
	}

	srv := startMockSSHServer(t, clientSigner.PublicKey(), "", func(cmd string) (string, string, uint32) {
		switch cmd {
		case cmdDF:
			return sampleHealthyDF, "", 0
		case cmdSmartScan:
			return "/dev/sda -d sat # ATA\n/dev/sda;evil -d sat\n", "", 0
		case "smartctl -H -A -j /dev/sda":
			return `{"model_name":"ST4000VN008","device":{"protocol":"ATA"},"smart_status":{"passed":true},"temperature":{"current":36}}`, "", 0
		default:
			return "", "unexpected command: " + cmd, 1
		}
	})

	target := config.ResolvedTarget{Host: srv.host, Port: srv.port, Address: net.JoinHostPort(srv.host, strconv.Itoa(srv.port))}
	op := NewOperator()

	// 1) First run with TOFU enabled pins fingerprint
	var pinned string
	res1 := op.InspectTarget(context.Background(), InspectOptions{
		Target:      target,
		Username:    "root",
		Auth:        auth,
		DiskWarnPct: 85,
		DiskCritPct: 95,
		TempWarnC:   55,
		TempCritC:   65,
		Timeout:     5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{
			TOFUEnabled: true,
			OnTOFUTrust: func(fp string) error {
				pinned = fp
				return nil
			},
		},
	})
	if res1.Status != StatusOK || res1.SmartStatus != StatusOK || res1.HostKeyStatus != "tofu_pinned" {
		t.Fatalf("unexpected res1: %+v", res1)
	}
	if pinned != srv.fingerprint || res1.SkippedDevices != 1 || len(res1.SmartDevices) != 1 {
		t.Fatalf("unexpected pin/smart results: pinned=%q res=%+v", pinned, res1)
	}

	// 2) Rotate server host key -> MITM detection must fail-closed with hostkey_mismatch
	srv.rotateHostKey(t)
	res2 := op.InspectTarget(context.Background(), InspectOptions{
		Target:      target,
		Username:    "root",
		Auth:        auth,
		DiskWarnPct: 85,
		DiskCritPct: 95,
		TempWarnC:   55,
		TempCritC:   65,
		Timeout:     5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{
			TOFUEnabled:       true,
			HasPinned:         true,
			PinnedFingerprint: pinned,
		},
	})
	if res2.Status != StatusError || res2.ErrorCode != "hostkey_mismatch" {
		t.Fatalf("expected hostkey_mismatch on rotated key, got %+v", res2)
	}

	// 3) TOFU disabled without pin -> fail-closed hostkey_untrusted
	res3 := op.InspectTarget(context.Background(), InspectOptions{
		Target:        target,
		Username:      "root",
		Auth:          auth,
		DiskWarnPct:   85,
		DiskCritPct:   95,
		TempWarnC:     55,
		TempCritC:     65,
		Timeout:       5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{TOFUEnabled: false},
	})
	if res3.Status != StatusError || res3.ErrorCode != "hostkey_untrusted" {
		t.Fatalf("expected hostkey_untrusted when TOFU disabled, got %+v", res3)
	}
}

func TestInspectTargetSmartctlMissingFailingBitmaskMalformedAndTimeout(t *testing.T) {
	const pass = "test-ssh-secret-password"
	auth, _ := BuildAuthMethod(bridge.CredentialSecret{Kind: "ssh_password", Secret: pass})

	t.Run("smartctl missing degrades gracefully to smart_unavailable", func(t *testing.T) {
		srv := startMockSSHServer(t, nil, pass, func(cmd string) (string, string, uint32) {
			switch cmd {
			case cmdDF:
				return sampleHealthyDF, "", 0
			case cmdSmartScan:
				return "", "sh: 1: smartctl: not found", 127
			default:
				return "", "unexpected", 1
			}
		})
		target := config.ResolvedTarget{Host: srv.host, Port: srv.port, Address: net.JoinHostPort(srv.host, strconv.Itoa(srv.port))}
		res := NewOperator().InspectTarget(context.Background(), InspectOptions{
			Target: target, Username: "ops", Auth: auth, DiskWarnPct: 85, DiskCritPct: 95, TempWarnC: 55, TempCritC: 65, Timeout: 5 * time.Second,
			HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: srv.fingerprint},
		})
		if res.Status != StatusOK || res.SmartStatus != SmartStatusUnavailable || len(res.Filesystems) != 1 {
			t.Fatalf("expected graceful smart_unavailable with df intact, got %+v", res)
		}
	})

	t.Run("smartctl bitmask exit 8 with valid failing JSON parsed as error", func(t *testing.T) {
		srv := startMockSSHServer(t, nil, pass, func(cmd string) (string, string, uint32) {
			switch cmd {
			case cmdDF:
				return sampleHealthyDF, "", 0
			case cmdSmartScan:
				return "/dev/nvme0n1 -d nvme\n", "", 0
			case "smartctl -H -A -j /dev/nvme0n1":
				return `{"model_name":"NVMe0","device":{"protocol":"NVMe"},"smart_status":{"passed":false},"temperature":{"current":69}}`, "", 8
			default:
				return "", "unexpected", 1
			}
		})
		target := config.ResolvedTarget{Host: srv.host, Port: srv.port, Address: net.JoinHostPort(srv.host, strconv.Itoa(srv.port))}
		res := NewOperator().InspectTarget(context.Background(), InspectOptions{
			Target: target, Username: "ops", Auth: auth, DiskWarnPct: 85, DiskCritPct: 95, TempWarnC: 55, TempCritC: 65, Timeout: 5 * time.Second,
			HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: srv.fingerprint},
		})
		if res.Status != StatusError || res.SmartStatus != StatusError || res.ErrorCode != "smart_health_failed" {
			t.Fatalf("expected smart_health_failed on bitmask exit 8, got %+v", res)
		}
	})

	t.Run("malformed smartctl JSON reported cleanly", func(t *testing.T) {
		srv := startMockSSHServer(t, nil, pass, func(cmd string) (string, string, uint32) {
			switch cmd {
			case cmdDF:
				return sampleHealthyDF, "", 0
			case cmdSmartScan:
				return "/dev/sda -d sat\n", "", 0
			case "smartctl -H -A -j /dev/sda":
				return `{broken_json`, "", 0
			default:
				return "", "unexpected", 1
			}
		})
		target := config.ResolvedTarget{Host: srv.host, Port: srv.port, Address: net.JoinHostPort(srv.host, strconv.Itoa(srv.port))}
		res := NewOperator().InspectTarget(context.Background(), InspectOptions{
			Target: target, Username: "ops", Auth: auth, DiskWarnPct: 85, DiskCritPct: 95, TempWarnC: 55, TempCritC: 65, Timeout: 5 * time.Second,
			HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: srv.fingerprint},
		})
		if res.Status != StatusError || res.ErrorCode != "smart_invalid_json" {
			t.Fatalf("expected smart_invalid_json, got %+v", res)
		}
	})

	t.Run("SSH blackhole timeout", func(t *testing.T) {
		srv := startMockSSHServer(t, nil, pass, func(cmd string) (string, string, uint32) {
			return "", "", 0
		})
		srv.mu.Lock()
		srv.blackhole = true
		srv.mu.Unlock()
		target := config.ResolvedTarget{Host: srv.host, Port: srv.port, Address: net.JoinHostPort(srv.host, strconv.Itoa(srv.port))}
		res := NewOperator().InspectTarget(context.Background(), InspectOptions{
			Target: target, Username: "ops", Auth: auth, DiskWarnPct: 85, DiskCritPct: 95, TempWarnC: 55, TempCritC: 65, Timeout: 200 * time.Millisecond,
			HostKeyPolicy: HostKeyPolicy{TOFUEnabled: true},
		})
		if res.Status != StatusError || res.ErrorCode != "timeout" {
			t.Fatalf("expected timeout on blackhole SSH, got %+v", res)
		}
		if strings.Contains(res.Error, pass) {
			t.Fatalf("password leaked in error: %q", res.Error)
		}
	})

	t.Run("DNS rebinding to cloud metadata blocked", func(t *testing.T) {
		op := &Operator{
			LookupIP: func(ctx context.Context, host string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
			},
		}
		res := op.InspectTarget(context.Background(), InspectOptions{
			Target: config.ResolvedTarget{Host: "host.evil.lan", Port: 22, Address: "host.evil.lan:22"},
			Auth:   auth, Timeout: 2 * time.Second,
		})
		if res.Status != StatusError || res.ErrorCode != "ssrf_blocked" {
			t.Fatalf("expected ssrf_blocked, got %+v", res)
		}
	})
}

func TestInspectTargetPinLoadErrorAndInvalidPinnedFailClosedBeforeAuth(t *testing.T) {
	clientSigner, clientPEM := generateED25519KeyPair(t, "")
	auth, err := BuildAuthMethod(bridge.CredentialSecret{Kind: "ssh_key", Secret: clientPEM})
	if err != nil {
		t.Fatalf("BuildAuthMethod: %v", err)
	}
	srv := startMockSSHServer(t, clientSigner.PublicKey(), "", func(cmd string) (string, string, uint32) {
		return sampleHealthyDF, "", 0
	})
	target := config.ResolvedTarget{Host: srv.host, Port: srv.port, Address: net.JoinHostPort(srv.host, strconv.Itoa(srv.port))}
	op := NewOperator()

	tofuCalled := false
	resReadErr := op.InspectTarget(context.Background(), InspectOptions{
		Target: target, Username: "root", Auth: auth, Timeout: 3 * time.Second,
		HostKeyPolicy: HostKeyPolicy{
			TOFUEnabled:      true,
			PinLoadErrorCode: "hostkey_kv_read_failed",
			PinLoadError:     "KV HTTP 500",
			OnTOFUTrust: func(fp string) error {
				tofuCalled = true
				return nil
			},
		},
	})
	if resReadErr.Status != StatusError || resReadErr.ErrorCode != "hostkey_kv_read_failed" || tofuCalled {
		t.Fatalf("expected hostkey_kv_read_failed without TOFU call, got res=%+v tofuCalled=%v", resReadErr, tofuCalled)
	}

	resInvalidPin := op.InspectTarget(context.Background(), InspectOptions{
		Target: target, Username: "root", Auth: auth, Timeout: 3 * time.Second,
		HostKeyPolicy: HostKeyPolicy{
			TOFUEnabled:       true,
			HasPinned:         true,
			PinnedFingerprint: "not-a-valid-sha256",
			OnTOFUTrust: func(fp string) error {
				tofuCalled = true
				return nil
			},
		},
	})
	if resInvalidPin.Status != StatusError || resInvalidPin.ErrorCode != "hostkey_kv_invalid" || tofuCalled {
		t.Fatalf("expected hostkey_kv_invalid without TOFU call, got res=%+v tofuCalled=%v", resInvalidPin, tofuCalled)
	}
}
