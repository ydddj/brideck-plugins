package sshops

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/config"
)

const testPVEJS = `Ext.define('Proxmox.Utils', {
    checked_command: function (orig_cmd) {
        Proxmox.Utils.API2Request({
            url: '/nodes/localhost/subscription',
            method: 'GET',
            success: function (response, opts) {
                let res = response.result;
                if (
                    res === null ||
                    res === undefined ||
                    !res ||
                    res.data.status.toLowerCase() !== 'active'
                ) {
                    Ext.Msg.show({
                        title: gettext('No valid subscription'),
                        icon: Ext.Msg.WARNING,
                        buttons: Ext.Msg.OK,
                        callback: function (btn) {
                            if (btn !== 'ok') { return; }
                            orig_cmd();
                        },
                    });
                } else {
                    orig_cmd();
                }
            },
        });
    },
});
`

type mockPVESSHServer struct {
	ln          net.Listener
	host        string
	port        int
	fingerprint string

	mu          sync.Mutex
	hostSigner  ssh.Signer
	jsContent   []byte
	bakContent  []byte
	tmpContent  []byte
	hasJS       bool
	hasPVE      bool
	hasPBS      bool
	reloads     []string
	writesCount int
}

func newTestEd25519Key(t *testing.T, passphrase string) (ssh.Signer, string, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	var block *pem.Block
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(priv, "test")
	}
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("new public key: %v", err)
	}
	return signer, string(pem.EncodeToMemory(block)), sshPub
}

func startMockPVEServer(t *testing.T, expectedUser, expectedPass string, allowedPubKey ssh.PublicKey) *mockPVESSHServer {
	t.Helper()
	hostSigner, _, _ := newTestEd25519Key(t, "")

	srv := &mockPVESSHServer{
		hostSigner: hostSigner,
		jsContent:  []byte(testPVEJS),
		hasJS:      true,
		hasPVE:     true,
		hasPBS:     false,
	}
	srv.fingerprint = ssh.FingerprintSHA256(hostSigner.PublicKey())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	srv.ln = ln
	h, pStr, _ := net.SplitHostPort(ln.Addr().String())
	srv.host = h
	srv.port, _ = strconv.Atoi(pStr)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleConn(conn, expectedUser, expectedPass, allowedPubKey)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return srv
}

func (s *mockPVESSHServer) rotateHostKey(t *testing.T) string {
	t.Helper()
	newSigner, _, _ := newTestEd25519Key(t, "")
	s.mu.Lock()
	s.hostSigner = newSigner
	s.fingerprint = ssh.FingerprintSHA256(newSigner.PublicKey())
	fp := s.fingerprint
	s.mu.Unlock()
	return fp
}

func (s *mockPVESSHServer) handleConn(raw net.Conn, expectedUser, expectedPass string, allowedPubKey ssh.PublicKey) {
	defer raw.Close()

	s.mu.Lock()
	signer := s.hostSigner
	s.mu.Unlock()

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if expectedPass != "" && c.User() == expectedUser && string(pass) == expectedPass {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("invalid password")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if allowedPubKey != nil && c.User() == expectedUser && bytes.Equal(pub.Marshal(), allowedPubKey.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("invalid public key")
		},
	}
	cfg.AddHostKey(signer)

	sConn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer sConn.Close()
	go ssh.DiscardRequests(reqs)

	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		ch, chReqs, err := newCh.Accept()
		if err != nil {
			continue
		}
		go s.handleSession(ch, chReqs)
	}
}

func (s *mockPVESSHServer) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		if req.Type != "exec" {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		var payload struct {
			Command string
		}
		if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
			_ = req.Reply(false, nil)
			return
		}
		_ = req.Reply(true, nil)
		exitCode := s.execCommand(payload.Command, ch)
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: exitCode}))
		return
	}
}

func (s *mockPVESSHServer) execCommand(cmd string, ch ssh.Channel) uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch cmd {
	case cmdProbeNode:
		pve := 0
		if s.hasPVE {
			pve = 1
		}
		pbs := 0
		if s.hasPBS {
			pbs = 1
		}
		hasJS := 0
		if s.hasJS {
			hasJS = 1
		}
		hasBak := 0
		if len(s.bakContent) > 0 {
			hasBak = 1
		}
		_, _ = fmt.Fprintf(ch, "pve=%d\npbs=%d\ntoolkit=4.3.10\nhas_js=%d\nhas_bak=%d\n", pve, pbs, hasJS, hasBak)
		return 0

	case cmdReadTargetJS:
		if !s.hasJS {
			_, _ = io.WriteString(ch.Stderr(), "No such file\n")
			return 1
		}
		_, _ = ch.Write(s.jsContent)
		return 0

	case cmdReadBackupJS:
		if len(s.bakContent) == 0 {
			_, _ = io.WriteString(ch.Stderr(), "No such backup\n")
			return 1
		}
		_, _ = ch.Write(s.bakContent)
		return 0

	case cmdStagePatch:
		s.mu.Unlock()
		inData, err := io.ReadAll(ch)
		s.mu.Lock()
		if err != nil {
			_, _ = io.WriteString(ch.Stderr(), err.Error())
			return 1
		}
		s.bakContent = append([]byte(nil), s.jsContent...)
		s.tmpContent = inData
		s.writesCount++
		_, _ = fmt.Fprintf(ch, "%d\n", len(inData))
		return 0

	case cmdSwapStaged:
		s.jsContent = append([]byte(nil), s.tmpContent...)
		s.tmpContent = nil
		s.writesCount++
		return 0

	case cmdCleanupStaged:
		s.tmpContent = nil
		return 0

	case cmdRestoreBackup:
		s.jsContent = append([]byte(nil), s.bakContent...)
		s.writesCount++
		return 0

	case cmdReloadPVE:
		s.reloads = append(s.reloads, "pveproxy")
		return 0

	case cmdReloadPBS:
		s.reloads = append(s.reloads, "proxmox-backup-proxy")
		return 0

	default:
		_, _ = fmt.Fprintf(ch.Stderr(), "unexpected command: %s\n", cmd)
		return 127
	}
}

func TestOperatorSSHKeyPassphraseTOFUAndFullLifecycle(t *testing.T) {
	_, encryptedPEM, pubKey := newTestEd25519Key(t, "key-passphrase-123")
	srv := startMockPVEServer(t, "root", "pw-secret-999", pubKey)

	authKey, err := BuildAuthMethod(bridge.CredentialSecret{
		Kind:       "ssh_key",
		Secret:     encryptedPEM,
		Passphrase: "key-passphrase-123",
	})
	if err != nil {
		t.Fatalf("BuildAuthMethod ssh_key with passphrase: %v", err)
	}

	op := NewOperator()
	target := config.ResolvedTarget{
		Host:    srv.host,
		Port:    srv.port,
		Address: net.JoinHostPort(srv.host, strconv.Itoa(srv.port)),
	}

	// 1. Fail-closed when TOFU=false and no known_host_fingerprints
	resUntrusted := op.ExecuteTarget(context.Background(), ExecuteOptions{
		Target:   target,
		Username: "root",
		Auth:     authKey,
		Mode:     config.ModePatch,
		Timeout:  5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{
			TOFUEnabled: false,
		},
	})
	if resUntrusted.Status != StatusError || resUntrusted.ErrorCode != "hostkey_untrusted" {
		t.Fatalf("expected hostkey_untrusted, got %+v", resUntrusted)
	}

	// 2. dry_run=true with TOFU=true: previews fingerprint, does NOT call OnTOFUTrust, does NOT write remote or reload
	tofuPersisted := ""
	resDry := op.ExecuteTarget(context.Background(), ExecuteOptions{
		Target:      target,
		Username:    "root",
		Auth:        authKey,
		Mode:        config.ModePatch,
		ReloadProxy: true,
		DryRun:      true,
		Timeout:     5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{
			TOFUEnabled: true,
			DryRun:      true,
			OnTOFUTrust: func(fp string) error {
				tofuPersisted = fp
				return nil
			},
		},
	})
	if resDry.Status != StatusWarn || resDry.Action != "would_patch" || resDry.HostKeyStatus != "tofu_preview" {
		t.Fatalf("unexpected dry_run result: %+v", resDry)
	}
	if tofuPersisted != "" || srv.writesCount != 0 || len(srv.reloads) != 0 {
		t.Fatalf("dry_run must have zero side effects: tofu=%q writes=%d reloads=%v", tofuPersisted, srv.writesCount, srv.reloads)
	}

	// 3. Real patch with TOFU first-use: persists TOFU fingerprint, backs up, patches, verifies, reloads pveproxy
	resPatch := op.ExecuteTarget(context.Background(), ExecuteOptions{
		Target:      target,
		Username:    "root",
		Auth:        authKey,
		Mode:        config.ModePatch,
		ReloadProxy: true,
		DryRun:      false,
		Timeout:     5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{
			TOFUEnabled: true,
			OnTOFUTrust: func(fp string) error {
				tofuPersisted = fp
				return nil
			},
		},
	})
	if resPatch.Status != StatusOK || resPatch.Action != "patched" || resPatch.HostKeyStatus != "tofu_pinned" {
		t.Fatalf("unexpected patch result: %+v", resPatch)
	}
	if tofuPersisted != srv.fingerprint || len(srv.reloads) != 1 || srv.reloads[0] != "pveproxy" {
		t.Fatalf("expected TOFU pinned and pveproxy reloaded: tofu=%q reloads=%v", tofuPersisted, srv.reloads)
	}

	// 4. Second patch run (idempotent): uses ssh_password + TOFU match -> already_patched, NO writes, NO reload
	authPass, err := BuildAuthMethod(bridge.CredentialSecret{
		Kind:   "ssh_password",
		Secret: "pw-secret-999",
	})
	if err != nil {
		t.Fatalf("BuildAuthMethod ssh_password: %v", err)
	}
	prevWrites := srv.writesCount
	resIdem := op.ExecuteTarget(context.Background(), ExecuteOptions{
		Target:      target,
		Username:    "root",
		Auth:        authPass,
		Mode:        config.ModePatch,
		ReloadProxy: true,
		Timeout:     5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{
			TOFUEnabled:       true,
			HasPinned:         true,
			PinnedFingerprint: tofuPersisted,
		},
	})
	if resIdem.Status != StatusOK || resIdem.Action != "already_patched" || resIdem.HostKeyStatus != "tofu_match" {
		t.Fatalf("expected idempotent already_patched, got %+v", resIdem)
	}
	if srv.writesCount != prevWrites || len(srv.reloads) != 1 {
		t.Fatalf("idempotent skip must not write or reload: writes=%d reloads=%v", srv.writesCount, srv.reloads)
	}

	// 5. Restore mode: restores from .brideck.bak, verifies SHA-256, reloads pveproxy
	resRestore := op.ExecuteTarget(context.Background(), ExecuteOptions{
		Target:      target,
		Username:    "root",
		Auth:        authPass,
		Mode:        config.ModeRestore,
		ReloadProxy: true,
		Timeout:     5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{
			TOFUEnabled:       true,
			HasPinned:         true,
			PinnedFingerprint: tofuPersisted,
		},
	})
	if resRestore.Status != StatusOK || resRestore.Action != "restored" || len(srv.reloads) != 2 {
		t.Fatalf("unexpected restore result: %+v reloads=%v", resRestore, srv.reloads)
	}
	if string(srv.jsContent) != testPVEJS {
		t.Fatalf("restored content does not match original proxmoxlib.js")
	}

	// 6. MITM / host key rotation -> Fail-Closed hostkey_mismatch!
	srv.rotateHostKey(t)
	resMITM := op.ExecuteTarget(context.Background(), ExecuteOptions{
		Target:      target,
		Username:    "root",
		Auth:        authKey,
		Mode:        config.ModePatch,
		ReloadProxy: true,
		Timeout:     5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{
			TOFUEnabled:       true,
			HasPinned:         true,
			PinnedFingerprint: tofuPersisted,
		},
	})
	if resMITM.Status != StatusError || resMITM.ErrorCode != "hostkey_mismatch" {
		t.Fatalf("expected hostkey_mismatch after key rotation, got %+v", resMITM)
	}
}
