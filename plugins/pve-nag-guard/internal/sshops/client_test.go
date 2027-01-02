package sshops

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/config"
	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/patcher"
)

const testPVEJS = `Ext.define('Proxmox.Utils', {
    checked_command: function(orig_cmd) {
        Proxmox.Utils.API2Request({
            url: '/nodes/localhost/subscription',
            method: 'GET',
            success: function(response, opts) {
                let res = response.result;
                if (res === null || res === undefined || !res || res.data.status.toLowerCase() !== 'active') {
                    Ext.Msg.show({
                        title: gettext('No valid subscription'),
                        icon: Ext.Msg.WARNING,
                        message: Proxmox.Utils.getNoSubKeyHtml(res.data.url),
                        buttons: Ext.Msg.OK,
                        callback: function(btn) {
                            if (btn !== 'ok') {
                                return;
                            }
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

const testUpgradedPVEJS = `// proxmox-widget-toolkit 4.3.8 upgraded
` + testPVEJS

type mockSSHPVE struct {
	mu                       sync.Mutex
	hostSigner               ssh.Signer
	allowedPub               ssh.PublicKey
	allowedUser              string
	allowedPass              string
	hasPVE                   bool
	hasPBS                   bool
	toolkitVer               string
	jsContent                []byte
	bakContent               []byte
	metaContent              []byte
	reloaded                 []string
	writeCount               int
	rollbackCount            int
	blackholeSessionOpen     bool // never reply to NewSession channel open
	blackholeExecStart       bool // accept session channel, never reply to exec Start
	driftBeforePatchHook             func(m *mockSSHPVE)
	afterPatchSwapBeforeVerifyHook   func(m *mockSSHPVE)
	afterPatchBeforeReadHook         func(m *mockSSHPVE)
	afterRestoreSwapBeforeVerifyHook func(m *mockSSHPVE)
	beforeRollbackHook               func(m *mockSSHPVE)
	overrideRollbackOut              string
	overrideRollbackExit             int
	overrideRollbackStderr           string
	listener                 net.Listener
	closed                   chan struct{}
}

func startMockSSHPVE(t *testing.T, user, password string, allowedPub ssh.PublicKey) *mockSSHPVE {
	t.Helper()
	hostSigner := mustGenerateED25519Signer(t)
	m := &mockSSHPVE{
		hostSigner:  hostSigner,
		allowedPub:  allowedPub,
		allowedUser: user,
		allowedPass: password,
		hasPVE:      true,
		toolkitVer:  "4.3.7",
		jsContent:   []byte(testPVEJS),
		closed:      make(chan struct{}),
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ssh: %v", err)
	}
	m.listener = ln

	go m.serve()
	t.Cleanup(func() {
		close(m.closed)
		_ = ln.Close()
	})
	return m
}

func (m *mockSSHPVE) hostPort() (string, int) {
	host, portStr, _ := net.SplitHostPort(m.listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func (m *mockSSHPVE) fingerprint() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return ssh.FingerprintSHA256(m.hostSigner.PublicKey())
}

func (m *mockSSHPVE) rotateHostKey(t *testing.T) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hostSigner = mustGenerateED25519Signer(t)
}

func (m *mockSSHPVE) serve() {
	for {
		conn, err := m.listener.Accept()
		if err != nil {
			select {
			case <-m.closed:
				return
			default:
				return
			}
		}
		go m.handleConn(conn)
	}
}

func (m *mockSSHPVE) handleConn(raw net.Conn) {
	defer raw.Close()
	m.mu.Lock()
	signer := m.hostSigner
	allowedUser := m.allowedUser
	allowedPass := m.allowedPass
	allowedPub := m.allowedPub
	m.mu.Unlock()

	cfg := &ssh.ServerConfig{}
	if allowedPass != "" {
		cfg.PasswordCallback = func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == allowedUser && string(pass) == allowedPass {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("invalid credentials")
		}
	}
	if allowedPub != nil {
		cfg.PublicKeyCallback = func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == allowedUser && bytes.Equal(key.Marshal(), allowedPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("invalid public key")
		}
	}
	cfg.AddHostKey(signer)

	sConn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer sConn.Close()
	go ssh.DiscardRequests(reqs)

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}
		m.mu.Lock()
		bhOpen := m.blackholeSessionOpen
		m.mu.Unlock()
		if bhOpen {
			// Deliberately never accept or reject the channel open to simulate network blackhole on NewSession!
			select {
			case <-m.closed:
				return
			case <-time.After(5 * time.Second):
				return
			}
		}

		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		go m.handleSession(ch, requests)
	}
}

func (m *mockSSHPVE) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		if req.Type != "exec" {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		m.mu.Lock()
		bhExec := m.blackholeExecStart
		m.mu.Unlock()
		if bhExec {
			// Deliberately never reply to exec Start to simulate network blackhole on sess.Start!
			select {
			case <-m.closed:
				return
			case <-time.After(5 * time.Second):
				return
			}
		}

		var payload struct{ Command string }
		if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
			_ = req.Reply(false, nil)
			return
		}
		_ = req.Reply(true, nil)

		stdout, stderr, exitCode := m.execCommand(payload.Command, ch)
		if len(stdout) > 0 {
			_, _ = ch.Write(stdout)
		}
		if len(stderr) > 0 {
			_, _ = ch.Stderr().Write(stderr)
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(exitCode)}))
		return
	}
}

func (m *mockSSHPVE) execCommand(cmd string, stdin io.Reader) ([]byte, []byte, int) {
	switch cmd {
	case cmdProbeNode:
		m.mu.Lock()
		defer m.mu.Unlock()
		pve, pbs, hasJS, hasBak, hasMeta := "0", "0", "0", "0", "0"
		if m.hasPVE {
			pve = "1"
		}
		if m.hasPBS {
			pbs = "1"
		}
		if m.jsContent != nil {
			hasJS = "1"
		}
		if m.bakContent != nil {
			hasBak = "1"
		}
		if m.metaContent != nil {
			hasMeta = "1"
		}
		out := fmt.Sprintf("pve=%s\npbs=%s\ntoolkit=%s\nhas_js=%s\nhas_bak=%s\nhas_meta=%s\n", pve, pbs, m.toolkitVer, hasJS, hasBak, hasMeta)
		return []byte(out), nil, 0

	case cmdReadTargetJS:
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.jsContent == nil {
			return nil, []byte("No such file"), 1
		}
		return append([]byte(nil), m.jsContent...), nil, 0

	case cmdLockedReadVerify:
		m.mu.Lock()
		hook := m.afterPatchBeforeReadHook
		m.afterPatchBeforeReadHook = nil
		m.mu.Unlock()
		if hook != nil {
			hook(m)
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.jsContent == nil {
			return nil, []byte("No such file"), 1
		}
		var buf bytes.Buffer
		buf.WriteString("TOOLKIT_VER:" + m.toolkitVer + "\n")
		buf.WriteString("TARGET_SHA:" + patcher.SHA256Hex(m.jsContent) + "\n")
		buf.Write(m.jsContent)
		return buf.Bytes(), nil, 0

	case cmdReadBackupJS:
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.bakContent == nil {
			return nil, []byte("No such file"), 1
		}
		return append([]byte(nil), m.bakContent...), nil, 0

	case cmdReadMeta:
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.metaContent == nil {
			return nil, []byte("No such file"), 1
		}
		return append([]byte(nil), m.metaContent...), nil, 0

	case cmdAtomicPatch:
		br := bufio.NewReader(stdin)
		expOrig, err1 := br.ReadString('\n')
		expPatch, err2 := br.ReadString('\n')
		expLenStr, err3 := br.ReadString('\n')
		metaLine, err4 := br.ReadString('\n')
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			return nil, []byte("malformed patch framing"), 1
		}
		payload, err := io.ReadAll(br)
		if err != nil {
			return nil, []byte(err.Error()), 1
		}
		expOrig = strings.TrimSpace(expOrig)
		expPatch = strings.TrimSpace(expPatch)
		expLen, _ := strconv.Atoi(strings.TrimSpace(expLenStr))
		metaLine = strings.TrimSpace(metaLine)

		if len(payload) != expLen {
			return nil, []byte(fmt.Sprintf("ERR_STAGE_LEN:%d\n", len(payload))), 11
		}
		if patcher.SHA256Hex(payload) != expPatch {
			return nil, []byte(fmt.Sprintf("ERR_STAGE_SHA:%s\n", patcher.SHA256Hex(payload))), 12
		}

		m.mu.Lock()
		hook := m.driftBeforePatchHook
		m.mu.Unlock()
		if hook != nil {
			hook(m)
		}

		m.mu.Lock()
		defer m.mu.Unlock()
		curSHA := patcher.SHA256Hex(m.jsContent)
		if curSHA != expOrig {
			return nil, []byte(fmt.Sprintf("ERR_SOURCE_DRIFT:%s\n", curSHA)), 21
		}
		m.bakContent = append([]byte(nil), m.jsContent...)
		m.metaContent = []byte(metaLine + "\n")
		m.jsContent = append([]byte(nil), payload...)
		m.writeCount++
		postSwapHook := m.afterPatchSwapBeforeVerifyHook
		m.afterPatchSwapBeforeVerifyHook = nil
		if postSwapHook != nil {
			m.mu.Unlock()
			postSwapHook(m)
			m.mu.Lock()
		}
		afterSHA := patcher.SHA256Hex(m.jsContent)
		if afterSHA != expPatch {
			// Mirrors cmdAtomicPatch R4: NEVER perform inline blind rollback; emit ERR_POST_VERIFY_MISMATCH.
			return nil, []byte(fmt.Sprintf("ERR_POST_VERIFY_MISMATCH:%s\n", afterSHA)), 22
		}
		return []byte(fmt.Sprintf("OK_PATCHED:%s\n", afterSHA)), nil, 0

	case cmdAtomicRollback:
		br := bufio.NewReader(stdin)
		expBak, _ := br.ReadString('\n')
		expVer, _ := br.ReadString('\n')
		expBadSHA, _ := br.ReadString('\n')
		expBak = strings.TrimSpace(expBak)
		expVer = strings.TrimSpace(expVer)
		expBadSHA = strings.TrimSpace(expBadSHA)

		m.mu.Lock()
		hook := m.beforeRollbackHook
		m.beforeRollbackHook = nil
		m.mu.Unlock()
		if hook != nil {
			hook(m)
		}

		m.mu.Lock()
		defer m.mu.Unlock()
		if m.overrideRollbackExit != 0 {
			return nil, []byte(m.overrideRollbackStderr), m.overrideRollbackExit
		}
		if m.overrideRollbackOut != "" {
			return []byte(m.overrideRollbackOut), nil, 0
		}
		if m.toolkitVer != expVer {
			return nil, []byte(fmt.Sprintf("ERR_ROLLBACK_TOOLKIT_DRIFT:%s\n", m.toolkitVer)), 25
		}
		if curSHA := patcher.SHA256Hex(m.jsContent); curSHA != expBadSHA {
			return nil, []byte(fmt.Sprintf("ERR_ROLLBACK_TARGET_DRIFT:%s\n", curSHA)), 26
		}
		gotBak := patcher.SHA256Hex(m.bakContent)
		if gotBak != expBak {
			return nil, []byte(fmt.Sprintf("ERR_BACKUP_SHA:%s\n", gotBak)), 24
		}
		m.jsContent = append([]byte(nil), m.bakContent...)
		m.rollbackCount++
		rbSHA := patcher.SHA256Hex(m.jsContent)
		if rbSHA != expBak {
			return nil, []byte(fmt.Sprintf("ERR_ROLLBACK_SHA_MISMATCH:%s\n", rbSHA)), 27
		}
		return []byte(fmt.Sprintf("OK_ROLLED_BACK:%s\n", rbSHA)), nil, 0

	case cmdAtomicRestore:
		br := bufio.NewReader(stdin)
		expCur, _ := br.ReadString('\n')
		expBak, _ := br.ReadString('\n')
		expVer, _ := br.ReadString('\n')
		expCur = strings.TrimSpace(expCur)
		expBak = strings.TrimSpace(expBak)
		expVer = strings.TrimSpace(expVer)

		m.mu.Lock()
		defer m.mu.Unlock()
		if m.toolkitVer != expVer {
			return nil, []byte(fmt.Sprintf("ERR_TOOLKIT_DRIFT:%s\n", m.toolkitVer)), 23
		}
		if curSHA := patcher.SHA256Hex(m.jsContent); curSHA != expCur {
			return nil, []byte(fmt.Sprintf("ERR_SOURCE_DRIFT:%s\n", curSHA)), 21
		}
		if bakSHA := patcher.SHA256Hex(m.bakContent); bakSHA != expBak {
			return nil, []byte(fmt.Sprintf("ERR_BACKUP_SHA:%s\n", bakSHA)), 24
		}
		m.jsContent = append([]byte(nil), m.bakContent...)
		m.writeCount++
		postSwapHook := m.afterRestoreSwapBeforeVerifyHook
		m.afterRestoreSwapBeforeVerifyHook = nil
		if postSwapHook != nil {
			m.mu.Unlock()
			postSwapHook(m)
			m.mu.Lock()
		}
		afterSHA := patcher.SHA256Hex(m.jsContent)
		if afterSHA != expBak {
			// Mirrors cmdAtomicRestore R4: NEVER perform inline blind rollback; emit ERR_POST_VERIFY_MISMATCH.
			return nil, []byte(fmt.Sprintf("ERR_POST_VERIFY_MISMATCH:%s\n", afterSHA)), 22
		}
		return []byte(fmt.Sprintf("OK_RESTORED:%s\n", afterSHA)), nil, 0

	case cmdReloadPVE:
		m.mu.Lock()
		defer m.mu.Unlock()
		m.reloaded = append(m.reloaded, "pveproxy")
		return nil, nil, 0

	case cmdReloadPBS:
		m.mu.Lock()
		defer m.mu.Unlock()
		m.reloaded = append(m.reloaded, "proxmox-backup-proxy")
		return nil, nil, 0

	default:
		return nil, []byte("unexpected command: " + cmd), 1
	}
}

func mustGenerateED25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer from key: %v", err)
	}
	return signer
}

func mustGenerateEncryptedOpenSSHKey(t *testing.T, passphrase string) (string, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "brideck-test", []byte(passphrase))
	if err != nil {
		t.Fatalf("marshal encrypted key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh public key: %v", err)
	}
	return string(pem.EncodeToMemory(block)), sshPub
}

func TestOperatorSSHKeyPassphraseTOFUAndFullLifecycle(t *testing.T) {
	passphrase := "super-secret-passphrase-2027"
	keyPEM, clientPub := mustGenerateEncryptedOpenSSHKey(t, passphrase)

	auth, err := BuildAuthMethod(bridge.CredentialSecret{
		Kind:       "ssh_key",
		Secret:     keyPEM,
		Passphrase: passphrase,
	})
	if err != nil {
		t.Fatalf("BuildAuthMethod(encrypted ssh_key): %v", err)
	}

	if _, err := BuildAuthMethod(bridge.CredentialSecret{
		Kind:       "ssh_key",
		Secret:     keyPEM,
		Passphrase: "wrong-passphrase",
	}); err == nil {
		t.Fatalf("expected error on wrong passphrase")
	}

	mock := startMockSSHPVE(t, "root", "", clientPub)
	host, port := mock.hostPort()
	target := config.ResolvedTarget{Host: host, Port: port, Address: fmt.Sprintf("%s:%d", host, port)}
	op := NewOperator()

	// 1. Fail-closed when no explicit pin and TOFU disabled.
	resUntrusted := op.ExecuteTarget(context.Background(), ExecuteOptions{
		Target:        target,
		Username:      "root",
		Auth:          auth,
		Mode:          config.ModeCheckOnly,
		Timeout:       5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{TOFUEnabled: false},
	})
	if resUntrusted.Status != StatusError || resUntrusted.ErrorCode != "hostkey_untrusted" {
		t.Fatalf("expected hostkey_untrusted fail-closed, got %+v", resUntrusted)
	}

	// 2. Dry-Run with TOFU enabled: must NOT write remote files, must NOT reload, must NOT call OnTOFUTrust.
	tofuPersisted := ""
	resDry := op.ExecuteTarget(context.Background(), ExecuteOptions{
		Target:      target,
		Username:    "root",
		Auth:        auth,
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
	if resDry.Action != "would_patch" || resDry.HostKeyStatus != "tofu_preview" || resDry.Mutated {
		t.Fatalf("expected would_patch + tofu_preview + !mutated, got %+v", resDry)
	}
	if tofuPersisted != "" || mock.writeCount != 0 || len(mock.reloaded) != 0 {
		t.Fatalf("dry_run must not persist TOFU or write/reload remote node")
	}

	// 3. Real patch: persists TOFU + atomic backup + metadata + patch + reload + audit digests.
	origSHA := patcher.SHA256Hex([]byte(testPVEJS))
	resPatch := op.ExecuteTarget(context.Background(), ExecuteOptions{
		Target:      target,
		Username:    "root",
		Auth:        auth,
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
	if resPatch.Status != StatusOK || resPatch.Action != "patched" || !resPatch.Mutated || !resPatch.Reloaded || resPatch.RolledBack {
		t.Fatalf("expected successful patch, got %+v", resPatch)
	}
	if resPatch.BeforeSHA256 != origSHA || resPatch.AfterSHA256 == "" || resPatch.AfterSHA256 == origSHA || resPatch.PackageVersion != "4.3.7" {
		t.Fatalf("expected before/after SHA256 and package_version populated, got %+v", resPatch)
	}
	if tofuPersisted != mock.fingerprint() || len(mock.metaContent) == 0 {
		t.Fatalf("expected TOFU persisted and backup metadata written")
	}

	// 4. Second run with pinned TOFU: idempotent skip.
	prevWrites := mock.writeCount
	resIdem := op.ExecuteTarget(context.Background(), ExecuteOptions{
		Target:      target,
		Username:    "root",
		Auth:        auth,
		Mode:        config.ModePatch,
		ReloadProxy: true,
		Timeout:     5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{
			TOFUEnabled:       true,
			HasPinned:         true,
			PinnedFingerprint: tofuPersisted,
		},
	})
	if resIdem.Status != StatusOK || resIdem.Action != "already_patched" || resIdem.Mutated || resIdem.HostKeyStatus != "tofu_match" {
		t.Fatalf("expected idempotent already_patched, got %+v", resIdem)
	}
	if mock.writeCount != prevWrites || len(mock.reloaded) != 1 {
		t.Fatalf("idempotent skip must not write or reload")
	}

	// 5. Restore mode (matching toolkit version 4.3.7): restores original JS + reloads.
	resRestore := op.ExecuteTarget(context.Background(), ExecuteOptions{
		Target:      target,
		Username:    "root",
		Auth:        auth,
		Mode:        config.ModeRestore,
		ReloadProxy: true,
		Timeout:     5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{
			ExpectedFingerprint: mock.fingerprint(),
		},
	})
	if resRestore.Status != StatusOK || resRestore.Action != "restored" || !resRestore.Mutated || resRestore.AfterSHA256 != origSHA {
		t.Fatalf("expected restored matching origSHA, got %+v", resRestore)
	}

	// 6. MITM simulation: rotate host key -> Fail-Closed hostkey_mismatch.
	mock.rotateHostKey(t)
	resMITM := op.ExecuteTarget(context.Background(), ExecuteOptions{
		Target:   target,
		Username: "root",
		Auth:     auth,
		Mode:     config.ModeCheckOnly,
		Timeout:  5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{
			TOFUEnabled:       true,
			HasPinned:         true,
			PinnedFingerprint: tofuPersisted,
		},
	})
	if resMITM.Status != StatusError || resMITM.ErrorCode != "hostkey_mismatch" {
		t.Fatalf("expected hostkey_mismatch on rotated key, got %+v", resMITM)
	}
}

func TestOperatorSSHBlackholeAfterHandshakeRespectsTimeout(t *testing.T) {
	auth, err := BuildAuthMethod(bridge.CredentialSecret{Kind: "ssh_password", Secret: "pw"})
	if err != nil {
		t.Fatalf("BuildAuthMethod: %v", err)
	}

	cases := []struct {
		name      string
		configure func(*mockSSHPVE)
	}{
		{"blackhole_new_session", func(m *mockSSHPVE) { m.blackholeSessionOpen = true }},
		{"blackhole_exec_start", func(m *mockSSHPVE) { m.blackholeExecStart = true }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mock := startMockSSHPVE(t, "root", "pw", nil)
			tc.configure(mock)
			host, port := mock.hostPort()
			target := config.ResolvedTarget{Host: host, Port: port, Address: fmt.Sprintf("%s:%d", host, port)}

			start := time.Now()
			res := NewOperator().ExecuteTarget(context.Background(), ExecuteOptions{
				Target:   target,
				Username: "root",
				Auth:     auth,
				Mode:     config.ModeCheckOnly,
				Timeout:  250 * time.Millisecond,
				HostKeyPolicy: HostKeyPolicy{
					ExpectedFingerprint: mock.fingerprint(),
				},
			})
			elapsed := time.Since(start)
			if res.Status != StatusError || res.ErrorCode != "timeout" {
				t.Fatalf("expected timeout error on %s, got %+v", tc.name, res)
			}
			if elapsed > 1200*time.Millisecond {
				t.Fatalf("SSH blackhole exceeded timeout budget: elapsed=%v", elapsed)
			}
		})
	}
}

func TestOperatorSourceDriftAbortsPatch(t *testing.T) {
	auth, _ := BuildAuthMethod(bridge.CredentialSecret{Kind: "ssh_password", Secret: "pw"})
	mock := startMockSSHPVE(t, "root", "pw", nil)
	mock.driftBeforePatchHook = func(m *mockSSHPVE) {
		m.mu.Lock()
		defer m.mu.Unlock()
		// Simulate concurrent apt upgrade modifying proxmoxlib.js between read and locked swap!
		m.jsContent = []byte(testUpgradedPVEJS)
		m.toolkitVer = "4.3.8"
	}

	host, port := mock.hostPort()
	target := config.ResolvedTarget{Host: host, Port: port, Address: fmt.Sprintf("%s:%d", host, port)}
	res := NewOperator().ExecuteTarget(context.Background(), ExecuteOptions{
		Target:        target,
		Username:      "root",
		Auth:          auth,
		Mode:          config.ModePatch,
		ReloadProxy:   true,
		Timeout:       5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
	})
	if res.Status != StatusError || res.ErrorCode != "source_file_drifted" || res.Mutated {
		t.Fatalf("expected source_file_drifted fail-closed without mutation, got %+v", res)
	}
	if string(mock.jsContent) != testUpgradedPVEJS {
		t.Fatalf("upgraded proxmoxlib.js must remain untouched on source drift")
	}
	if mock.bakContent != nil || len(mock.reloaded) != 0 {
		t.Fatalf("must not write backup or reload proxy on source drift")
	}
}

func TestOperatorRestoreRejectedOnPackageVersionChangeAndMissingMeta(t *testing.T) {
	auth, _ := BuildAuthMethod(bridge.CredentialSecret{Kind: "ssh_password", Secret: "pw"})
	mock := startMockSSHPVE(t, "root", "pw", nil)
	host, port := mock.hostPort()
	target := config.ResolvedTarget{Host: host, Port: port, Address: fmt.Sprintf("%s:%d", host, port)}
	op := NewOperator()

	// Patch at version 4.3.7 (writes .brideck.bak + .brideck.meta bound to 4.3.7).
	resPatch := op.ExecuteTarget(context.Background(), ExecuteOptions{
		Target:        target,
		Username:      "root",
		Auth:          auth,
		Mode:          config.ModePatch,
		ReloadProxy:   false,
		Timeout:       5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
	})
	if resPatch.Status != StatusOK || resPatch.Action != "patched" {
		t.Fatalf("initial patch failed: %+v", resPatch)
	}

	// Simulate apt upgrade to proxmox-widget-toolkit 4.3.8!
	mock.mu.Lock()
	mock.toolkitVer = "4.3.8"
	mock.jsContent = []byte(testUpgradedPVEJS)
	mock.mu.Unlock()

	resMismatch := op.ExecuteTarget(context.Background(), ExecuteOptions{
		Target:        target,
		Username:      "root",
		Auth:          auth,
		Mode:          config.ModeRestore,
		ReloadProxy:   true,
		Timeout:       5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
	})
	if resMismatch.Status != StatusError || resMismatch.ErrorCode != "backup_version_mismatch" || resMismatch.Mutated {
		t.Fatalf("expected backup_version_mismatch fail-closed, got %+v", resMismatch)
	}
	if string(mock.jsContent) != testUpgradedPVEJS {
		t.Fatalf("upgraded 4.3.8 proxmoxlib.js must NOT be overwritten by stale 4.3.7 backup")
	}

	// Simulate missing companion metadata -> backup_meta_missing.
	mock.mu.Lock()
	mock.toolkitVer = "4.3.7"
	mock.metaContent = nil
	mock.mu.Unlock()
	resNoMeta := op.ExecuteTarget(context.Background(), ExecuteOptions{
		Target:        target,
		Username:      "root",
		Auth:          auth,
		Mode:          config.ModeRestore,
		Timeout:       5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
	})
	if resNoMeta.Status != StatusError || resNoMeta.ErrorCode != "backup_meta_missing" {
		t.Fatalf("expected backup_meta_missing fail-closed, got %+v", resNoMeta)
	}
}

func TestOperatorPostWriteVerifyFailureTriggersAutoRollback(t *testing.T) {
	auth, _ := BuildAuthMethod(bridge.CredentialSecret{Kind: "ssh_password", Secret: "pw"})
	mock := startMockSSHPVE(t, "root", "pw", nil)
	origSHA := patcher.SHA256Hex([]byte(testPVEJS))

	// Corrupt proxmoxlib.js on disk right after atomic swap (same toolkit version, unparseable file)
	// so Go locked post-write verification detects genuine corruption and safely rolls back.
	mock.afterPatchBeforeReadHook = func(m *mockSSHPVE) {
		m.mu.Lock()
		m.jsContent = []byte("// corrupted post-swap bytes\n")
		m.mu.Unlock()
	}

	host, port := mock.hostPort()
	target := config.ResolvedTarget{Host: host, Port: port, Address: fmt.Sprintf("%s:%d", host, port)}
	res := NewOperator().ExecuteTarget(context.Background(), ExecuteOptions{
		Target:        target,
		Username:      "root",
		Auth:          auth,
		Mode:          config.ModePatch,
		ReloadProxy:   true,
		Timeout:       5 * time.Second,
		HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
	})
	if res.Status != StatusError || res.ErrorCode != "post_verify_rolled_back" || !res.RolledBack || res.Mutated {
		t.Fatalf("expected post_verify_rolled_back + rolled_back=true + mutated=false, got %+v", res)
	}
	if res.BeforeSHA256 != origSHA || res.AfterSHA256 != origSHA {
		t.Fatalf("expected before/after SHA256 restored to %s, got before=%s after=%s", origSHA, res.BeforeSHA256, res.AfterSHA256)
	}
	if mock.rollbackCount != 1 || string(mock.jsContent) != testPVEJS || len(mock.reloaded) != 0 {
		t.Fatalf("expected automatic rollback to restore original JS without reloading proxy (rollbacks=%d reloaded=%v)", mock.rollbackCount, mock.reloaded)
	}
}

func TestOperatorConcurrentAptUpgradeAfterPatchNeverRollsBack(t *testing.T) {
	auth, _ := BuildAuthMethod(bridge.CredentialSecret{Kind: "ssh_password", Secret: "pw"})
	upgradedSHA := patcher.SHA256Hex([]byte(testUpgradedPVEJS))

	t.Run("toolkit_version_changed", func(t *testing.T) {
		mock := startMockSSHPVE(t, "root", "pw", nil)
		mock.afterPatchBeforeReadHook = func(m *mockSSHPVE) {
			m.mu.Lock()
			m.toolkitVer = "4.3.8"
			m.jsContent = []byte(testUpgradedPVEJS)
			m.mu.Unlock()
		}
		host, port := mock.hostPort()
		target := config.ResolvedTarget{Host: host, Port: port, Address: fmt.Sprintf("%s:%d", host, port)}

		res := NewOperator().ExecuteTarget(context.Background(), ExecuteOptions{
			Target:        target,
			Username:      "root",
			Auth:          auth,
			Mode:          config.ModePatch,
			ReloadProxy:   true,
			Timeout:       5 * time.Second,
			HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
		})
		if res.Status != StatusError || res.ErrorCode != "concurrent_package_upgrade" || res.Mutated || res.RolledBack {
			t.Fatalf("expected concurrent_package_upgrade without rollback, got %+v", res)
		}
		if res.AfterSHA256 != upgradedSHA {
			t.Fatalf("expected after_sha256=%s, got %s", upgradedSHA, res.AfterSHA256)
		}
		if mock.rollbackCount != 0 || string(mock.jsContent) != testUpgradedPVEJS || len(mock.reloaded) != 0 {
			t.Fatalf("MUST preserve upgraded file without rollback (rollbacks=%d reloaded=%v)", mock.rollbackCount, mock.reloaded)
		}
	})

	t.Run("unpack_window_valid_proxmoxlib_same_version", func(t *testing.T) {
		mock := startMockSSHPVE(t, "root", "pw", nil)
		// dpkg --unpack already wrote the new valid proxmoxlib.js while dpkg-query still reports 4.3.7.
		mock.afterPatchBeforeReadHook = func(m *mockSSHPVE) {
			m.mu.Lock()
			m.jsContent = []byte(testUpgradedPVEJS)
			m.mu.Unlock()
		}
		host, port := mock.hostPort()
		target := config.ResolvedTarget{Host: host, Port: port, Address: fmt.Sprintf("%s:%d", host, port)}

		res := NewOperator().ExecuteTarget(context.Background(), ExecuteOptions{
			Target:        target,
			Username:      "root",
			Auth:          auth,
			Mode:          config.ModePatch,
			ReloadProxy:   true,
			Timeout:       5 * time.Second,
			HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
		})
		if res.Status != StatusError || res.ErrorCode != "concurrent_target_replaced" || res.Mutated || res.RolledBack {
			t.Fatalf("expected concurrent_target_replaced without rollback, got %+v", res)
		}
		if res.AfterSHA256 != upgradedSHA {
			t.Fatalf("expected after_sha256=%s, got %s", upgradedSHA, res.AfterSHA256)
		}
		if mock.rollbackCount != 0 || string(mock.jsContent) != testUpgradedPVEJS || len(mock.reloaded) != 0 {
			t.Fatalf("MUST preserve valid replaced proxmoxlib.js without rollback (rollbacks=%d)", mock.rollbackCount)
		}
	})
}

func TestOperatorNoInlineBlindRollbackOnImmediatePostSwapMismatch(t *testing.T) {
	// Static contract guard: cmdAtomicPatch and cmdAtomicRestore must NEVER contain inline blind
	// rollback logic after mv; both must emit ERR_POST_VERIFY_MISMATCH and defer to Go Stage 2.
	for name, script := range map[string]string{
		"cmdAtomicPatch":   cmdAtomicPatch,
		"cmdAtomicRestore": cmdAtomicRestore,
	} {
		if !strings.Contains(script, "ERR_POST_VERIFY_MISMATCH:") {
			t.Fatalf("%s must emit ERR_POST_VERIFY_MISMATCH on post-swap SHA mismatch", name)
		}
		for _, forbidden := range []string{"ERR_POST_VERIFY_ROLLED_BACK", "ERR_POST_VERIFY_ROLLBACK_FAILED", "RB_TMP", "TMP_PRE"} {
			if strings.Contains(script, forbidden) {
				t.Fatalf("%s must not contain inline blind rollback token %q", name, forbidden)
			}
		}
	}

	auth, _ := BuildAuthMethod(bridge.CredentialSecret{Kind: "ssh_password", Secret: "pw"})
	origSHA := patcher.SHA256Hex([]byte(testPVEJS))
	upgradedSHA := patcher.SHA256Hex([]byte(testUpgradedPVEJS))
	corruptBytes := []byte("// corrupted immediately after atomic swap\n")
	corruptSHA := patcher.SHA256Hex(corruptBytes)

	t.Run("patch_immediate_apt_upgrade_preserves_new_file_without_rollback", func(t *testing.T) {
		mock := startMockSSHPVE(t, "root", "pw", nil)
		// Simulate dpkg replacing proxmoxlib.js + updating version right between mv and sha256sum.
		mock.afterPatchSwapBeforeVerifyHook = func(m *mockSSHPVE) {
			m.mu.Lock()
			m.toolkitVer = "4.3.8"
			m.jsContent = []byte(testUpgradedPVEJS)
			m.mu.Unlock()
		}
		host, port := mock.hostPort()
		target := config.ResolvedTarget{Host: host, Port: port, Address: fmt.Sprintf("%s:%d", host, port)}

		res := NewOperator().ExecuteTarget(context.Background(), ExecuteOptions{
			Target:        target,
			Username:      "root",
			Auth:          auth,
			Mode:          config.ModePatch,
			ReloadProxy:   true,
			Timeout:       5 * time.Second,
			HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
		})
		if res.Status != StatusError || res.ErrorCode != "concurrent_package_upgrade" || res.Mutated || res.RolledBack {
			t.Fatalf("expected concurrent_package_upgrade with zero rollback, got %+v", res)
		}
		if res.AfterSHA256 != upgradedSHA {
			t.Fatalf("expected after_sha256=%s, got %s", upgradedSHA, res.AfterSHA256)
		}
		if mock.rollbackCount != 0 || string(mock.jsContent) != testUpgradedPVEJS || len(mock.reloaded) != 0 {
			t.Fatalf("MUST preserve upgraded proxmoxlib.js with zero rollback (rollbacks=%d reloaded=%v)", mock.rollbackCount, mock.reloaded)
		}
	})

	t.Run("patch_immediate_dpkg_unpack_valid_file_preserves_without_rollback", func(t *testing.T) {
		mock := startMockSSHPVE(t, "root", "pw", nil)
		// dpkg --unpack wrote valid newer proxmoxlib.js right after mv while version is still 4.3.7.
		mock.afterPatchSwapBeforeVerifyHook = func(m *mockSSHPVE) {
			m.mu.Lock()
			m.jsContent = []byte(testUpgradedPVEJS)
			m.mu.Unlock()
		}
		host, port := mock.hostPort()
		target := config.ResolvedTarget{Host: host, Port: port, Address: fmt.Sprintf("%s:%d", host, port)}

		res := NewOperator().ExecuteTarget(context.Background(), ExecuteOptions{
			Target:        target,
			Username:      "root",
			Auth:          auth,
			Mode:          config.ModePatch,
			ReloadProxy:   true,
			Timeout:       5 * time.Second,
			HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
		})
		if res.Status != StatusError || res.ErrorCode != "concurrent_target_replaced" || res.Mutated || res.RolledBack {
			t.Fatalf("expected concurrent_target_replaced with zero rollback, got %+v", res)
		}
		if res.AfterSHA256 != upgradedSHA || mock.rollbackCount != 0 || string(mock.jsContent) != testUpgradedPVEJS {
			t.Fatalf("MUST preserve valid replaced file with zero rollback (after=%s rollbacks=%d)", res.AfterSHA256, mock.rollbackCount)
		}
	})

	t.Run("patch_immediate_corruption_rolls_back_via_stage2_and_verifies_original_digest", func(t *testing.T) {
		mock := startMockSSHPVE(t, "root", "pw", nil)
		mock.afterPatchSwapBeforeVerifyHook = func(m *mockSSHPVE) {
			m.mu.Lock()
			m.jsContent = append([]byte(nil), corruptBytes...)
			m.mu.Unlock()
		}
		host, port := mock.hostPort()
		target := config.ResolvedTarget{Host: host, Port: port, Address: fmt.Sprintf("%s:%d", host, port)}

		res := NewOperator().ExecuteTarget(context.Background(), ExecuteOptions{
			Target:        target,
			Username:      "root",
			Auth:          auth,
			Mode:          config.ModePatch,
			ReloadProxy:   true,
			Timeout:       5 * time.Second,
			HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
		})
		if res.Status != StatusError || res.ErrorCode != "post_verify_rolled_back" || !res.RolledBack || res.Mutated {
			t.Fatalf("expected stage-2 verified rollback, got %+v", res)
		}
		if res.AfterSHA256 != origSHA || mock.rollbackCount != 1 || string(mock.jsContent) != testPVEJS || len(mock.reloaded) != 0 {
			t.Fatalf("expected original file restored via stage-2 rollback (after=%s rollbacks=%d)", res.AfterSHA256, mock.rollbackCount)
		}
	})

	t.Run("patch_immediate_corruption_rollback_digest_mismatch_never_reports_rolled_back", func(t *testing.T) {
		mock := startMockSSHPVE(t, "root", "pw", nil)
		mock.afterPatchSwapBeforeVerifyHook = func(m *mockSSHPVE) {
			m.mu.Lock()
			m.jsContent = append([]byte(nil), corruptBytes...)
			m.mu.Unlock()
		}
		wrongRBSHA := "2222222222222222222222222222222222222222222222222222222222222222"
		mock.overrideRollbackExit = 27
		mock.overrideRollbackStderr = fmt.Sprintf("ERR_ROLLBACK_SHA_MISMATCH:%s\n", wrongRBSHA)

		host, port := mock.hostPort()
		target := config.ResolvedTarget{Host: host, Port: port, Address: fmt.Sprintf("%s:%d", host, port)}

		res := NewOperator().ExecuteTarget(context.Background(), ExecuteOptions{
			Target:        target,
			Username:      "root",
			Auth:          auth,
			Mode:          config.ModePatch,
			Timeout:       5 * time.Second,
			HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
		})
		if res.Status != StatusError || res.ErrorCode != "post_verify_rollback_failed" || res.RolledBack || !res.Mutated {
			t.Fatalf("rollback digest mismatch MUST report post_verify_rollback_failed + rolled_back=false + mutated=true, got %+v", res)
		}
		if res.AfterSHA256 != wrongRBSHA {
			t.Fatalf("expected after_sha256=%s, got %s", wrongRBSHA, res.AfterSHA256)
		}
	})

	setupPatchedNode := func(t *testing.T) (*mockSSHPVE, config.ResolvedTarget) {
		t.Helper()
		mock := startMockSSHPVE(t, "root", "pw", nil)
		host, port := mock.hostPort()
		target := config.ResolvedTarget{Host: host, Port: port, Address: fmt.Sprintf("%s:%d", host, port)}
		resPatch := NewOperator().ExecuteTarget(context.Background(), ExecuteOptions{
			Target:        target,
			Username:      "root",
			Auth:          auth,
			Mode:          config.ModePatch,
			Timeout:       5 * time.Second,
			HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
		})
		if resPatch.Status != StatusOK || resPatch.Action != "patched" {
			t.Fatalf("setup patch failed: %+v", resPatch)
		}
		return mock, target
	}

	t.Run("restore_immediate_apt_upgrade_preserves_new_file_without_rollback", func(t *testing.T) {
		mock, target := setupPatchedNode(t)
		mock.mu.Lock()
		mock.afterRestoreSwapBeforeVerifyHook = func(m *mockSSHPVE) {
			m.mu.Lock()
			m.toolkitVer = "4.3.8"
			m.jsContent = []byte(testUpgradedPVEJS)
			m.mu.Unlock()
		}
		mock.mu.Unlock()

		res := NewOperator().ExecuteTarget(context.Background(), ExecuteOptions{
			Target:        target,
			Username:      "root",
			Auth:          auth,
			Mode:          config.ModeRestore,
			ReloadProxy:   true,
			Timeout:       5 * time.Second,
			HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
		})
		if res.Status != StatusError || res.ErrorCode != "concurrent_package_upgrade" || res.Mutated || res.RolledBack {
			t.Fatalf("expected restore concurrent_package_upgrade with zero rollback, got %+v", res)
		}
		if res.AfterSHA256 != upgradedSHA || mock.rollbackCount != 0 || string(mock.jsContent) != testUpgradedPVEJS || len(mock.reloaded) != 0 {
			t.Fatalf("MUST preserve upgraded file on restore post-swap apt upgrade (after=%s rollbacks=%d)", res.AfterSHA256, mock.rollbackCount)
		}
	})

	t.Run("restore_immediate_dpkg_unpack_valid_file_preserves_without_rollback", func(t *testing.T) {
		mock, target := setupPatchedNode(t)
		mock.mu.Lock()
		mock.afterRestoreSwapBeforeVerifyHook = func(m *mockSSHPVE) {
			m.mu.Lock()
			m.jsContent = []byte(testUpgradedPVEJS)
			m.mu.Unlock()
		}
		mock.mu.Unlock()

		res := NewOperator().ExecuteTarget(context.Background(), ExecuteOptions{
			Target:        target,
			Username:      "root",
			Auth:          auth,
			Mode:          config.ModeRestore,
			ReloadProxy:   true,
			Timeout:       5 * time.Second,
			HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
		})
		if res.Status != StatusError || res.ErrorCode != "concurrent_target_replaced" || res.Mutated || res.RolledBack {
			t.Fatalf("expected restore concurrent_target_replaced with zero rollback, got %+v", res)
		}
		if res.AfterSHA256 != upgradedSHA || mock.rollbackCount != 0 || string(mock.jsContent) != testUpgradedPVEJS {
			t.Fatalf("MUST preserve valid replaced file on restore post-swap unpack (after=%s rollbacks=%d)", res.AfterSHA256, mock.rollbackCount)
		}
	})

	t.Run("restore_immediate_corruption_reports_post_verify_mismatch_without_false_rollback", func(t *testing.T) {
		mock, target := setupPatchedNode(t)
		mock.mu.Lock()
		mock.afterRestoreSwapBeforeVerifyHook = func(m *mockSSHPVE) {
			m.mu.Lock()
			m.jsContent = append([]byte(nil), corruptBytes...)
			m.mu.Unlock()
		}
		mock.mu.Unlock()

		res := NewOperator().ExecuteTarget(context.Background(), ExecuteOptions{
			Target:        target,
			Username:      "root",
			Auth:          auth,
			Mode:          config.ModeRestore,
			ReloadProxy:   true,
			Timeout:       5 * time.Second,
			HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
		})
		if res.Status != StatusError || res.ErrorCode != "post_verify_mismatch" || res.RolledBack || !res.Mutated {
			t.Fatalf("expected restore post_verify_mismatch + rolled_back=false + mutated=true, got %+v", res)
		}
		if res.AfterSHA256 != corruptSHA || mock.rollbackCount != 0 || len(mock.reloaded) != 0 {
			t.Fatalf("expected explicit post_verify_mismatch without blind rollback or reload (after=%s rollbacks=%d)", res.AfterSHA256, mock.rollbackCount)
		}
	})
}

func TestOperatorRollbackLockGuardRefusesConcurrentAptUpgrade(t *testing.T) {
	auth, _ := BuildAuthMethod(bridge.CredentialSecret{Kind: "ssh_password", Secret: "pw"})
	upgradedSHA := patcher.SHA256Hex([]byte(testUpgradedPVEJS))

	t.Run("toolkit_version_drifts_before_rollback_lock", func(t *testing.T) {
		mock := startMockSSHPVE(t, "root", "pw", nil)
		mock.afterPatchBeforeReadHook = func(m *mockSSHPVE) {
			m.mu.Lock()
			m.jsContent = []byte("// corrupted during read-back\n")
			m.mu.Unlock()
		}
		mock.beforeRollbackHook = func(m *mockSSHPVE) {
			m.mu.Lock()
			m.toolkitVer = "4.3.8"
			m.jsContent = []byte(testUpgradedPVEJS)
			m.mu.Unlock()
		}
		host, port := mock.hostPort()
		target := config.ResolvedTarget{Host: host, Port: port, Address: fmt.Sprintf("%s:%d", host, port)}

		res := NewOperator().ExecuteTarget(context.Background(), ExecuteOptions{
			Target:        target,
			Username:      "root",
			Auth:          auth,
			Mode:          config.ModePatch,
			Timeout:       5 * time.Second,
			HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
		})
		if res.Status != StatusError || res.ErrorCode != "concurrent_package_upgrade" || res.RolledBack || res.Mutated {
			t.Fatalf("expected concurrent_package_upgrade refusing rollback, got %+v", res)
		}
		if mock.rollbackCount != 0 || string(mock.jsContent) != testUpgradedPVEJS {
			t.Fatalf("rollback lock guard MUST preserve upgraded file (rollbacks=%d)", mock.rollbackCount)
		}
	})

	t.Run("target_sha_drifts_before_rollback_lock", func(t *testing.T) {
		mock := startMockSSHPVE(t, "root", "pw", nil)
		mock.afterPatchBeforeReadHook = func(m *mockSSHPVE) {
			m.mu.Lock()
			m.jsContent = []byte("// corrupted during read-back\n")
			m.mu.Unlock()
		}
		mock.beforeRollbackHook = func(m *mockSSHPVE) {
			m.mu.Lock()
			m.jsContent = []byte(testUpgradedPVEJS)
			m.mu.Unlock()
		}
		host, port := mock.hostPort()
		target := config.ResolvedTarget{Host: host, Port: port, Address: fmt.Sprintf("%s:%d", host, port)}

		res := NewOperator().ExecuteTarget(context.Background(), ExecuteOptions{
			Target:        target,
			Username:      "root",
			Auth:          auth,
			Mode:          config.ModePatch,
			Timeout:       5 * time.Second,
			HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
		})
		if res.Status != StatusError || res.ErrorCode != "concurrent_target_replaced" || res.RolledBack || res.Mutated {
			t.Fatalf("expected concurrent_target_replaced refusing rollback, got %+v", res)
		}
		if res.AfterSHA256 != upgradedSHA || mock.rollbackCount != 0 || string(mock.jsContent) != testUpgradedPVEJS {
			t.Fatalf("rollback target guard MUST preserve replaced file (after=%s rollbacks=%d)", res.AfterSHA256, mock.rollbackCount)
		}
	})

	t.Run("empty_ok_rolled_back_token_not_treated_as_success", func(t *testing.T) {
		mock := startMockSSHPVE(t, "root", "pw", nil)
		mock.afterPatchBeforeReadHook = func(m *mockSSHPVE) {
			m.mu.Lock()
			m.jsContent = []byte("// corrupted during read-back\n")
			m.mu.Unlock()
		}
		mock.overrideRollbackOut = "OK_ROLLED_BACK:\n"
		host, port := mock.hostPort()
		target := config.ResolvedTarget{Host: host, Port: port, Address: fmt.Sprintf("%s:%d", host, port)}

		res := NewOperator().ExecuteTarget(context.Background(), ExecuteOptions{
			Target:        target,
			Username:      "root",
			Auth:          auth,
			Mode:          config.ModePatch,
			Timeout:       5 * time.Second,
			HostKeyPolicy: HostKeyPolicy{ExpectedFingerprint: mock.fingerprint()},
		})
		if res.Status != StatusError || res.ErrorCode != "post_verify_rollback_failed" || res.RolledBack || !res.Mutated {
			t.Fatalf("empty OK_ROLLED_BACK token MUST fail closed as post_verify_rollback_failed, got %+v", res)
		}
	})
}
