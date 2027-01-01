package runner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/config"
	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/patcher"
	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/sshops"
)

const samplePVEJS = `Ext.define('Proxmox.Utils', {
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

type mockPVENode struct {
	mu           sync.Mutex
	hostSigner   ssh.Signer
	allowedPub   ssh.PublicKey
	allowedUser  string
	allowedPass  string
	hasPVE       bool
	hasPBS       bool
	toolkitVer   string
	jsContent    []byte
	bakContent   []byte
	tmpContent   []byte
	reloaded     []string
	writeCount   int
	cmdDelay     time.Duration
	listener     net.Listener
	closed       chan struct{}
}

func startMockPVENode(t *testing.T, user, password string, allowedPub ssh.PublicKey) *mockPVENode {
	t.Helper()
	node := &mockPVENode{
		hostSigner:  mustGenSigner(t),
		allowedPub:  allowedPub,
		allowedUser: user,
		allowedPass: password,
		hasPVE:      true,
		toolkitVer:  "4.3.7",
		jsContent:   []byte(samplePVEJS),
		closed:      make(chan struct{}),
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ssh: %v", err)
	}
	node.listener = ln

	go node.serve()
	t.Cleanup(func() {
		close(node.closed)
		_ = ln.Close()
	})
	return node
}

func (m *mockPVENode) addr() (string, int) {
	host, portStr, _ := net.SplitHostPort(m.listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func (m *mockPVENode) fingerprint() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return ssh.FingerprintSHA256(m.hostSigner.PublicKey())
}

func (m *mockPVENode) rotateHostKey(t *testing.T) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hostSigner = mustGenSigner(t)
	return ssh.FingerprintSHA256(m.hostSigner.PublicKey())
}

func (m *mockPVENode) serve() {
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

func (m *mockPVENode) handleConn(raw net.Conn) {
	defer raw.Close()
	m.mu.Lock()
	hostSigner := m.hostSigner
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
			return nil, fmt.Errorf("invalid password")
		}
	}
	if allowedPub != nil {
		cfg.PublicKeyCallback = func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == allowedUser && bytes.Equal(key.Marshal(), allowedPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("invalid key")
		}
	}
	cfg.AddHostKey(hostSigner)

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
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		go m.handleSession(ch, requests)
	}
}

func (m *mockPVENode) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		if req.Type != "exec" {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		var payload struct{ Command string }
		if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
			_ = req.Reply(false, nil)
			return
		}
		_ = req.Reply(true, nil)

		m.mu.Lock()
		delay := m.cmdDelay
		m.mu.Unlock()
		if delay > 0 {
			time.Sleep(delay)
		}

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

func (m *mockPVENode) execCommand(cmd string, stdin io.Reader) ([]byte, []byte, int) {
	m.mu.Lock()
	defer m.mu.Unlock()

	switch {
	case strings.Contains(cmd, "has_pve=0"):
		pve, pbs, hasJS, hasBak := "0", "0", "0", "0"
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
		out := fmt.Sprintf("pve=%s\npbs=%s\ntoolkit=%s\nhas_js=%s\nhas_bak=%s\n", pve, pbs, m.toolkitVer, hasJS, hasBak)
		return []byte(out), nil, 0

	case cmd == "cat "+sshops.TargetJSPath:
		if m.jsContent == nil {
			return nil, []byte("No such file"), 1
		}
		return append([]byte(nil), m.jsContent...), nil, 0

	case cmd == "cat "+sshops.BackupJSPath:
		if m.bakContent == nil {
			return nil, []byte("No such file"), 1
		}
		return append([]byte(nil), m.bakContent...), nil, 0

	case strings.Contains(cmd, "wc -c < "+sshops.TempJSPath):
		m.mu.Unlock()
		data, err := io.ReadAll(stdin)
		m.mu.Lock()
		if err != nil {
			return nil, []byte(err.Error()), 1
		}
		m.bakContent = append([]byte(nil), m.jsContent...)
		m.tmpContent = data
		m.writeCount++
		return []byte(fmt.Sprintf("%d\n", len(data))), nil, 0

	case strings.HasPrefix(cmd, "mv -f "+sshops.TempJSPath):
		if m.tmpContent == nil {
			return nil, []byte("tmp missing"), 1
		}
		m.jsContent = append([]byte(nil), m.tmpContent...)
		m.tmpContent = nil
		m.writeCount++
		return nil, nil, 0

	case strings.Contains(cmd, "cp -p "+sshops.BackupJSPath):
		if m.bakContent == nil {
			return nil, []byte("bak missing"), 1
		}
		m.jsContent = append([]byte(nil), m.bakContent...)
		m.writeCount++
		return nil, nil, 0

	case strings.HasPrefix(cmd, "rm -f "+sshops.TempJSPath):
		m.tmpContent = nil
		return nil, nil, 0

	case cmd == "systemctl reload-or-restart pveproxy":
		m.reloaded = append(m.reloaded, "pveproxy")
		return nil, nil, 0

	case cmd == "systemctl reload-or-restart proxmox-backup-proxy":
		m.reloaded = append(m.reloaded, "proxmox-backup-proxy")
		return nil, nil, 0

	default:
		return nil, []byte("unexpected command: " + cmd), 1
	}
}

type mockCoreServer struct {
	mu           sync.Mutex
	token        string
	creds        map[string]bridge.CredentialSecret
	kv           map[string]string
	kvWriteCount int
	notifications []bridge.NotifyMessage
	monitors     []bridge.MonitorReport
	callOrder    []string
	notifyDelay  time.Duration
	srv          *httptest.Server
}

func startMockCore(t *testing.T, token string) *mockCoreServer {
	t.Helper()
	mc := &mockCoreServer{
		token: token,
		creds: make(map[string]bridge.CredentialSecret),
		kv:    make(map[string]string),
	}
	mc.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+mc.token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		path := r.URL.Path
		switch {
		case strings.HasPrefix(path, "/api/plugin/credentials/") && r.Method == http.MethodGet:
			id := strings.TrimPrefix(path, "/api/plugin/credentials/")
			mc.mu.Lock()
			cred, ok := mc.creds[id]
			mc.mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(cred)

		case strings.HasPrefix(path, "/api/plugin/kv/") && r.Method == http.MethodGet:
			key := strings.TrimPrefix(path, "/api/plugin/kv/")
			mc.mu.Lock()
			val, ok := mc.kv[key]
			mc.mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"key": key, "value": val})

		case strings.HasPrefix(path, "/api/plugin/kv/") && r.Method == http.MethodPut:
			key := strings.TrimPrefix(path, "/api/plugin/kv/")
			var body struct {
				Value string `json:"value"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mc.mu.Lock()
			mc.kv[key] = body.Value
			mc.kvWriteCount++
			mc.callOrder = append(mc.callOrder, "kv:put:"+key)
			mc.mu.Unlock()
			w.WriteHeader(http.StatusOK)

		case path == "/api/plugin/monitors/report" && r.Method == http.MethodPost:
			var rep bridge.MonitorReport
			if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mc.mu.Lock()
			mc.monitors = append(mc.monitors, rep)
			mc.callOrder = append(mc.callOrder, "monitors:report")
			mc.mu.Unlock()
			w.WriteHeader(http.StatusOK)

		case path == "/api/plugin/notify" && r.Method == http.MethodPost:
			mc.mu.Lock()
			delay := mc.notifyDelay
			mc.mu.Unlock()
			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-r.Context().Done():
					return
				}
			}
			var msg bridge.NotifyMessage
			if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mc.mu.Lock()
			mc.notifications = append(mc.notifications, msg)
			mc.callOrder = append(mc.callOrder, "notify:send")
			mc.mu.Unlock()
			w.WriteHeader(http.StatusOK)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(mc.srv.Close)
	return mc
}

func (mc *mockCoreServer) apiURL() string {
	return mc.srv.URL + "/api/plugin"
}

func mustGenSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	return signer
}

func mustGenEncryptedKeyPair(t *testing.T, passphrase string) (string, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "test-pve-key", []byte(passphrase))
	if err != nil {
		t.Fatalf("marshal encrypted key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh pub: %v", err)
	}
	return string(pem.EncodeToMemory(block)), sshPub
}

func assertNoSecretLeaks(t *testing.T, label string, res RunResult, mc *mockCoreServer, secrets ...string) {
	t.Helper()
	rawRes, _ := json.Marshal(res)
	mc.mu.Lock()
	rawKV, _ := json.Marshal(mc.kv)
	rawNotifies, _ := json.Marshal(mc.notifications)
	rawMonitors, _ := json.Marshal(mc.monitors)
	mc.mu.Unlock()

	blobs := map[string]string{
		"RunResult": string(rawRes),
		"KV":        string(rawKV),
		"Notify":    string(rawNotifies),
		"Monitors":  string(rawMonitors),
	}
	for name, blob := range blobs {
		for _, sec := range secrets {
			if sec != "" && strings.Contains(blob, sec) {
				t.Fatalf("[%s] SECRET LEAK detected in %s!", label, name)
			}
		}
		if strings.Contains(blob, "BEGIN OPENSSH PRIVATE KEY") || strings.Contains(blob, "BEGIN RSA PRIVATE KEY") {
			t.Fatalf("[%s] PRIVATE KEY PEM LEAK detected in %s!", label, name)
		}
	}
}

func TestRunnerEndToEnd_EncryptedKey_DryRun_Patch_Idempotent_Restore_MITM(t *testing.T) {
	const (
		pluginToken = "tok-super-secret-e2e-12345"
		passphrase  = "UltraSecretKeyPassphrase!99"
		credID      = "cred_0123456789abcdef"
	)
	encKeyPEM, sshPub := mustGenEncryptedKeyPair(t, passphrase)
	node := startMockPVENode(t, "root", "", sshPub)
	host, port := node.addr()

	core := startMockCore(t, pluginToken)
	core.creds[credID] = bridge.CredentialSecret{
		ID:         credID,
		Name:       "homelab-pve1",
		Kind:       "ssh_key",
		TargetHint: fmt.Sprintf("%s:%d", host, port), // test target_hint fallback when targets is omitted!
		Username:   "root",
		Port:       22,
		Secret:     encKeyPEM,
		Passphrase: passphrase,
	}

	r := &Runner{
		Operator: &sshops.Operator{
			LookupIP: func(_ context.Context, _ string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			},
		},
		Now: func() time.Time { return time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC) },
	}

	// 1. Dry-Run preview: zero remote write, zero reload, zero KV write, zero notify, zero monitor report.
	dryRes := r.Execute(context.Background(), RunRequest{
		Trigger:  "dry_run",
		DryRun:   true,
		APIURL:   core.apiURL(),
		APIToken: pluginToken,
		Config: map[string]any{
			"credential_id":           credID,
			"mode":                    "patch",
			"tofu_trust_on_first_use": true,
			"reload_proxy":            true,
			"notify_on_change":        true,
			"plugin_token":            pluginToken,
		},
	})
	if dryRes.Status != "ok" {
		t.Fatalf("dry_run status=%q, summary=%q", dryRes.Status, dryRes.Summary)
	}
	if node.writeCount != 0 || len(node.reloaded) != 0 {
		t.Fatalf("dry_run MUST NOT mutate remote node: writes=%d reloaded=%v", node.writeCount, node.reloaded)
	}
	if core.kvWriteCount != 0 || len(core.notifications) != 0 || len(core.monitors) != 0 {
		t.Fatalf("dry_run MUST NOT write KV/notify/monitors: kv=%d notifies=%d monitors=%d",
			core.kvWriteCount, len(core.notifications), len(core.monitors))
	}
	targets := dryRes.Detail["targets"].([]sshops.NodeResult)
	if len(targets) != 1 || targets[0].Action != "would_patch" || targets[0].HostKeyStatus != "tofu_preview" {
		t.Fatalf("unexpected dry_run target result: %+v", targets)
	}
	assertNoSecretLeaks(t, "dry_run", dryRes, core, pluginToken, passphrase, encKeyPEM)

	// 2. Real Patch run: TOFU pins key in KV, patches JS, reloads pveproxy, reports monitor, sends change notify.
	patchRes := r.Execute(context.Background(), RunRequest{
		Trigger:  "manual",
		DryRun:   false,
		APIURL:   core.apiURL(),
		APIToken: pluginToken,
		Config: map[string]any{
			"credential_id":           credID,
			"mode":                    "patch",
			"tofu_trust_on_first_use": true,
			"reload_proxy":            true,
			"notify_on_change":        true,
			"plugin_token":            pluginToken,
		},
	})
	if patchRes.Status != "ok" {
		t.Fatalf("patch run failed: %+v", patchRes)
	}
	targets = patchRes.Detail["targets"].([]sshops.NodeResult)
	if len(targets) != 1 || targets[0].Action != "patched" || targets[0].HostKeyStatus != "tofu_pinned" {
		t.Fatalf("unexpected patch target result: %+v", targets)
	}
	if !bytes.Contains(node.jsContent, []byte(patcher.PatchMarker)) {
		t.Fatalf("expected remote proxmoxlib.js to contain patch marker")
	}
	if len(node.reloaded) != 1 || node.reloaded[0] != "pveproxy" {
		t.Fatalf("expected pveproxy reload, got %v", node.reloaded)
	}
	hkKey := config.HostKeyKVKey(host, port)
	if core.kv[hkKey] != node.fingerprint() {
		t.Fatalf("expected TOFU fingerprint %q in KV key %q, got %q", node.fingerprint(), hkKey, core.kv[hkKey])
	}
	if len(core.monitors) != 1 || len(core.notifications) != 1 || core.notifications[0].EventType != "pve_nag_patched" {
		t.Fatalf("unexpected callbacks after patch: monitors=%d notifies=%+v", len(core.monitors), core.notifications)
	}
	assertNoSecretLeaks(t, "patch", patchRes, core, pluginToken, passphrase, encKeyPEM)

	// 3. Second Patch run: idempotent skip (tofu_match, no write, no reload, no extra notify).
	prevWrites := node.writeCount
	idemRes := r.Execute(context.Background(), RunRequest{
		Trigger:  "schedule",
		DryRun:   false,
		APIURL:   core.apiURL(),
		APIToken: pluginToken,
		Config: map[string]any{
			"credential_id":           credID,
			"mode":                    "patch",
			"tofu_trust_on_first_use": true,
			"reload_proxy":            true,
			"notify_on_change":        true,
		},
	})
	targets = idemRes.Detail["targets"].([]sshops.NodeResult)
	if targets[0].Action != "already_patched" || targets[0].HostKeyStatus != "tofu_match" {
		t.Fatalf("expected already_patched + tofu_match, got %+v", targets[0])
	}
	if node.writeCount != prevWrites || len(node.reloaded) != 1 {
		t.Fatalf("idempotent run must not write or reload")
	}
	if len(core.notifications) != 1 {
		t.Fatalf("idempotent run must not send duplicate notifications, got %d", len(core.notifications))
	}

	// 4. Restore run: restores original JS from .brideck.bak and reloads pveproxy.
	restoreRes := r.Execute(context.Background(), RunRequest{
		Trigger:  "manual",
		DryRun:   false,
		APIURL:   core.apiURL(),
		APIToken: pluginToken,
		Config: map[string]any{
			"credential_id":           credID,
			"mode":                    "restore",
			"tofu_trust_on_first_use": true,
			"reload_proxy":            true,
			"notify_on_change":        true,
		},
	})
	targets = restoreRes.Detail["targets"].([]sshops.NodeResult)
	if targets[0].Action != "restored" || targets[0].Status != sshops.StatusOK {
		t.Fatalf("expected restored, got %+v", targets[0])
	}
	if string(node.jsContent) != samplePVEJS {
		t.Fatalf("expected remote proxmoxlib.js to match original after restore")
	}
	if len(core.notifications) != 2 || core.notifications[1].EventType != "pve_nag_restored" {
		t.Fatalf("expected restore notify, got %+v", core.notifications)
	}

	// 5. MITM attack simulation: host rotates SSH key -> Fail-Closed hostkey_mismatch + error alert!
	node.rotateHostKey(t)
	mitmRes := r.Execute(context.Background(), RunRequest{
		Trigger:  "schedule",
		DryRun:   false,
		APIURL:   core.apiURL(),
		APIToken: pluginToken,
		Config: map[string]any{
			"credential_id":           credID,
			"mode":                    "patch",
			"tofu_trust_on_first_use": true,
			"notify_on_change":        true,
		},
	})
	targets = mitmRes.Detail["targets"].([]sshops.NodeResult)
	if targets[0].Status != sshops.StatusError || targets[0].ErrorCode != "hostkey_mismatch" {
		t.Fatalf("expected hostkey_mismatch on MITM key rotation, got %+v", targets[0])
	}
	if len(core.notifications) != 3 || core.notifications[2].Severity != "error" {
		t.Fatalf("expected error alert on MITM hostkey_mismatch, got %+v", core.notifications)
	}
	assertNoSecretLeaks(t, "mitm", mitmRes, core, pluginToken, passphrase, encKeyPEM)
}

func TestRunnerPasswordAuthCheckOnlyCooldownAndRecovery(t *testing.T) {
	const (
		pluginToken = "tok-pass-auth-secret-777"
		sshPass     = "PveNodeRootPass#2027"
		credID      = "cred_fedcba9876543210"
	)
	node := startMockPVENode(t, "root", sshPass, nil)
	host, port := node.addr()

	core := startMockCore(t, pluginToken)
	core.creds[credID] = bridge.CredentialSecret{
		ID:       credID,
		Name:     "pve-pass-cred",
		Kind:     "ssh_password",
		Username: "root",
		Port:     port,
		Secret:   sshPass,
	}

	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	r := &Runner{
		Now: func() time.Time { return now },
	}

	req := RunRequest{
		Trigger:  "schedule",
		DryRun:   false,
		APIURL:   core.apiURL(),
		APIToken: pluginToken,
		Config: map[string]any{
			"credential_id":           credID,
			"targets":                 host,
			"mode":                    "check_only",
			"known_host_fingerprints": fmt.Sprintf("%s:%d=%s", host, port, node.fingerprint()),
			"tofu_trust_on_first_use": false,
			"cooldown_minutes":        60,
			"notify_on_change":        true,
		},
	}

	// First check_only: detects unpatched -> warn + sends 1 alert.
	res1 := r.Execute(context.Background(), req)
	if res1.Detail["overall_health"] != sshops.StatusWarn || len(core.notifications) != 1 {
		t.Fatalf("expected warn + 1 alert, got health=%v notifies=%d", res1.Detail["overall_health"], len(core.notifications))
	}
	assertNoSecretLeaks(t, "pass_check1", res1, core, pluginToken, sshPass)

	// Second check_only within cooldown (10 min later): suppressed!
	now = now.Add(10 * time.Minute)
	_ = r.Execute(context.Background(), req)
	if len(core.notifications) != 1 {
		t.Fatalf("expected cooldown to suppress duplicate alert, got %d notifies", len(core.notifications))
	}

	// Now patch manually on node, run check_only again -> recovery notify!
	patched := patcher.AnalyzeAndPatch(node.jsContent)
	node.mu.Lock()
	node.jsContent = patched.PatchedBytes
	node.mu.Unlock()

	now = now.Add(5 * time.Minute)
	res3 := r.Execute(context.Background(), req)
	if res3.Detail["overall_health"] != sshops.StatusOK {
		t.Fatalf("expected ok after patch, got %v", res3.Detail["overall_health"])
	}
	if len(core.notifications) != 2 || core.notifications[1].EventType != "pve_nag_recovered" {
		t.Fatalf("expected recovery notification, got %+v", core.notifications)
	}
	assertNoSecretLeaks(t, "pass_recovery", res3, core, pluginToken, sshPass)
}

func TestRunnerSlowNotifyDoesNotStarveKVAndMonitors(t *testing.T) {
	const (
		pluginToken = "tok-budget-secret-999"
		sshPass     = "BudgetPass#1"
		credID      = "cred_1122334455667788"
	)
	node := startMockPVENode(t, "root", sshPass, nil)
	host, port := node.addr()

	core := startMockCore(t, pluginToken)
	core.creds[credID] = bridge.CredentialSecret{
		ID:       credID,
		Name:     "slow-notify-cred",
		Kind:     "ssh_password",
		Username: "root",
		Port:     port,
		Secret:   sshPass,
	}
	// Make notify:send deliberately hang longer than remaining callback budget!
	core.notifyDelay = 3 * time.Second

	r := &Runner{
		Now: func() time.Time { return time.Date(2027, 1, 2, 14, 0, 0, 0, time.UTC) },
	}

	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()

	start := time.Now()
	res := r.Execute(ctx, RunRequest{
		Trigger:  "schedule",
		DryRun:   false,
		APIURL:   core.apiURL(),
		APIToken: pluginToken,
		Config: map[string]any{
			"credential_id":           credID,
			"targets":                 fmt.Sprintf("%s:%d", host, port),
			"mode":                    "check_only",
			"known_host_fingerprints": fmt.Sprintf("%s:%d=%s", host, port, node.fingerprint()),
			"tofu_trust_on_first_use": false,
			"notify_on_change":        true,
		},
	})
	elapsed := time.Since(start)

	if res.Status != "ok" {
		t.Fatalf("expected ok result even when notify times out, got %+v", res)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("Run exceeded parent budget: elapsed=%v", elapsed)
	}

	core.mu.Lock()
	defer core.mu.Unlock()
	if _, hasState := core.kv[kvStateKey]; !hasState {
		t.Fatalf("expected Phase 1 PutKV alert_state to succeed before slow notify")
	}
	if len(core.monitors) != 1 {
		t.Fatalf("expected Phase 2 ReportMonitor to succeed before slow notify, got %d", len(core.monitors))
	}
	if len(core.notifications) != 0 {
		t.Fatalf("expected slow notify to be canceled within bounded sub-context, got %d", len(core.notifications))
	}
	// Verify ordering: kv:put:alert_state before monitors:report.
	kvIdx, monIdx := -1, -1
	for i, op := range core.callOrder {
		if op == "kv:put:"+kvStateKey && kvIdx == -1 {
			kvIdx = i
		}
		if op == "monitors:report" && monIdx == -1 {
			monIdx = i
		}
	}
	if kvIdx == -1 || monIdx == -1 || kvIdx > monIdx {
		t.Fatalf("expected kv:put before monitors:report, callOrder=%v", core.callOrder)
	}
}
