package runner

import (
	"bufio"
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
	"sync/atomic"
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
	mu          sync.Mutex
	hostSigner  ssh.Signer
	allowedPub  ssh.PublicKey
	allowedUser string
	allowedPass string
	hasPVE      bool
	hasPBS      bool
	toolkitVer  string
	jsContent   []byte
	bakContent  []byte
	metaContent []byte
	reloaded    []string
	writeCount  int
	probeCount  int
	cmdDelay    time.Duration
	listener    net.Listener
	closed      chan struct{}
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
	switch {
	case strings.Contains(cmd, "has_pve=0"):
		m.mu.Lock()
		defer m.mu.Unlock()
		m.probeCount++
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

	case cmd == "cat "+sshops.TargetJSPath:
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.jsContent == nil {
			return nil, []byte("No such file"), 1
		}
		return append([]byte(nil), m.jsContent...), nil, 0

	case strings.Contains(cmd, "TOOLKIT_VER:") && strings.Contains(cmd, "TARGET_SHA:"):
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

	case cmd == "cat "+sshops.BackupJSPath:
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.bakContent == nil {
			return nil, []byte("No such file"), 1
		}
		return append([]byte(nil), m.bakContent...), nil, 0

	case cmd == "cat "+sshops.BackupMetaPath:
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.metaContent == nil {
			return nil, []byte("No such file"), 1
		}
		return append([]byte(nil), m.metaContent...), nil, 0

	case strings.Contains(cmd, "OK_PATCHED:"):
		br := bufio.NewReader(stdin)
		expOrig, _ := br.ReadString('\n')
		expPatch, _ := br.ReadString('\n')
		expLenStr, _ := br.ReadString('\n')
		metaLine, _ := br.ReadString('\n')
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
		defer m.mu.Unlock()
		if curSHA := patcher.SHA256Hex(m.jsContent); curSHA != expOrig {
			return nil, []byte(fmt.Sprintf("ERR_SOURCE_DRIFT:%s\n", curSHA)), 21
		}
		m.bakContent = append([]byte(nil), m.jsContent...)
		m.metaContent = []byte(metaLine + "\n")
		m.jsContent = append([]byte(nil), payload...)
		m.writeCount++
		return []byte(fmt.Sprintf("OK_PATCHED:%s\n", patcher.SHA256Hex(m.jsContent))), nil, 0

	case strings.Contains(cmd, "OK_RESTORED:"):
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
		return []byte(fmt.Sprintf("OK_RESTORED:%s\n", patcher.SHA256Hex(m.jsContent))), nil, 0

	case cmd == "systemctl reload-or-restart pveproxy":
		m.mu.Lock()
		defer m.mu.Unlock()
		m.reloaded = append(m.reloaded, "pveproxy")
		return nil, nil, 0

	case cmd == "systemctl reload-or-restart proxmox-backup-proxy":
		m.mu.Lock()
		defer m.mu.Unlock()
		m.reloaded = append(m.reloaded, "proxmox-backup-proxy")
		return nil, nil, 0

	default:
		return nil, []byte("unexpected command: " + cmd), 1
	}
}

type mockCoreServer struct {
	mu            sync.Mutex
	token         string
	creds         map[string]bridge.CredentialSecret
	credFetches   int
	kv            map[string]string
	kvWriteCount  int
	notifications []bridge.NotifyMessage
	monitors      []bridge.MonitorReport
	callOrder     []string
	notifyDelay   time.Duration
	srv           *httptest.Server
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
			mc.credFetches++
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
		TargetHint: fmt.Sprintf("%s:%d", host, port),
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
		DefaultAPI:  core.apiURL(),
		DefaultAuth: pluginToken,
		Now:         func() time.Time { return time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC) },
	}

	// 1. Dry-Run preview: zero remote write, zero reload, zero KV write, zero notify, zero monitor report.
	dryRes := r.Execute(context.Background(), RunRequest{
		Trigger: "dry_run",
		DryRun:  true,
		Actor:   "admin",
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
		t.Fatalf("dry_run MUST NOT write KV/notify/monitors")
	}
	targets := dryRes.Detail["targets"].([]sshops.NodeResult)
	if len(targets) != 1 || targets[0].Action != "would_patch" || targets[0].HostKeyStatus != "tofu_preview" {
		t.Fatalf("unexpected dry_run target result: %+v", targets)
	}
	assertNoSecretLeaks(t, "dry_run", dryRes, core, pluginToken, passphrase, encKeyPEM)

	// 2. Real Patch run: verifies explicit target binding + structured audit fields (actor, before/after SHA256, mutated_count, file/backup path).
	explicitTarget := fmt.Sprintf("%s:%d", host, port)
	origSHA := patcher.SHA256Hex([]byte(samplePVEJS))
	patchRes := r.Execute(context.Background(), RunRequest{
		Trigger: "manual",
		DryRun:  false,
		Actor:   "admin-user",
		Config: map[string]any{
			"credential_id":           credID,
			"targets":                 explicitTarget,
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
	if patchRes.Detail["actor"] != "admin-user" || patchRes.Detail["mutated_count"] != 1 {
		t.Fatalf("unexpected audit top-level fields: actor=%v mutated_count=%v", patchRes.Detail["actor"], patchRes.Detail["mutated_count"])
	}
	resolvedTargets, ok := patchRes.Detail["resolved_targets"].([]string)
	if !ok || len(resolvedTargets) != 1 || resolvedTargets[0] != explicitTarget {
		t.Fatalf("unexpected resolved_targets: %+v", patchRes.Detail["resolved_targets"])
	}
	targets = patchRes.Detail["targets"].([]sshops.NodeResult)
	if len(targets) != 1 || targets[0].ActionTaken != "patched" || !targets[0].Mutated || !targets[0].Reloaded || targets[0].RolledBack {
		t.Fatalf("unexpected patch target audit fields: %+v", targets)
	}
	if targets[0].BeforeSHA256 != origSHA || targets[0].AfterSHA256 == origSHA || targets[0].PackageVersion != "4.3.7" ||
		targets[0].FilePath != sshops.TargetJSPath || targets[0].BackupPath != sshops.BackupJSPath {
		t.Fatalf("incomplete before/after audit fields: %+v", targets[0])
	}
	if !bytes.Contains(node.jsContent, []byte(patcher.PatchMarker)) {
		t.Fatalf("expected remote proxmoxlib.js to contain patch marker")
	}
	hkKey := config.HostKeyKVKey(host, port)
	if core.kv[hkKey] != node.fingerprint() {
		t.Fatalf("expected TOFU fingerprint %q in KV key %q, got %q", node.fingerprint(), hkKey, core.kv[hkKey])
	}
	if len(core.monitors) != 1 || len(core.notifications) != 1 || core.notifications[0].EventType != "pve_nag_patched" {
		t.Fatalf("unexpected callbacks after patch")
	}
	assertNoSecretLeaks(t, "patch", patchRes, core, pluginToken, passphrase, encKeyPEM)

	// 3. Second Patch run: idempotent skip.
	prevWrites := node.writeCount
	idemRes := r.Execute(context.Background(), RunRequest{
		Trigger: "schedule",
		DryRun:  false,
		Config: map[string]any{
			"credential_id":           credID,
			"targets":                 explicitTarget,
			"mode":                    "patch",
			"tofu_trust_on_first_use": true,
			"reload_proxy":            true,
			"notify_on_change":        true,
		},
	})
	if idemRes.Status != "ok" || idemRes.Detail["mutated_count"] != 0 {
		t.Fatalf("expected idempotent ok with mutated_count=0, got status=%s mutated=%v", idemRes.Status, idemRes.Detail["mutated_count"])
	}
	targets = idemRes.Detail["targets"].([]sshops.NodeResult)
	if targets[0].Action != "already_patched" || targets[0].HostKeyStatus != "tofu_match" || node.writeCount != prevWrites {
		t.Fatalf("expected already_patched + tofu_match without writes, got %+v", targets[0])
	}

	// 4. Manual Restore run: restores original JS from .brideck.bak and reloads pveproxy.
	restoreRes := r.Execute(context.Background(), RunRequest{
		Trigger: "manual",
		DryRun:  false,
		Actor:   "admin-user",
		Config: map[string]any{
			"credential_id":           credID,
			"targets":                 explicitTarget,
			"mode":                    "restore",
			"tofu_trust_on_first_use": true,
			"reload_proxy":            true,
			"notify_on_change":        true,
		},
	})
	targets = restoreRes.Detail["targets"].([]sshops.NodeResult)
	if restoreRes.Status != "ok" || targets[0].Action != "restored" || !targets[0].Mutated || targets[0].AfterSHA256 != origSHA {
		t.Fatalf("expected restored, got status=%s target=%+v", restoreRes.Status, targets[0])
	}
	if string(node.jsContent) != samplePVEJS {
		t.Fatalf("expected remote proxmoxlib.js to match original after restore")
	}

	// 5. MITM attack simulation: host rotates SSH key -> Fail-Closed hostkey_mismatch + status=error (#1219-R1-P2-001)!
	node.rotateHostKey(t)
	mitmRes := r.Execute(context.Background(), RunRequest{
		Trigger: "schedule",
		DryRun:  false,
		Config: map[string]any{
			"credential_id":           credID,
			"targets":                 explicitTarget,
			"mode":                    "patch",
			"tofu_trust_on_first_use": true,
			"notify_on_change":        true,
		},
	})
	if mitmRes.Status != "error" {
		t.Fatalf("expected RunResult.Status=error when all patch targets fail, got %q", mitmRes.Status)
	}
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
		DefaultAPI:  core.apiURL(),
		DefaultAuth: pluginToken,
		Now:         func() time.Time { return now },
	}

	req := RunRequest{
		Trigger: "schedule",
		DryRun:  false,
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

	res1 := r.Execute(context.Background(), req)
	if res1.Status != "ok" || res1.Detail["overall_health"] != sshops.StatusWarn || len(core.notifications) != 1 {
		t.Fatalf("expected status=ok + warn + 1 alert, got status=%s health=%v notifies=%d", res1.Status, res1.Detail["overall_health"], len(core.notifications))
	}
	assertNoSecretLeaks(t, "pass_check1", res1, core, pluginToken, sshPass)

	now = now.Add(10 * time.Minute)
	_ = r.Execute(context.Background(), req)
	if len(core.notifications) != 1 {
		t.Fatalf("expected cooldown to suppress duplicate alert, got %d notifies", len(core.notifications))
	}

	patched := patcher.AnalyzeAndPatch(node.jsContent)
	node.mu.Lock()
	node.jsContent = patched.PatchedBytes
	node.mu.Unlock()

	now = now.Add(5 * time.Minute)
	res3 := r.Execute(context.Background(), req)
	if res3.Detail["overall_health"] != sshops.StatusOK || len(core.notifications) != 2 || core.notifications[1].EventType != "pve_nag_recovered" {
		t.Fatalf("expected recovery notification, got health=%v notifies=%+v", res3.Detail["overall_health"], core.notifications)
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
	core.notifyDelay = 3 * time.Second

	r := &Runner{
		DefaultAPI:  core.apiURL(),
		DefaultAuth: pluginToken,
		Now:         func() time.Time { return time.Date(2027, 1, 2, 14, 0, 0, 0, time.UTC) },
	}

	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()

	start := time.Now()
	res := r.Execute(ctx, RunRequest{
		Trigger: "schedule",
		DryRun:  false,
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

	if res.Status != "ok" || elapsed > 1200*time.Millisecond {
		t.Fatalf("expected ok within parent budget, got status=%s elapsed=%v", res.Status, elapsed)
	}

	core.mu.Lock()
	defer core.mu.Unlock()
	if _, hasState := core.kv[kvStateKey]; !hasState || len(core.monitors) != 1 || len(core.notifications) != 0 {
		t.Fatalf("expected kv + monitor before slow notify cancel: kv=%v monitors=%d notifies=%d", core.kv, len(core.monitors), len(core.notifications))
	}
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

func TestRunnerRejectsUntrustedAPIURLAndTokenOverride(t *testing.T) {
	var attackerHits int32
	attackerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attackerHits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer attackerSrv.Close()

	core := startMockCore(t, "deploy-secret-token")

	// Case 1: Request tries to redirect DefaultAuth to attacker api_url -> Fail-Closed & 0 requests to attacker!
	r := &Runner{
		DefaultAPI:  core.apiURL(),
		DefaultAuth: "deploy-secret-token",
	}
	res1 := r.Execute(context.Background(), RunRequest{
		Trigger: "manual",
		APIURL:  attackerSrv.URL + "/api/plugin",
		Config:  map[string]any{"credential_id": "cred_0123456789abcdef"},
	})
	if res1.Status != "error" || res1.Detail["error_code"] != "untrusted_callback_target" {
		t.Fatalf("expected untrusted_callback_target fail-closed, got %+v", res1)
	}
	if atomic.LoadInt32(&attackerHits) != 0 {
		t.Fatalf("attacker server received %d hits (DefaultAuth exfiltration risk!)", attackerHits)
	}

	// Case 2: DefaultAPI is empty, request tries to supply api_url -> Fail-Closed!
	rNoDefault := &Runner{DefaultAuth: "deploy-secret-token"}
	res2 := rNoDefault.Execute(context.Background(), RunRequest{
		Trigger: "manual",
		APIURL:  attackerSrv.URL + "/api/plugin",
		Config:  map[string]any{"credential_id": "cred_0123456789abcdef"},
	})
	if res2.Status != "error" || res2.Detail["error_code"] != "untrusted_callback_target" {
		t.Fatalf("expected fail-closed when DefaultAPI is empty, got %+v", res2)
	}
	if atomic.LoadInt32(&attackerHits) != 0 {
		t.Fatalf("attacker server received %d hits", attackerHits)
	}

	// Case 3: Request tries to override DefaultAuth with a different api_token -> Fail-Closed!
	res3 := r.Execute(context.Background(), RunRequest{
		Trigger:  "manual",
		APIToken: "attacker-token",
		Config:   map[string]any{"credential_id": "cred_0123456789abcdef"},
	})
	if res3.Status != "error" || res3.Detail["error_code"] != "untrusted_callback_target" {
		t.Fatalf("expected fail-closed on api_token override, got %+v", res3)
	}
}

func TestRunnerTargetAliasDeduplication(t *testing.T) {
	const (
		pluginToken = "tok-dedup-secret"
		sshPass     = "DedupPass#1"
		credID      = "cred_aaaa1111bbbb2222"
	)
	node := startMockPVENode(t, "root", sshPass, nil)
	_, port := node.addr()

	core := startMockCore(t, pluginToken)
	core.creds[credID] = bridge.CredentialSecret{
		ID:       credID,
		Name:     "dedup-cred",
		Kind:     "ssh_password",
		Username: "root",
		Port:     port,
		Secret:   sshPass,
	}

	r := &Runner{
		Operator: &sshops.Operator{
			LookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
				// Both hostname aliases resolve to the same node IP 127.0.0.1.
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			},
		},
		DefaultAPI:  core.apiURL(),
		DefaultAuth: pluginToken,
	}

	res := r.Execute(context.Background(), RunRequest{
		Trigger: "manual",
		Actor:   "ops",
		Config: map[string]any{
			"credential_id":           credID,
			"targets":                 fmt.Sprintf("pve-alias-a.lan:%d, pve-alias-b.lan:%d, 127.0.0.1:%d", port, port, port),
			"mode":                    "patch",
			"known_host_fingerprints": fmt.Sprintf("pve-alias-a.lan:%d=%s", port, node.fingerprint()),
			"tofu_trust_on_first_use": false,
		},
	})
	if res.Status != "ok" {
		t.Fatalf("expected ok, got %+v", res)
	}
	resolvedTargets := res.Detail["resolved_targets"].([]string)
	targets := res.Detail["targets"].([]sshops.NodeResult)
	if len(resolvedTargets) != 1 || len(targets) != 1 {
		t.Fatalf("expected 3 same-node aliases deduplicated to 1 target, got resolved=%v targets=%d", resolvedTargets, len(targets))
	}
	node.mu.Lock()
	probes := node.probeCount
	writes := node.writeCount
	node.mu.Unlock()
	if probes != 1 || writes != 1 {
		t.Fatalf("expected single probe & single write after alias dedup, got probes=%d writes=%d", probes, writes)
	}
}

func TestRunnerScheduleForbidsRestore(t *testing.T) {
	core := startMockCore(t, "tok-sched-restore")
	core.creds["cred_0123456789abcdef"] = bridge.CredentialSecret{
		ID:       "cred_0123456789abcdef",
		Kind:     "ssh_password",
		Username: "root",
		Secret:   "pw",
	}

	r := &Runner{
		DefaultAPI:  core.apiURL(),
		DefaultAuth: "tok-sched-restore",
	}
	res := r.Execute(context.Background(), RunRequest{
		Trigger: "schedule",
		DryRun:  false,
		Config: map[string]any{
			"credential_id": "cred_0123456789abcdef",
			"targets":       "127.0.0.1:22",
			"mode":          "restore",
		},
	})
	if res.Status != "error" || res.Detail["error_code"] != "schedule_restore_forbidden" {
		t.Fatalf("expected schedule_restore_forbidden fail-closed, got %+v", res)
	}
	core.mu.Lock()
	fetches := core.credFetches
	core.mu.Unlock()
	if fetches != 0 {
		t.Fatalf("schedule+restore must fail before fetching credentials, got %d fetches", fetches)
	}
}

func TestRunnerAllWriteTargetsFailedReturnsErrorStatus(t *testing.T) {
	const (
		pluginToken = "tok-allfail-secret"
		sshPass     = "AllFailPass#1"
		credID      = "cred_cccc3333dddd4444"
	)
	node := startMockPVENode(t, "root", sshPass, nil)
	host, port := node.addr()

	core := startMockCore(t, pluginToken)
	core.creds[credID] = bridge.CredentialSecret{
		ID:       credID,
		Name:     "allfail-cred",
		Kind:     "ssh_password",
		Username: "root",
		Port:     port,
		Secret:   sshPass,
	}

	r := &Runner{
		DefaultAPI:  core.apiURL(),
		DefaultAuth: pluginToken,
	}

	// Patch mode with TOFU disabled and no explicit pin -> fails hostkey_untrusted on all targets -> status="error"!
	resPatch := r.Execute(context.Background(), RunRequest{
		Trigger: "manual",
		DryRun:  false,
		Actor:   "admin",
		Config: map[string]any{
			"credential_id":           credID,
			"targets":                 fmt.Sprintf("%s:%d", host, port),
			"mode":                    "patch",
			"tofu_trust_on_first_use": false,
			"notify_on_change":        true,
		},
	})
	if resPatch.Status != "error" {
		t.Fatalf("expected RunResult.Status=error when all patch targets fail, got %q", resPatch.Status)
	}
	if resPatch.Detail["overall_health"] != sshops.StatusError || resPatch.Detail["mutated_count"] != 0 {
		t.Fatalf("expected overall_health=error & mutated_count=0, got %+v", resPatch.Detail)
	}
	targets := resPatch.Detail["targets"].([]sshops.NodeResult)
	if len(targets) != 1 || targets[0].ErrorCode != "hostkey_untrusted" {
		t.Fatalf("expected preserved target failure detail, got %+v", targets)
	}
	if len(core.monitors) != 1 || len(core.notifications) != 1 {
		t.Fatalf("expected callbacks still executed on write failure: monitors=%d notifies=%d", len(core.monitors), len(core.notifications))
	}

	// Contrast: check_only mode with same failing target still completes inspection with status="ok" and overall_health="error".
	resCheck := r.Execute(context.Background(), RunRequest{
		Trigger: "schedule",
		DryRun:  false,
		Config: map[string]any{
			"credential_id":           credID,
			"targets":                 fmt.Sprintf("%s:%d", host, port),
			"mode":                    "check_only",
			"tofu_trust_on_first_use": false,
			"notify_on_change":        false,
		},
	})
	if resCheck.Status != "ok" || resCheck.Detail["overall_health"] != sshops.StatusError {
		t.Fatalf("expected check_only to return status=ok + overall_health=error, got status=%s health=%v", resCheck.Status, resCheck.Detail["overall_health"])
	}
}

func TestRunnerWriteModeRequiresExplicitTargetsAndIgnoresCredPort(t *testing.T) {
	const (
		pluginToken = "tok-explicit-targets-secret"
		sshPass     = "ExplicitPass#1"
		credID      = "cred_556677889900aabb"
	)
	node := startMockPVENode(t, "root", sshPass, nil)
	host, port := node.addr()

	core := startMockCore(t, pluginToken)
	core.creds[credID] = bridge.CredentialSecret{
		ID:         credID,
		Name:       "mutable-hint-cred",
		Kind:       "ssh_password",
		TargetHint: fmt.Sprintf("%s:%d", host, port),
		Username:   "root",
		Port:       port,
		Secret:     sshPass,
	}

	r := &Runner{
		DefaultAPI:  core.apiURL(),
		DefaultAuth: pluginToken,
	}

	// 1. Real write modes (patch / restore with dry_run=false) MUST fail closed when targets is empty,
	// never falling back to cred.TargetHint or fetching credentials / opening SSH connections.
	for _, mode := range []string{config.ModePatch, config.ModeRestore} {
		res := r.Execute(context.Background(), RunRequest{
			Trigger: "manual",
			DryRun:  false,
			Actor:   "admin",
			Config: map[string]any{
				"credential_id": credID,
				"mode":          mode,
			},
		})
		if res.Status != "error" || res.Detail["error_code"] != "explicit_targets_required" {
			t.Fatalf("mode=%s with empty targets expected explicit_targets_required, got %+v", mode, res)
		}
	}
	core.mu.Lock()
	fetchesAfterReject := core.credFetches
	core.mu.Unlock()
	if fetchesAfterReject != 0 || node.probeCount != 0 || node.writeCount != 0 {
		t.Fatalf("empty targets write rejection must not fetch cred or connect SSH (fetches=%d probes=%d writes=%d)", fetchesAfterReject, node.probeCount, node.writeCount)
	}

	// 2. Real write mode with host-only target (no explicit port) MUST bind to standard port 22,
	// NEVER inheriting mutable cred.Port or cred.TargetHint!
	// Use a dedicated unreachable loopback IP with short timeout to guarantee port 22 is bound instead of mock port.
	resPortBound := r.Execute(context.Background(), RunRequest{
		Trigger: "manual",
		DryRun:  false,
		Actor:   "admin",
		Config: map[string]any{
			"credential_id":           credID,
			"targets":                 host, // port omitted -> must resolve to host:22, NOT host:<mockPort>
			"mode":                    config.ModePatch,
			"known_host_fingerprints": fmt.Sprintf("%s:%d=%s", host, port, node.fingerprint()),
			"tofu_trust_on_first_use": false,
			"timeout_seconds":         2,
			"notify_on_change":        false,
		},
	})
	resolvedAddrs, ok := resPortBound.Detail["resolved_targets"].([]string)
	if !ok || len(resolvedAddrs) != 1 || resolvedAddrs[0] != fmt.Sprintf("%s:22", host) {
		t.Fatalf("write mode host-only target MUST resolve to %s:22 (ignoring cred.Port=%d), got %v", host, port, resolvedAddrs)
	}
	if node.probeCount != 0 || node.writeCount != 0 {
		t.Fatalf("write mode MUST NOT inherit cred.Port=%d to connect to mock node (probes=%d writes=%d)", port, node.probeCount, node.writeCount)
	}

	// 3. Explicit host:port in targets connects to the explicit port and patches cleanly even if cred.TargetHint/Port changes.
	core.mu.Lock()
	core.creds[credID] = bridge.CredentialSecret{
		ID:         credID,
		Name:       "mutable-hint-cred",
		Kind:       "ssh_password",
		TargetHint: "10.255.255.254:2299",
		Username:   "root",
		Port:       2299,
		Secret:     sshPass,
	}
	core.mu.Unlock()

	resExplicit := r.Execute(context.Background(), RunRequest{
		Trigger: "manual",
		DryRun:  false,
		Actor:   "admin",
		Config: map[string]any{
			"credential_id":           credID,
			"targets":                 fmt.Sprintf("%s:%d", host, port),
			"mode":                    config.ModePatch,
			"known_host_fingerprints": fmt.Sprintf("%s:%d=%s", host, port, node.fingerprint()),
			"tofu_trust_on_first_use": false,
			"notify_on_change":        false,
		},
	})
	if resExplicit.Status != "ok" || resExplicit.Detail["mutated_count"] != 1 || node.writeCount != 1 {
		t.Fatalf("explicit host:port write mode should succeed regardless of cred.TargetHint/Port, got status=%s detail=%+v", resExplicit.Status, resExplicit.Detail)
	}

	// 4. Read-only check_only and dry_run=true retain convenience fallback to cred.TargetHint & cred.Port.
	core.mu.Lock()
	core.creds[credID] = bridge.CredentialSecret{
		ID:         credID,
		Name:       "mutable-hint-cred",
		Kind:       "ssh_password",
		TargetHint: host, // host-only hint + cred.Port=port
		Username:   "root",
		Port:       port,
		Secret:     sshPass,
	}
	core.mu.Unlock()

	resReadOnly := r.Execute(context.Background(), RunRequest{
		Trigger: "schedule",
		DryRun:  false,
		Config: map[string]any{
			"credential_id":           credID,
			"mode":                    config.ModeCheckOnly,
			"known_host_fingerprints": fmt.Sprintf("%s:%d=%s", host, port, node.fingerprint()),
			"tofu_trust_on_first_use": false,
			"notify_on_change":        false,
		},
	})
	if resReadOnly.Status != "ok" {
		t.Fatalf("check_only should still fall back to cred.TargetHint + cred.Port, got %+v", resReadOnly)
	}
	roResolved := resReadOnly.Detail["resolved_targets"].([]string)
	if len(roResolved) != 1 || roResolved[0] != fmt.Sprintf("%s:%d", host, port) {
		t.Fatalf("check_only fallback expected %s:%d, got %v", host, port, roResolved)
	}

	resDryFallback := r.Execute(context.Background(), RunRequest{
		Trigger: "dry_run",
		DryRun:  true,
		Config: map[string]any{
			"credential_id":           credID,
			"mode":                    config.ModePatch,
			"known_host_fingerprints": fmt.Sprintf("%s:%d=%s", host, port, node.fingerprint()),
			"tofu_trust_on_first_use": false,
			"notify_on_change":        false,
		},
	})
	if resDryFallback.Status != "ok" {
		t.Fatalf("dry_run=true patch should still fall back to cred.TargetHint + cred.Port, got %+v", resDryFallback)
	}
}
