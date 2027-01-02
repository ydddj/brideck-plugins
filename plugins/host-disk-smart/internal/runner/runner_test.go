package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/config"
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/sshops"
)

type fakeBridge struct {
	mu           sync.Mutex
	cred         bridge.CredentialSecret
	kv           map[string]string
	getKVFn      func(key string) (string, bool, error)
	sendNotifyFn func(ctx context.Context, msg bridge.NotifyMessage) error
	events       []string
	notifies     []bridge.NotifyMessage
	monitors     []bridge.MonitorReport
	notifyDelay  time.Duration
	notifyErr    error
	putAlertCnt  int
	putHostKeyNo int
}

func newFakeBridge(cred bridge.CredentialSecret) *fakeBridge {
	return &fakeBridge{cred: cred, kv: map[string]string{}}
}

func (f *fakeBridge) GetCredential(ctx context.Context, credID string) (bridge.CredentialSecret, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, "cred:"+credID)
	return f.cred, nil
}

func (f *fakeBridge) GetKV(ctx context.Context, key string) (string, bool, error) {
	f.mu.Lock()
	fn := f.getKVFn
	f.events = append(f.events, "getkv:"+key)
	v, ok := f.kv[key]
	f.mu.Unlock()
	if fn != nil {
		return fn(key)
	}
	return v, ok, nil
}

func (f *fakeBridge) PutKV(ctx context.Context, key, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if key == kvStateKey {
		f.putAlertCnt++
	} else if strings.HasPrefix(key, "hk_") {
		f.putHostKeyNo++
	}
	f.events = append(f.events, "putkv:"+key)
	f.kv[key] = value
	return nil
}

func (f *fakeBridge) SendNotify(ctx context.Context, msg bridge.NotifyMessage) error {
	f.mu.Lock()
	delay := f.notifyDelay
	err := f.notifyErr
	fn := f.sendNotifyFn
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
	if fn != nil {
		fnErr := fn(ctx, msg)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.events = append(f.events, "notify:"+msg.EventType)
		if fnErr != nil {
			return fnErr
		}
		f.notifies = append(f.notifies, msg)
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, "notify:"+msg.EventType)
	if err != nil {
		return err
	}
	f.notifies = append(f.notifies, msg)
	return nil
}

func (f *fakeBridge) ReportMonitor(ctx context.Context, report bridge.MonitorReport) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, "monitor:"+report.OverallHealth)
	f.monitors = append(f.monitors, report)
	return nil
}

type testSSHHost struct {
	ln           net.Listener
	addr         string
	host         string
	port         int
	mu           sync.Mutex
	hostSigner   ssh.Signer
	fingerprint  string
	authAttempts int
	execFn       func(cmd string) (string, string, uint32)
}

func genKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	blk, _ := ssh.MarshalPrivateKey(priv, "")
	signer, _ := ssh.NewSignerFromKey(priv)
	return signer, string(pem.EncodeToMemory(blk))
}

func startTestSSHHost(t *testing.T, allowedPub ssh.PublicKey, execFn func(cmd string) (string, string, uint32)) *testSSHHost {
	t.Helper()
	hostSigner, _ := genKey(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	h, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)

	th := &testSSHHost{
		ln:          ln,
		addr:        ln.Addr().String(),
		host:        h,
		port:        p,
		hostSigner:  hostSigner,
		fingerprint: ssh.FingerprintSHA256(hostSigner.PublicKey()),
		execFn:      execFn,
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				th.mu.Lock()
				hs := th.hostSigner
				th.mu.Unlock()
				cfg := &ssh.ServerConfig{
					PublicKeyCallback: func(_ ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
						th.mu.Lock()
						th.authAttempts++
						th.mu.Unlock()
						if string(pub.Marshal()) == string(allowedPub.Marshal()) {
							return &ssh.Permissions{}, nil
						}
						return nil, fmt.Errorf("unauthorized")
					},
				}
				cfg.AddHostKey(hs)
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "unknown")
						continue
					}
					ch, in, err := nc.Accept()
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
							var p struct{ Command string }
							_ = ssh.Unmarshal(req.Payload, &p)
							_ = req.Reply(true, nil)
							th.mu.Lock()
							fn := th.execFn
							th.mu.Unlock()
							out, errOut, code := fn(p.Command)
							if out != "" {
								_, _ = ch.Write([]byte(out))
							}
							if errOut != "" {
								_, _ = ch.Stderr().Write([]byte(errOut))
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
							return
						}
					}(ch, in)
				}
			}(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return th
}

func assertNoSecretLeak(t *testing.T, secrets []string, res RunResult, fb *fakeBridge) {
	t.Helper()
	rawRes, _ := json.Marshal(res)
	rawNotifies, _ := json.Marshal(fb.notifies)
	rawMonitors, _ := json.Marshal(fb.monitors)
	rawKV, _ := json.Marshal(fb.kv)
	all := string(rawRes) + "\n" + string(rawNotifies) + "\n" + string(rawMonitors) + "\n" + string(rawKV)
	for _, s := range secrets {
		if s != "" && strings.Contains(all, s) {
			t.Fatalf("SECRET LEAKED: %q found in output/callbacks", s)
		}
	}
}

func TestRunnerMultiTargetTOFUCooldownRecoveryAndMITM(t *testing.T) {
	clientSigner, clientPEM := genKey(t)
	const bridgeTok = "bridge-secret-tok-12345"
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	var mu sync.Mutex
	host1DiskPct := 90 // warn
	host1Temp := 40

	host1 := startTestSSHHost(t, clientSigner.PublicKey(), func(cmd string) (string, string, uint32) {
		mu.Lock()
		dp := host1DiskPct
		tp := host1Temp
		mu.Unlock()
		switch cmd {
		case "df -P -k -T":
			return fmt.Sprintf("Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 100000 %d %d %d%% /\n", dp*1000, (100-dp)*1000, dp), "", 0
		case "smartctl --scan-open":
			return "/dev/sda -d sat\n", "", 0
		case "smartctl -H -A -j /dev/sda":
			return fmt.Sprintf(`{"model_name":"Disk1","device":{"protocol":"ATA"},"smart_status":{"passed":true},"temperature":{"current":%d}}`, tp), "", 0
		default:
			return "", "bad cmd", 1
		}
	})

	// Host 2 has no smartctl -> graceful smart_unavailable, isolated from host1's warn!
	host2 := startTestSSHHost(t, clientSigner.PublicKey(), func(cmd string) (string, string, uint32) {
		switch cmd {
		case "df -P -k -T":
			return "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 ext4 100000 30000 70000 30% /\n", "", 0
		case "smartctl --scan-open":
			return "", "smartctl: command not found", 127
		default:
			return "", "bad cmd", 1
		}
	})

	fb := newFakeBridge(bridge.CredentialSecret{
		ID:       "cred_0123456789abcdef",
		Name:     "ops-ssh-key",
		Kind:     "ssh_key",
		Username: "root",
		Secret:   clientPEM,
	})

	curTime := now
	r := &Runner{
		Operator:    sshops.NewOperator(),
		Bridge:      fb,
		Now:         func() time.Time { return curTime },
		DefaultAPI:  "http://127.0.0.1:18080/api/plugin",
		DefaultAuth: bridgeTok,
	}

	req := RunRequest{
		Trigger: "schedule",
		Config: map[string]any{
			"credential_id":           "cred_0123456789abcdef",
			"targets":                 host1.addr + "," + host2.addr,
			"tofu_trust_on_first_use": true,
			"disk_warn_pct":           85,
			"disk_crit_pct":           95,
			"temp_warn_c":             55,
			"temp_crit_c":             65,
			"cooldown_minutes":        60,
			"notify_on_change":        true,
		},
	}

	// Run 1: TOFU pins both hosts, host1 warn -> 1 notify, host2 smart_unavailable + ok
	res1 := r.Execute(context.Background(), req)
	if res1.Status != "ok" || res1.Detail["overall_health"] != "warn" {
		t.Fatalf("run1 unexpected: %+v", res1)
	}
	if fb.putHostKeyNo != 2 || res1.Detail["notifications_sent"] != 1 || res1.Detail["monitor_reported"] != true {
		t.Fatalf("run1 expected 2 TOFU pins + 1 notify + monitor, got putHK=%d detail=%+v", fb.putHostKeyNo, res1.Detail)
	}
	counts := res1.Detail["counts"].(map[string]int)
	if counts["hosts_smart_unavailable"] != 1 || counts["targets_ok"] != 1 || counts["targets_warn"] != 1 {
		t.Fatalf("unexpected counts: %+v", counts)
	}
	assertNoSecretLeak(t, []string{clientPEM, bridgeTok}, res1, fb)

	// Run 2: Same state within cooldown -> 0 notifications, TOFU matched (no new hk writes)
	curTime = now.Add(10 * time.Minute)
	res2 := r.Execute(context.Background(), req)
	if res2.Detail["notifications_sent"] != 0 || fb.putHostKeyNo != 2 {
		t.Fatalf("run2 expected dedup and no re-pin, got detail=%+v putHK=%d", res2.Detail, fb.putHostKeyNo)
	}

	// Run 3: Host1 recovers to 40% -> recovery notification sent!
	mu.Lock()
	host1DiskPct = 40
	mu.Unlock()
	curTime = now.Add(15 * time.Minute)
	res3 := r.Execute(context.Background(), req)
	if res3.Detail["overall_health"] != "ok" || res3.Detail["recoveries_sent"] != 1 {
		t.Fatalf("run3 expected recovery, got %+v", res3.Detail)
	}

	// Run 4: Rotate host2 key -> MITM detected on host2, while host1 stays ok (target isolation!)
	newSigner, _ := genKey(t)
	host2.mu.Lock()
	host2.hostSigner = newSigner
	host2.mu.Unlock()
	curTime = now.Add(20 * time.Minute)
	res4 := r.Execute(context.Background(), req)
	targets := res4.Detail["targets"].([]sshops.HostResult)
	if targets[0].Status != "ok" || targets[1].Status != "error" || targets[1].ErrorCode != "hostkey_mismatch" {
		t.Fatalf("expected isolated MITM detection on host2 while host1 ok, got %+v", targets)
	}
	assertNoSecretLeak(t, []string{clientPEM, bridgeTok}, res4, fb)
}

func TestRunnerRejectsInvalidCredKindDryRunZeroSideEffectsAndSlowNotify(t *testing.T) {
	t.Run("rejects pve_token credential kind", func(t *testing.T) {
		fb := newFakeBridge(bridge.CredentialSecret{
			ID:       "cred_0123456789abcdef",
			Kind:     "pve_token",
			Username: "mon@pam!ro",
			Secret:   "pve-secret-token-should-not-leak",
		})
		r := &Runner{Bridge: fb, DefaultAPI: "http://127.0.0.1:8080/api/plugin", DefaultAuth: "tok-1234"}
		res := r.Execute(context.Background(), RunRequest{
			Config: map[string]any{"credential_id": "cred_0123456789abcdef"},
		})
		if res.Status != "error" || res.Detail["error_code"] != "invalid_credential_kind" {
			t.Fatalf("expected invalid_credential_kind, got %+v", res)
		}
		assertNoSecretLeak(t, []string{"pve-secret-token-should-not-leak"}, res, fb)
	})

	t.Run("dry_run writes zero KV/TOFU/monitors/notifies and uses target_hint fallback", func(t *testing.T) {
		clientSigner, clientPEM := genKey(t)
		host := startTestSSHHost(t, clientSigner.PublicKey(), func(cmd string) (string, string, uint32) {
			if cmd == "df -P -k -T" {
				return "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 100000 97000 3000 97% /\n", "", 0
			}
			return "", "smartctl: not found", 127
		})
		fb := newFakeBridge(bridge.CredentialSecret{
			ID:         "cred_0123456789abcdef",
			Kind:       "ssh_key",
			TargetHint: host.host,
			Port:       host.port,
			Username:   "root",
			Secret:     clientPEM,
		})
		r := &Runner{Bridge: fb, DefaultAPI: "http://127.0.0.1:8080/api/plugin", DefaultAuth: "tok-1234"}
		res := r.Execute(context.Background(), RunRequest{
			DryRun: true,
			Config: map[string]any{"credential_id": "cred_0123456789abcdef"},
		})
		if res.Status != "ok" || fb.putHostKeyNo != 0 || fb.putAlertCnt != 0 || len(fb.notifies) != 0 || len(fb.monitors) != 0 {
			t.Fatalf("dry_run must have zero side effects, got res=%+v putHK=%d putAlert=%d", res, fb.putHostKeyNo, fb.putAlertCnt)
		}
		assertNoSecretLeak(t, []string{clientPEM}, res, fb)
	})

	t.Run("slow notify never starves KV and monitor", func(t *testing.T) {
		clientSigner, clientPEM := genKey(t)
		host := startTestSSHHost(t, clientSigner.PublicKey(), func(cmd string) (string, string, uint32) {
			if cmd == "df -P -k -T" {
				return "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 100000 97000 3000 97% /\n", "", 0
			}
			return "", "smartctl: not found", 127
		})
		fb := newFakeBridge(bridge.CredentialSecret{
			ID:         "cred_0123456789abcdef",
			Kind:       "ssh_key",
			TargetHint: host.addr,
			Username:   "root",
			Secret:     clientPEM,
		})
		fb.notifyDelay = 3 * time.Second
		fb.notifyErr = errors.New("slow notify")

		r := &Runner{Bridge: fb, DefaultAPI: "http://127.0.0.1:8080/api/plugin", DefaultAuth: "tok-1234"}
		ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
		defer cancel()
		res := r.Execute(ctx, RunRequest{
			Config: map[string]any{"credential_id": "cred_0123456789abcdef"},
		})
		if res.Status != "ok" || res.Detail["monitor_reported"] != true || fb.putAlertCnt != 1 {
			t.Fatalf("expected monitor reported and Phase 1 KV written, got detail=%+v putAlert=%d", res.Detail, fb.putAlertCnt)
		}
	})
}

func TestRunnerR1_001_HostKeyKVReadFailureAndInvalidValueFailClosed(t *testing.T) {
	clientSigner, clientPEM := genKey(t)
	healthyExec := func(cmd string) (string, string, uint32) {
		switch cmd {
		case "df -P -k -T":
			return "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 100000 30000 70000 30% /\n", "", 0
		case "smartctl --scan-open":
			return "", "smartctl: not found", 127
		default:
			return "", "bad cmd", 1
		}
	}

	t.Run("KV Get 500 on pinned target aborts before auth without overwriting KV and isolates other targets", func(t *testing.T) {
		host1 := startTestSSHHost(t, clientSigner.PublicKey(), healthyExec)
		host2 := startTestSSHHost(t, clientSigner.PublicKey(), healthyExec)
		host3 := startTestSSHHost(t, clientSigner.PublicKey(), healthyExec) // explicit expected_host_keys branch

		hk1 := config.HostKeyKVKey(host1.host, host1.port)
		hk2 := config.HostKeyKVKey(host2.host, host2.port)
		hk3 := config.HostKeyKVKey(host3.host, host3.port)

		// Rotate host1 key after pinning to prove that a transient KV 500 cannot overwrite the pin via TOFU.
		origPin1 := host1.fingerprint
		rotatedSigner, _ := genKey(t)
		host1.mu.Lock()
		host1.hostSigner = rotatedSigner
		host1.mu.Unlock()

		fb := newFakeBridge(bridge.CredentialSecret{
			ID:       "cred_0123456789abcdef",
			Kind:     "ssh_key",
			Username: "root",
			Secret:   clientPEM,
		})
		fb.kv[hk1] = origPin1
		fb.kv[hk2] = host2.fingerprint

		// Simulate transient HTTP 500 on hk1 (and hk3 if it were ever queried), while PutKV remains operational.
		fb.getKVFn = func(key string) (string, bool, error) {
			if key == hk1 || key == hk3 {
				return "", false, errors.New("KV read failed with HTTP 500")
			}
			fb.mu.Lock()
			defer fb.mu.Unlock()
			v, ok := fb.kv[key]
			return v, ok, nil
		}

		r := &Runner{Bridge: fb, DefaultAPI: "http://127.0.0.1:8080/api/plugin", DefaultAuth: "tok-1234"}
		res := r.Execute(context.Background(), RunRequest{
			Config: map[string]any{
				"credential_id":           "cred_0123456789abcdef",
				"targets":                 host1.addr + "," + host2.addr + "," + host3.addr,
				"tofu_trust_on_first_use": true,
				"expected_host_keys":      host3.addr + "=" + host3.fingerprint,
			},
		})
		if res.Status != "ok" {
			t.Fatalf("unexpected run status: %+v", res)
		}
		targets := res.Detail["targets"].([]sshops.HostResult)
		if targets[0].Status != sshops.StatusError || targets[0].ErrorCode != "hostkey_kv_read_failed" || targets[0].HostKeyStatus != "hostkey_kv_read_failed" {
			t.Fatalf("host1 should fail-closed with hostkey_kv_read_failed, got %+v", targets[0])
		}
		host1.mu.Lock()
		h1Auth := host1.authAttempts
		host1.mu.Unlock()
		if h1Auth != 0 {
			t.Fatalf("host1 must abort BEFORE SSH authentication, got authAttempts=%d", h1Auth)
		}
		if fb.kv[hk1] != origPin1 || fb.putHostKeyNo != 0 {
			t.Fatalf("original KV pin for host1 must NOT be overwritten, got kv=%q putHK=%d", fb.kv[hk1], fb.putHostKeyNo)
		}
		if targets[1].Status != sshops.StatusOK || targets[1].HostKeyStatus != "tofu_match" {
			t.Fatalf("host2 must remain unaffected and pass, got %+v", targets[1])
		}
		if targets[2].Status != sshops.StatusOK || targets[2].HostKeyStatus != "pinned_match" {
			t.Fatalf("host3 explicit pin branch must remain independent and pass, got %+v", targets[2])
		}
	})

	t.Run("KV Get 200 with invalid or empty stored value rejects before auth without overwriting KV", func(t *testing.T) {
		hostInvalid := startTestSSHHost(t, clientSigner.PublicKey(), healthyExec)
		hostEmpty := startTestSSHHost(t, clientSigner.PublicKey(), healthyExec)
		hostOK := startTestSSHHost(t, clientSigner.PublicKey(), healthyExec)

		hkInvalid := config.HostKeyKVKey(hostInvalid.host, hostInvalid.port)
		hkEmpty := config.HostKeyKVKey(hostEmpty.host, hostEmpty.port)
		hkOK := config.HostKeyKVKey(hostOK.host, hostOK.port)

		fb := newFakeBridge(bridge.CredentialSecret{
			ID:       "cred_0123456789abcdef",
			Kind:     "ssh_key",
			Username: "root",
			Secret:   clientPEM,
		})
		fb.kv[hkInvalid] = "corrupted-fingerprint-value"
		fb.kv[hkEmpty] = ""
		fb.kv[hkOK] = hostOK.fingerprint

		r := &Runner{Bridge: fb, DefaultAPI: "http://127.0.0.1:8080/api/plugin", DefaultAuth: "tok-1234"}
		res := r.Execute(context.Background(), RunRequest{
			Config: map[string]any{
				"credential_id":           "cred_0123456789abcdef",
				"targets":                 hostInvalid.addr + "," + hostEmpty.addr + "," + hostOK.addr,
				"tofu_trust_on_first_use": true,
			},
		})
		targets := res.Detail["targets"].([]sshops.HostResult)
		for idx, pair := range []struct {
			name string
			host *testSSHHost
		}{
			{"invalid", hostInvalid},
			{"empty", hostEmpty},
		} {
			if targets[idx].Status != sshops.StatusError || targets[idx].ErrorCode != "hostkey_kv_invalid" {
				t.Fatalf("%s target must fail-closed with hostkey_kv_invalid, got %+v", pair.name, targets[idx])
			}
			pair.host.mu.Lock()
			attempts := pair.host.authAttempts
			pair.host.mu.Unlock()
			if attempts != 0 {
				t.Fatalf("%s target must abort before SSH auth, got authAttempts=%d", pair.name, attempts)
			}
		}
		if fb.kv[hkInvalid] != "corrupted-fingerprint-value" || fb.kv[hkEmpty] != "" || fb.putHostKeyNo != 0 {
			t.Fatalf("invalid/empty KV pins must NOT be overwritten, got invalid=%q empty=%q putHK=%d", fb.kv[hkInvalid], fb.kv[hkEmpty], fb.putHostKeyNo)
		}
		if targets[2].Status != sshops.StatusOK {
			t.Fatalf("hostOK must remain unaffected, got %+v", targets[2])
		}
	})

	t.Run("KV Get explicit 404 allows default TOFU first-time registration", func(t *testing.T) {
		hostNew := startTestSSHHost(t, clientSigner.PublicKey(), healthyExec)
		hkNew := config.HostKeyKVKey(hostNew.host, hostNew.port)

		fb := newFakeBridge(bridge.CredentialSecret{
			ID:       "cred_0123456789abcdef",
			Kind:     "ssh_key",
			Username: "root",
			Secret:   clientPEM,
		})
		r := &Runner{Bridge: fb, DefaultAPI: "http://127.0.0.1:8080/api/plugin", DefaultAuth: "tok-1234"}
		req := RunRequest{
			Config: map[string]any{
				"credential_id":           "cred_0123456789abcdef",
				"targets":                 hostNew.addr,
				"tofu_trust_on_first_use": true,
			},
		}
		res1 := r.Execute(context.Background(), req)
		targets1 := res1.Detail["targets"].([]sshops.HostResult)
		if targets1[0].Status != sshops.StatusOK || targets1[0].HostKeyStatus != "tofu_pinned" {
			t.Fatalf("expected tofu_pinned on explicit 404, got %+v", targets1[0])
		}
		if fb.kv[hkNew] != hostNew.fingerprint || fb.putHostKeyNo != 1 {
			t.Fatalf("expected KV pin persisted on first TOFU, got kv=%q putHK=%d", fb.kv[hkNew], fb.putHostKeyNo)
		}
		res2 := r.Execute(context.Background(), req)
		targets2 := res2.Detail["targets"].([]sshops.HostResult)
		if targets2[0].Status != sshops.StatusOK || targets2[0].HostKeyStatus != "tofu_match" || fb.putHostKeyNo != 1 {
			t.Fatalf("expected tofu_match on second run, got %+v putHK=%d", targets2[0], fb.putHostKeyNo)
		}
	})
}

func TestRunnerR1_002_PendingNotificationRetryOnFailureRateLimitAndBudget(t *testing.T) {
	clientSigner, clientPEM := genKey(t)
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	t.Run("escalation failure within cooldown retries next run then deduplicates", func(t *testing.T) {
		var mu sync.Mutex
		diskPct := 88 // warn
		host := startTestSSHHost(t, clientSigner.PublicKey(), func(cmd string) (string, string, uint32) {
			mu.Lock()
			dp := diskPct
			mu.Unlock()
			if cmd == "df -P -k -T" {
				return fmt.Sprintf("Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 100000 %d %d %d%% /\n", dp*1000, (100-dp)*1000, dp), "", 0
			}
			return "", "smartctl: not found", 127
		})
		fb := newFakeBridge(bridge.CredentialSecret{
			ID: "cred_0123456789abcdef", Kind: "ssh_key", Username: "root", Secret: clientPEM,
		})
		curTime := now
		r := &Runner{Bridge: fb, Now: func() time.Time { return curTime }, DefaultAPI: "http://127.0.0.1:8080/api/plugin", DefaultAuth: "tok-1234"}
		req := RunRequest{
			Config: map[string]any{
				"credential_id":    "cred_0123456789abcdef",
				"targets":          host.addr,
				"disk_warn_pct":    85,
				"disk_crit_pct":    95,
				"cooldown_minutes": 60,
				"notify_on_change": true,
			},
		}

		// Run 1: Warn alert delivered
		res1 := r.Execute(context.Background(), req)
		if res1.Detail["notifications_sent"] != 1 {
			t.Fatalf("run1 expected 1 warn notify, got %+v", res1.Detail)
		}

		// Run 2 (10m later, inside cooldown): Escalate to crit (97%), notify FAILS with 500
		mu.Lock()
		diskPct = 97
		mu.Unlock()
		fb.mu.Lock()
		fb.notifyErr = errors.New("callback POST failed with HTTP 500")
		fb.mu.Unlock()
		curTime = now.Add(10 * time.Minute)
		res2 := r.Execute(context.Background(), req)
		if res2.Detail["overall_health"] != "error" || res2.Detail["monitor_reported"] != true || res2.Detail["notifications_sent"] != 0 {
			t.Fatalf("run2 expected error observed+monitor reported with 0 sent, got %+v", res2.Detail)
		}

		// Run 3 (15m later, STILL inside 60m cooldown): Notify recovers -> MUST retry crit alert!
		fb.mu.Lock()
		fb.notifyErr = nil
		fb.mu.Unlock()
		curTime = now.Add(15 * time.Minute)
		res3 := r.Execute(context.Background(), req)
		if res3.Detail["notifications_sent"] != 1 {
			t.Fatalf("run3 expected pending crit escalation retry to succeed, got %+v", res3.Detail)
		}

		// Run 4 (20m later, inside cooldown): Now confirmed -> MUST deduplicate!
		curTime = now.Add(20 * time.Minute)
		res4 := r.Execute(context.Background(), req)
		if res4.Detail["notifications_sent"] != 0 {
			t.Fatalf("run4 expected dedup after crit delivery, got %+v", res4.Detail)
		}
	})

	t.Run("recovery failure retries while staying healthy then deduplicates", func(t *testing.T) {
		var mu sync.Mutex
		diskPct := 96 // crit
		host := startTestSSHHost(t, clientSigner.PublicKey(), func(cmd string) (string, string, uint32) {
			mu.Lock()
			dp := diskPct
			mu.Unlock()
			if cmd == "df -P -k -T" {
				return fmt.Sprintf("Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 100000 %d %d %d%% /\n", dp*1000, (100-dp)*1000, dp), "", 0
			}
			return "", "smartctl: not found", 127
		})
		fb := newFakeBridge(bridge.CredentialSecret{
			ID: "cred_0123456789abcdef", Kind: "ssh_key", Username: "root", Secret: clientPEM,
		})
		curTime := now
		r := &Runner{Bridge: fb, Now: func() time.Time { return curTime }, DefaultAPI: "http://127.0.0.1:8080/api/plugin", DefaultAuth: "tok-1234"}
		req := RunRequest{
			Config: map[string]any{
				"credential_id":    "cred_0123456789abcdef",
				"targets":          host.addr,
				"cooldown_minutes": 60,
				"notify_on_change": true,
			},
		}

		// Run 1: Alert delivered
		if res := r.Execute(context.Background(), req); res.Detail["notifications_sent"] != 1 {
			t.Fatalf("run1 expected alert sent, got %+v", res.Detail)
		}

		// Run 2: Host recovers to 40%, recovery notify FAILS
		mu.Lock()
		diskPct = 40
		mu.Unlock()
		fb.mu.Lock()
		fb.notifyErr = errors.New("callback POST failed with HTTP 429")
		fb.mu.Unlock()
		curTime = now.Add(5 * time.Minute)
		res2 := r.Execute(context.Background(), req)
		if res2.Detail["overall_health"] != "ok" || res2.Detail["recoveries_sent"] != 0 || res2.Detail["monitor_reported"] != true {
			t.Fatalf("run2 expected ok+monitor with failed recovery, got %+v", res2.Detail)
		}

		// Run 3: Still healthy, notify available -> MUST retry recovery!
		fb.mu.Lock()
		fb.notifyErr = nil
		fb.mu.Unlock()
		curTime = now.Add(10 * time.Minute)
		res3 := r.Execute(context.Background(), req)
		if res3.Detail["recoveries_sent"] != 1 {
			t.Fatalf("run3 expected recovery retry to succeed, got %+v", res3.Detail)
		}

		// Run 4: Still healthy -> MUST NOT resend recovery
		curTime = now.Add(15 * time.Minute)
		res4 := r.Execute(context.Background(), req)
		if res4.Detail["recoveries_sent"] != 0 || res4.Detail["notifications_sent"] != 0 {
			t.Fatalf("run4 expected zero notifications after recovery delivered, got %+v", res4.Detail)
		}
	})

	t.Run("multi-target rate limit 429 and budget exhaustion deduplicate delivered targets and retry failed targets", func(t *testing.T) {
		var mu sync.Mutex
		diskPct := 96 // all 12 targets start in crit
		hosts := make([]*testSSHHost, 12)
		addrs := make([]string, 12)
		for i := 0; i < 12; i++ {
			hosts[i] = startTestSSHHost(t, clientSigner.PublicKey(), func(cmd string) (string, string, uint32) {
				mu.Lock()
				dp := diskPct
				mu.Unlock()
				if cmd == "df -P -k -T" {
					return fmt.Sprintf("Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 100000 %d %d %d%% /\n", dp*1000, (100-dp)*1000, dp), "", 0
				}
				return "", "smartctl: not found", 127
			})
			addrs[i] = hosts[i].addr
		}

		fb := newFakeBridge(bridge.CredentialSecret{
			ID: "cred_0123456789abcdef", Kind: "ssh_key", Username: "root", Secret: clientPEM,
		})

		// Simulate Core's 10/min rate limit on Run 1 (first 10 succeed, 11th & 12th return HTTP 429).
		var callMu sync.Mutex
		callsThisRun := 0
		rateLimit := 10
		fb.sendNotifyFn = func(ctx context.Context, msg bridge.NotifyMessage) error {
			callMu.Lock()
			callsThisRun++
			n := callsThisRun
			lim := rateLimit
			callMu.Unlock()
			if n > lim {
				return errors.New("callback POST failed with HTTP 429")
			}
			return nil
		}

		curTime := now
		r := &Runner{Bridge: fb, Now: func() time.Time { return curTime }, DefaultAPI: "http://127.0.0.1:8080/api/plugin", DefaultAuth: "tok-1234"}
		req := RunRequest{
			Config: map[string]any{
				"credential_id":    "cred_0123456789abcdef",
				"targets":          strings.Join(addrs, ","),
				"cooldown_minutes": 60,
				"notify_on_change": true,
			},
		}

		// Run 1: 10 delivered, 2 rate-limited (429)
		res1 := r.Execute(context.Background(), req)
		if res1.Detail["notifications_sent"] != 10 || res1.Detail["monitor_reported"] != true {
			t.Fatalf("run1 expected 10 alerts sent + monitor reported, got %+v", res1.Detail)
		}

		// Run 2 (5m later, within cooldown): reset rate-limit window -> ONLY the 2 failed targets retry; the 10 delivered targets deduplicate!
		callMu.Lock()
		callsThisRun = 0
		callMu.Unlock()
		curTime = now.Add(5 * time.Minute)
		res2 := r.Execute(context.Background(), req)
		if res2.Detail["notifications_sent"] != 2 {
			t.Fatalf("run2 expected exactly 2 retries for rate-limited targets, got %+v", res2.Detail)
		}

		// Run 3 (10m later, within cooldown): All 12 confirmed -> 0 notifications!
		callMu.Lock()
		callsThisRun = 0
		callMu.Unlock()
		curTime = now.Add(10 * time.Minute)
		res3 := r.Execute(context.Background(), req)
		if res3.Detail["notifications_sent"] != 0 {
			t.Fatalf("run3 expected 0 notifications after all 12 delivered, got %+v", res3.Detail)
		}

		// Run 4: All 12 recover simultaneously -> 10 recoveries succeed, 2 hit 429
		mu.Lock()
		diskPct = 30
		mu.Unlock()
		callMu.Lock()
		callsThisRun = 0
		callMu.Unlock()
		curTime = now.Add(15 * time.Minute)
		res4 := r.Execute(context.Background(), req)
		if res4.Detail["recoveries_sent"] != 10 {
			t.Fatalf("run4 expected 10 recoveries sent before 429, got %+v", res4.Detail)
		}

		// Run 5: Still healthy -> ONLY the 2 rate-limited targets send recovery; 10 already recovered do not resend!
		callMu.Lock()
		callsThisRun = 0
		callMu.Unlock()
		curTime = now.Add(20 * time.Minute)
		res5 := r.Execute(context.Background(), req)
		if res5.Detail["recoveries_sent"] != 2 {
			t.Fatalf("run5 expected exactly 2 recovery retries, got %+v", res5.Detail)
		}

		// Run 6: Still healthy -> 0 recoveries!
		callMu.Lock()
		callsThisRun = 0
		callMu.Unlock()
		curTime = now.Add(25 * time.Minute)
		res6 := r.Execute(context.Background(), req)
		if res6.Detail["recoveries_sent"] != 0 {
			t.Fatalf("run6 expected 0 recoveries after all 12 delivered, got %+v", res6.Detail)
		}
	})

	t.Run("multi-target notify budget exhaustion keeps unsent targets pending for next run", func(t *testing.T) {
		hosts := make([]*testSSHHost, 3)
		addrs := make([]string, 3)
		for i := 0; i < 3; i++ {
			hosts[i] = startTestSSHHost(t, clientSigner.PublicKey(), func(cmd string) (string, string, uint32) {
				if cmd == "df -P -k -T" {
					return "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 100000 96000 4000 96% /\n", "", 0
				}
				return "", "smartctl: not found", 127
			})
			addrs[i] = hosts[i].addr
		}

		fb := newFakeBridge(bridge.CredentialSecret{
			ID: "cred_0123456789abcdef", Kind: "ssh_key", Username: "root", Secret: clientPEM,
		})
		var callMu sync.Mutex
		stallSecond := true
		calls := 0
		fb.sendNotifyFn = func(ctx context.Context, msg bridge.NotifyMessage) error {
			callMu.Lock()
			calls++
			c := calls
			stall := stallSecond
			callMu.Unlock()
			if stall && c >= 2 {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(3 * time.Second):
					return errors.New("unexpected completion")
				}
			}
			return nil
		}

		curTime := now
		r := &Runner{Bridge: fb, Now: func() time.Time { return curTime }, DefaultAPI: "http://127.0.0.1:8080/api/plugin", DefaultAuth: "tok-1234"}
		req := RunRequest{
			Config: map[string]any{
				"credential_id":    "cred_0123456789abcdef",
				"targets":          strings.Join(addrs, ","),
				"cooldown_minutes": 60,
				"notify_on_change": true,
			},
		}

		// Run 1: Tight ctx deadline allows target 1 to succeed, stalls target 2 until budget exhausted, skips target 3.
		ctx1, cancel1 := context.WithTimeout(context.Background(), 700*time.Millisecond)
		res1 := r.Execute(ctx1, req)
		cancel1()
		if res1.Detail["notifications_sent"] != 1 || res1.Detail["monitor_reported"] != true {
			t.Fatalf("run1 expected 1 sent before budget exhaustion + monitor reported, got %+v", res1.Detail)
		}

		// Run 2 (5m later, within cooldown): budget healthy -> target 1 deduplicates, targets 2 & 3 retry and succeed!
		callMu.Lock()
		stallSecond = false
		calls = 0
		callMu.Unlock()
		curTime = now.Add(5 * time.Minute)
		res2 := r.Execute(context.Background(), req)
		if res2.Detail["notifications_sent"] != 2 {
			t.Fatalf("run2 expected 2 pending targets retried after budget exhaustion, got %+v", res2.Detail)
		}

		// Run 3 (10m later, within cooldown): All 3 deduplicate!
		curTime = now.Add(10 * time.Minute)
		res3 := r.Execute(context.Background(), req)
		if res3.Detail["notifications_sent"] != 0 {
			t.Fatalf("run3 expected 0 notifications after all 3 confirmed, got %+v", res3.Detail)
		}
	})
}

func TestRunnerR3_AntiStarvationPriorityAndFairRotation(t *testing.T) {
	clientSigner, clientPEM := genKey(t)
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	t.Run("12 hosts sync cooldown expiry under 10-per-run 429 rate limit has zero starvation and fair rotation", func(t *testing.T) {
		hosts := make([]*testSSHHost, 12)
		addrs := make([]string, 12)
		for i := 0; i < 12; i++ {
			hosts[i] = startTestSSHHost(t, clientSigner.PublicKey(), func(cmd string) (string, string, uint32) {
				if cmd == "df -P -k -T" {
					return "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 100000 96000 4000 96% /\n", "", 0
				}
				return "", "smartctl: not found", 127
			})
			addrs[i] = hosts[i].addr
		}

		fb := newFakeBridge(bridge.CredentialSecret{
			ID: "cred_0123456789abcdef", Kind: "ssh_key", Username: "root", Secret: clientPEM,
		})

		var callMu sync.Mutex
		var attempted []string
		var delivered []string
		resetRound := func() {
			callMu.Lock()
			attempted = nil
			delivered = nil
			callMu.Unlock()
		}
		snapshotRound := func() ([]string, []string) {
			callMu.Lock()
			defer callMu.Unlock()
			a := append([]string(nil), attempted...)
			d := append([]string(nil), delivered...)
			return a, d
		}
		fb.sendNotifyFn = func(ctx context.Context, msg bridge.NotifyMessage) error {
			callMu.Lock()
			defer callMu.Unlock()
			target := msg.Metadata["target"]
			attempted = append(attempted, target)
			if len(attempted) > 10 {
				return errors.New("callback POST failed with HTTP 429")
			}
			delivered = append(delivered, target)
			return nil
		}

		curTime := now
		r := &Runner{
			Bridge:      fb,
			Now:         func() time.Time { return curTime },
			DefaultAPI:  "http://127.0.0.1:8080/api/plugin",
			DefaultAuth: "tok-1234",
		}
		req := RunRequest{
			Config: map[string]any{
				"credential_id":    "cred_0123456789abcdef",
				"targets":          strings.Join(addrs, ","),
				"cooldown_minutes": 60,
				"notify_on_change": true,
			},
		}

		assertSliceEqual := func(label string, got, want []string) {
			t.Helper()
			if len(got) != len(want) {
				t.Fatalf("%s length mismatch: got %d (%v), want %d (%v)", label, len(got), got, len(want), want)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("%s mismatch at idx %d: got %q, want %q (full got=%v want=%v)", label, i, got[i], want[i], got, want)
				}
			}
		}

		// Round 1 (t=0): first 10 hosts delivered, hosts 11-12 hit 429.
		resetRound()
		res1 := r.Execute(context.Background(), req)
		if res1.Detail["notifications_sent"] != 10 || res1.Detail["monitor_reported"] != true {
			t.Fatalf("round1 expected 10 sent + monitor reported, got %+v", res1.Detail)
		}
		att1, del1 := snapshotRound()
		assertSliceEqual("round1 attempted", att1, addrs)
		assertSliceEqual("round1 delivered", del1, addrs[:10])

		// Round 2 (t=61m): first 10 hosts' 60m cooldown expires synchronously!
		// Hosts 11-12 (never delivered) MUST be sorted first and delivered (zero starvation);
		// only the last 2 cooldown reminders (hosts 9-10, indices 8-9) are deferred by 429.
		resetRound()
		curTime = now.Add(61 * time.Minute)
		res2 := r.Execute(context.Background(), req)
		if res2.Detail["notifications_sent"] != 10 || res2.Detail["monitor_reported"] != true {
			t.Fatalf("round2 expected 10 sent + monitor reported, got %+v", res2.Detail)
		}
		att2, del2 := snapshotRound()
		wantAtt2 := append(append([]string(nil), addrs[10], addrs[11]), addrs[:10]...)
		wantDel2 := append(append([]string(nil), addrs[10], addrs[11]), addrs[:8]...)
		assertSliceEqual("round2 attempted", att2, wantAtt2)
		assertSliceEqual("round2 delivered", del2, wantDel2)

		// Round 3 (t=122m): all 12 hosts are eligible via cooldown expiry.
		// Hosts 9-10 (indices 8-9, LastNotifiedAt=t0) MUST be sorted first ahead of the
		// 10 hosts delivered at t1 (t+61m), achieving fair rotation across all 12 hosts.
		resetRound()
		curTime = now.Add(122 * time.Minute)
		res3 := r.Execute(context.Background(), req)
		if res3.Detail["notifications_sent"] != 10 || res3.Detail["monitor_reported"] != true {
			t.Fatalf("round3 expected 10 sent + monitor reported, got %+v", res3.Detail)
		}
		att3, del3 := snapshotRound()
		wantAtt3 := make([]string, 0, 12)
		wantAtt3 = append(wantAtt3, addrs[8], addrs[9])
		wantAtt3 = append(wantAtt3, addrs[:8]...)
		wantAtt3 = append(wantAtt3, addrs[10], addrs[11])
		wantDel3 := append(append([]string(nil), addrs[8], addrs[9]), addrs[:8]...)
		assertSliceEqual("round3 attempted", att3, wantAtt3)
		assertSliceEqual("round3 delivered", del3, wantDel3)
	})

	t.Run("unconfirmed changes strictly outrank cooldown reminders and keep stable config order on ties", func(t *testing.T) {
		items := []pendingNotification{
			{targetKey: "reminder-newer", unconfirmedChange: false, lastNotifiedAt: 200},
			{targetKey: "reminder-old-1", unconfirmedChange: false, lastNotifiedAt: 100},
			{targetKey: "recovery-pending", isRecovery: true, unconfirmedChange: true, lastNotifiedAt: 150},
			{targetKey: "reminder-old-2", unconfirmedChange: false, lastNotifiedAt: 100},
			{targetKey: "escalation-pending", unconfirmedChange: true, lastNotifiedAt: 120},
			{targetKey: "never-notified-1", unconfirmedChange: true, lastNotifiedAt: 0},
			{targetKey: "never-notified-2", unconfirmedChange: true, lastNotifiedAt: 0},
		}
		sortPendingNotifications(items)
		want := []string{
			"never-notified-1",
			"never-notified-2",
			"escalation-pending",
			"recovery-pending",
			"reminder-old-1",
			"reminder-old-2",
			"reminder-newer",
		}
		for i, w := range want {
			if items[i].targetKey != w {
				t.Fatalf("idx %d: got %q, want %q", i, items[i].targetKey, w)
			}
		}
	})
}
