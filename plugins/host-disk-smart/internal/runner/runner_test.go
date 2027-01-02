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
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/sshops"
)

type fakeBridge struct {
	mu           sync.Mutex
	cred         bridge.CredentialSecret
	kv           map[string]string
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
	defer f.mu.Unlock()
	f.events = append(f.events, "getkv:"+key)
	v, ok := f.kv[key]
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
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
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
	ln          net.Listener
	addr        string
	host        string
	port        int
	mu          sync.Mutex
	hostSigner  ssh.Signer
	fingerprint string
	execFn      func(cmd string) (string, string, uint32)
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
