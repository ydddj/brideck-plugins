package runner

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brideck/brideck-plugins/plugins/pve-node-health/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/pve-node-health/internal/config"
	"github.com/brideck/brideck-plugins/plugins/pve-node-health/internal/pve"
)

type fakeBridge struct {
	mu           sync.Mutex
	cred         bridge.CredentialSecret
	credErr      error
	kv           map[string]string
	sendNotifyFn func(ctx context.Context, msg bridge.NotifyMessage) error
	events       []string
	notifies     []bridge.NotifyMessage
	monitors     []bridge.MonitorReport
	notifyDelay  time.Duration
	notifyErr    error
	putKVCounter int
}

func newFakeBridge(cred bridge.CredentialSecret) *fakeBridge {
	return &fakeBridge{
		cred: cred,
		kv:   map[string]string{},
	}
}

func (f *fakeBridge) GetCredential(ctx context.Context, credID string) (bridge.CredentialSecret, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, "cred:"+credID)
	if f.credErr != nil {
		return bridge.CredentialSecret{}, f.credErr
	}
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
	f.putKVCounter++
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
			f.mu.Lock()
			f.events = append(f.events, "notify:timeout")
			f.mu.Unlock()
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

func startMockPVE(t *testing.T, tokenID, tokenSecret string, diskUsed, diskMax int64, backupStatus string, now time.Time) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "PVEAPIToken="+tokenID+"="+tokenSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.RequestURI() {
		case "/api2/json/nodes":
			_, _ = w.Write([]byte(`{"data":[{"node":"pve-01","status":"online","cpu":0.15,"mem":2048,"maxmem":8192,"uptime":12345}]}`))
		case "/api2/json/cluster/resources?type=storage":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"node": "pve-01", "storage": "local-lvm", "status": "available", "disk": diskUsed, "maxdisk": diskMax},
				},
			})
		case "/api2/json/cluster/tasks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"node": "pve-01", "type": "vzdump", "status": backupStatus, "starttime": now.Add(-2 * time.Hour).Unix(), "endtime": now.Add(-1 * time.Hour).Unix()},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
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
			t.Fatalf("SECRET LEAKED: %q found in serialized output/callbacks", s)
		}
	}
}

func TestRunnerFourPhaseCooldownRecoveryAndFallbackTargetHint(t *testing.T) {
	const tokenID = "monitor@pam!readonly"
	const tokenSecret = "pve-super-secret-value-99999"
	const bridgeToken = "bridge-scoped-secret-77777"
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	var mu sync.Mutex
	diskUsed := int64(900) // 90% -> warn
	backupStatus := "OK"

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "PVEAPIToken="+tokenID+"="+tokenSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		du := diskUsed
		bs := backupStatus
		mu.Unlock()
		switch r.URL.RequestURI() {
		case "/api2/json/nodes":
			_, _ = w.Write([]byte(`{"data":[{"node":"pve-01","status":"online","cpu":0.15,"mem":2048,"maxmem":8192,"uptime":12345}]}`))
		case "/api2/json/cluster/resources?type=storage":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"node": "pve-01", "storage": "local-lvm", "status": "available", "disk": du, "maxdisk": 1000},
				},
			})
		case "/api2/json/cluster/tasks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"node": "pve-01", "type": "vzdump", "status": bs, "starttime": now.Add(-2 * time.Hour).Unix(), "endtime": now.Add(-1 * time.Hour).Unix()},
				},
			})
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	fb := newFakeBridge(bridge.CredentialSecret{
		ID:         "cred_0123456789abcdef",
		Name:       "pve-main",
		Kind:       "pve_token",
		TargetHint: u.Hostname(), // Fallback target_hint + port when base_url is empty!
		Port:       port,
		Username:   tokenID,
		Secret:     tokenSecret,
	})

	curTime := now
	r := &Runner{
		Inspector:   &pve.Inspector{RootCAs: pool},
		Bridge:      fb,
		Now:         func() time.Time { return curTime },
		DefaultAPI:  "http://127.0.0.1:18080/api/plugin",
		DefaultAuth: bridgeToken,
	}

	req := RunRequest{
		Trigger: "schedule",
		Config: map[string]any{
			"credential_id":    "cred_0123456789abcdef",
			"storage_warn_pct": 85,
			"storage_crit_pct": 95,
			"cooldown_minutes": 60,
			"notify_on_change": true,
		},
	}

	// Run 1: Warn -> fires alert, executes 4 phases in strict order: getkv -> putkv -> monitor -> notify -> putkv
	res1 := r.Execute(context.Background(), req)
	if res1.Status != "ok" || res1.Detail["overall_health"] != "warn" {
		t.Fatalf("run 1 unexpected result: %+v", res1)
	}
	if res1.Detail["notifications_sent"] != 1 || res1.Detail["monitor_reported"] != true {
		t.Fatalf("run 1 expected 1 notify and monitor reported, got %+v", res1.Detail)
	}
	wantOrder := []string{"cred:cred_0123456789abcdef", "getkv:alert_state", "putkv:alert_state", "monitor:warn", "notify:pve_health_alert", "putkv:alert_state"}
	if strings.Join(fb.events, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("unexpected 4-phase order: got=%v want=%v", fb.events, wantOrder)
	}
	assertNoSecretLeak(t, []string{tokenSecret, bridgeToken}, res1, fb)

	// Run 2: Same warn 10 min later -> suppressed by cooldown (0 notifications)
	curTime = now.Add(10 * time.Minute)
	res2 := r.Execute(context.Background(), req)
	if res2.Detail["notifications_sent"] != 0 {
		t.Fatalf("run 2 expected cooldown dedup, got %+v", res2.Detail)
	}

	// Run 3: Escalates to crit (97%) within cooldown -> state changed, sends alert immediately
	mu.Lock()
	diskUsed = 970
	mu.Unlock()
	curTime = now.Add(15 * time.Minute)
	res3 := r.Execute(context.Background(), req)
	if res3.Detail["overall_health"] != "error" || res3.Detail["notifications_sent"] != 1 {
		t.Fatalf("run 3 expected crit escalation alert, got %+v", res3.Detail)
	}

	// Run 4: Recovers to healthy (40%) -> sends recovery notification
	mu.Lock()
	diskUsed = 400
	mu.Unlock()
	curTime = now.Add(20 * time.Minute)
	res4 := r.Execute(context.Background(), req)
	if res4.Detail["overall_health"] != "ok" || res4.Detail["recoveries_sent"] != 1 {
		t.Fatalf("run 4 expected recovery notification, got %+v", res4.Detail)
	}
	assertNoSecretLeak(t, []string{tokenSecret, bridgeToken}, res4, fb)
}

func TestRunnerRejectsInvalidCredentialKindAndUntrustedCallback(t *testing.T) {
	const sshSecret = "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET"

	t.Run("rejects ssh_key credential kind", func(t *testing.T) {
		fb := newFakeBridge(bridge.CredentialSecret{
			ID:       "cred_0123456789abcdef",
			Kind:     "ssh_key",
			Username: "root",
			Secret:   sshSecret,
		})
		r := &Runner{Bridge: fb, DefaultAPI: "http://127.0.0.1:8080/api/plugin", DefaultAuth: "tok-1234"}
		res := r.Execute(context.Background(), RunRequest{
			Config: map[string]any{"credential_id": "cred_0123456789abcdef"},
		})
		if res.Status != "error" || res.Detail["error_code"] != "invalid_credential_kind" {
			t.Fatalf("expected invalid_credential_kind, got %+v", res)
		}
		assertNoSecretLeak(t, []string{sshSecret}, res, fb)
	})

	t.Run("rejects untrusted api_url override", func(t *testing.T) {
		fb := newFakeBridge(bridge.CredentialSecret{ID: "cred_0123456789abcdef", Kind: "pve_token", Username: "u@pam!t", Secret: "sec-1234"})
		r := &Runner{Bridge: fb, DefaultAPI: "http://127.0.0.1:8080/api/plugin", DefaultAuth: "tok-1234"}
		res := r.Execute(context.Background(), RunRequest{
			APIURL: "http://evil.example/api/plugin",
			Config: map[string]any{"credential_id": "cred_0123456789abcdef"},
		})
		if res.Status != "error" || res.Detail["error_code"] != "untrusted_callback_target" {
			t.Fatalf("expected untrusted_callback_target, got %+v", res)
		}
	})

	t.Run("dry_run has zero callback side effects", func(t *testing.T) {
		now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
		srv := startMockPVE(t, "mon@pam!ro", "dryrun-secret-5555", 960, 1000, "OK", now)
		defer srv.Close()
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())

		fb := newFakeBridge(bridge.CredentialSecret{
			ID:       "cred_0123456789abcdef",
			Kind:     "pve_token",
			Username: "mon@pam!ro",
			Secret:   "dryrun-secret-5555",
		})
		r := &Runner{
			Inspector:   &pve.Inspector{RootCAs: pool},
			Bridge:      fb,
			Now:         func() time.Time { return now },
			DefaultAPI:  "http://127.0.0.1:8080/api/plugin",
			DefaultAuth: "tok-1234",
		}
		res := r.Execute(context.Background(), RunRequest{
			DryRun: true,
			Config: map[string]any{
				"credential_id": "cred_0123456789abcdef",
				"base_url":      srv.URL,
			},
		})
		if res.Status != "ok" || len(fb.kv) != 0 || len(fb.notifies) != 0 || len(fb.monitors) != 0 {
			t.Fatalf("dry_run must have zero KV/notify/monitor side effects, got res=%+v events=%v", res, fb.events)
		}
		assertNoSecretLeak(t, []string{"dryrun-secret-5555"}, res, fb)
	})

	t.Run("slow notify never starves KV and monitor", func(t *testing.T) {
		now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
		srv := startMockPVE(t, "mon@pam!ro", "slow-secret-8888", 960, 1000, "OK", now)
		defer srv.Close()
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())

		fb := newFakeBridge(bridge.CredentialSecret{
			ID:       "cred_0123456789abcdef",
			Kind:     "pve_token",
			Username: "mon@pam!ro",
			Secret:   "slow-secret-8888",
		})
		fb.notifyDelay = 3 * time.Second
		fb.notifyErr = errors.New("notify slow")

		r := &Runner{
			Inspector:   &pve.Inspector{RootCAs: pool},
			Bridge:      fb,
			Now:         func() time.Time { return now },
			DefaultAPI:  "http://127.0.0.1:8080/api/plugin",
			DefaultAuth: "tok-1234",
		}
		ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
		defer cancel()

		res := r.Execute(ctx, RunRequest{
			Config: map[string]any{
				"credential_id": "cred_0123456789abcdef",
				"base_url":      srv.URL,
			},
		})
		if res.Status != "ok" || res.Detail["monitor_reported"] != true || fb.putKVCounter != 1 {
			t.Fatalf("expected monitor reported and Phase 1 KV written (Phase 4 skipped), got detail=%+v putKV=%d", res.Detail, fb.putKVCounter)
		}
	})
}

func TestRunnerR1_002_PendingNotificationRetryOnFailureRateLimitAndBudget(t *testing.T) {
	const tokenID = "monitor@pam!readonly"
	const tokenSecret = "pve-r2-secret-value-8888"
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	newDynamicPVE := func(initialDisk int64) (*httptest.Server, *sync.Mutex, *int64) {
		var mu sync.Mutex
		diskUsed := initialDisk
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "PVEAPIToken="+tokenID+"="+tokenSecret {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			mu.Lock()
			du := diskUsed
			mu.Unlock()
			switch r.URL.RequestURI() {
			case "/api2/json/nodes":
				_, _ = w.Write([]byte(`{"data":[{"node":"pve-01","status":"online","cpu":0.15,"mem":2048,"maxmem":8192,"uptime":12345}]}`))
			case "/api2/json/cluster/resources?type=storage":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": []map[string]any{
						{"node": "pve-01", "storage": "local-lvm", "status": "available", "disk": du, "maxdisk": 1000},
					},
				})
			case "/api2/json/cluster/tasks":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": []map[string]any{
						{"node": "pve-01", "type": "vzdump", "status": "OK", "starttime": now.Add(-2 * time.Hour).Unix(), "endtime": now.Add(-1 * time.Hour).Unix()},
					},
				})
			}
		}))
		t.Cleanup(srv.Close)
		return srv, &mu, &diskUsed
	}

	t.Run("escalation failure within cooldown retries next run then deduplicates", func(t *testing.T) {
		srv, mu, diskUsed := newDynamicPVE(900) // warn
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())

		fb := newFakeBridge(bridge.CredentialSecret{
			ID: "cred_0123456789abcdef", Kind: "pve_token", Username: tokenID, Secret: tokenSecret,
		})
		curTime := now
		r := &Runner{
			Inspector:   &pve.Inspector{RootCAs: pool},
			Bridge:      fb,
			Now:         func() time.Time { return curTime },
			DefaultAPI:  "http://127.0.0.1:18080/api/plugin",
			DefaultAuth: "tok-1234",
		}
		req := RunRequest{
			Config: map[string]any{
				"credential_id":    "cred_0123456789abcdef",
				"base_url":         srv.URL,
				"storage_warn_pct": 85,
				"storage_crit_pct": 95,
				"cooldown_minutes": 60,
				"notify_on_change": true,
			},
		}

		// Run 1: Warn delivered
		if res := r.Execute(context.Background(), req); res.Detail["notifications_sent"] != 1 {
			t.Fatalf("run1 expected warn alert sent, got %+v", res.Detail)
		}

		// Run 2 (10m later, inside cooldown): Escalate to crit (97%), notify fails with HTTP 500
		mu.Lock()
		*diskUsed = 970
		mu.Unlock()
		fb.mu.Lock()
		fb.notifyErr = errors.New("callback POST failed with HTTP 500")
		fb.mu.Unlock()
		curTime = now.Add(10 * time.Minute)
		res2 := r.Execute(context.Background(), req)
		if res2.Detail["overall_health"] != "error" || res2.Detail["monitor_reported"] != true || res2.Detail["notifications_sent"] != 0 {
			t.Fatalf("run2 expected crit observed+monitor with 0 sent, got %+v", res2.Detail)
		}

		// Run 3 (15m later, STILL inside cooldown): Notify succeeds -> retries crit alert!
		fb.mu.Lock()
		fb.notifyErr = nil
		fb.mu.Unlock()
		curTime = now.Add(15 * time.Minute)
		res3 := r.Execute(context.Background(), req)
		if res3.Detail["notifications_sent"] != 1 {
			t.Fatalf("run3 expected crit escalation retry to succeed, got %+v", res3.Detail)
		}

		// Run 4 (20m later, inside cooldown): Confirmed -> deduplicated!
		curTime = now.Add(20 * time.Minute)
		res4 := r.Execute(context.Background(), req)
		if res4.Detail["notifications_sent"] != 0 {
			t.Fatalf("run4 expected dedup after crit delivery, got %+v", res4.Detail)
		}
	})

	t.Run("recovery failure retries while staying healthy then deduplicates", func(t *testing.T) {
		srv, mu, diskUsed := newDynamicPVE(970) // crit
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())

		fb := newFakeBridge(bridge.CredentialSecret{
			ID: "cred_0123456789abcdef", Kind: "pve_token", Username: tokenID, Secret: tokenSecret,
		})
		curTime := now
		r := &Runner{
			Inspector:   &pve.Inspector{RootCAs: pool},
			Bridge:      fb,
			Now:         func() time.Time { return curTime },
			DefaultAPI:  "http://127.0.0.1:18080/api/plugin",
			DefaultAuth: "tok-1234",
		}
		req := RunRequest{
			Config: map[string]any{
				"credential_id":    "cred_0123456789abcdef",
				"base_url":         srv.URL,
				"cooldown_minutes": 60,
				"notify_on_change": true,
			},
		}

		// Run 1: Crit alert delivered
		if res := r.Execute(context.Background(), req); res.Detail["notifications_sent"] != 1 {
			t.Fatalf("run1 expected crit alert sent, got %+v", res.Detail)
		}

		// Run 2: Recovers to 40%, recovery notify fails (429)
		mu.Lock()
		*diskUsed = 400
		mu.Unlock()
		fb.mu.Lock()
		fb.notifyErr = errors.New("callback POST failed with HTTP 429")
		fb.mu.Unlock()
		curTime = now.Add(5 * time.Minute)
		res2 := r.Execute(context.Background(), req)
		if res2.Detail["overall_health"] != "ok" || res2.Detail["recoveries_sent"] != 0 || res2.Detail["monitor_reported"] != true {
			t.Fatalf("run2 expected ok+monitor with failed recovery, got %+v", res2.Detail)
		}

		// Run 3: Still healthy -> retries recovery!
		fb.mu.Lock()
		fb.notifyErr = nil
		fb.mu.Unlock()
		curTime = now.Add(10 * time.Minute)
		res3 := r.Execute(context.Background(), req)
		if res3.Detail["recoveries_sent"] != 1 {
			t.Fatalf("run3 expected recovery retry to succeed, got %+v", res3.Detail)
		}

		// Run 4: Still healthy -> no duplicate recovery
		curTime = now.Add(15 * time.Minute)
		res4 := r.Execute(context.Background(), req)
		if res4.Detail["recoveries_sent"] != 0 || res4.Detail["notifications_sent"] != 0 {
			t.Fatalf("run4 expected 0 notifications after recovery delivered, got %+v", res4.Detail)
		}
	})

	t.Run("multi-endpoint rate limit 429 and budget exhaustion deduplicate delivered endpoints and retry failed endpoints", func(t *testing.T) {
		srv1, _, _ := newDynamicPVE(960)
		srv2, _, _ := newDynamicPVE(960)
		srv3, _, _ := newDynamicPVE(960)
		pool := x509.NewCertPool()
		pool.AddCert(srv1.Certificate())
		pool.AddCert(srv2.Certificate())
		pool.AddCert(srv3.Certificate())

		fb := newFakeBridge(bridge.CredentialSecret{
			ID: "cred_0123456789abcdef", Kind: "pve_token", Username: tokenID, Secret: tokenSecret,
		})

		curTime := now
		r := &Runner{
			Inspector:   &pve.Inspector{RootCAs: pool},
			Bridge:      fb,
			Now:         func() time.Time { return curTime },
			DefaultAPI:  "http://127.0.0.1:18080/api/plugin",
			DefaultAuth: "tok-1234",
		}
		makeReq := func(baseURL string) RunRequest {
			return RunRequest{
				Config: map[string]any{
					"credential_id":    "cred_0123456789abcdef",
					"base_url":         baseURL,
					"cooldown_minutes": 60,
					"notify_on_change": true,
				},
			}
		}

		// Round 1:
		// - Endpoint 1 succeeds
		// - Endpoint 2 hits 429 rate limit
		// - Endpoint 3 exhausts notify budget (slow notify exceeds tight ctx)
		var rateLimited bool
		fb.sendNotifyFn = func(ctx context.Context, msg bridge.NotifyMessage) error {
			if rateLimited && msg.Metadata["base_url"] == srv2.URL {
				return errors.New("callback POST failed with HTTP 429")
			}
			return nil
		}

		rateLimited = true
		if res := r.Execute(context.Background(), makeReq(srv1.URL)); res.Detail["notifications_sent"] != 1 {
			t.Fatalf("ep1 run1 expected 1 sent, got %+v", res.Detail)
		}
		if res := r.Execute(context.Background(), makeReq(srv2.URL)); res.Detail["notifications_sent"] != 0 || res.Detail["monitor_reported"] != true {
			t.Fatalf("ep2 run1 expected 429 failure + monitor reported, got %+v", res.Detail)
		}

		// Endpoint 3: simulate notify budget exhaustion via tight deadline + slow notify
		fb.mu.Lock()
		fb.notifyDelay = 2 * time.Second
		fb.mu.Unlock()
		ep3Ctx, ep3Cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		res3Run1 := r.Execute(ep3Ctx, makeReq(srv3.URL))
		ep3Cancel()
		fb.mu.Lock()
		fb.notifyDelay = 0
		fb.mu.Unlock()
		if res3Run1.Detail["notifications_sent"] != 0 || res3Run1.Detail["monitor_reported"] != true {
			t.Fatalf("ep3 run1 expected budget exhaustion + monitor reported, got %+v", res3Run1.Detail)
		}

		// Round 2 (5m later, within cooldown): rate limit lifted & budget healthy
		// - Endpoint 1 MUST deduplicate (0 sent)
		// - Endpoint 2 MUST retry and succeed (1 sent)
		// - Endpoint 3 MUST retry and succeed (1 sent)
		rateLimited = false
		curTime = now.Add(5 * time.Minute)
		if res := r.Execute(context.Background(), makeReq(srv1.URL)); res.Detail["notifications_sent"] != 0 {
			t.Fatalf("ep1 run2 expected dedup, got %+v", res.Detail)
		}
		if res := r.Execute(context.Background(), makeReq(srv2.URL)); res.Detail["notifications_sent"] != 1 {
			t.Fatalf("ep2 run2 expected retry success, got %+v", res.Detail)
		}
		if res := r.Execute(context.Background(), makeReq(srv3.URL)); res.Detail["notifications_sent"] != 1 {
			t.Fatalf("ep3 run2 expected retry success, got %+v", res.Detail)
		}

		// Round 3 (10m later, within cooldown): All 3 deduplicate!
		curTime = now.Add(10 * time.Minute)
		for idx, u := range []string{srv1.URL, srv2.URL, srv3.URL} {
			if res := r.Execute(context.Background(), makeReq(u)); res.Detail["notifications_sent"] != 0 {
				t.Fatalf("ep%d run3 expected dedup, got %+v", idx+1, res.Detail)
			}
		}
	})
}

func TestRunnerR3_AntiStarvationPriorityAndFairRotation(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	cfg := config.Config{
		CooldownMinutes: 60,
		NotifyOnChange:  true,
	}

	warnReport := pve.Report{OverallHealth: pve.StatusWarn, ErrorCode: "storage_warn"}
	warnSig := buildReportSignature(warnReport)
	errReport := pve.Report{OverallHealth: pve.StatusError, ErrorCode: "storage_crit"}
	errSig := buildReportSignature(errReport)
	okReport := pve.Report{OverallHealth: pve.StatusOK}

	t.Run("unconfirmed changes strictly outrank cooldown reminders and rotate fairly by LastNotifiedAt", func(t *testing.T) {
		type candidate struct {
			id     string
			report pve.Report
			prev   alertEntry
		}
		candidates := []candidate{
			{
				id:     "reminder-newer",
				report: errReport,
				prev: alertEntry{
					Status:            pve.StatusError,
					Signature:         errSig,
					NotifiedStatus:    pve.StatusError,
					NotifiedSignature: errSig,
					LastNotifiedAt:    now.Add(-90 * time.Minute).Unix(),
				},
			},
			{
				id:     "reminder-oldest-1",
				report: errReport,
				prev: alertEntry{
					Status:            pve.StatusError,
					Signature:         errSig,
					NotifiedStatus:    pve.StatusError,
					NotifiedSignature: errSig,
					LastNotifiedAt:    now.Add(-120 * time.Minute).Unix(),
				},
			},
			{
				id:     "pending-recovery",
				report: okReport,
				prev: alertEntry{
					Status:            pve.StatusOK,
					Signature:         buildReportSignature(okReport),
					NotifiedStatus:    pve.StatusError,
					NotifiedSignature: errSig,
					LastNotifiedAt:    now.Add(-70 * time.Minute).Unix(),
				},
			},
			{
				id:     "reminder-oldest-2",
				report: errReport,
				prev: alertEntry{
					Status:            pve.StatusError,
					Signature:         errSig,
					NotifiedStatus:    pve.StatusError,
					NotifiedSignature: errSig,
					LastNotifiedAt:    now.Add(-120 * time.Minute).Unix(),
				},
			},
			{
				id:     "pending-escalation",
				report: errReport,
				prev: alertEntry{
					Status:            pve.StatusError,
					Signature:         errSig,
					NotifiedStatus:    pve.StatusWarn,
					NotifiedSignature: warnSig,
					LastNotifiedAt:    now.Add(-80 * time.Minute).Unix(),
				},
			},
			{
				id:     "never-notified-1",
				report: errReport,
				prev: alertEntry{
					Status:    pve.StatusError,
					Signature: errSig,
				},
			},
			{
				id:     "never-notified-2",
				report: errReport,
				prev: alertEntry{
					Status:    pve.StatusError,
					Signature: errSig,
				},
			},
		}

		var pending []pendingNotification
		for _, c := range candidates {
			sig := buildReportSignature(c.report)
			item, ok := buildPendingNotification(c.id, "https://"+c.id+".local:8006", c.report, sig, "summary", c.prev, cfg, now, nil)
			if !ok {
				t.Fatalf("expected candidate %s to produce a pending notification", c.id)
			}
			pending = append(pending, item)
		}

		sortPendingNotifications(pending)

		want := []string{
			"never-notified-1",
			"never-notified-2",
			"pending-escalation",
			"pending-recovery",
			"reminder-oldest-1",
			"reminder-oldest-2",
			"reminder-newer",
		}
		if len(pending) != len(want) {
			t.Fatalf("unexpected pending length: got %d, want %d", len(pending), len(want))
		}
		for i, w := range want {
			if pending[i].endpointKey != w {
				t.Fatalf("idx %d: got %q, want %q", i, pending[i].endpointKey, w)
			}
		}
	})

	t.Run("multi-endpoint sync cooldown expiry rotates fairly under 10-per-run quota", func(t *testing.T) {
		ids := make([]string, 12)
		state := make(map[string]alertEntry, 12)
		for i := 0; i < 12; i++ {
			ids[i] = "pve-" + strconv.Itoa(i+1)
		}

		runRound := func(ts time.Time) (attempted []string, delivered []string) {
			var pending []pendingNotification
			for _, id := range ids {
				prev := state[id]
				item, ok := buildPendingNotification(id, "https://"+id+".local:8006", errReport, errSig, "summary", prev, cfg, ts, nil)
				if ok {
					pending = append(pending, item)
				}
				effStatus, effSig := effectiveNotifiedState(prev)
				state[id] = alertEntry{
					Status:            errReport.OverallHealth,
					Signature:         errSig,
					LastCheckedAt:     ts.Unix(),
					NotifiedStatus:    effStatus,
					NotifiedSignature: effSig,
					LastNotifiedAt:    prev.LastNotifiedAt,
				}
			}
			sortPendingNotifications(pending)
			for idx, item := range pending {
				attempted = append(attempted, item.endpointKey)
				if idx >= 10 {
					continue // simulated HTTP 429 rate limit
				}
				delivered = append(delivered, item.endpointKey)
				entry := state[item.endpointKey]
				entry.NotifiedStatus = entry.Status
				entry.NotifiedSignature = entry.Signature
				entry.LastNotifiedAt = ts.Unix()
				state[item.endpointKey] = entry
			}
			return attempted, delivered
		}

		assertSliceEqual := func(label string, got, want []string) {
			t.Helper()
			if len(got) != len(want) {
				t.Fatalf("%s length mismatch: got %d (%v), want %d (%v)", label, len(got), got, len(want), want)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("%s mismatch at idx %d: got %q, want %q", label, i, got[i], want[i])
				}
			}
		}

		att1, del1 := runRound(now)
		assertSliceEqual("round1 attempted", att1, ids)
		assertSliceEqual("round1 delivered", del1, ids[:10])

		att2, del2 := runRound(now.Add(61 * time.Minute))
		wantAtt2 := append(append([]string(nil), ids[10], ids[11]), ids[:10]...)
		wantDel2 := append(append([]string(nil), ids[10], ids[11]), ids[:8]...)
		assertSliceEqual("round2 attempted", att2, wantAtt2)
		assertSliceEqual("round2 delivered", del2, wantDel2)

		att3, del3 := runRound(now.Add(122 * time.Minute))
		wantAtt3 := make([]string, 0, 12)
		wantAtt3 = append(wantAtt3, ids[8], ids[9])
		wantAtt3 = append(wantAtt3, ids[:8]...)
		wantAtt3 = append(wantAtt3, ids[10], ids[11])
		wantDel3 := append(append([]string(nil), ids[8], ids[9]), ids[:8]...)
		assertSliceEqual("round3 attempted", att3, wantAtt3)
		assertSliceEqual("round3 delivered", del3, wantDel3)
	})
}
