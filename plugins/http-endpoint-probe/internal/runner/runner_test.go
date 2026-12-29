package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brideck/brideck-plugins/plugins/http-endpoint-probe/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/http-endpoint-probe/internal/checker"
)

type fakeBridge struct {
	mu      sync.Mutex
	kv      map[string]string
	puts    int
	notifs  []bridge.NotifyMessage
	reports []bridge.MonitorReport
}

func newFakeBridge() *fakeBridge {
	return &fakeBridge{kv: map[string]string{}}
}

func (f *fakeBridge) GetKV(_ context.Context, key string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.kv[key]
	return v, ok, nil
}

func (f *fakeBridge) PutKV(_ context.Context, key, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kv[key] = value
	f.puts++
	return nil
}

func (f *fakeBridge) SendNotify(_ context.Context, msg bridge.NotifyMessage) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.notifs = append(f.notifs, msg)
	return nil
}

func (f *fakeBridge) ReportMonitor(_ context.Context, rep bridge.MonitorReport) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports = append(f.reports, rep)
	return nil
}

func TestRunnerCooldownRecoveryDryRunAndRedaction(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(ts.Close)

	fb := newFakeBridge()
	now := time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC)
	r := &Runner{
		Checker: checker.New(),
		Bridge:  fb,
		Now:     func() time.Time { return now },
	}

	baseCfg := map[string]any{
		"targets":               ts.URL + "/healthz?token=topsecret123&env=test",
		"expected_status":       float64(200),
		"warn_latency_ms":       float64(1500),
		"timeout_seconds":       float64(5),
		"follow_redirects":      false,
		"cooldown_minutes":      float64(30),
		"notify_on_alert":       true,
		"allow_private_targets": true,
	}

	// 1. dry_run -> zero KV writes, zero notifications, zero monitor reports
	dryRes := r.Execute(context.Background(), RunRequest{Trigger: "dry_run", DryRun: true, Config: baseCfg})
	if dryRes.Status != "ok" {
		t.Fatalf("dry_run failed: %+v", dryRes)
	}
	if fb.puts != 0 || len(fb.notifs) != 0 || len(fb.reports) != 0 {
		t.Fatalf("dry_run caused side effects: puts=%d notifs=%d reports=%d", fb.puts, len(fb.notifs), len(fb.reports))
	}

	// 2. First real run failing -> 1 error alert (and secret query redacted), 1 KV write, 1 monitor report
	res1 := r.Execute(context.Background(), RunRequest{Trigger: "schedule", Config: baseCfg})
	if res1.Detail["overall_health"] != "error" {
		t.Fatalf("expected error overall_health, got %+v", res1.Detail)
	}
	if len(fb.notifs) != 1 || fb.notifs[0].Severity != "error" || fb.puts != 1 || len(fb.reports) != 1 {
		t.Fatalf("unexpected side effects: notifs=%+v puts=%d reports=%d", fb.notifs, fb.puts, len(fb.reports))
	}
	if strings.Contains(fb.notifs[0].Title, "topsecret123") || strings.Contains(fb.notifs[0].Summary, "topsecret123") {
		t.Fatalf("notification leaked query secret: %+v", fb.notifs[0])
	}

	// 3. Within cooldown -> deduplicated
	now = now.Add(15 * time.Minute)
	_ = r.Execute(context.Background(), RunRequest{Trigger: "schedule", Config: baseCfg})
	if len(fb.notifs) != 1 {
		t.Fatalf("expected cooldown dedup, got %d notifs", len(fb.notifs))
	}

	// 4. After cooldown -> re-notifies
	now = now.Add(20 * time.Minute)
	_ = r.Execute(context.Background(), RunRequest{Trigger: "schedule", Config: baseCfg})
	if len(fb.notifs) != 2 {
		t.Fatalf("expected re-notify after cooldown, got %d notifs", len(fb.notifs))
	}

	// 5. Recovery -> sends info notification
	fail.Store(false)
	now = now.Add(5 * time.Minute)
	resRec := r.Execute(context.Background(), RunRequest{Trigger: "schedule", Config: baseCfg})
	if resRec.Detail["overall_health"] != "ok" {
		t.Fatalf("expected ok after recovery, got %+v", resRec.Detail)
	}
	if len(fb.notifs) != 3 || fb.notifs[2].Severity != "info" || !strings.Contains(fb.notifs[2].Title, "恢复") {
		t.Fatalf("expected recovery notification, got %+v", fb.notifs)
	}
}
