package runner

import (
	"context"
	"encoding/json"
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
	mu            sync.Mutex
	kv            map[string]string
	puts          int
	notifs        []bridge.NotifyMessage
	reports       []bridge.MonitorReport
	calls         []string
	notifyDelay   time.Duration
	notifyCancels int
}

func newFakeBridge() *fakeBridge {
	return &fakeBridge{kv: map[string]string{}}
}

func (f *fakeBridge) GetKV(ctx context.Context, key string) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "GetKV")
	v, ok := f.kv[key]
	return v, ok, nil
}

func (f *fakeBridge) PutKV(ctx context.Context, key, value string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "PutKV")
	f.kv[key] = value
	f.puts++
	return nil
}

func (f *fakeBridge) SendNotify(ctx context.Context, msg bridge.NotifyMessage) error {
	f.mu.Lock()
	delay := f.notifyDelay
	f.calls = append(f.calls, "SendNotify")
	f.mu.Unlock()

	if delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			f.mu.Lock()
			f.notifyCancels++
			f.mu.Unlock()
			return ctx.Err()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		f.mu.Lock()
		f.notifyCancels++
		f.mu.Unlock()
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.notifs = append(f.notifs, msg)
	return nil
}

func (f *fakeBridge) ReportMonitor(ctx context.Context, rep bridge.MonitorReport) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "ReportMonitor")
	f.reports = append(f.reports, rep)
	return nil
}

func TestRunnerCooldownRecoveryIndependentTargetsAndDryRun(t *testing.T) {
	var failA, failB atomic.Bool
	failA.Store(true)
	failB.Store(true)

	mux := http.NewServeMux()
	mux.HandleFunc("/svc-a", func(w http.ResponseWriter, r *http.Request) {
		if failA.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/svc-b", func(w http.ResponseWriter, r *http.Request) {
		if failB.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	fb := newFakeBridge()
	now := time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC)
	r := &Runner{
		Checker: checker.New(),
		Bridge:  fb,
		Now:     func() time.Time { return now },
	}

	baseCfg := map[string]any{
		"targets":               ts.URL + "/svc-a, " + ts.URL + "/svc-b",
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

	// 2. First real run: both fail -> 2 independent alerts, 2 distinct hashed keys in KV
	res1 := r.Execute(context.Background(), RunRequest{Trigger: "schedule", Config: baseCfg})
	if res1.Detail["overall_health"] != "error" {
		t.Fatalf("expected error overall_health, got %+v", res1.Detail)
	}
	if len(fb.notifs) != 2 || fb.puts < 1 || len(fb.reports) != 1 {
		t.Fatalf("unexpected first run side effects: notifs=%d puts=%d reports=%d", len(fb.notifs), fb.puts, len(fb.reports))
	}
	var st alertState
	if err := json.Unmarshal([]byte(fb.kv[kvStateKey]), &st); err != nil {
		t.Fatalf("unmarshal alert state: %v", err)
	}
	if len(st.Targets) != 2 {
		t.Fatalf("expected 2 independent KV state keys, got %+v", st.Targets)
	}
	for k := range st.Targets {
		if len(k) != 64 || strings.Contains(k, "http") {
			t.Fatalf("expected 64-char hashed KV state key decoupled from URL, got %q", k)
		}
	}

	// 3. Within cooldown: svc-a recovers while svc-b stays failing -> only svc-a sends recovery, svc-b stays muted
	failA.Store(false)
	now = now.Add(10 * time.Minute)
	res2 := r.Execute(context.Background(), RunRequest{Trigger: "schedule", Config: baseCfg})
	if res2.Detail["overall_health"] != "error" {
		t.Fatalf("expected error while svc-b still fails, got %+v", res2.Detail)
	}
	if len(fb.notifs) != 3 || fb.notifs[2].Severity != "info" || !strings.Contains(fb.notifs[2].Title, "/svc-a") {
		t.Fatalf("expected only svc-a recovery notification, got %+v", fb.notifs)
	}

	// 4. After cooldown (35 min from initial alert): svc-b re-notifies; svc-a stays quiet
	now = now.Add(25 * time.Minute)
	_ = r.Execute(context.Background(), RunRequest{Trigger: "schedule", Config: baseCfg})
	if len(fb.notifs) != 4 || fb.notifs[3].Severity != "error" || !strings.Contains(fb.notifs[3].Title, "/svc-b") {
		t.Fatalf("expected svc-b re-notify after cooldown, got %+v", fb.notifs)
	}

	// 5. svc-b recovers -> sends recovery notification and clears KV
	failB.Store(false)
	now = now.Add(5 * time.Minute)
	resRec := r.Execute(context.Background(), RunRequest{Trigger: "schedule", Config: baseCfg})
	if resRec.Detail["overall_health"] != "ok" {
		t.Fatalf("expected ok after full recovery, got %+v", resRec.Detail)
	}
	if len(fb.notifs) != 5 || fb.notifs[4].Severity != "info" || !strings.Contains(fb.notifs[4].Title, "/svc-b") {
		t.Fatalf("expected svc-b recovery notification, got %+v", fb.notifs)
	}
}

func TestRunnerProbeBudgetReservesCallbacks(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/hang1", func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	mux.HandleFunc("/hang2", func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	fb := newFakeBridge()
	r := &Runner{
		Checker: checker.New(),
		Bridge:  fb,
	}

	parentCtx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()

	res := r.Execute(parentCtx, RunRequest{
		Trigger: "schedule",
		Config: map[string]any{
			"targets":               ts.URL + "/ok, " + ts.URL + "/hang1, " + ts.URL + "/hang2",
			"expected_status":       float64(200),
			"warn_latency_ms":       float64(1500),
			"timeout_seconds":       float64(5),
			"cooldown_minutes":      float64(30),
			"notify_on_alert":       true,
			"allow_private_targets": true,
		},
	})

	if res.Status != "ok" {
		t.Fatalf("expected RunResult status=ok, got %+v", res)
	}
	if parentCtx.Err() != nil {
		t.Fatalf("parent context should still be valid for callbacks, got err=%v", parentCtx.Err())
	}
	targets, ok := res.Detail["targets"].([]checker.TargetResult)
	if !ok || len(targets) != 3 {
		t.Fatalf("expected 3 target results, got %+v", res.Detail["targets"])
	}

	okCount := 0
	budgetExceededCount := 0
	for _, tr := range targets {
		switch {
		case strings.HasSuffix(tr.Target, "/ok") && tr.Status == checker.StatusOK:
			okCount++
		case (strings.HasSuffix(tr.Target, "/hang1") || strings.HasSuffix(tr.Target, "/hang2")) &&
			tr.Status == checker.StatusError && tr.ErrorCode == "probe_budget_exceeded":
			budgetExceededCount++
		default:
			t.Fatalf("unexpected target result: %+v", tr)
		}
	}
	if okCount != 1 || budgetExceededCount != 2 {
		t.Fatalf("unexpected counts ok=%d budgetExceeded=%d", okCount, budgetExceededCount)
	}
	if fb.puts < 1 || len(fb.notifs) != 2 || len(fb.reports) != 1 {
		t.Fatalf("expected KV write, 2 alerts, and 1 monitor report to succeed; got puts=%d notifs=%d reports=%d warnings=%v",
			fb.puts, len(fb.notifs), len(fb.reports), res.Detail["callback_warnings"])
	}
	if reported, _ := res.Detail["monitor_reported"].(bool); !reported {
		t.Fatalf("expected monitor_reported=true, got %+v", res.Detail)
	}
	if warns, exists := res.Detail["callback_warnings"]; exists {
		t.Fatalf("expected no callback_warnings, got %v", warns)
	}
}

func TestRunnerSlowNotifyDoesNotStarveKVAndMonitors(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/hang1", func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	mux.HandleFunc("/hang2", func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	fb := newFakeBridge()
	fb.notifyDelay = 5 * time.Second // Intentionally exceeds remaining callback budget.
	now := time.Date(2026, 12, 30, 2, 0, 0, 0, time.UTC)

	r := &Runner{
		Checker: checker.New(),
		Bridge:  fb,
		Now:     func() time.Time { return now },
	}

	cfg := map[string]any{
		"targets":               ts.URL + "/ok, " + ts.URL + "/hang1, " + ts.URL + "/hang2",
		"expected_status":       float64(200),
		"warn_latency_ms":       float64(1500),
		"timeout_seconds":       float64(5),
		"cooldown_minutes":      float64(30),
		"notify_on_alert":       true,
		"allow_private_targets": true,
	}

	start := time.Now()
	parentCtx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()

	res := r.Execute(parentCtx, RunRequest{
		Trigger: "schedule",
		Config:  cfg,
	})
	elapsed := time.Since(start)

	if res.Status != "ok" {
		t.Fatalf("expected RunResult status=ok, got %+v", res)
	}
	if parentCtx.Err() != nil {
		t.Fatalf("expected Execute to finish before parent deadline, got err=%v elapsed=%v", parentCtx.Err(), elapsed)
	}
	if elapsed >= 800*time.Millisecond {
		t.Fatalf("expected Execute to return within parent budget (<800ms), got %v", elapsed)
	}
	if fb.puts != 1 {
		t.Fatalf("expected phase-1 PutKV to succeed exactly once (without phase-2 since notify timed out), got puts=%d", fb.puts)
	}
	if len(fb.reports) != 1 {
		t.Fatalf("expected ReportMonitor to succeed despite slow notify, got %d reports", len(fb.reports))
	}
	if reported, _ := res.Detail["monitor_reported"].(bool); !reported {
		t.Fatalf("expected monitor_reported=true, got %+v", res.Detail)
	}
	if fb.notifyCancels < 1 || len(fb.notifs) != 0 {
		t.Fatalf("expected slow notify to be canceled on schedule with 0 delivered, got cancels=%d notifs=%d", fb.notifyCancels, len(fb.notifs))
	}

	// Verify strict callback ordering: GetKV -> PutKV -> ReportMonitor -> SendNotify.
	expectedPrefix := []string{"GetKV", "PutKV", "ReportMonitor", "SendNotify"}
	if len(fb.calls) < len(expectedPrefix) {
		t.Fatalf("unexpected callback sequence: %v", fb.calls)
	}
	for i, want := range expectedPrefix {
		if fb.calls[i] != want {
			t.Fatalf("callback order mismatch at %d: want %s, got %v", i, want, fb.calls)
		}
	}

	// Verify KV persisted core fault status WITHOUT falsely stamping LastNotifiedAt (no false cooldown).
	var st alertState
	if err := json.Unmarshal([]byte(fb.kv[kvStateKey]), &st); err != nil {
		t.Fatalf("unmarshal persisted kv state: %v", err)
	}
	if len(st.Targets) != 2 {
		t.Fatalf("expected 2 persisted fault entries in KV, got %+v", st.Targets)
	}
	for k, entry := range st.Targets {
		if entry.Status != checker.StatusError || entry.LastNotifiedAt != 0 {
			t.Fatalf("expected persisted error with LastNotifiedAt=0 for %s, got %+v", k, entry)
		}
	}

	// Subsequent run with healthy fast notify must still deliver alerts (cooldown was not swallowed).
	fb.mu.Lock()
	fb.notifyDelay = 0
	fb.mu.Unlock()
	now = now.Add(2 * time.Minute)
	res2 := r.Execute(context.Background(), RunRequest{
		Trigger: "schedule",
		Config: map[string]any{
			"targets":               ts.URL + "/ok, " + ts.URL + "/hang1, " + ts.URL + "/hang2",
			"expected_status":       float64(200),
			"warn_latency_ms":       float64(1500),
			"timeout_seconds":       float64(1),
			"cooldown_minutes":      float64(30),
			"notify_on_alert":       true,
			"allow_private_targets": true,
		},
	})
	if res2.Status != "ok" || len(fb.notifs) != 2 {
		t.Fatalf("expected retry run to deliver 2 alerts after prior notify timeout, got status=%s notifs=%d", res2.Status, len(fb.notifs))
	}
}
