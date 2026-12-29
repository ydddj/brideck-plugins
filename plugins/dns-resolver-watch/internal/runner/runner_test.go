package runner

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brideck/brideck-plugins/plugins/dns-resolver-watch/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/dns-resolver-watch/internal/checker"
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

func (f *fakeBridge) GetKV(ctx context.Context, key string) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.kv[key]
	return v, ok, nil
}

func (f *fakeBridge) PutKV(ctx context.Context, key, value string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kv[key] = value
	f.puts++
	return nil
}

func (f *fakeBridge) SendNotify(ctx context.Context, msg bridge.NotifyMessage) error {
	if err := ctx.Err(); err != nil {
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
	f.reports = append(f.reports, rep)
	return nil
}

type toggleDNSServer struct {
	conn net.PacketConn
	addr string
	mu   sync.Mutex
	fail bool
	done chan struct{}
}

func startToggleDNS(t *testing.T, initialFail bool) *toggleDNSServer {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	s := &toggleDNSServer{
		conn: pc,
		addr: pc.LocalAddr().String(),
		fail: initialFail,
		done: make(chan struct{}),
	}
	go func() {
		defer close(s.done)
		buf := make([]byte, 1500)
		for {
			n, remote, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := buf[:n]
			if len(req) < 12 {
				continue
			}
			off := 12
			for off < len(req) && req[off] != 0 {
				off += int(req[off]) + 1
			}
			if off+5 > len(req) {
				continue
			}
			qEnd := off + 5

			s.mu.Lock()
			shouldFail := s.fail
			s.mu.Unlock()

			out := make([]byte, 12)
			copy(out[0:2], req[0:2])
			binary.BigEndian.PutUint16(out[4:6], 1)
			if shouldFail {
				binary.BigEndian.PutUint16(out[2:4], 0x8183) // NXDOMAIN
				out = append(out, req[12:qEnd]...)
			} else {
				binary.BigEndian.PutUint16(out[2:4], 0x8180)
				binary.BigEndian.PutUint16(out[6:8], 1)
				out = append(out, req[12:qEnd]...)
				ans := []byte{
					0xC0, 0x0C,
					0x00, 0x01,
					0x00, 0x01,
					0x00, 0x00, 0x00, 0x3C,
					0x00, 0x04,
					93, 184, 216, 34,
				}
				out = append(out, ans...)
			}
			_, _ = pc.WriteTo(out, remote)
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		<-s.done
	})
	return s
}

func TestRunnerCooldownRecoveryAndDryRun(t *testing.T) {
	dnsSrv := startToggleDNS(t, true)
	fb := newFakeBridge()
	now := time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC)

	r := &Runner{
		Checker: checker.New(),
		Bridge:  fb,
		Now:     func() time.Time { return now },
	}

	baseCfg := map[string]any{
		"resolvers":               dnsSrv.addr,
		"domains":                 "service.example",
		"record_type":             "A",
		"warn_latency_ms":         float64(500),
		"timeout_seconds":         float64(2),
		"cooldown_minutes":        float64(30),
		"notify_on_alert":         true,
		"allow_private_resolvers": true,
	}

	// 1. dry_run=true -> zero KV writes, zero notifications, zero monitor reports
	dryRes := r.Execute(context.Background(), RunRequest{
		Trigger: "dry_run",
		DryRun:  true,
		Config:  baseCfg,
	})
	if dryRes.Status != "ok" {
		t.Fatalf("dry_run status=%q summary=%q", dryRes.Status, dryRes.Summary)
	}
	if fb.puts != 0 || len(fb.notifs) != 0 || len(fb.reports) != 0 {
		t.Fatalf("dry_run must have zero side effects: puts=%d notifs=%d reports=%d", fb.puts, len(fb.notifs), len(fb.reports))
	}

	// 2. First real run with failing DNS -> 1 alert notification, 1 KV write, 1 monitor report
	res1 := r.Execute(context.Background(), RunRequest{Trigger: "schedule", Config: baseCfg})
	if res1.Status != "ok" || res1.Detail["overall_health"] != "error" {
		t.Fatalf("unexpected first run result: %+v", res1)
	}
	if len(fb.notifs) != 1 || fb.notifs[0].Severity != "error" || fb.puts != 1 || len(fb.reports) != 1 {
		t.Fatalf("unexpected first run side effects: notifs=%+v puts=%d reports=%d", fb.notifs, fb.puts, len(fb.reports))
	}

	// 3. Second run within cooldown (10 min later) -> deduplicated (no new notification)
	now = now.Add(10 * time.Minute)
	_ = r.Execute(context.Background(), RunRequest{Trigger: "schedule", Config: baseCfg})
	if len(fb.notifs) != 1 {
		t.Fatalf("expected cooldown deduplication, got %d notifications", len(fb.notifs))
	}

	// 4. Third run after cooldown (35 min after first alert) -> re-notifies
	now = now.Add(25 * time.Minute)
	_ = r.Execute(context.Background(), RunRequest{Trigger: "schedule", Config: baseCfg})
	if len(fb.notifs) != 2 {
		t.Fatalf("expected alert re-notification after cooldown, got %d", len(fb.notifs))
	}

	// 5. DNS recovers -> sends recovery info notification and clears KV entry
	dnsSrv.mu.Lock()
	dnsSrv.fail = false
	dnsSrv.mu.Unlock()
	now = now.Add(5 * time.Minute)

	resRec := r.Execute(context.Background(), RunRequest{Trigger: "schedule", Config: baseCfg})
	if resRec.Detail["overall_health"] != "ok" {
		t.Fatalf("expected recovery overall_health=ok, got %+v", resRec.Detail)
	}
	if len(fb.notifs) != 3 || fb.notifs[2].Severity != "info" || !strings.Contains(fb.notifs[2].Title, "恢复") {
		t.Fatalf("expected recovery notification, got %+v", fb.notifs)
	}
}

func TestRunnerProbeBudgetReservesCallbacks(t *testing.T) {
	// Blackhole UDP socket that never replies, forcing probe timeout beyond parent budget.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blackhole udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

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
			"resolvers":               pc.LocalAddr().String(),
			"domains":                 "a.example, b.example, c.example",
			"record_type":             "A",
			"timeout_seconds":         float64(5),
			"cooldown_minutes":        float64(30),
			"notify_on_alert":         true,
			"allow_private_resolvers": true,
		},
	})

	if res.Status != "ok" {
		t.Fatalf("expected RunResult status=ok, got %+v", res)
	}
	if parentCtx.Err() != nil {
		t.Fatalf("parent context should still be valid after probe cutoff, got err=%v", parentCtx.Err())
	}
	probes, ok := res.Detail["probes"].([]checker.ProbeResult)
	if !ok || len(probes) != 3 {
		t.Fatalf("expected 3 probes, got %+v", res.Detail["probes"])
	}
	for _, p := range probes {
		if p.Status != checker.StatusError || p.ErrorCode != "probe_budget_exceeded" {
			t.Fatalf("expected probe_budget_exceeded for %s, got %+v", p.Target, p)
		}
	}
	if fb.puts != 1 || len(fb.notifs) != 3 || len(fb.reports) != 1 {
		t.Fatalf("expected KV write, 3 alerts, and 1 monitor report to succeed; got puts=%d notifs=%d reports=%d warnings=%v",
			fb.puts, len(fb.notifs), len(fb.reports), res.Detail["callback_warnings"])
	}
	if reported, _ := res.Detail["monitor_reported"].(bool); !reported {
		t.Fatalf("expected monitor_reported=true, got %+v", res.Detail)
	}
	if warns, exists := res.Detail["callback_warnings"]; exists {
		t.Fatalf("expected no callback_warnings, got %v", warns)
	}
}
