package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/brideck/brideck-plugins/plugins/http-endpoint-probe/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/http-endpoint-probe/internal/checker"
	"github.com/brideck/brideck-plugins/plugins/http-endpoint-probe/internal/config"
	"github.com/brideck/brideck-plugins/plugins/http-endpoint-probe/internal/redact"
)

const (
	PluginID       = "http-endpoint-probe"
	PluginVersion  = "1.0.0"
	kvStateKey     = "alert_state"
	maxConcurrency = 16
)

// RunRequest matches the BriDeck external plugin execution payload.
type RunRequest struct {
	Trigger  string         `json:"trigger"`
	DryRun   bool           `json:"dry_run"`
	Config   map[string]any `json:"config"`
	TraceID  string         `json:"trace_id,omitempty"`
	APIURL   string         `json:"api_url,omitempty"`
	APIToken string         `json:"api_token,omitempty"`
}

// RunResult matches BriDeck Core's plugin.RunResult contract.
type RunResult struct {
	Status  string         `json:"status"`
	Summary string         `json:"summary"`
	Detail  map[string]any `json:"detail,omitempty"`
}

// Runner executes HTTP/HTTPS endpoint probes and optional BriDeck Core callbacks.
type Runner struct {
	Checker     *checker.Checker
	Bridge      bridge.Client
	Now         func() time.Time
	DefaultAPI  string
	DefaultAuth string
}

type alertEntry struct {
	Status         string `json:"status"`
	LastNotifiedAt int64  `json:"last_notified_at"`
}

type alertState struct {
	Targets map[string]alertEntry `json:"targets"`
}

func (r *Runner) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) checker() *checker.Checker {
	if r != nil && r.Checker != nil {
		return r.Checker
	}
	return checker.New()
}

// Execute validates config, probes all HTTP/HTTPS targets, runs callbacks (unless dry_run), and returns RunResult.
func (r *Runner) Execute(ctx context.Context, req RunRequest) RunResult {
	secrets := []string{req.APIToken, r.DefaultAuth}
	if pt, ok := req.Config["plugin_token"].(string); ok && pt != "" {
		secrets = append(secrets, pt)
	}

	cfg, err := config.ParseAndValidate(req.Config)
	if err != nil {
		return RunResult{
			Status:  "error",
			Summary: "配置校验失败：" + redact.Sanitize(err.Error(), secrets...),
			Detail: map[string]any{
				"error":   redact.Sanitize(err.Error(), secrets...),
				"dry_run": req.DryRun,
			},
		}
	}

	probeCtx, probeCancel := deriveProbeContext(ctx, req.DryRun)
	results := r.checkAll(ctx, probeCtx, cfg)
	probeCancel()
	counts := map[string]int{
		"total": len(results),
		"ok":    0,
		"warn":  0,
		"error": 0,
	}
	overallHealth := checker.StatusOK
	for _, res := range results {
		counts[res.Status]++
		if severityRank(res.Status) > severityRank(overallHealth) {
			overallHealth = res.Status
		}
	}

	now := r.now().UTC()
	summary := fmt.Sprintf(
		"共探活 %d 个 HTTP/HTTPS 端点（期望 %d）：正常 %d，慢响应 %d，异常 %d",
		counts["total"], cfg.ExpectedStatus, counts["ok"], counts["warn"], counts["error"],
	)

	var (
		notificationsSent     int
		recoveriesSent        int
		monitorReported       bool
		callbackWarnings      []string
		callbackSkippedReason string
	)

	if !req.DryRun {
		client, skipReason, clientErr := r.resolveBridge(req)
		if skipReason != "" {
			callbackSkippedReason = skipReason
		} else if clientErr != nil {
			callbackWarnings = append(callbackWarnings, redact.Sanitize(clientErr.Error(), secrets...))
		} else if client != nil {
			nSent, rSent, warns := r.processAlerts(ctx, client, cfg, results, now, secrets)
			notificationsSent = nSent
			recoveriesSent = rSent
			callbackWarnings = append(callbackWarnings, warns...)

			report := bridge.MonitorReport{
				PluginID:      PluginID,
				OverallHealth: overallHealth,
				Summary:       summary,
				CheckedAt:     now.Format(time.RFC3339),
				Counts:        counts,
			}
			if err := client.ReportMonitor(ctx, report); err != nil {
				callbackWarnings = append(callbackWarnings, "monitors/report 失败: "+redact.Sanitize(err.Error(), secrets...))
			} else {
				monitorReported = true
			}
		}
	}

	detail := map[string]any{
		"plugin_id":          PluginID,
		"version":            PluginVersion,
		"trigger":            req.Trigger,
		"dry_run":            req.DryRun,
		"expected_status":    cfg.ExpectedStatus,
		"overall_health":     overallHealth,
		"checked_at":         now.Format(time.RFC3339),
		"counts":             counts,
		"targets":            results,
		"notifications_sent": notificationsSent,
		"recoveries_sent":    recoveriesSent,
		"monitor_reported":   monitorReported,
	}
	if callbackSkippedReason != "" {
		detail["callback_skipped_reason"] = callbackSkippedReason
	}
	if len(callbackWarnings) > 0 {
		detail["callback_warnings"] = callbackWarnings
	}

	return RunResult{
		Status:  "ok",
		Summary: summary,
		Detail:  detail,
	}
}

func (r *Runner) resolveBridge(req RunRequest) (bridge.Client, string, error) {
	if r.Bridge != nil {
		return r.Bridge, "", nil
	}
	apiURL := strings.TrimSpace(req.APIURL)
	if apiURL == "" {
		apiURL = strings.TrimSpace(r.DefaultAPI)
	}
	apiToken := strings.TrimSpace(req.APIToken)
	if apiToken == "" {
		apiToken = strings.TrimSpace(r.DefaultAuth)
	}
	if apiURL == "" {
		return nil, "", nil
	}
	if apiToken == "" {
		return nil, "missing_plugin_token", nil
	}
	c, err := bridge.NewHTTPClient(apiURL, apiToken)
	return c, "", err
}

func deriveProbeContext(ctx context.Context, dryRun bool) (context.Context, context.CancelFunc) {
	if dryRun {
		return ctx, func() {}
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return ctx, func() {}
	}
	remaining := time.Until(deadline)
	reserve := computeCallbackReserve(remaining)
	if reserve <= 0 {
		return ctx, func() {}
	}
	return context.WithDeadline(ctx, deadline.Add(-reserve))
}

func computeCallbackReserve(remaining time.Duration) time.Duration {
	if remaining <= 0 {
		return 0
	}
	if remaining >= 6*time.Second {
		reserve := remaining / 3
		if reserve < 3*time.Second {
			reserve = 3 * time.Second
		}
		if reserve > 4*time.Second {
			reserve = 4 * time.Second
		}
		return reserve
	}
	return remaining / 2
}

func stateKeyForResult(res checker.TargetResult) string {
	if res.StateKey != "" {
		return res.StateKey
	}
	sum := sha256.Sum256([]byte(res.Target))
	return hex.EncodeToString(sum[:])
}

func (r *Runner) checkAll(parentCtx, probeCtx context.Context, cfg config.Config) []checker.TargetResult {
	results := make([]checker.TargetResult, len(cfg.Targets))
	sem := make(chan struct{}, maxConcurrency)
	var wg sync.WaitGroup
	chk := r.checker()

	for i, target := range cfg.Targets {
		wg.Add(1)
		go func(idx int, t config.Target) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-probeCtx.Done():
				code := "canceled"
				msg := "inspection canceled"
				if parentCtx.Err() == nil && probeCtx.Err() == context.DeadlineExceeded {
					code = "probe_budget_exceeded"
					msg = "probe phase budget exceeded before completion"
				}
				results[idx] = checker.TargetResult{
					StateKey:     t.StateKey,
					Target:       t.DisplayURL,
					ExpectedCode: cfg.ExpectedStatus,
					Status:       checker.StatusError,
					ErrorCode:    code,
					Error:        msg,
				}
				return
			}
			res := chk.CheckTarget(probeCtx, t, cfg)
			if res.Status == checker.StatusError && parentCtx.Err() == nil && probeCtx.Err() == context.DeadlineExceeded {
				if res.ErrorCode == "timeout" || res.ErrorCode == "request_failed" || res.ErrorCode == "body_read_failed" || res.ErrorCode == "canceled" {
					res.ErrorCode = "probe_budget_exceeded"
					res.Error = "probe phase budget exceeded before completion"
				}
			}
			results[idx] = res
		}(i, target)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		if results[i].Target == results[j].Target {
			return results[i].StateKey < results[j].StateKey
		}
		return results[i].Target < results[j].Target
	})
	return results
}

func (r *Runner) processAlerts(
	ctx context.Context,
	client bridge.Client,
	cfg config.Config,
	results []checker.TargetResult,
	now time.Time,
	secrets []string,
) (int, int, []string) {
	var warnings []string
	state := alertState{Targets: map[string]alertEntry{}}

	rawState, found, err := client.GetKV(ctx, kvStateKey)
	if err != nil {
		warnings = append(warnings, "kv 读取失败: "+redact.Sanitize(err.Error(), secrets...))
	} else if found && strings.TrimSpace(rawState) != "" {
		if err := json.Unmarshal([]byte(rawState), &state); err != nil {
			warnings = append(warnings, "kv 状态解析失败，已重置状态")
			state = alertState{Targets: map[string]alertEntry{}}
		}
		if state.Targets == nil {
			state.Targets = map[string]alertEntry{}
		}
	}

	activeSet := make(map[string]struct{}, len(results))
	cooldown := time.Duration(cfg.CooldownMinutes) * time.Minute
	notificationsSent := 0
	recoveriesSent := 0
	stateChanged := false

	for _, res := range results {
		stateKey := stateKeyForResult(res)
		activeSet[stateKey] = struct{}{}
		prev, hadPrev := state.Targets[stateKey]

		if res.Status == checker.StatusOK {
			if hadPrev && prev.Status != checker.StatusOK {
				if cfg.NotifyOnAlert {
					msg := bridge.NotifyMessage{
						Title:     fmt.Sprintf("[恢复] HTTP 端点探活：%s", res.Target),
						Summary:   formatRecoveryBody(res),
						Severity:  "info",
						EventType: "http_probe_recovered",
						Metadata: map[string]string{
							"target": res.Target,
							"status": res.Status,
						},
					}
					if err := client.SendNotify(ctx, msg); err != nil {
						warnings = append(warnings, "恢复通知发送失败: "+redact.Sanitize(err.Error(), secrets...))
						continue
					}
					recoveriesSent++
				}
				delete(state.Targets, stateKey)
				stateChanged = true
			}
			continue
		}

		shouldNotify := !hadPrev ||
			prev.Status == checker.StatusOK ||
			severityRank(res.Status) > severityRank(prev.Status) ||
			cfg.CooldownMinutes == 0 ||
			now.Sub(time.Unix(prev.LastNotifiedAt, 0)) >= cooldown

		if cfg.NotifyOnAlert && shouldNotify {
			msg := bridge.NotifyMessage{
				Title:     fmt.Sprintf("[%s] HTTP 端点告警：%s", statusLabel(res.Status), res.Target),
				Summary:   formatAlertBody(res, cfg.WarnLatencyMs),
				Severity:  notifySeverity(res.Status),
				EventType: "http_probe_alert",
				Metadata: map[string]string{
					"target": res.Target,
					"status": res.Status,
				},
			}
			if err := client.SendNotify(ctx, msg); err != nil {
				warnings = append(warnings, "告警通知发送失败: "+redact.Sanitize(err.Error(), secrets...))
				continue
			}
			notificationsSent++
			state.Targets[stateKey] = alertEntry{
				Status:         res.Status,
				LastNotifiedAt: now.Unix(),
			}
			stateChanged = true
		} else if !hadPrev || prev.Status != res.Status {
			state.Targets[stateKey] = alertEntry{
				Status:         res.Status,
				LastNotifiedAt: prev.LastNotifiedAt,
			}
			stateChanged = true
		}
	}

	for k := range state.Targets {
		if _, active := activeSet[k]; !active {
			delete(state.Targets, k)
			stateChanged = true
		}
	}

	if stateChanged {
		encoded, err := json.Marshal(state)
		if err == nil {
			if err := client.PutKV(ctx, kvStateKey, string(encoded)); err != nil {
				warnings = append(warnings, "kv 写入失败: "+redact.Sanitize(err.Error(), secrets...))
			}
		}
	}

	return notificationsSent, recoveriesSent, warnings
}

func severityRank(status string) int {
	switch status {
	case checker.StatusOK:
		return 0
	case checker.StatusWarn:
		return 1
	case checker.StatusError:
		return 2
	default:
		return 1
	}
}

func notifySeverity(status string) string {
	switch status {
	case checker.StatusError:
		return "error"
	case checker.StatusWarn:
		return "warn"
	default:
		return "info"
	}
}

func statusLabel(status string) string {
	switch status {
	case checker.StatusWarn:
		return "慢响应"
	case checker.StatusError:
		return "异常"
	default:
		return "正常"
	}
}

func formatAlertBody(res checker.TargetResult, warnMs int) string {
	if res.Status == checker.StatusWarn {
		return fmt.Sprintf("端点 %s 返回 HTTP %d，耗时 %dms，超过预警阈值 %dms",
			res.Target, res.StatusCode, res.DurationMs, warnMs)
	}
	if res.Error != "" {
		return fmt.Sprintf("端点 %s 探活异常（%s）：%s", res.Target, res.ErrorCode, res.Error)
	}
	return fmt.Sprintf("端点 %s 状态为 %s", res.Target, res.Status)
}

func formatRecoveryBody(res checker.TargetResult) string {
	return fmt.Sprintf("端点 %s 已恢复正常（HTTP %d，耗时 %dms）", res.Target, res.StatusCode, res.DurationMs)
}
