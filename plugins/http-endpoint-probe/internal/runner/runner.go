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
	PluginID                  = "http-endpoint-probe"
	PluginVersion             = "1.0.0"
	kvStateKey                = "alert_state"
	maxConcurrency            = 16
	defaultNotifyPhaseTimeout = 10 * time.Second
	maxNotifyTailReserve      = 500 * time.Millisecond
	minNotifyCallBudget       = 25 * time.Millisecond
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

type pendingNotification struct {
	stateKey   string
	isRecovery bool
	status     string
	msg        bridge.NotifyMessage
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
			report := bridge.MonitorReport{
				PluginID:      PluginID,
				OverallHealth: overallHealth,
				Summary:       summary,
				CheckedAt:     now.Format(time.RFC3339),
				Counts:        counts,
			}
			nSent, rSent, reported, warns := r.runCallbacks(ctx, client, cfg, results, report, now, secrets)
			notificationsSent = nSent
			recoveriesSent = rSent
			monitorReported = reported
			callbackWarnings = append(callbackWarnings, warns...)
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

func deriveNotifyContext(ctx context.Context) (context.Context, context.CancelFunc, bool) {
	if ctx.Err() != nil {
		return ctx, func() {}, false
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		nctx, cancel := context.WithTimeout(ctx, defaultNotifyPhaseTimeout)
		return nctx, cancel, true
	}
	remaining := time.Until(deadline)
	if remaining <= minNotifyCallBudget {
		return ctx, func() {}, false
	}
	var tailReserve time.Duration
	if remaining >= time.Second {
		tailReserve = remaining / 5
		if tailReserve > maxNotifyTailReserve {
			tailReserve = maxNotifyTailReserve
		}
	} else {
		tailReserve = remaining / 4
	}
	notifyBudget := remaining - tailReserve
	if notifyBudget < minNotifyCallBudget {
		return ctx, func() {}, false
	}
	nctx, cancel := context.WithTimeout(ctx, notifyBudget)
	return nctx, cancel, true
}

func persistAlertState(ctx context.Context, client bridge.Client, state alertState) error {
	encoded, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return client.PutKV(ctx, kvStateKey, string(encoded))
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

func (r *Runner) runCallbacks(
	ctx context.Context,
	client bridge.Client,
	cfg config.Config,
	results []checker.TargetResult,
	report bridge.MonitorReport,
	now time.Time,
	secrets []string,
) (int, int, bool, []string) {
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
	coreStateChanged := false
	pending := make([]pendingNotification, 0)

	for _, res := range results {
		stateKey := stateKeyForResult(res)
		activeSet[stateKey] = struct{}{}
		prev, hadPrev := state.Targets[stateKey]

		if res.Status == checker.StatusOK {
			if hadPrev && prev.Status != checker.StatusOK {
				if cfg.NotifyOnAlert {
					pending = append(pending, pendingNotification{
						stateKey:   stateKey,
						isRecovery: true,
						status:     res.Status,
						msg: bridge.NotifyMessage{
							Title:     fmt.Sprintf("[恢复] HTTP 端点探活：%s", res.Target),
							Summary:   formatRecoveryBody(res),
							Severity:  "info",
							EventType: "http_probe_recovered",
							Metadata: map[string]string{
								"target": res.Target,
								"status": res.Status,
							},
						},
					})
				} else {
					delete(state.Targets, stateKey)
					coreStateChanged = true
				}
			}
			continue
		}

		escalated := hadPrev && severityRank(res.Status) > severityRank(prev.Status)
		shouldNotify := !hadPrev ||
			prev.Status == checker.StatusOK ||
			escalated ||
			cfg.CooldownMinutes == 0 ||
			now.Sub(time.Unix(prev.LastNotifiedAt, 0)) >= cooldown

		// Persist core inspection/fault status before monitor report and notify:send,
		// without prematurely stamping LastNotifiedAt so failed alerts do not swallow cooldown.
		if !hadPrev || prev.Status != res.Status {
			lastNotified := prev.LastNotifiedAt
			if cfg.NotifyOnAlert && escalated {
				lastNotified = 0
			}
			state.Targets[stateKey] = alertEntry{
				Status:         res.Status,
				LastNotifiedAt: lastNotified,
			}
			coreStateChanged = true
		}

		if cfg.NotifyOnAlert && shouldNotify {
			pending = append(pending, pendingNotification{
				stateKey:   stateKey,
				isRecovery: false,
				status:     res.Status,
				msg: bridge.NotifyMessage{
					Title:     fmt.Sprintf("[%s] HTTP 端点告警：%s", statusLabel(res.Status), res.Target),
					Summary:   formatAlertBody(res, cfg.WarnLatencyMs),
					Severity:  notifySeverity(res.Status),
					EventType: "http_probe_alert",
					Metadata: map[string]string{
						"target": res.Target,
						"status": res.Status,
					},
				},
			})
		}
	}

	for k := range state.Targets {
		if _, active := activeSet[k]; !active {
			delete(state.Targets, k)
			coreStateChanged = true
		}
	}

	// Phase 1: Persist core state to KV first.
	if coreStateChanged {
		if err := persistAlertState(ctx, client, state); err != nil {
			warnings = append(warnings, "kv 写入失败: "+redact.Sanitize(err.Error(), secrets...))
		}
	}

	// Phase 2: Report monitor status strictly before notify:send.
	monitorReported := false
	if err := client.ReportMonitor(ctx, report); err != nil {
		warnings = append(warnings, "monitors/report 失败: "+redact.Sanitize(err.Error(), secrets...))
	} else {
		monitorReported = true
	}

	// Phase 3: Send notifications last under an explicit bounded sub-context.
	notificationsSent := 0
	recoveriesSent := 0
	postNotifyStateChanged := false

	if len(pending) > 0 {
		notifyCtx, notifyCancel, hasBudget := deriveNotifyContext(ctx)
		if !hasBudget {
			warnings = append(warnings, fmt.Sprintf("通知阶段剩余预算不足，已跳过 %d 条通知", len(pending)))
		} else {
			for idx, item := range pending {
				if notifyCtx.Err() != nil {
					warnings = append(warnings, fmt.Sprintf("通知阶段剩余预算耗尽，已跳过剩余 %d 条通知", len(pending)-idx))
					break
				}
				if err := client.SendNotify(notifyCtx, item.msg); err != nil {
					if item.isRecovery {
						warnings = append(warnings, "恢复通知发送失败: "+redact.Sanitize(err.Error(), secrets...))
					} else {
						warnings = append(warnings, "告警通知发送失败: "+redact.Sanitize(err.Error(), secrets...))
					}
					continue
				}
				if item.isRecovery {
					recoveriesSent++
					delete(state.Targets, item.stateKey)
					postNotifyStateChanged = true
				} else {
					notificationsSent++
					state.Targets[item.stateKey] = alertEntry{
						Status:         item.status,
						LastNotifiedAt: now.Unix(),
					}
					postNotifyStateChanged = true
				}
			}
		}
		notifyCancel()
	}

	// Phase 4: Commit cooldown timestamps / recovery removals after successful notifications.
	if postNotifyStateChanged {
		if err := persistAlertState(ctx, client, state); err != nil {
			warnings = append(warnings, "kv 通知状态更新失败: "+redact.Sanitize(err.Error(), secrets...))
		}
	}

	return notificationsSent, recoveriesSent, monitorReported, warnings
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
