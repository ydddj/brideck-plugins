package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/brideck/brideck-plugins/plugins/dns-resolver-watch/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/dns-resolver-watch/internal/checker"
	"github.com/brideck/brideck-plugins/plugins/dns-resolver-watch/internal/config"
	"github.com/brideck/brideck-plugins/plugins/dns-resolver-watch/internal/redact"
)

const (
	PluginID       = "dns-resolver-watch"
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

// Runner executes DNS health & latency checks and optional BriDeck Core callbacks.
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

type probePair struct {
	resolver config.ResolverTarget
	domain   string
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

// Execute validates config, probes all (resolver, domain) pairs, runs callbacks (unless dry_run), and returns RunResult.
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
		"共探测 %d 组 DNS 解析（%d 个解析器 × %d 个域名，%s）：正常 %d，慢响应 %d，异常 %d",
		counts["total"], len(cfg.Resolvers), len(cfg.Domains), cfg.RecordType,
		counts["ok"], counts["warn"], counts["error"],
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
		"record_type":        cfg.RecordType,
		"overall_health":     overallHealth,
		"checked_at":         now.Format(time.RFC3339),
		"counts":             counts,
		"probes":             results,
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

func (r *Runner) checkAll(parentCtx, probeCtx context.Context, cfg config.Config) []checker.ProbeResult {
	pairs := make([]probePair, 0, len(cfg.Resolvers)*len(cfg.Domains))
	for _, res := range cfg.Resolvers {
		for _, dom := range cfg.Domains {
			pairs = append(pairs, probePair{resolver: res, domain: dom})
		}
	}

	results := make([]checker.ProbeResult, len(pairs))
	sem := make(chan struct{}, maxConcurrency)
	var wg sync.WaitGroup
	chk := r.checker()

	for i, pair := range pairs {
		wg.Add(1)
		go func(idx int, p probePair) {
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
				results[idx] = checker.ProbeResult{
					Target:     p.resolver.Address + "|" + p.domain,
					Resolver:   p.resolver.Address,
					Domain:     p.domain,
					RecordType: cfg.RecordType,
					Status:     checker.StatusError,
					ErrorCode:  code,
					Error:      msg,
				}
				return
			}
			res := chk.CheckPair(probeCtx, p.resolver, p.domain, cfg)
			if res.Status == checker.StatusError && parentCtx.Err() == nil && probeCtx.Err() == context.DeadlineExceeded {
				if res.ErrorCode == "timeout" || res.ErrorCode == "dns_error" || res.ErrorCode == "resolver_lookup_failed" || res.ErrorCode == "canceled" {
					res.ErrorCode = "probe_budget_exceeded"
					res.Error = "probe phase budget exceeded before completion"
				}
			}
			results[idx] = res
		}(i, pair)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		return results[i].Target < results[j].Target
	})
	return results
}

func (r *Runner) processAlerts(
	ctx context.Context,
	client bridge.Client,
	cfg config.Config,
	results []checker.ProbeResult,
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
		activeSet[res.Target] = struct{}{}
		prev, hadPrev := state.Targets[res.Target]

		if res.Status == checker.StatusOK {
			if hadPrev && prev.Status != checker.StatusOK {
				if cfg.NotifyOnAlert {
					msg := bridge.NotifyMessage{
						Title:     fmt.Sprintf("[恢复] DNS 解析巡检：%s (%s)", res.Domain, res.Resolver),
						Summary:   formatRecoveryBody(res),
						Severity:  "info",
						EventType: "dns_resolver_recovered",
						Metadata: map[string]string{
							"resolver":    res.Resolver,
							"domain":      res.Domain,
							"record_type": res.RecordType,
							"status":      res.Status,
						},
					}
					if err := client.SendNotify(ctx, msg); err != nil {
						warnings = append(warnings, "恢复通知发送失败: "+redact.Sanitize(err.Error(), secrets...))
						continue
					}
					recoveriesSent++
				}
				delete(state.Targets, res.Target)
				stateChanged = true
			}
			continue
		}

		// Target is in warn / error state.
		shouldNotify := !hadPrev ||
			prev.Status == checker.StatusOK ||
			severityRank(res.Status) > severityRank(prev.Status) ||
			cfg.CooldownMinutes == 0 ||
			now.Sub(time.Unix(prev.LastNotifiedAt, 0)) >= cooldown

		if cfg.NotifyOnAlert && shouldNotify {
			msg := bridge.NotifyMessage{
				Title:     fmt.Sprintf("[%s] DNS 解析告警：%s (%s)", statusLabel(res.Status), res.Domain, res.Resolver),
				Summary:   formatAlertBody(res, cfg.WarnLatencyMs),
				Severity:  notifySeverity(res.Status),
				EventType: "dns_resolver_alert",
				Metadata: map[string]string{
					"resolver":    res.Resolver,
					"domain":      res.Domain,
					"record_type": res.RecordType,
					"status":      res.Status,
				},
			}
			if err := client.SendNotify(ctx, msg); err != nil {
				warnings = append(warnings, "告警通知发送失败: "+redact.Sanitize(err.Error(), secrets...))
				continue
			}
			notificationsSent++
			state.Targets[res.Target] = alertEntry{
				Status:         res.Status,
				LastNotifiedAt: now.Unix(),
			}
			stateChanged = true
		} else if !hadPrev || prev.Status != res.Status {
			state.Targets[res.Target] = alertEntry{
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

func formatAlertBody(res checker.ProbeResult, warnMs int) string {
	if res.Status == checker.StatusWarn {
		return fmt.Sprintf("解析器 %s 查询 %s (%s) 耗时 %dms，超过预警阈值 %dms（返回 %d 条记录）",
			res.Resolver, res.Domain, res.RecordType, res.DurationMs, warnMs, res.RecordCount)
	}
	if res.Error != "" {
		return fmt.Sprintf("解析器 %s 查询 %s (%s) 失败（%s）：%s",
			res.Resolver, res.Domain, res.RecordType, res.ErrorCode, res.Error)
	}
	return fmt.Sprintf("解析器 %s 查询 %s (%s) 状态为 %s", res.Resolver, res.Domain, res.RecordType, res.Status)
}

func formatRecoveryBody(res checker.ProbeResult) string {
	return fmt.Sprintf("解析器 %s 查询 %s (%s) 已恢复正常，耗时 %dms（返回 %d 条记录）",
		res.Resolver, res.Domain, res.RecordType, res.DurationMs, res.RecordCount)
}
