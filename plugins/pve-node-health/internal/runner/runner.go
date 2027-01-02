package runner

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/brideck/brideck-plugins/plugins/pve-node-health/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/pve-node-health/internal/config"
	"github.com/brideck/brideck-plugins/plugins/pve-node-health/internal/pve"
	"github.com/brideck/brideck-plugins/plugins/pve-node-health/internal/redact"
)

const (
	PluginID                  = "pve-node-health"
	PluginVersion             = "1.0.0"
	kvStateKey                = "alert_state"
	defaultNotifyPhaseTimeout = 10 * time.Second
	maxNotifyTailReserve      = 500 * time.Millisecond
	minNotifyCallBudget       = 25 * time.Millisecond
)

// RunRequest matches the BriDeck external plugin execution payload.
type RunRequest struct {
	Trigger  string         `json:"trigger"`
	DryRun   bool           `json:"dry_run"`
	Actor    string         `json:"actor,omitempty"`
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

// Runner coordinates M19 pve_token credential fetching, read-only PVE health checks,
// and four-phase BriDeck Core callbacks.
type Runner struct {
	Inspector   *pve.Inspector
	Bridge      bridge.Client
	Now         func() time.Time
	DefaultAPI  string
	DefaultAuth string
}

type alertEntry struct {
	Status            string `json:"status"`
	ErrorCode         string `json:"error_code,omitempty"`
	Signature         string `json:"signature,omitempty"`
	LastCheckedAt     int64  `json:"last_checked_at"`
	NotifiedStatus    string `json:"notified_status,omitempty"`
	NotifiedSignature string `json:"notified_signature,omitempty"`
	LastNotifiedAt    int64  `json:"last_notified_at"`
}

type alertState struct {
	Endpoints map[string]alertEntry `json:"endpoints"`
}

func (r *Runner) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) inspector() *pve.Inspector {
	if r != nil && r.Inspector != nil {
		return r.Inspector
	}
	return pve.NewInspector()
}

// Execute runs strictly read-only PVE health inspection and four-phase Core callbacks.
func (r *Runner) Execute(ctx context.Context, req RunRequest) RunResult {
	secrets := make([]string, 0, 6)
	addSecret := func(s string) {
		if s != "" {
			secrets = append(secrets, s)
		}
	}
	addSecret(req.APIToken)
	addSecret(r.DefaultAuth)
	if pt, ok := req.Config["plugin_token"].(string); ok {
		addSecret(pt)
	}

	actor := strings.TrimSpace(req.Actor)
	trigger := strings.TrimSpace(req.Trigger)

	errorResult := func(summary, errCode, errDetail, credID string) RunResult {
		return RunResult{
			Status:  "error",
			Summary: redact.Sanitize(summary, secrets...),
			Detail: map[string]any{
				"plugin_id":     PluginID,
				"version":       PluginVersion,
				"actor":         redact.Sanitize(actor, secrets...),
				"trigger":       trigger,
				"dry_run":       req.DryRun,
				"credential_id": credID,
				"error_code":    errCode,
				"error":         redact.Sanitize(errDetail, secrets...),
			},
		}
	}

	cfg, err := config.ParseAndValidate(req.Config)
	if err != nil {
		return errorResult("配置校验失败："+err.Error(), "invalid_config", err.Error(), "")
	}

	client, skipReason, clientErr := r.resolveBridge(req)
	if skipReason != "" {
		msg := "缺少插件回调令牌（BRIDECK_PLUGIN_TOKEN），无法调用 M19 凭据库（credentials:read）"
		return errorResult(msg, skipReason, skipReason, cfg.CredentialID)
	}
	if clientErr != nil {
		return errorResult("BriDeck 回调信任校验失败："+clientErr.Error(), "untrusted_callback_target", clientErr.Error(), cfg.CredentialID)
	}
	if client == nil {
		msg := "缺少部署级 BriDeck 回调地址（BRIDECK_PLUGIN_API），无法拉取 M19 凭据"
		return errorResult(msg, "missing_bridge_api", "missing_bridge_api", cfg.CredentialID)
	}

	cred, err := client.GetCredential(ctx, cfg.CredentialID)
	if err != nil {
		return errorResult("拉取 M19 凭据失败："+err.Error(), "credential_fetch_failed", err.Error(), cfg.CredentialID)
	}
	addSecret(cred.Secret)
	addSecret(cred.Passphrase)

	credKind := strings.TrimSpace(cred.Kind)
	credName := strings.TrimSpace(cred.Name)
	tokenID := strings.TrimSpace(cred.Username)
	tokenSecret := strings.TrimSpace(cred.Secret)
	credPort := cred.Port
	credHint := strings.TrimSpace(cred.TargetHint)
	if tokenID != "" && tokenSecret != "" {
		addSecret("PVEAPIToken=" + tokenID + "=" + tokenSecret)
	}
	// Clear raw secrets from credential struct immediately.
	cred.Secret = ""
	cred.Passphrase = ""

	if credKind != "pve_token" {
		msg := fmt.Sprintf("凭据类型不受支持（期望 pve_token，实际 %q）", credKind)
		return errorResult(msg, "invalid_credential_kind", msg, cfg.CredentialID)
	}
	if tokenID == "" || tokenSecret == "" {
		msg := "M19 pve_token 凭据缺少 username（tokenID）或 secret"
		return errorResult(msg, "invalid_credential_fields", msg, cfg.CredentialID)
	}

	rawEndpoint := cfg.BaseURL
	defaultPort := config.DefaultPVEPort
	if rawEndpoint == "" {
		if credHint == "" {
			msg := "未指定 base_url 且所选 M19 凭据未配置 target_hint"
			return errorResult(msg, "missing_base_url", msg, cfg.CredentialID)
		}
		rawEndpoint = credHint
		if credPort > 0 && credPort <= 65535 {
			defaultPort = credPort
		}
	}

	resolvedBase, err := config.NormalizeBaseURL(rawEndpoint, defaultPort)
	if err != nil {
		msg := "PVE API 地址校验失败：" + err.Error()
		return errorResult(msg, "invalid_base_url", msg, cfg.CredentialID)
	}

	now := r.now().UTC()
	probeCtx, probeCancel := deriveProbeContext(ctx, req.DryRun)
	inspectReport := r.inspector().Inspect(probeCtx, pve.InspectOptions{
		BaseURL:               resolvedBase,
		TokenID:               tokenID,
		TokenSecret:           tokenSecret,
		TLSInsecureSkipVerify: cfg.TLSInsecureSkipVerify,
		StorageWarnPct:        cfg.StorageWarnPct,
		StorageCritPct:        cfg.StorageCritPct,
		BackupMaxAgeHours:     cfg.BackupMaxAgeHours,
		PerRequestTimeout:     time.Duration(cfg.TimeoutSeconds) * time.Second,
		Now:                   now,
		Secrets:               secrets,
	})
	// Scrub token secret from local variable after inspection completes.
	tokenSecret = ""
	probeCancel()

	counts := computeCounts(inspectReport)
	dryTag := ""
	if req.DryRun {
		dryTag = "（dry_run 预演）"
	}
	summary := redact.Sanitize(buildSummary(inspectReport, counts, dryTag), secrets...)

	notificationsSent := 0
	recoveriesSent := 0
	monitorReported := false
	var callbackWarnings []string

	if !req.DryRun {
		monReport := bridge.MonitorReport{
			PluginID:      PluginID,
			OverallHealth: inspectReport.OverallHealth,
			Summary:       summary,
			CheckedAt:     now.Format(time.RFC3339),
			Counts:        counts,
		}
		nSent, rSent, reported, warns := r.runCallbacks(ctx, client, cfg, resolvedBase.URL, inspectReport, monReport, now, secrets)
		notificationsSent = nSent
		recoveriesSent = rSent
		monitorReported = reported
		callbackWarnings = append(callbackWarnings, warns...)
	}

	detail := map[string]any{
		"plugin_id":          PluginID,
		"version":            PluginVersion,
		"actor":              redact.Sanitize(actor, secrets...),
		"trigger":            trigger,
		"dry_run":            req.DryRun,
		"credential_id":      cfg.CredentialID,
		"credential_name":    redact.Sanitize(credName, secrets...),
		"credential_kind":    credKind,
		"base_url":           resolvedBase.URL,
		"overall_health":     inspectReport.OverallHealth,
		"checked_at":         now.Format(time.RFC3339),
		"counts":             counts,
		"nodes":              inspectReport.Nodes,
		"storages":           inspectReport.Storages,
		"backups":            inspectReport.Backups,
		"duration_ms":        inspectReport.DurationMs,
		"notifications_sent": notificationsSent,
		"recoveries_sent":    recoveriesSent,
		"monitor_reported":   monitorReported,
	}
	if inspectReport.ErrorCode != "" {
		detail["error_code"] = inspectReport.ErrorCode
	}
	if inspectReport.Error != "" {
		detail["error"] = redact.Sanitize(inspectReport.Error, secrets...)
	}
	if len(inspectReport.SectionErrors) > 0 {
		detail["section_errors"] = inspectReport.SectionErrors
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

type pendingNotification struct {
	endpointKey       string
	isRecovery        bool
	unconfirmedChange bool
	lastNotifiedAt    int64
	msg               bridge.NotifyMessage
}

// sortPendingNotifications aligns notification priority and fair rotation with host-disk-smart:
//  1. Unconfirmed changes (first alert, escalation/state change, pending recovery, or
//     previous delivery failure) strictly outrank cooldown-elapsed periodic reminders.
//  2. Within the same priority tier, entries with older LastNotifiedAt (zero/never
//     notified first) are sent earlier; ties keep their original order.
func sortPendingNotifications(pending []pendingNotification) {
	sort.SliceStable(pending, func(i, j int) bool {
		if pending[i].unconfirmedChange != pending[j].unconfirmedChange {
			return pending[i].unconfirmedChange
		}
		return pending[i].lastNotifiedAt < pending[j].lastNotifiedAt
	})
}

func buildPendingNotification(
	key string,
	baseURL string,
	report pve.Report,
	sig string,
	monSummary string,
	prev alertEntry,
	cfg config.Config,
	now time.Time,
	secrets []string,
) (pendingNotification, bool) {
	if !cfg.NotifyOnChange {
		return pendingNotification{}, false
	}
	effNotifiedStatus, effNotifiedSig := effectiveNotifiedState(prev)
	if report.OverallHealth == pve.StatusOK {
		if effNotifiedStatus != "" && effNotifiedStatus != pve.StatusOK {
			return pendingNotification{
				endpointKey:       key,
				isRecovery:        true,
				unconfirmedChange: true,
				lastNotifiedAt:    prev.LastNotifiedAt,
				msg: bridge.NotifyMessage{
					Title:     fmt.Sprintf("[已恢复] PVE 集群健康恢复正常：%s", baseURL),
					Summary:   redact.Sanitize(monSummary, secrets...),
					Severity:  "info",
					EventType: "pve_health_recovered",
					Metadata: map[string]string{
						"base_url": baseURL,
						"status":   pve.StatusOK,
					},
				},
			}, true
		}
		return pendingNotification{}, false
	}

	cooldown := time.Duration(cfg.CooldownMinutes) * time.Minute
	stateChanged := effNotifiedStatus != report.OverallHealth || effNotifiedSig != sig
	cooldownElapsed := prev.LastNotifiedAt == 0 || cooldown == 0 || now.Unix()-prev.LastNotifiedAt >= int64(cooldown.Seconds())
	if !stateChanged && !cooldownElapsed {
		return pendingNotification{}, false
	}
	label := "异常"
	severity := "error"
	if report.OverallHealth == pve.StatusWarn {
		label = "预警"
		severity = "warn"
	}
	return pendingNotification{
		endpointKey:       key,
		isRecovery:        false,
		unconfirmedChange: stateChanged,
		lastNotifiedAt:    prev.LastNotifiedAt,
		msg: bridge.NotifyMessage{
			Title:     fmt.Sprintf("[%s] PVE 节点与存储/备份巡检告警：%s", label, baseURL),
			Summary:   redact.Sanitize(monSummary, secrets...),
			Severity:  severity,
			EventType: "pve_health_alert",
			Metadata: map[string]string{
				"base_url":   baseURL,
				"status":     report.OverallHealth,
				"error_code": report.ErrorCode,
			},
		},
	}, true
}

func (r *Runner) runCallbacks(
	ctx context.Context,
	client bridge.Client,
	cfg config.Config,
	baseURL string,
	report pve.Report,
	monReport bridge.MonitorReport,
	now time.Time,
	secrets []string,
) (int, int, bool, []string) {
	var warnings []string

	// Load existing KV state (tolerant to missing or invalid JSON).
	state := alertState{Endpoints: map[string]alertEntry{}}
	if rawState, found, err := client.GetKV(ctx, kvStateKey); err != nil {
		warnings = append(warnings, "kv 读取失败: "+redact.Sanitize(err.Error(), secrets...))
	} else if found && strings.TrimSpace(rawState) != "" {
		if err := json.Unmarshal([]byte(rawState), &state); err != nil || state.Endpoints == nil {
			state = alertState{Endpoints: map[string]alertEntry{}}
		}
	}

	key := endpointStateKey(baseURL)
	prev := state.Endpoints[key]
	sig := buildReportSignature(report)
	effNotifiedStatus, effNotifiedSig := effectiveNotifiedState(prev)

	// Decide whether a notification is warranted by comparing current observed state
	// against the last confirmed-delivered notification state.
	var pending []pendingNotification
	if item, ok := buildPendingNotification(key, baseURL, report, sig, monReport.Summary, prev, cfg, now, secrets); ok {
		pending = append(pending, item)
	}

	// Phase 1: Persist observed health state BEFORE monitor/notify while preserving
	// confirmed notified state until Phase 3 actually delivers the notification.
	notifiedStatus := effNotifiedStatus
	notifiedSig := effNotifiedSig
	lastNotifiedAt := prev.LastNotifiedAt
	if report.OverallHealth == pve.StatusOK && (effNotifiedStatus == "" || effNotifiedStatus == pve.StatusOK) {
		notifiedStatus = pve.StatusOK
		notifiedSig = sig
		lastNotifiedAt = 0
	}
	coreEntry := alertEntry{
		Status:            report.OverallHealth,
		ErrorCode:         report.ErrorCode,
		Signature:         sig,
		LastCheckedAt:     now.Unix(),
		NotifiedStatus:    notifiedStatus,
		NotifiedSignature: notifiedSig,
		LastNotifiedAt:    lastNotifiedAt,
	}
	state.Endpoints[key] = coreEntry
	if err := persistAlertState(ctx, client, state); err != nil {
		warnings = append(warnings, "kv 核心状态写入失败: "+redact.Sanitize(err.Error(), secrets...))
	}

	// Phase 2: Report monitor summary (never starved by slow notifications).
	monitorReported := false
	if err := client.ReportMonitor(ctx, monReport); err != nil {
		warnings = append(warnings, "monitors 上报失败: "+redact.Sanitize(err.Error(), secrets...))
	} else {
		monitorReported = true
	}

	// Phase 3: Bounded serial notify phase (anti-starvation priority + fair rotation).
	sortPendingNotifications(pending)
	notificationsSent := 0
	recoveriesSent := 0
	postNotifyChanged := false
	for _, item := range pending {
		notifyCtx, notifyCancel, hasBudget := deriveNotifyContext(ctx)
		if !hasBudget {
			warnings = append(warnings, "通知阶段剩余预算不足，已跳过通知")
			break
		}
		err := client.SendNotify(notifyCtx, item.msg)
		notifyCancel()
		if err != nil {
			warnings = append(warnings, "告警/恢复通知发送失败: "+redact.Sanitize(err.Error(), secrets...))
			continue
		}
		entry := state.Endpoints[item.endpointKey]
		if item.isRecovery {
			recoveriesSent++
			entry.NotifiedStatus = pve.StatusOK
			entry.NotifiedSignature = entry.Signature
			entry.LastNotifiedAt = 0
		} else {
			notificationsSent++
			entry.NotifiedStatus = entry.Status
			entry.NotifiedSignature = entry.Signature
			entry.LastNotifiedAt = now.Unix()
		}
		state.Endpoints[item.endpointKey] = entry
		postNotifyChanged = true
	}

	// Phase 4: Commit cooldown / recovery state ONLY after successful delivery.
	if postNotifyChanged {
		if err := persistAlertState(ctx, client, state); err != nil {
			warnings = append(warnings, "kv 通知状态更新失败: "+redact.Sanitize(err.Error(), secrets...))
		}
	}

	return notificationsSent, recoveriesSent, monitorReported, warnings
}

func effectiveNotifiedState(prev alertEntry) (string, string) {
	if prev.NotifiedStatus != "" {
		return prev.NotifiedStatus, prev.NotifiedSignature
	}
	if prev.Status == "" {
		return "", ""
	}
	if prev.Status == pve.StatusOK {
		return pve.StatusOK, prev.Signature
	}
	if prev.LastNotifiedAt > 0 {
		return prev.Status, prev.Signature
	}
	return "", ""
}

// resolveBridge strictly binds outbound Core callbacks to deployment-injected DefaultAPI + DefaultAuth.
func (r *Runner) resolveBridge(req RunRequest) (bridge.Client, string, error) {
	reqAPI := strings.TrimSpace(req.APIURL)
	reqToken := strings.TrimSpace(req.APIToken)
	defaultAPI := strings.TrimSpace(r.DefaultAPI)
	defaultAuth := strings.TrimSpace(r.DefaultAuth)

	if reqAPI != "" {
		if defaultAPI == "" {
			return nil, "", errors.New("request payload api_url rejected: deployment BRIDECK_PLUGIN_API is not configured (fail-closed)")
		}
		canonReq, err := bridge.CanonicalBaseURL(reqAPI)
		if err != nil {
			return nil, "", errors.New("request payload api_url is invalid (fail-closed)")
		}
		canonDef, err := bridge.CanonicalBaseURL(defaultAPI)
		if err != nil {
			return nil, "", err
		}
		if canonReq != canonDef {
			return nil, "", errors.New("request payload api_url does not match deployment BRIDECK_PLUGIN_API (fail-closed)")
		}
	}

	if reqToken != "" {
		if defaultAuth == "" || subtle.ConstantTimeCompare([]byte(reqToken), []byte(defaultAuth)) != 1 {
			return nil, "", errors.New("request payload api_token override is forbidden (fail-closed)")
		}
	}

	if r.Bridge != nil {
		return r.Bridge, "", nil
	}
	if defaultAuth == "" {
		return nil, "missing_bridge_token", nil
	}
	if defaultAPI == "" {
		return nil, "", nil
	}
	client, err := bridge.NewHTTPClient(defaultAPI, defaultAuth)
	if err != nil {
		return nil, "", err
	}
	return client, "", nil
}

func computeCounts(rep pve.Report) map[string]int {
	counts := map[string]int{
		"nodes_total":          len(rep.Nodes),
		"nodes_online":         0,
		"nodes_offline":        0,
		"storages_total":       len(rep.Storages),
		"storages_ok":          0,
		"storages_warn":        0,
		"storages_error":       0,
		"vzdump_tasks_total":   rep.Backups.TotalVzdumpTasks,
		"vzdump_recent_failed": rep.Backups.RecentFailedTasks,
	}
	for _, n := range rep.Nodes {
		if n.Health == pve.StatusOK {
			counts["nodes_online"]++
		} else {
			counts["nodes_offline"]++
		}
	}
	for _, s := range rep.Storages {
		switch s.Health {
		case pve.StatusOK:
			counts["storages_ok"]++
		case pve.StatusWarn:
			counts["storages_warn"]++
		default:
			counts["storages_error"]++
		}
	}
	return counts
}

func buildSummary(rep pve.Report, counts map[string]int, dryTag string) string {
	if rep.Error != "" && len(rep.Nodes) == 0 && len(rep.Storages) == 0 {
		return fmt.Sprintf("PVE 健康巡检失败%s（%s）：%s", dryTag, rep.ErrorCode, rep.Error)
	}
	backupDesc := rep.Backups.Health
	if rep.Backups.ErrorCode != "" {
		backupDesc += "（" + rep.Backups.ErrorCode + "）"
	}
	return fmt.Sprintf("PVE 健康巡检完成%s（%s）：节点 %d/%d 在线，存储池 %d（正常 %d / 预警 %d / 严重 %d），备份状态=%s",
		dryTag, rep.OverallHealth,
		counts["nodes_online"], counts["nodes_total"],
		counts["storages_total"], counts["storages_ok"], counts["storages_warn"], counts["storages_error"],
		backupDesc,
	)
}

func buildReportSignature(rep pve.Report) string {
	var parts []string
	parts = append(parts, rep.OverallHealth, rep.ErrorCode)
	for _, n := range rep.Nodes {
		if n.Health != pve.StatusOK {
			parts = append(parts, "node:"+n.Node+":"+n.Health+":"+n.ErrorCode)
		}
	}
	for _, s := range rep.Storages {
		if s.Health != pve.StatusOK {
			parts = append(parts, "st:"+s.Node+"/"+s.Storage+":"+s.Health+":"+s.ErrorCode)
		}
	}
	if rep.Backups.Health != pve.StatusOK {
		parts = append(parts, "bk:"+rep.Backups.Health+":"+rep.Backups.ErrorCode)
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])[:16]
}

func endpointStateKey(baseURL string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(baseURL))))
	return hex.EncodeToString(sum[:])[:32]
}

func persistAlertState(ctx context.Context, client bridge.Client, state alertState) error {
	encoded, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return client.PutKV(ctx, kvStateKey, string(encoded))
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
