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
	"sync"
	"time"

	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/config"
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/parser"
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/redact"
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/sshops"
)

const (
	PluginID                  = "host-disk-smart"
	PluginVersion             = "1.0.0"
	kvStateKey                = "alert_state"
	maxConcurrency            = 4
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

// Runner coordinates M19 SSH credential fetching, multi-host read-only disk/SMART inspection,
// TOFU host key pinning, and four-phase BriDeck Core callbacks.
type Runner struct {
	Operator    *sshops.Operator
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

type hostKeyPinRecord struct {
	fingerprint string
	hasPinned   bool
	errCode     string
	errMsg      string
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

func (r *Runner) operator() *sshops.Operator {
	if r != nil && r.Operator != nil {
		return r.Operator
	}
	return sshops.NewOperator()
}

// Execute runs strictly read-only SSH disk & SMART inspection across configured targets.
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
	credUser := strings.TrimSpace(cred.Username)
	credPort := cred.Port
	credHint := strings.TrimSpace(cred.TargetHint)

	authMethod, authErr := sshops.BuildAuthMethod(cred)
	// Scrub raw secrets from credential struct immediately after building auth method.
	cred.Secret = ""
	cred.Passphrase = ""
	if authErr != nil {
		code := "invalid_credential_secret"
		if credKind != "ssh_key" && credKind != "ssh_password" {
			code = "invalid_credential_kind"
		}
		return errorResult("凭据校验失败："+authErr.Error(), code, authErr.Error(), cfg.CredentialID)
	}

	rawTargets := cfg.Targets
	if len(rawTargets) == 0 {
		if credHint == "" {
			msg := "未配置 targets 且所选 M19 凭据未设置 target_hint"
			return errorResult(msg, "missing_targets", msg, cfg.CredentialID)
		}
		parsedHint, err := config.ParseTargets(credHint)
		if err != nil {
			msg := "M19 凭据 target_hint 格式非法：" + err.Error()
			return errorResult(msg, "invalid_target_hint", msg, cfg.CredentialID)
		}
		rawTargets = parsedHint
	}

	defaultPort := config.DefaultSSHPort
	if credPort > 0 && credPort <= 65535 {
		defaultPort = credPort
	}
	targets := config.ResolveTargets(rawTargets, defaultPort)
	if len(targets) == 0 {
		return errorResult("解析后目标列表为空", "missing_targets", "empty resolved targets", cfg.CredentialID)
	}

	// Pre-load TOFU pinned host keys for targets not explicitly pinned in expected_host_keys.
	// Strictly distinguish:
	//   - explicit 404 (!found && err == nil): eligible for first-time TOFU registration;
	//   - KV read failure (err != nil): fail-closed for this target before SSH auth (never overwrite KV);
	//   - KV found with empty/malformed fingerprint: fail-closed for this target before SSH auth (never overwrite KV).
	pinByAddr := make(map[string]hostKeyPinRecord, len(targets))
	var callbackWarnings []string
	var warnMu sync.Mutex
	addWarning := func(w string) {
		warnMu.Lock()
		callbackWarnings = append(callbackWarnings, redact.Sanitize(w, secrets...))
		warnMu.Unlock()
	}

	for _, t := range targets {
		if _, explicit := cfg.LookupExpectedHostKey(t.Host, t.Port); explicit {
			continue
		}
		kvKey := config.HostKeyKVKey(t.Host, t.Port)
		val, found, err := client.GetKV(ctx, kvKey)
		if err != nil {
			msg := fmt.Sprintf("读取 %s 已固定 SSH 指纹失败（已拒绝认证且不触发 TOFU 覆盖）: %v", t.Address, err)
			addWarning(msg)
			pinByAddr[t.Address] = hostKeyPinRecord{
				errCode: "hostkey_kv_read_failed",
				errMsg:  msg,
			}
			continue
		}
		if found {
			norm, normErr := config.NormalizeSHA256Fingerprint(val)
			if normErr != nil {
				msg := fmt.Sprintf("目标 %s 在 KV 中已存 SSH 指纹为空或格式非法（已拒绝认证且不触发 TOFU 覆盖）: %v", t.Address, normErr)
				addWarning(msg)
				pinByAddr[t.Address] = hostKeyPinRecord{
					errCode: "hostkey_kv_invalid",
					errMsg:  msg,
				}
				continue
			}
			pinByAddr[t.Address] = hostKeyPinRecord{
				fingerprint: norm,
				hasPinned:   true,
			}
		}
	}

	now := r.now().UTC()
	probeCtx, probeCancel := deriveProbeContext(ctx, req.DryRun)
	results := make([]sshops.HostResult, len(targets))

	sem := make(chan struct{}, maxConcurrency)
	var wg sync.WaitGroup
	var kvWriteMu sync.Mutex

	for i, target := range targets {
		wg.Add(1)
		go func(idx int, t config.ResolvedTarget) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-probeCtx.Done():
				results[idx] = sshops.HostResult{
					Target:       t.Address,
					Status:       sshops.StatusError,
					SmartStatus:  sshops.SmartStatusUnavailable,
					Filesystems:  []parser.FilesystemUsage{},
					SmartDevices: []parser.SmartDeviceHealth{},
					ErrorCode:    "timeout",
					Error:        "inspection deadline exceeded before worker slot acquired",
				}
				return
			}

			expectedFP, explicitPin := cfg.LookupExpectedHostKey(t.Host, t.Port)
			pinRec := pinByAddr[t.Address]

			tofuAllowed := cfg.TOFUTrustOnFirstUse && !explicitPin && !pinRec.hasPinned && pinRec.errCode == ""
			policy := sshops.HostKeyPolicy{
				ExpectedFingerprint: expectedFP,
				TOFUEnabled:         tofuAllowed,
				PinnedFingerprint:   pinRec.fingerprint,
				HasPinned:           pinRec.hasPinned,
				PinLoadErrorCode:    pinRec.errCode,
				PinLoadError:        pinRec.errMsg,
				DryRun:              req.DryRun,
				OnTOFUTrust: func(fp string) error {
					if req.DryRun {
						return nil
					}
					kvWriteMu.Lock()
					defer kvWriteMu.Unlock()
					return client.PutKV(ctx, config.HostKeyKVKey(t.Host, t.Port), fp)
				},
			}

			results[idx] = r.operator().InspectTarget(probeCtx, sshops.InspectOptions{
				Target:        t,
				Username:      credUser,
				Auth:          authMethod,
				DiskWarnPct:   cfg.DiskWarnPct,
				DiskCritPct:   cfg.DiskCritPct,
				TempWarnC:     cfg.TempWarnC,
				TempCritC:     cfg.TempCritC,
				Timeout:       time.Duration(cfg.TimeoutSeconds) * time.Second,
				HostKeyPolicy: policy,
				Secrets:       secrets,
			})
		}(i, target)
	}
	wg.Wait()
	probeCancel()

	overall, counts := summarizeResults(results)
	dryTag := ""
	if req.DryRun {
		dryTag = "（dry_run 预演）"
	}
	summary := redact.Sanitize(buildSummary(overall, counts, dryTag), secrets...)

	notificationsSent := 0
	recoveriesSent := 0
	monitorReported := false

	if !req.DryRun {
		monReport := bridge.MonitorReport{
			PluginID:      PluginID,
			OverallHealth: overall,
			Summary:       summary,
			CheckedAt:     now.Format(time.RFC3339),
			Counts:        counts,
		}
		nSent, rSent, reported, cbWarns := r.runCallbacks(ctx, client, cfg, results, monReport, now, secrets)
		notificationsSent = nSent
		recoveriesSent = rSent
		monitorReported = reported
		callbackWarnings = append(callbackWarnings, cbWarns...)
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
		"overall_health":     overall,
		"checked_at":         now.Format(time.RFC3339),
		"counts":             counts,
		"targets":            results,
		"notifications_sent": notificationsSent,
		"recoveries_sent":    recoveriesSent,
		"monitor_reported":   monitorReported,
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
	targetKey         string
	isRecovery        bool
	unconfirmedChange bool
	lastNotifiedAt    int64
	msg               bridge.NotifyMessage
}

// sortPendingNotifications prevents starvation under per-minute rate limits or tight
// notification budgets when multiple targets become eligible in the same run:
//  1. Unconfirmed changes (first alert, escalation/state change, pending recovery, or
//     previous delivery failure) strictly outrank cooldown-elapsed periodic reminders.
//  2. Within the same priority tier, targets with older LastNotifiedAt (zero/never
//     notified first) are sent earlier; ties keep the configured target order.
func sortPendingNotifications(pending []pendingNotification) {
	sort.SliceStable(pending, func(i, j int) bool {
		if pending[i].unconfirmedChange != pending[j].unconfirmedChange {
			return pending[i].unconfirmedChange
		}
		return pending[i].lastNotifiedAt < pending[j].lastNotifiedAt
	})
}

func (r *Runner) runCallbacks(
	ctx context.Context,
	client bridge.Client,
	cfg config.Config,
	results []sshops.HostResult,
	monReport bridge.MonitorReport,
	now time.Time,
	secrets []string,
) (int, int, bool, []string) {
	var warnings []string

	state := alertState{Targets: map[string]alertEntry{}}
	if rawState, found, err := client.GetKV(ctx, kvStateKey); err != nil {
		warnings = append(warnings, "kv 读取失败: "+redact.Sanitize(err.Error(), secrets...))
	} else if found && strings.TrimSpace(rawState) != "" {
		if err := json.Unmarshal([]byte(rawState), &state); err != nil || state.Targets == nil {
			state = alertState{Targets: map[string]alertEntry{}}
		}
	}

	var pending []pendingNotification
	cooldown := time.Duration(cfg.CooldownMinutes) * time.Minute

	for _, res := range results {
		key := targetStateKey(res.Target)
		prev := state.Targets[key]
		sig := buildHostSignature(res)
		effNotifiedStatus, effNotifiedSig := effectiveNotifiedState(prev)

		if cfg.NotifyOnChange {
			if res.Status == sshops.StatusOK {
				if effNotifiedStatus != "" && effNotifiedStatus != sshops.StatusOK {
					pending = append(pending, pendingNotification{
						targetKey:         key,
						isRecovery:        true,
						unconfirmedChange: true,
						lastNotifiedAt:    prev.LastNotifiedAt,
						msg: bridge.NotifyMessage{
							Title:     fmt.Sprintf("[已恢复] 宿主机磁盘与 SMART 恢复正常：%s", res.Target),
							Summary:   redact.Sanitize(buildHostNotifySummary(res), secrets...),
							Severity:  "info",
							EventType: "host_disk_smart_recovered",
							Metadata: map[string]string{
								"target":       res.Target,
								"status":       res.Status,
								"smart_status": res.SmartStatus,
							},
						},
					})
				}
			} else {
				stateChanged := effNotifiedStatus != res.Status || effNotifiedSig != sig
				cooldownElapsed := prev.LastNotifiedAt == 0 || cooldown == 0 || now.Unix()-prev.LastNotifiedAt >= int64(cooldown.Seconds())
				if stateChanged || cooldownElapsed {
					label := "异常"
					severity := "error"
					if res.Status == sshops.StatusWarn {
						label = "预警"
						severity = "warn"
					}
					pending = append(pending, pendingNotification{
						targetKey:         key,
						isRecovery:        false,
						unconfirmedChange: stateChanged,
						lastNotifiedAt:    prev.LastNotifiedAt,
						msg: bridge.NotifyMessage{
							Title:     fmt.Sprintf("[%s] 宿主机磁盘/SMART 巡检告警：%s", label, res.Target),
							Summary:   redact.Sanitize(buildHostNotifySummary(res), secrets...),
							Severity:  severity,
							EventType: "host_disk_smart_alert",
							Metadata: map[string]string{
								"target":       res.Target,
								"status":       res.Status,
								"smart_status": res.SmartStatus,
								"error_code":   res.ErrorCode,
							},
						},
					})
				}
			}
		}

		// Phase 1 entry: persist observed health state while keeping confirmed notified state intact
		// until Phase 3 actually delivers the notification.
		notifiedStatus := effNotifiedStatus
		notifiedSig := effNotifiedSig
		lastNotifiedAt := prev.LastNotifiedAt
		if res.Status == sshops.StatusOK && (effNotifiedStatus == "" || effNotifiedStatus == sshops.StatusOK) {
			notifiedStatus = sshops.StatusOK
			notifiedSig = sig
			lastNotifiedAt = 0
		}
		state.Targets[key] = alertEntry{
			Status:            res.Status,
			ErrorCode:         res.ErrorCode,
			Signature:         sig,
			LastCheckedAt:     now.Unix(),
			NotifiedStatus:    notifiedStatus,
			NotifiedSignature: notifiedSig,
			LastNotifiedAt:    lastNotifiedAt,
		}
	}

	// Phase 1: Persist core health state BEFORE monitor/notify.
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
			warnings = append(warnings, "通知阶段剩余预算不足，已跳过剩余通知")
			break
		}
		err := client.SendNotify(notifyCtx, item.msg)
		notifyCancel()
		if err != nil {
			warnings = append(warnings, "告警/恢复通知发送失败: "+redact.Sanitize(err.Error(), secrets...))
			continue
		}
		entry := state.Targets[item.targetKey]
		if item.isRecovery {
			recoveriesSent++
			entry.NotifiedStatus = sshops.StatusOK
			entry.NotifiedSignature = entry.Signature
			entry.LastNotifiedAt = 0
		} else {
			notificationsSent++
			entry.NotifiedStatus = entry.Status
			entry.NotifiedSignature = entry.Signature
			entry.LastNotifiedAt = now.Unix()
		}
		state.Targets[item.targetKey] = entry
		postNotifyChanged = true
	}

	// Phase 4: Commit cooldown / recovery KV state ONLY after delivery.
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
	if prev.Status == sshops.StatusOK {
		return sshops.StatusOK, prev.Signature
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

func summarizeResults(results []sshops.HostResult) (string, map[string]int) {
	counts := map[string]int{
		"targets_total":           len(results),
		"targets_ok":              0,
		"targets_warn":            0,
		"targets_error":           0,
		"hosts_smart_unavailable": 0,
		"filesystems_total":       0,
		"filesystems_warn":        0,
		"filesystems_error":       0,
		"smart_devices_total":     0,
		"smart_devices_warn":      0,
		"smart_devices_error":     0,
	}
	overall := sshops.StatusOK
	for _, res := range results {
		switch res.Status {
		case sshops.StatusOK:
			counts["targets_ok"]++
		case sshops.StatusWarn:
			counts["targets_warn"]++
			if overall == sshops.StatusOK {
				overall = sshops.StatusWarn
			}
		default:
			counts["targets_error"]++
			overall = sshops.StatusError
		}
		if res.SmartStatus == sshops.SmartStatusUnavailable {
			counts["hosts_smart_unavailable"]++
		}
		for _, fs := range res.Filesystems {
			counts["filesystems_total"]++
			switch fs.Health {
			case parser.StatusWarn:
				counts["filesystems_warn"]++
			case parser.StatusError:
				counts["filesystems_error"]++
			}
		}
		for _, dev := range res.SmartDevices {
			counts["smart_devices_total"]++
			switch dev.Health {
			case parser.StatusWarn:
				counts["smart_devices_warn"]++
			case parser.StatusError:
				counts["smart_devices_error"]++
			}
		}
	}
	return overall, counts
}

func buildSummary(overall string, counts map[string]int, dryTag string) string {
	s := fmt.Sprintf("宿主机磁盘与 SMART 巡检完成%s（%s）：目标 %d 台（正常 %d / 预警 %d / 异常 %d），文件系统 %d（预警 %d / 严重 %d），SMART 盘 %d（预警 %d / 异常 %d）",
		dryTag, overall,
		counts["targets_total"], counts["targets_ok"], counts["targets_warn"], counts["targets_error"],
		counts["filesystems_total"], counts["filesystems_warn"], counts["filesystems_error"],
		counts["smart_devices_total"], counts["smart_devices_warn"], counts["smart_devices_error"],
	)
	if counts["hosts_smart_unavailable"] > 0 {
		s += fmt.Sprintf("，%d 台主机 smart_unavailable 降级", counts["hosts_smart_unavailable"])
	}
	return s
}

func buildHostNotifySummary(res sshops.HostResult) string {
	if res.Error != "" {
		return fmt.Sprintf("目标 %s 状态=%s（%s）：%s", res.Target, res.Status, res.ErrorCode, res.Error)
	}
	var issues []string
	for _, fs := range res.Filesystems {
		if fs.Health != parser.StatusOK {
			issues = append(issues, fmt.Sprintf("挂载点 %s 使用率 %.1f%%（%s）", fs.MountPoint, fs.UsedPct, fs.Health))
		}
	}
	for _, dev := range res.SmartDevices {
		if dev.Health == parser.StatusWarn || dev.Health == parser.StatusError {
			tempPart := ""
			if dev.TemperatureC != nil {
				tempPart = fmt.Sprintf(" %d°C", *dev.TemperatureC)
			}
			issues = append(issues, fmt.Sprintf("磁盘 %s%s（%s:%s）", dev.Device, tempPart, dev.Health, dev.ErrorCode))
		}
	}
	if len(issues) == 0 {
		return fmt.Sprintf("目标 %s 磁盘与 SMART 状态=%s（smart=%s，文件系统 %d，SMART 盘 %d）",
			res.Target, res.Status, res.SmartStatus, len(res.Filesystems), len(res.SmartDevices))
	}
	return fmt.Sprintf("目标 %s 状态=%s：%s", res.Target, res.Status, strings.Join(issues, "；"))
}

func buildHostSignature(res sshops.HostResult) string {
	var parts []string
	parts = append(parts, res.Status, res.SmartStatus, res.ErrorCode)
	for _, fs := range res.Filesystems {
		if fs.Health != parser.StatusOK {
			parts = append(parts, "fs:"+fs.MountPoint+":"+fs.Health+":"+fs.ErrorCode)
		}
	}
	for _, dev := range res.SmartDevices {
		if dev.Health == parser.StatusWarn || dev.Health == parser.StatusError {
			parts = append(parts, "dev:"+dev.Device+":"+dev.Health+":"+dev.ErrorCode)
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])[:16]
}

func targetStateKey(addr string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(addr))))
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
