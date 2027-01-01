package runner

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/config"
	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/redact"
	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/sshops"
	"golang.org/x/crypto/ssh"
)

const (
	PluginID                  = "pve-nag-guard"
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

// Runner coordinates M19 credential fetching, SSH patch/check/restore operations, and Core callbacks.
type Runner struct {
	Operator    *sshops.Operator
	Bridge      bridge.Client
	Now         func() time.Time
	DefaultAPI  string
	DefaultAuth string
}

type alertEntry struct {
	Status         string `json:"status"`
	ErrorCode      string `json:"error_code,omitempty"`
	LastNotifiedAt int64  `json:"last_notified_at"`
}

type alertState struct {
	Targets map[string]alertEntry `json:"targets"`
}

type pendingNotification struct {
	stateKey   string
	isRecovery bool
	isChange   bool
	status     string
	errorCode  string
	msg        bridge.NotifyMessage
}

type targetExecutionPlan struct {
	target     config.ResolvedTarget
	resolvedIP netip.Addr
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

// Execute validates config, enforces trust/schedule boundaries, retrieves the M19 SSH credential,
// runs SSH checks/patches/restores, and executes BriDeck callbacks (strictly skipped on dry_run).
func (r *Runner) Execute(ctx context.Context, req RunRequest) RunResult {
	secrets := make([]string, 0, 5)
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

	errorResult := func(summary, errCode, errDetail, mode, credID string) RunResult {
		cleanSummary := redact.Sanitize(summary, secrets...)
		cleanErr := redact.Sanitize(errDetail, secrets...)
		detail := map[string]any{
			"plugin_id":        PluginID,
			"version":          PluginVersion,
			"actor":            redact.Sanitize(actor, secrets...),
			"trigger":          trigger,
			"dry_run":          req.DryRun,
			"mode":             mode,
			"credential_id":    credID,
			"resolved_targets": []string{},
			"mutated_count":    0,
			"error_code":       errCode,
			"error":            cleanErr,
		}
		return RunResult{
			Status:  "error",
			Summary: cleanSummary,
			Detail:  detail,
		}
	}

	cfg, err := config.ParseAndValidate(req.Config)
	if err != nil {
		return errorResult("配置校验失败："+err.Error(), "invalid_config", err.Error(), "", "")
	}

	// #1219-R1-004: restore is strictly forbidden under scheduled trigger (manual confirmation only).
	if strings.EqualFold(trigger, "schedule") && cfg.Mode == config.ModeRestore {
		msg := "定时任务（schedule）禁止执行 restore 模式，仅允许手动二次确认触发"
		return errorResult(msg, "schedule_restore_forbidden", msg, cfg.Mode, cfg.CredentialID)
	}

	// #1219-R1-004 (defense in depth): real write modes (patch/restore with !dry_run) MUST explicitly
	// bind target hosts (and non-22 ports) in plugin config.targets, never falling back to mutable M19
	// credential target_hint or credential default port.
	isRealWrite := !req.DryRun && (cfg.Mode == config.ModePatch || cfg.Mode == config.ModeRestore)
	if isRealWrite && len(cfg.Targets) == 0 {
		msg := "写模式（patch/restore 且非 dry_run）必须在插件配置 targets 中显式指定目标节点（非 22 端口须写 host:port），严禁回退使用可变的 M19 凭据 target_hint"
		return errorResult(msg, "explicit_targets_required", msg, cfg.Mode, cfg.CredentialID)
	}

	client, skipReason, clientErr := r.resolveBridge(req)
	if skipReason != "" {
		msg := "缺少插件回调令牌（BRIDECK_PLUGIN_TOKEN），无法调用 M19 凭据库（credentials:read）"
		return errorResult(msg, skipReason, skipReason, cfg.Mode, cfg.CredentialID)
	}
	if clientErr != nil {
		return errorResult("BriDeck 回调信任校验失败："+clientErr.Error(), "untrusted_callback_target", clientErr.Error(), cfg.Mode, cfg.CredentialID)
	}
	if client == nil {
		msg := "缺少部署级 BriDeck 回调地址（BRIDECK_PLUGIN_API），无法拉取 M19 凭据"
		return errorResult(msg, "missing_bridge_api", "missing_bridge_api", cfg.Mode, cfg.CredentialID)
	}

	// Fetch credential from BriDeck Core M19 credential store (in-memory only).
	cred, err := client.GetCredential(ctx, cfg.CredentialID)
	if err != nil {
		return errorResult("拉取 M19 凭据失败："+err.Error(), "credential_fetch_failed", err.Error(), cfg.Mode, cfg.CredentialID)
	}
	addSecret(cred.Secret)
	addSecret(cred.Passphrase)

	auth, err := sshops.BuildAuthMethod(cred)
	credName := strings.TrimSpace(cred.Name)
	credKind := strings.TrimSpace(cred.Kind)
	credUser := strings.TrimSpace(cred.Username)
	credPort := cred.Port
	credHint := strings.TrimSpace(cred.TargetHint)
	// Drop raw credential secrets from the local struct immediately after building ssh.AuthMethod.
	cred.Secret = ""
	cred.Passphrase = ""

	if err != nil {
		return errorResult("M19 凭据构建 SSH 认证失败："+err.Error(), "credential_auth_failed", err.Error(), cfg.Mode, cfg.CredentialID)
	}
	if credUser == "" {
		credUser = config.DefaultSSHUser
	}

	rawTargets := cfg.Targets
	defaultPort := credPort
	if isRealWrite {
		// Real write mode strictly binds unspecified ports to standard port 22, never inheriting
		// mutable M19 credential port overrides.
		defaultPort = config.DefaultSSHPort
	} else if len(rawTargets) == 0 {
		if credHint == "" {
			msg := "未指定 targets 且所选 M19 凭据未配置 target_hint"
			return errorResult(msg, "missing_targets", msg, cfg.Mode, cfg.CredentialID)
		}
		parsedHint, err := config.ParseTargets(credHint)
		if err != nil {
			msg := "M19 凭据 target_hint 格式无效：" + err.Error()
			return errorResult(msg, "invalid_target_hint", msg, cfg.Mode, cfg.CredentialID)
		}
		rawTargets = parsedHint
	}
	targets := config.ResolveTargets(rawTargets, defaultPort)

	probeCtx, probeCancel := deriveProbeContext(ctx, req.DryRun)
	plans := r.deduplicateResolvedTargets(probeCtx, targets)
	resolvedTargetAddrs := make([]string, 0, len(plans))
	for _, p := range plans {
		resolvedTargetAddrs = append(resolvedTargetAddrs, p.target.Address)
	}
	results := r.executeAll(ctx, probeCtx, client, cfg, plans, credUser, auth, req.DryRun, secrets)
	probeCancel()

	counts := map[string]int{
		"total":           len(results),
		"ok":              0,
		"warn":            0,
		"error":           0,
		"patched":         0,
		"already_patched": 0,
		"unpatched":       0,
		"would_patch":     0,
		"restored":        0,
		"would_restore":   0,
		"failed":          0,
	}
	overallHealth := sshops.StatusOK
	mutatedCount := 0
	for _, res := range results {
		counts[res.Status]++
		if _, known := counts[res.Action]; known {
			counts[res.Action]++
		}
		if res.Mutated {
			mutatedCount++
		}
		if severityRank(res.Status) > severityRank(overallHealth) {
			overallHealth = res.Status
		}
	}

	now := r.now().UTC()
	dryTag := ""
	if req.DryRun {
		dryTag = "（dry_run 预演）"
	}
	summary := fmt.Sprintf(
		"PVE/PBS 去弹窗维护[%s]%s，共 %d 个节点：正常 %d，预警 %d，异常 %d（已补丁 %d，幂等跳过 %d，未补丁 %d，已还原 %d）",
		cfg.Mode, dryTag, counts["total"], counts["ok"], counts["warn"], counts["error"],
		counts["patched"], counts["already_patched"], counts["unpatched"], counts["restored"],
	)
	summary = redact.Sanitize(summary, secrets...)

	var (
		notificationsSent int
		recoveriesSent    int
		monitorReported   bool
		callbackWarnings  []string
	)

	if !req.DryRun {
		report := bridge.MonitorReport{
			PluginID:      PluginID,
			OverallHealth: overallHealth,
			Summary:       summary,
			CheckedAt:     now.Format(time.RFC3339),
			Counts: map[string]int{
				"total":           counts["total"],
				"ok":              counts["ok"],
				"warn":            counts["warn"],
				"error":           counts["error"],
				"patched":         counts["patched"],
				"already_patched": counts["already_patched"],
				"unpatched":       counts["unpatched"],
				"restored":        counts["restored"],
			},
		}
		nSent, rSent, reported, warns := r.runCallbacks(ctx, client, cfg, results, report, now, secrets)
		notificationsSent = nSent
		recoveriesSent = rSent
		monitorReported = reported
		callbackWarnings = append(callbackWarnings, warns...)
	}

	// #1219-R1-P2-001: If mode is patch/restore (!dryRun) and zero targets succeeded or idempotently skipped,
	// return RunResult.Status="error" while preserving full target diagnostics & overall_health.
	runStatus := "ok"
	if !req.DryRun && (cfg.Mode == config.ModePatch || cfg.Mode == config.ModeRestore) && len(results) > 0 {
		succeededOrIdempotent := counts["patched"] + counts["already_patched"] + counts["restored"]
		if succeededOrIdempotent == 0 {
			runStatus = "error"
		}
	}

	detail := map[string]any{
		"plugin_id":          PluginID,
		"version":            PluginVersion,
		"actor":              redact.Sanitize(actor, secrets...),
		"trigger":            trigger,
		"dry_run":            req.DryRun,
		"mode":               cfg.Mode,
		"credential_id":      cfg.CredentialID,
		"credential_name":    redact.Sanitize(credName, secrets...),
		"credential_kind":    credKind,
		"resolved_targets":   resolvedTargetAddrs,
		"mutated_count":      mutatedCount,
		"reload_proxy":       cfg.ReloadProxy,
		"overall_health":     overallHealth,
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
		Status:  runStatus,
		Summary: summary,
		Detail:  detail,
	}
}

// resolveBridge strictly binds outbound Core callbacks to deployment-injected DefaultAPI + DefaultAuth.
// Request payloads may NEVER override the callback target or send DefaultAuth to an untrusted api_url.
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
	if defaultAPI == "" {
		return nil, "", nil
	}
	if defaultAuth == "" {
		return nil, "missing_plugin_token", nil
	}
	c, err := bridge.NewHTTPClient(defaultAPI, defaultAuth)
	return c, "", err
}

// deduplicateResolvedTargets prevents concurrent self-collisions when multiple target aliases
// (e.g. "pve1.lan:22" and "10.1.1.10:22") resolve to the same canonical IP:port.
func (r *Runner) deduplicateResolvedTargets(ctx context.Context, targets []config.ResolvedTarget) []targetExecutionPlan {
	op := r.operator()
	plans := make([]targetExecutionPlan, 0, len(targets))
	seenIPPort := make(map[string]struct{}, len(targets))
	seenAddr := make(map[string]struct{}, len(targets))

	for _, t := range targets {
		if _, dup := seenAddr[t.Address]; dup {
			continue
		}
		seenAddr[t.Address] = struct{}{}

		ip, err := op.ResolveTargetIP(ctx, t.Host)
		if err != nil {
			// Keep unresolvable/blocked targets so ExecuteTarget emits deterministic error diagnostics.
			plans = append(plans, targetExecutionPlan{target: t})
			continue
		}
		ipPortKey := net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(t.Port))
		if _, dup := seenIPPort[ipPortKey]; dup {
			continue
		}
		seenIPPort[ipPortKey] = struct{}{}
		plans = append(plans, targetExecutionPlan{
			target:     t,
			resolvedIP: ip.Unmap(),
		})
	}
	return plans
}

func (r *Runner) executeAll(
	parentCtx, probeCtx context.Context,
	client bridge.Client,
	cfg config.Config,
	plans []targetExecutionPlan,
	username string,
	auth ssh.AuthMethod,
	dryRun bool,
	secrets []string,
) []sshops.NodeResult {
	results := make([]sshops.NodeResult, len(plans))
	sem := make(chan struct{}, maxConcurrency)
	var wg sync.WaitGroup
	op := r.operator()
	perTargetTimeout := time.Duration(cfg.TimeoutSeconds) * time.Second

	for i, plan := range plans {
		wg.Add(1)
		go func(idx int, p targetExecutionPlan) {
			defer wg.Done()
			t := p.target
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-probeCtx.Done():
				code := "canceled"
				msg := "execution canceled"
				if parentCtx.Err() == nil && probeCtx.Err() == context.DeadlineExceeded {
					code = "probe_budget_exceeded"
					msg = "probe phase budget exceeded before completion"
				}
				results[idx] = sshops.NodeResult{
					Target:      t.Address,
					FilePath:    sshops.TargetJSPath,
					BackupPath:  sshops.BackupJSPath,
					Status:      sshops.StatusError,
					Action:      "failed",
					ActionTaken: "failed",
					ErrorCode:   code,
					Error:       msg,
				}
				return
			}

			policy := sshops.HostKeyPolicy{
				TOFUEnabled: cfg.TOFUTrustOnFirstUse,
				DryRun:      dryRun,
			}
			if explicitFP, ok := cfg.LookupKnownHostFingerprint(t.Host, t.Port); ok {
				policy.ExpectedFingerprint = explicitFP
			} else if cfg.TOFUTrustOnFirstUse {
				hkKey := config.HostKeyKVKey(t.Host, t.Port)
				pinned, found, err := client.GetKV(probeCtx, hkKey)
				if err != nil {
					code := "tofu_kv_unavailable"
					errMsg := "failed to read TOFU host key fingerprint from KV (fail-closed): " + err.Error()
					if parentCtx.Err() == nil && probeCtx.Err() == context.DeadlineExceeded {
						code = "probe_budget_exceeded"
						errMsg = "probe phase budget exceeded before completion"
					}
					results[idx] = sshops.NodeResult{
						Target:      t.Address,
						FilePath:    sshops.TargetJSPath,
						BackupPath:  sshops.BackupJSPath,
						Status:      sshops.StatusError,
						Action:      "failed",
						ActionTaken: "failed",
						ErrorCode:   code,
						Error:       redact.Sanitize(errMsg, secrets...),
					}
					return
				}
				if found && strings.TrimSpace(pinned) != "" {
					normFP, normErr := config.NormalizeSHA256Fingerprint(pinned)
					if normErr != nil {
						results[idx] = sshops.NodeResult{
							Target:      t.Address,
							FilePath:    sshops.TargetJSPath,
							BackupPath:  sshops.BackupJSPath,
							Status:      sshops.StatusError,
							Action:      "failed",
							ActionTaken: "failed",
							ErrorCode:   "tofu_kv_corrupted",
							Error:       "stored TOFU host key fingerprint is invalid (fail-closed)",
						}
						return
					}
					policy.HasPinned = true
					policy.PinnedFingerprint = normFP
				} else if !dryRun {
					policy.OnTOFUTrust = func(fp string) error {
						return client.PutKV(probeCtx, hkKey, fp)
					}
				}
			}

			res := op.ExecuteTarget(probeCtx, sshops.ExecuteOptions{
				Target:        t,
				ResolvedIP:    p.resolvedIP,
				Username:      username,
				Auth:          auth,
				Mode:          cfg.Mode,
				ReloadProxy:   cfg.ReloadProxy,
				DryRun:        dryRun,
				Timeout:       perTargetTimeout,
				HostKeyPolicy: policy,
				Secrets:       secrets,
			})
			if res.Status == sshops.StatusError && parentCtx.Err() == nil && probeCtx.Err() == context.DeadlineExceeded {
				switch res.ErrorCode {
				case "timeout", "canceled", "ssh_connect_failed", "probe_failed", "read_js_failed", "patch_write_failed", "restore_write_failed", "tofu_persist_failed":
					res.ErrorCode = "probe_budget_exceeded"
					res.Error = "probe phase budget exceeded before completion"
				}
			}
			results[idx] = res
		}(i, plan)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		return results[i].Target < results[j].Target
	})
	return results
}

func (r *Runner) runCallbacks(
	ctx context.Context,
	client bridge.Client,
	cfg config.Config,
	results []sshops.NodeResult,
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
		stateKey := stateKeyForTarget(res.Target)
		activeSet[stateKey] = struct{}{}
		prev, hadPrev := state.Targets[stateKey]

		if res.Status == sshops.StatusOK {
			isActionChange := res.Action == "patched" || res.Action == "restored"
			if isActionChange && cfg.NotifyOnChange {
				pending = append(pending, pendingNotification{
					stateKey:   stateKey,
					isChange:   true,
					isRecovery: hadPrev && prev.Status != sshops.StatusOK,
					status:     res.Status,
					msg:        buildChangeNotify(res),
				})
				if hadPrev && prev.Status != sshops.StatusOK {
					delete(state.Targets, stateKey)
					coreStateChanged = true
				}
				continue
			}

			if hadPrev && prev.Status != sshops.StatusOK {
				if cfg.NotifyOnChange {
					pending = append(pending, pendingNotification{
						stateKey:   stateKey,
						isRecovery: true,
						status:     res.Status,
						msg: bridge.NotifyMessage{
							Title:     fmt.Sprintf("[恢复] PVE/PBS 节点状态恢复：%s", res.Target),
							Summary:   formatRecoveryBody(res),
							Severity:  "info",
							EventType: "pve_nag_recovered",
							Metadata: map[string]string{
								"target": res.Target,
								"action": res.Action,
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

		escalated := hadPrev && (severityRank(res.Status) > severityRank(prev.Status) || (res.ErrorCode != "" && res.ErrorCode != prev.ErrorCode))
		shouldNotify := !hadPrev ||
			prev.Status == sshops.StatusOK ||
			escalated ||
			cfg.CooldownMinutes == 0 ||
			now.Sub(time.Unix(prev.LastNotifiedAt, 0)) >= cooldown

		if !hadPrev || prev.Status != res.Status || prev.ErrorCode != res.ErrorCode {
			lastNotified := prev.LastNotifiedAt
			if cfg.NotifyOnChange && escalated {
				lastNotified = 0
			}
			state.Targets[stateKey] = alertEntry{
				Status:         res.Status,
				ErrorCode:      res.ErrorCode,
				LastNotifiedAt: lastNotified,
			}
			coreStateChanged = true
		}

		if cfg.NotifyOnChange && shouldNotify {
			pending = append(pending, pendingNotification{
				stateKey:  stateKey,
				status:    res.Status,
				errorCode: res.ErrorCode,
				msg:       buildAlertNotify(res),
			})
		}
	}

	for k := range state.Targets {
		if _, active := activeSet[k]; !active {
			delete(state.Targets, k)
			coreStateChanged = true
		}
	}

	// Phase 1: Persist core state to KV first (never starved by slow notifications).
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
					if item.isRecovery && !item.isChange {
						warnings = append(warnings, "恢复通知发送失败: "+redact.Sanitize(err.Error(), secrets...))
					} else {
						warnings = append(warnings, "变更/告警通知发送失败: "+redact.Sanitize(err.Error(), secrets...))
					}
					continue
				}
				if item.isChange {
					notificationsSent++
					if item.isRecovery {
						recoveriesSent++
					}
				} else if item.isRecovery {
					recoveriesSent++
					delete(state.Targets, item.stateKey)
					postNotifyStateChanged = true
				} else {
					notificationsSent++
					state.Targets[item.stateKey] = alertEntry{
						Status:         item.status,
						ErrorCode:      item.errorCode,
						LastNotifiedAt: now.Unix(),
					}
					postNotifyStateChanged = true
				}
			}
		}
		notifyCancel()
	}

	// Phase 4: Commit cooldown timestamps / recovery removals only after successful notifications.
	if postNotifyStateChanged {
		if err := persistAlertState(ctx, client, state); err != nil {
			warnings = append(warnings, "kv 通知状态更新失败: "+redact.Sanitize(err.Error(), secrets...))
		}
	}

	return notificationsSent, recoveriesSent, monitorReported, warnings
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

func stateKeyForTarget(target string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(target))))
	return hex.EncodeToString(sum[:])[:32]
}

func severityRank(status string) int {
	switch status {
	case sshops.StatusOK:
		return 0
	case sshops.StatusWarn:
		return 1
	case sshops.StatusError:
		return 2
	default:
		return 1
	}
}

func notifySeverity(status string) string {
	switch status {
	case sshops.StatusError:
		return "error"
	case sshops.StatusWarn:
		return "warn"
	default:
		return "info"
	}
}

func buildChangeNotify(res sshops.NodeResult) bridge.NotifyMessage {
	eventType := "pve_nag_patched"
	title := fmt.Sprintf("[已维护] PVE/PBS 去订阅弹窗已生效：%s", res.Target)
	if res.Action == "restored" {
		eventType = "pve_nag_restored"
		title = fmt.Sprintf("[已还原] PVE/PBS 原文件已还原：%s", res.Target)
	}
	reloaded := "无"
	if len(res.ReloadedServices) > 0 {
		reloaded = strings.Join(res.ReloadedServices, ", ")
	}
	summary := fmt.Sprintf("节点 %s（%s，toolkit=%s）执行动作 %s 成功，已重载服务：%s",
		res.Target, res.NodeType, res.PackageVersion, res.Action, reloaded)
	return bridge.NotifyMessage{
		Title:     title,
		Summary:   summary,
		Severity:  "info",
		EventType: eventType,
		Metadata: map[string]string{
			"target": res.Target,
			"action": res.Action,
			"status": res.Status,
		},
	}
}

func buildAlertNotify(res sshops.NodeResult) bridge.NotifyMessage {
	label := "异常"
	if res.Status == sshops.StatusWarn {
		label = "预警"
	}
	summary := fmt.Sprintf("节点 %s 状态为 %s（动作=%s，错误码=%s）", res.Target, res.Status, res.Action, res.ErrorCode)
	if res.Error != "" {
		summary += "：" + res.Error
	} else if res.Message != "" {
		summary += "：" + res.Message
	}
	return bridge.NotifyMessage{
		Title:     fmt.Sprintf("[%s] PVE/PBS 维护告警：%s", label, res.Target),
		Summary:   summary,
		Severity:  notifySeverity(res.Status),
		EventType: "pve_nag_alert",
		Metadata: map[string]string{
			"target":     res.Target,
			"action":     res.Action,
			"status":     res.Status,
			"error_code": res.ErrorCode,
		},
	}
}

func formatRecoveryBody(res sshops.NodeResult) string {
	return fmt.Sprintf("节点 %s（%s）状态已恢复正常（action=%s，patch_source=%s）",
		res.Target, res.NodeType, res.Action, res.PatchSource)
}
