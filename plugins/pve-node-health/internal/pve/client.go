package pve

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/brideck/brideck-plugins/plugins/pve-node-health/internal/config"
	"github.com/brideck/brideck-plugins/plugins/pve-node-health/internal/redact"
)

const (
	MaxResponseBytes = 2 << 20 // 2 MiB

	StatusOK    = "ok"
	StatusWarn  = "warn"
	StatusError = "error"

	pathNodes     = "/api2/json/nodes"
	pathStorage   = "/api2/json/cluster/resources?type=storage"
	pathTasks     = "/api2/json/cluster/tasks"
	taskTypeDump  = "vzdump"
	statusOKToken = "OK"
)

// InspectOptions configures a strictly read-only PVE health inspection.
type InspectOptions struct {
	BaseURL               config.ResolvedBaseURL
	TokenID               string // PVE API Token ID, e.g. monitor@pam!readonly
	TokenSecret           string // PVE API Token secret (in-memory only; never logged/serialized)
	TLSInsecureSkipVerify bool
	StorageWarnPct        int
	StorageCritPct        int
	BackupMaxAgeHours     int
	PerRequestTimeout     time.Duration
	Now                   time.Time
	Secrets               []string
}

// NodeHealth summarizes a single PVE node from GET /api2/json/nodes.
type NodeHealth struct {
	Node       string  `json:"node"`
	Status     string  `json:"status"` // online | offline | unknown
	Health     string  `json:"health"` // ok | error
	CPUPct     float64 `json:"cpu_pct"`
	MemUsed    int64   `json:"mem_used_bytes"`
	MemTotal   int64   `json:"mem_total_bytes"`
	MemPct     float64 `json:"mem_pct"`
	UptimeSec  int64   `json:"uptime_seconds"`
	ErrorCode  string  `json:"error_code,omitempty"`
	DetailText string  `json:"detail,omitempty"`
}

// StorageHealth summarizes a PVE storage pool from GET /api2/json/cluster/resources?type=storage.
type StorageHealth struct {
	Node       string  `json:"node"`
	Storage    string  `json:"storage"`
	PluginType string  `json:"plugin_type,omitempty"`
	Shared     bool    `json:"shared,omitempty"`
	Status     string  `json:"status"`
	Health     string  `json:"health"` // ok | warn | error
	UsedBytes  int64   `json:"used_bytes"`
	TotalBytes int64   `json:"total_bytes"`
	UsedPct    float64 `json:"used_pct"`
	ErrorCode  string  `json:"error_code,omitempty"`
}

// BackupSummary summarizes recent vzdump tasks from GET /api2/json/cluster/tasks.
type BackupSummary struct {
	Health            string  `json:"health"` // ok | warn | error
	ErrorCode         string  `json:"error_code,omitempty"`
	TotalVzdumpTasks  int     `json:"total_vzdump_tasks"`
	RunningTasks      int     `json:"running_tasks"`
	RecentFailedTasks int     `json:"recent_failed_tasks"`
	LatestNode        string  `json:"latest_node,omitempty"`
	LatestStatus      string  `json:"latest_status,omitempty"`
	LatestEndTime     int64   `json:"latest_end_time,omitempty"`
	LastOKNode        string  `json:"last_ok_node,omitempty"`
	LastOKEndTime     int64   `json:"last_ok_end_time,omitempty"`
	LastOKAgeHours    float64 `json:"last_ok_age_hours,omitempty"`
	Detail            string  `json:"detail,omitempty"`
}

// Report is the complete sanitized read-only inspection result.
type Report struct {
	BaseURL       string          `json:"base_url"`
	OverallHealth string          `json:"overall_health"` // ok | warn | error
	ErrorCode     string          `json:"error_code,omitempty"`
	Error         string          `json:"error,omitempty"`
	SectionErrors []string        `json:"section_errors,omitempty"`
	Nodes         []NodeHealth    `json:"nodes"`
	Storages      []StorageHealth `json:"storages"`
	Backups       BackupSummary   `json:"backups"`
	DurationMs    int64           `json:"duration_ms"`
}

// Inspector executes strictly read-only HTTPS GET checks against a Proxmox VE API endpoint.
type Inspector struct {
	LookupIP func(ctx context.Context, host string) ([]netip.Addr, error)
	RootCAs  *x509.CertPool // optional test CA pool so TLS tests can verify certs without skipping verification
}

// NewInspector returns a default Inspector.
func NewInspector() *Inspector {
	return &Inspector{}
}

// Inspect performs the 3 read-only PVE GET queries with SSRF IP pinning, zero redirects,
// response size caps, per-request timeout budgeting, and strict secret redaction.
func (in *Inspector) Inspect(ctx context.Context, opts InspectOptions) Report {
	start := time.Now()
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	authHeader := "PVEAPIToken=" + opts.TokenID + "=" + opts.TokenSecret
	allSecrets := append([]string(nil), opts.Secrets...)
	allSecrets = append(allSecrets, opts.TokenSecret, authHeader)

	report := Report{
		BaseURL:       opts.BaseURL.URL,
		OverallHealth: StatusOK,
		Nodes:         []NodeHealth{},
		Storages:      []StorageHealth{},
		Backups:       BackupSummary{Health: StatusOK},
	}
	finish := func(r Report) Report {
		r.DurationMs = time.Since(start).Milliseconds()
		r.Error = redact.Sanitize(r.Error, allSecrets...)
		for i := range r.SectionErrors {
			r.SectionErrors[i] = redact.Sanitize(r.SectionErrors[i], allSecrets...)
		}
		r.Backups.Detail = redact.Sanitize(r.Backups.Detail, allSecrets...)
		for i := range r.Nodes {
			r.Nodes[i].DetailText = redact.Sanitize(r.Nodes[i].DetailText, allSecrets...)
		}
		return r
	}

	pinnedIP, err := in.resolveAndValidateIP(ctx, opts.BaseURL.Host)
	if err != nil {
		report.OverallHealth = StatusError
		report.ErrorCode = classifyError(ctx, "ssrf_or_dns_blocked")
		report.Error = err.Error()
		return finish(report)
	}

	perReqTimeout := opts.PerRequestTimeout
	if perReqTimeout <= 0 {
		perReqTimeout = 8 * time.Second
	}

	dialAddr := net.JoinHostPort(pinnedIP.String(), strconv.Itoa(opts.BaseURL.Port))
	dialer := &net.Dialer{Timeout: perReqTimeout}
	transport := &http.Transport{
		Proxy: nil, // Never route through unexpected HTTP proxies for internal PVE API calls.
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dctx, "tcp", dialAddr)
		},
		TLSHandshakeTimeout: perReqTimeout,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         opts.BaseURL.Host,
			InsecureSkipVerify: opts.TLSInsecureSkipVerify,
			RootCAs:            in.RootCAs,
		},
		DisableKeepAlives: false,
	}
	defer transport.CloseIdleConnections()

	httpClient := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Strictly forbid all redirects (including cross-origin) so PVEAPIToken can never leak.
			return http.ErrUseLastResponse
		},
	}

	// 1) GET /api2/json/nodes
	nodesRaw, code, reqErr := doReadOnlyGET(ctx, httpClient, opts.BaseURL.URL+pathNodes, authHeader, perReqTimeout, allSecrets)
	if reqErr != nil {
		report.OverallHealth = StatusError
		report.ErrorCode = code
		report.Error = "nodes check failed: " + reqErr.Error()
		if code == "auth_failed" || code == "forbidden" || code == "redirect_blocked" || code == "timeout" {
			// Fail fast on auth/redirect/timeout rather than issuing redundant calls.
			return finish(report)
		}
		report.SectionErrors = append(report.SectionErrors, "nodes: "+reqErr.Error())
	} else {
		nodes, parseErr := parseNodesResponse(nodesRaw)
		if parseErr != nil {
			report.OverallHealth = StatusError
			report.ErrorCode = "invalid_json"
			report.SectionErrors = append(report.SectionErrors, "nodes: "+parseErr.Error())
		} else {
			report.Nodes = nodes
			if len(nodes) == 0 {
				report.OverallHealth = maxHealth(report.OverallHealth, StatusWarn)
				report.ErrorCode = pickErrorCode(report.ErrorCode, "no_nodes_found")
			}
			for _, n := range nodes {
				report.OverallHealth = maxHealth(report.OverallHealth, n.Health)
				if n.ErrorCode != "" {
					report.ErrorCode = pickErrorCode(report.ErrorCode, n.ErrorCode)
				}
			}
		}
	}

	// 2) GET /api2/json/cluster/resources?type=storage
	storageRaw, code, reqErr := doReadOnlyGET(ctx, httpClient, opts.BaseURL.URL+pathStorage, authHeader, perReqTimeout, allSecrets)
	if reqErr != nil {
		report.OverallHealth = StatusError
		report.ErrorCode = pickErrorCode(report.ErrorCode, code)
		report.SectionErrors = append(report.SectionErrors, "storage: "+reqErr.Error())
	} else {
		storages, parseErr := parseStorageResponse(storageRaw, opts.StorageWarnPct, opts.StorageCritPct)
		if parseErr != nil {
			report.OverallHealth = StatusError
			report.ErrorCode = pickErrorCode(report.ErrorCode, "invalid_json")
			report.SectionErrors = append(report.SectionErrors, "storage: "+parseErr.Error())
		} else {
			report.Storages = storages
			for _, s := range storages {
				report.OverallHealth = maxHealth(report.OverallHealth, s.Health)
				if s.ErrorCode != "" {
					report.ErrorCode = pickErrorCode(report.ErrorCode, s.ErrorCode)
				}
			}
		}
	}

	// 3) GET /api2/json/cluster/tasks
	tasksRaw, code, reqErr := doReadOnlyGET(ctx, httpClient, opts.BaseURL.URL+pathTasks, authHeader, perReqTimeout, allSecrets)
	if reqErr != nil {
		report.OverallHealth = StatusError
		report.ErrorCode = pickErrorCode(report.ErrorCode, code)
		report.SectionErrors = append(report.SectionErrors, "tasks: "+reqErr.Error())
		report.Backups = BackupSummary{
			Health:    StatusError,
			ErrorCode: code,
			Detail:    "cluster tasks query failed: " + reqErr.Error(),
		}
	} else {
		backups, parseErr := parseBackupTasksResponse(tasksRaw, opts.BackupMaxAgeHours, now)
		if parseErr != nil {
			report.OverallHealth = StatusError
			report.ErrorCode = pickErrorCode(report.ErrorCode, "invalid_json")
			report.SectionErrors = append(report.SectionErrors, "tasks: "+parseErr.Error())
			report.Backups = BackupSummary{
				Health:    StatusError,
				ErrorCode: "invalid_json",
				Detail:    parseErr.Error(),
			}
		} else {
			report.Backups = backups
			report.OverallHealth = maxHealth(report.OverallHealth, backups.Health)
			if backups.ErrorCode != "" {
				report.ErrorCode = pickErrorCode(report.ErrorCode, backups.ErrorCode)
			}
		}
	}

	if len(report.SectionErrors) > 0 && report.Error == "" {
		report.Error = strings.Join(report.SectionErrors, "; ")
	}
	return finish(report)
}

func doReadOnlyGET(ctx context.Context, client *http.Client, endpoint, authHeader string, perReqTimeout time.Duration, secrets []string) ([]byte, string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, perReqTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, "request_failed", errors.New(redact.Sanitize(err.Error(), secrets...))
	}
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		code := classifyError(reqCtx, "request_failed")
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			code = "timeout"
		}
		return nil, code, errors.New(redact.Sanitize(err.Error(), secrets...))
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, "redirect_blocked", fmt.Errorf("unexpected HTTP %d redirect blocked (fail-closed)", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		code := classifyError(reqCtx, "read_failed")
		return nil, code, errors.New(redact.Sanitize(err.Error(), secrets...))
	}
	if len(body) > MaxResponseBytes {
		return nil, "response_too_large", errors.New("PVE API response exceeded 2 MiB safety limit")
	}

	switch resp.StatusCode {
	case http.StatusOK:
		return body, "", nil
	case http.StatusUnauthorized:
		return nil, "auth_failed", errors.New("PVE API authentication failed (HTTP 401): check pve_token credentials")
	case http.StatusForbidden:
		return nil, "forbidden", errors.New("PVE API permission denied (HTTP 403): token requires PVEAuditor / Sys.Audit / Datastore.Audit read-only privileges")
	default:
		return nil, "http_error", fmt.Errorf("PVE API returned HTTP %d", resp.StatusCode)
	}
}

func parseNodesResponse(raw []byte) ([]NodeHealth, error) {
	var envelope struct {
		Data []struct {
			Node   string  `json:"node"`
			Status string  `json:"status"`
			CPU    float64 `json:"cpu"`
			Mem    int64   `json:"mem"`
			MaxMem int64   `json:"maxmem"`
			Uptime int64   `json:"uptime"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("invalid nodes JSON: %w", err)
	}
	if envelope.Data == nil {
		return nil, errors.New("missing data array in nodes response")
	}

	out := make([]NodeHealth, 0, len(envelope.Data))
	for _, item := range envelope.Data {
		status := strings.ToLower(strings.TrimSpace(item.Status))
		if status == "" {
			status = "unknown"
		}
		cpuPct := round1(clampRatio(item.CPU) * 100)
		memPct := 0.0
		if item.MaxMem > 0 && item.Mem >= 0 {
			memPct = round1(float64(item.Mem) * 100 / float64(item.MaxMem))
		}
		nh := NodeHealth{
			Node:      strings.TrimSpace(item.Node),
			Status:    status,
			Health:    StatusOK,
			CPUPct:    cpuPct,
			MemUsed:   item.Mem,
			MemTotal:  item.MaxMem,
			MemPct:    memPct,
			UptimeSec: item.Uptime,
		}
		if status != "online" {
			nh.Health = StatusError
			nh.ErrorCode = "node_offline"
			nh.DetailText = fmt.Sprintf("node %s status=%s", nh.Node, status)
		}
		out = append(out, nh)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Node < out[j].Node })
	return out, nil
}

func parseStorageResponse(raw []byte, warnPct, critPct int) ([]StorageHealth, error) {
	var envelope struct {
		Data []struct {
			Node       string `json:"node"`
			Storage    string `json:"storage"`
			PluginType string `json:"plugintype"`
			Shared     int    `json:"shared"`
			Status     string `json:"status"`
			Disk       int64  `json:"disk"`
			MaxDisk    int64  `json:"maxdisk"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("invalid storage JSON: %w", err)
	}
	if envelope.Data == nil {
		return nil, errors.New("missing data array in storage response")
	}

	out := make([]StorageHealth, 0, len(envelope.Data))
	for _, item := range envelope.Data {
		status := strings.ToLower(strings.TrimSpace(item.Status))
		if status == "" {
			status = "unknown"
		}
		usedPct := 0.0
		if item.MaxDisk > 0 && item.Disk >= 0 {
			usedPct = round1(float64(item.Disk) * 100 / float64(item.MaxDisk))
		}
		sh := StorageHealth{
			Node:       strings.TrimSpace(item.Node),
			Storage:    strings.TrimSpace(item.Storage),
			PluginType: strings.TrimSpace(item.PluginType),
			Shared:     item.Shared != 0,
			Status:     status,
			Health:     StatusOK,
			UsedBytes:  item.Disk,
			TotalBytes: item.MaxDisk,
			UsedPct:    usedPct,
		}
		if status != "available" {
			sh.Health = StatusError
			sh.ErrorCode = "storage_unavailable"
		} else if item.MaxDisk > 0 {
			if usedPct >= float64(critPct) {
				sh.Health = StatusError
				sh.ErrorCode = "storage_usage_crit"
			} else if usedPct >= float64(warnPct) {
				sh.Health = StatusWarn
				sh.ErrorCode = "storage_usage_warn"
			}
		}
		out = append(out, sh)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Node != out[j].Node {
			return out[i].Node < out[j].Node
		}
		return out[i].Storage < out[j].Storage
	})
	return out, nil
}

func parseBackupTasksResponse(raw []byte, maxAgeHours int, now time.Time) (BackupSummary, error) {
	var envelope struct {
		Data []struct {
			Node      string `json:"node"`
			Type      string `json:"type"`
			Status    string `json:"status"`
			StartTime int64  `json:"starttime"`
			EndTime   int64  `json:"endtime"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return BackupSummary{}, fmt.Errorf("invalid cluster tasks JSON: %w", err)
	}
	if envelope.Data == nil {
		return BackupSummary{}, errors.New("missing data array in cluster tasks response")
	}

	type dumpTask struct {
		node      string
		status    string
		startTime int64
		endTime   int64
	}
	var completed []dumpTask
	running := 0
	total := 0

	for _, t := range envelope.Data {
		if !strings.EqualFold(strings.TrimSpace(t.Type), taskTypeDump) {
			continue
		}
		total++
		if t.EndTime <= 0 {
			running++
			continue
		}
		completed = append(completed, dumpTask{
			node:      strings.TrimSpace(t.Node),
			status:    strings.TrimSpace(t.Status),
			startTime: t.StartTime,
			endTime:   t.EndTime,
		})
	}

	sort.Slice(completed, func(i, j int) bool {
		if completed[i].endTime != completed[j].endTime {
			return completed[i].endTime > completed[j].endTime
		}
		return completed[i].startTime > completed[j].startTime
	})

	lookbackHours := maxAgeHours
	if lookbackHours < 24 {
		lookbackHours = 24
	}
	cutoffUnix := now.Add(-time.Duration(lookbackHours) * time.Hour).Unix()

	summary := BackupSummary{
		Health:           StatusOK,
		TotalVzdumpTasks: total,
		RunningTasks:     running,
	}

	var latestOK *dumpTask
	for i := range completed {
		t := &completed[i]
		if i == 0 {
			summary.LatestNode = t.node
			summary.LatestStatus = t.status
			summary.LatestEndTime = t.endTime
		}
		if t.status == statusOKToken {
			if latestOK == nil {
				latestOK = t
			}
		} else if t.endTime >= cutoffUnix {
			summary.RecentFailedTasks++
		}
	}

	var latestOKAge time.Duration
	if latestOK != nil {
		summary.LastOKNode = latestOK.node
		summary.LastOKEndTime = latestOK.endTime
		latestOKAge = now.Sub(time.Unix(latestOK.endTime, 0))
		if latestOKAge < 0 {
			latestOKAge = 0
		}
		summary.LastOKAgeHours = round1(latestOKAge.Hours())
	}

	if len(completed) > 0 && completed[0].status != statusOKToken {
		summary.Health = StatusError
		summary.ErrorCode = "backup_failed"
		summary.Detail = fmt.Sprintf("latest vzdump task on %s failed (status=%s)", completed[0].node, completed[0].status)
		return summary, nil
	}

	if maxAgeHours > 0 {
		if latestOK == nil {
			summary.Health = StatusWarn
			summary.ErrorCode = "backup_missing"
			summary.Detail = fmt.Sprintf("no completed successful vzdump backup found (max_age=%dh)", maxAgeHours)
			return summary, nil
		}
		if latestOKAge > time.Duration(maxAgeHours)*time.Hour {
			summary.Health = StatusWarn
			summary.ErrorCode = "backup_stale"
			summary.Detail = fmt.Sprintf("latest successful vzdump backup is %.1fh old (threshold %dh)", summary.LastOKAgeHours, maxAgeHours)
			return summary, nil
		}
	}

	if summary.RecentFailedTasks > 0 {
		summary.Health = StatusWarn
		summary.ErrorCode = "backup_recent_failures"
		summary.Detail = fmt.Sprintf("%d failed vzdump task(s) observed within recent %dh (latest backup succeeded)", summary.RecentFailedTasks, lookbackHours)
		return summary, nil
	}

	summary.Detail = "vzdump backups healthy"
	return summary, nil
}

func (in *Inspector) resolveAndValidateIP(ctx context.Context, host string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if err := config.ValidateTargetIP(addr); err != nil {
			return netip.Addr{}, err
		}
		return addr.Unmap(), nil
	}
	var addrs []netip.Addr
	var err error
	if in != nil && in.LookupIP != nil {
		addrs, err = in.LookupIP(ctx, host)
	} else {
		addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	if err != nil {
		return netip.Addr{}, fmt.Errorf("DNS resolution failed for %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("DNS resolution returned no IPs for %s", host)
	}
	for _, a := range addrs {
		if err := config.ValidateTargetIP(a); err != nil {
			return netip.Addr{}, fmt.Errorf("resolved IP for %s rejected: %w", host, err)
		}
	}
	return addrs[0].Unmap(), nil
}

func classifyError(ctx context.Context, fallback string) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return "canceled"
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return "timeout"
	}
	return fallback
}

func maxHealth(a, b string) string {
	if severityRank(b) > severityRank(a) {
		return b
	}
	return a
}

func severityRank(h string) int {
	switch h {
	case StatusOK:
		return 0
	case StatusWarn:
		return 1
	case StatusError:
		return 2
	default:
		return 1
	}
}

func pickErrorCode(existing, candidate string) string {
	if existing == "" {
		return candidate
	}
	return existing
}

func clampRatio(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}
