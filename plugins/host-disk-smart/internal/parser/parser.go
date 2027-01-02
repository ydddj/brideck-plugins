package parser

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	MaxSmartDevices = 32

	StatusOK          = "ok"
	StatusWarn        = "warn"
	StatusError       = "error"
	StatusUnavailable = "smart_unavailable"
)

// ValidSmartDeviceRe strictly whitelists block device paths allowed in `smartctl -H -A -j <dev>`.
// Zero shell metacharacters, path traversals, or non-whitelisted device names can ever pass.
var ValidSmartDeviceRe = regexp.MustCompile(`^/dev/(sd[a-z]+|nvme[0-9]+n[0-9]+|hd[a-z]+|vd[a-z]+)$`)

var skippedFSTypes = map[string]struct{}{
	"tmpfs":      {},
	"devtmpfs":   {},
	"overlay":    {},
	"squashfs":   {},
	"proc":       {},
	"sysfs":      {},
	"autofs":     {},
	"debugfs":    {},
	"tracefs":    {},
	"securityfs": {},
	"pstore":     {},
	"mqueue":     {},
	"hugetlbfs":  {},
	"fusectl":    {},
	"configfs":   {},
	"rpc_pipefs": {},
	"nsfs":       {},
	"ramfs":      {},
	"efivarfs":   {},
	"bpf":        {},
}

// FilesystemUsage summarizes a single real (non-pseudo) filesystem entry from `df -P -k -T`.
type FilesystemUsage struct {
	Filesystem string  `json:"filesystem"`
	FSType     string  `json:"fs_type"`
	MountPoint string  `json:"mount_point"`
	TotalKB    int64   `json:"total_kb"`
	UsedKB     int64   `json:"used_kb"`
	AvailKB    int64   `json:"avail_kb"`
	UsedPct    float64 `json:"used_pct"`
	Health     string  `json:"health"` // ok | warn | error
	ErrorCode  string  `json:"error_code,omitempty"`
}

// SmartDeviceHealth summarizes a single block device parsed from `smartctl -H -A -j <dev>`.
type SmartDeviceHealth struct {
	Device         string           `json:"device"`
	Model          string           `json:"model,omitempty"`
	Protocol       string           `json:"protocol,omitempty"` // ata | nvme | scsi | unknown
	Health         string           `json:"health"`             // ok | warn | error | smart_unavailable
	SmartPassed    *bool            `json:"smart_passed,omitempty"`
	TemperatureC   *int             `json:"temperature_c,omitempty"`
	ErrorCounters  map[string]int64 `json:"error_counters,omitempty"`
	ErrorCode      string           `json:"error_code,omitempty"`
	Detail         string           `json:"detail,omitempty"`
	PermissionDeny bool             `json:"-"`
}

// IsPseudoFSType reports whether fsType is a pseudo/virtual filesystem that should be excluded.
func IsPseudoFSType(fsType string) bool {
	t := strings.ToLower(strings.TrimSpace(fsType))
	if t == "" {
		return true
	}
	if strings.HasPrefix(t, "cgroup") {
		return true
	}
	_, skipped := skippedFSTypes[t]
	return skipped
}

// ParseDF parses POSIX `df -P -k -T` output, skipping pseudo-filesystems and applying warn/crit thresholds.
func ParseDF(output string, warnPct, critPct int) ([]FilesystemUsage, error) {
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	var out []FilesystemUsage
	seenHeader := false

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if !seenHeader {
			lower := strings.ToLower(line)
			if strings.HasPrefix(lower, "filesystem") && strings.Contains(lower, "type") {
				seenHeader = true
				continue
			}
		}

		// POSIX `df -P -k -T` has 7 columns where the last column (Mounted on) may contain spaces:
		// Filesystem  Type  1024-blocks  Used  Available  Capacity  Mounted on
		cols, mountPoint, ok := splitDFLine(line)
		if !ok {
			continue
		}
		fsName := cols[0]
		fsType := cols[1]
		if IsPseudoFSType(fsType) {
			continue
		}
		totalKB, err1 := strconv.ParseInt(cols[2], 10, 64)
		usedKB, err2 := strconv.ParseInt(cols[3], 10, 64)
		availKB, err3 := strconv.ParseInt(cols[4], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || totalKB <= 0 {
			continue
		}

		usedPct, err := parsePercent(cols[5])
		if err != nil {
			if totalKB > 0 {
				usedPct = math.Round(float64(usedKB)*1000/float64(totalKB)) / 10
			}
		}

		entry := FilesystemUsage{
			Filesystem: fsName,
			FSType:     fsType,
			MountPoint: mountPoint,
			TotalKB:    totalKB,
			UsedKB:     usedKB,
			AvailKB:    availKB,
			UsedPct:    usedPct,
			Health:     StatusOK,
		}
		if usedPct >= float64(critPct) {
			entry.Health = StatusError
			entry.ErrorCode = "disk_usage_crit"
		} else if usedPct >= float64(warnPct) {
			entry.Health = StatusWarn
			entry.ErrorCode = "disk_usage_warn"
		}
		out = append(out, entry)
	}

	if !seenHeader && len(out) == 0 {
		return nil, errors.New("malformed df -P -k -T output (missing header and valid rows)")
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MountPoint != out[j].MountPoint {
			return out[i].MountPoint < out[j].MountPoint
		}
		return out[i].Filesystem < out[j].Filesystem
	})
	return out, nil
}

// ParseSmartScan parses `smartctl --scan-open` output, strictly filtering through ValidSmartDeviceRe,
// deduplicating, and capping at MaxSmartDevices (32) devices per host.
// Returns (whitelistedDevices, skippedCount, truncated).
func ParseSmartScan(output string) ([]string, int, bool) {
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	seen := make(map[string]struct{})
	var devices []string
	skipped := 0
	truncated := false

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip trailing comments if present.
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		dev := strings.TrimSpace(fields[0])
		if !ValidSmartDeviceRe.MatchString(dev) {
			skipped++
			continue
		}
		if _, dup := seen[dev]; dup {
			continue
		}
		if len(devices) >= MaxSmartDevices {
			truncated = true
			continue
		}
		seen[dev] = struct{}{}
		devices = append(devices, dev)
	}
	return devices, skipped, truncated
}

// ParseSmartDeviceJSON parses `smartctl -H -A -j <dev>` JSON output and evaluates health,
// temperature thresholds, and ATA/NVMe critical error counters.
func ParseSmartDeviceJSON(dev string, raw []byte, tempWarnC, tempCritC int) (SmartDeviceHealth, error) {
	if !ValidSmartDeviceRe.MatchString(dev) {
		return SmartDeviceHealth{}, fmt.Errorf("device %q rejected by whitelist", dev)
	}

	var doc struct {
		ModelName string `json:"model_name"`
		Device    struct {
			Protocol string `json:"protocol"`
			Type     string `json:"type"`
		} `json:"device"`
		Smartctl struct {
			ExitStatus int `json:"exit_status"`
			Messages   []struct {
				String   string `json:"string"`
				Severity string `json:"severity"`
			} `json:"messages"`
		} `json:"smartctl"`
		SmartStatus *struct {
			Passed *bool `json:"passed"`
		} `json:"smart_status"`
		Temperature *struct {
			Current *int `json:"current"`
		} `json:"temperature"`
		ATASmartAttributes *struct {
			Table []struct {
				ID   int    `json:"id"`
				Name string `json:"name"`
				Raw  struct {
					Value int64 `json:"value"`
				} `json:"raw"`
			} `json:"table"`
		} `json:"ata_smart_attributes"`
		NVMeLog *struct {
			CriticalWarning *int64 `json:"critical_warning"`
			Temperature     *int   `json:"temperature"`
			PercentageUsed  *int64 `json:"percentage_used"`
			MediaErrors     *int64 `json:"media_errors"`
		} `json:"nvme_smart_health_information_log"`
	}

	if err := json.Unmarshal(raw, &doc); err != nil {
		return SmartDeviceHealth{}, fmt.Errorf("invalid smartctl JSON for %s: %w", dev, err)
	}

	out := SmartDeviceHealth{
		Device:   dev,
		Model:    strings.TrimSpace(doc.ModelName),
		Protocol: normalizeProtocol(doc.Device.Protocol, doc.Device.Type),
		Health:   StatusOK,
	}

	// Detect permission-denied / inaccessible device messages when no SMART data was returned.
	permDenied := false
	var msgTexts []string
	for _, m := range doc.Smartctl.Messages {
		s := strings.TrimSpace(m.String)
		if s == "" {
			continue
		}
		msgTexts = append(msgTexts, s)
		lower := strings.ToLower(s)
		if strings.Contains(lower, "permission denied") || strings.Contains(lower, "operation not permitted") {
			permDenied = true
		}
	}
	if permDenied && doc.SmartStatus == nil && doc.ATASmartAttributes == nil && doc.NVMeLog == nil {
		out.Health = StatusUnavailable
		out.ErrorCode = "smart_permission_denied"
		out.Detail = "smartctl lacks permission to inspect device"
		out.PermissionDeny = true
		return out, nil
	}

	counters := map[string]int64{}

	// Track whether smartctl actually returned any usable SMART health / metric indicator.
	hasSmartStatus := doc.SmartStatus != nil && doc.SmartStatus.Passed != nil
	hasATAAttrs := doc.ATASmartAttributes != nil && len(doc.ATASmartAttributes.Table) > 0
	hasNVMeMetrics := doc.NVMeLog != nil && (doc.NVMeLog.CriticalWarning != nil ||
		doc.NVMeLog.Temperature != nil ||
		doc.NVMeLog.PercentageUsed != nil ||
		doc.NVMeLog.MediaErrors != nil)

	// 1) Overall SMART health assessment
	if hasSmartStatus {
		passed := *doc.SmartStatus.Passed
		out.SmartPassed = &passed
		if !passed {
			out.Health = StatusError
			out.ErrorCode = "smart_health_failed"
			out.Detail = "SMART overall-health self-assessment FAILED"
		}
	}

	// 2) Temperature extraction (top-level -> NVMe -> ATA attribute 194/190)
	var tempPtr *int
	if doc.Temperature != nil && doc.Temperature.Current != nil {
		v := *doc.Temperature.Current
		tempPtr = &v
	} else if doc.NVMeLog != nil && doc.NVMeLog.Temperature != nil {
		v := *doc.NVMeLog.Temperature
		tempPtr = &v
	}

	// 3) ATA critical error counters (IDs 5, 187, 197, 198) + fallback temperature
	if doc.ATASmartAttributes != nil {
		for _, attr := range doc.ATASmartAttributes.Table {
			switch attr.ID {
			case 5: // Reallocated_Sector_Ct
				if attr.Raw.Value > 0 {
					counters["reallocated_sectors"] = attr.Raw.Value
				}
			case 187: // Reported_Uncorrect
				if attr.Raw.Value > 0 {
					counters["reported_uncorrect"] = attr.Raw.Value
				}
			case 197: // Current_Pending_Sector
				if attr.Raw.Value > 0 {
					counters["pending_sectors"] = attr.Raw.Value
				}
			case 198: // Offline_Uncorrectable
				if attr.Raw.Value > 0 {
					counters["offline_uncorrectable"] = attr.Raw.Value
				}
			case 194, 190:
				if tempPtr == nil {
					tVal := int(attr.Raw.Value & 0xff)
					if tVal > 0 && tVal < 150 {
						tempPtr = &tVal
					}
				}
			}
		}
	}

	// 4) NVMe critical counters
	if doc.NVMeLog != nil {
		if doc.NVMeLog.CriticalWarning != nil && *doc.NVMeLog.CriticalWarning > 0 {
			counters["nvme_critical_warning"] = *doc.NVMeLog.CriticalWarning
			out.Health = escalate(out.Health, StatusError)
			out.ErrorCode = pickCode(out.ErrorCode, "smart_nvme_critical_warning")
		}
		if doc.NVMeLog.MediaErrors != nil && *doc.NVMeLog.MediaErrors > 0 {
			counters["nvme_media_errors"] = *doc.NVMeLog.MediaErrors
			out.Health = escalate(out.Health, StatusWarn)
			out.ErrorCode = pickCode(out.ErrorCode, "smart_media_errors")
		}
		if doc.NVMeLog.PercentageUsed != nil {
			used := *doc.NVMeLog.PercentageUsed
			counters["nvme_percentage_used"] = used
			if used >= 95 {
				out.Health = escalate(out.Health, StatusError)
				out.ErrorCode = pickCode(out.ErrorCode, "smart_wear_crit")
			} else if used >= 85 {
				out.Health = escalate(out.Health, StatusWarn)
				out.ErrorCode = pickCode(out.ErrorCode, "smart_wear_warn")
			}
		}
	}

	// Evaluate ATA error counters
	if counters["offline_uncorrectable"] > 0 || counters["pending_sectors"] > 0 || counters["reported_uncorrect"] > 0 || counters["reallocated_sectors"] > 0 {
		out.Health = escalate(out.Health, StatusWarn)
		out.ErrorCode = pickCode(out.ErrorCode, "smart_media_errors")
	}

	// Evaluate temperature thresholds
	if tempPtr != nil {
		out.TemperatureC = tempPtr
		if *tempPtr >= tempCritC {
			out.Health = escalate(out.Health, StatusError)
			out.ErrorCode = pickCode(out.ErrorCode, "disk_temp_crit")
		} else if *tempPtr >= tempWarnC {
			out.Health = escalate(out.Health, StatusWarn)
			out.ErrorCode = pickCode(out.ErrorCode, "disk_temp_warn")
		}
	}

	// Evaluate smartctl bitmask exit_status for explicit disk-failing / prefail bits (smartctl(8)):
	// bit 3 (8) = DISK FAILING; bit 4 (16) = prefail attribute <= threshold.
	exitStatus := doc.Smartctl.ExitStatus
	if (exitStatus & 0x08) != 0 {
		out.Health = escalate(out.Health, StatusError)
		out.ErrorCode = pickCode(out.ErrorCode, "smart_health_failed")
		if out.Detail == "" {
			if len(msgTexts) > 0 {
				out.Detail = fmt.Sprintf("smartctl exit_status=%d: %s", exitStatus, msgTexts[0])
			} else {
				out.Detail = fmt.Sprintf("smartctl reported SMART failing status (exit_status=%d)", exitStatus)
			}
		}
	} else if (exitStatus & 0x10) != 0 {
		out.Health = escalate(out.Health, StatusWarn)
		out.ErrorCode = pickCode(out.ErrorCode, "smart_prefail_threshold")
	}

	if len(counters) > 0 {
		out.ErrorCounters = counters
	}

	hasValidMetrics := hasSmartStatus || tempPtr != nil || hasATAAttrs || hasNVMeMetrics
	if !hasValidMetrics && out.Health == StatusOK {
		// Never classify a device with zero usable SMART metrics as healthy ("ok").
		out.Health = StatusUnavailable
		if exitStatus != 0 {
			out.ErrorCode = "smart_no_metrics"
			if len(msgTexts) > 0 {
				out.Detail = fmt.Sprintf("smartctl exit_status=%d without usable SMART metrics: %s", exitStatus, msgTexts[0])
			} else {
				out.Detail = fmt.Sprintf("smartctl exited with status %d and returned no usable SMART metrics", exitStatus)
			}
		} else if len(msgTexts) > 0 {
			out.ErrorCode = "smart_unsupported"
			out.Detail = msgTexts[0]
		} else {
			out.ErrorCode = "smart_no_metrics"
			out.Detail = "smartctl returned no usable SMART metrics"
		}
	}
	if out.Detail == "" && out.Health != StatusOK {
		out.Detail = out.ErrorCode
	}
	return out, nil
}

func splitDFLine(line string) ([6]string, string, bool) {
	var cols [6]string
	s := line
	for i := 0; i < 6; i++ {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			return cols, "", false
		}
		idx := strings.IndexAny(s, " \t")
		if idx < 0 {
			return cols, "", false
		}
		cols[i] = s[:idx]
		s = s[idx:]
	}
	mountPoint := strings.TrimSpace(s)
	if mountPoint == "" {
		return cols, "", false
	}
	return cols, mountPoint, true
}

func parsePercent(s string) (float64, error) {
	trimmed := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "%"))
	if trimmed == "" || trimmed == "-" {
		return 0, errors.New("non-numeric percent")
	}
	v, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, errors.New("invalid percent")
	}
	return math.Round(v*10) / 10, nil
}

func normalizeProtocol(proto, typ string) string {
	p := strings.ToLower(strings.TrimSpace(proto))
	if p != "" {
		return p
	}
	t := strings.ToLower(strings.TrimSpace(typ))
	switch {
	case strings.Contains(t, "nvme"):
		return "nvme"
	case strings.Contains(t, "sat") || strings.Contains(t, "ata"):
		return "ata"
	case strings.Contains(t, "scsi"):
		return "scsi"
	default:
		return "unknown"
	}
}

func escalate(cur, next string) string {
	if rank(next) > rank(cur) {
		return next
	}
	return cur
}

func rank(h string) int {
	switch h {
	case StatusOK:
		return 0
	case StatusWarn:
		return 1
	case StatusError:
		return 2
	default:
		return 0
	}
}

func pickCode(existing, candidate string) string {
	if existing == "" {
		return candidate
	}
	return existing
}
