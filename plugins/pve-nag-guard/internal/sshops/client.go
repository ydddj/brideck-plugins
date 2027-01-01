package sshops

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/config"
	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/patcher"
	"github.com/brideck/brideck-plugins/plugins/pve-nag-guard/internal/redact"
)

const (
	TargetJSPath     = "/usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js"
	BackupJSPath     = "/usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.bak"
	BackupMetaPath   = "/usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.meta"
	LockFilePath     = "/usr/share/javascript/proxmox-widget-toolkit/.proxmoxlib.js.brideck.lock"
	MaxJSBytes       = 2 << 20 // 2 MiB
	MaxProbeOutBytes = 64 << 10

	StatusOK    = "ok"
	StatusWarn  = "warn"
	StatusError = "error"

	// Compile-time hardcoded whitelist remote commands (zero user input interpolation).
	cmdProbeNode = `set -eu
has_pve=0; (systemctl list-unit-files pveproxy.service 2>/dev/null | grep -q pveproxy.service || [ -x /usr/bin/pveproxy ]) && has_pve=1 || true
has_pbs=0; (systemctl list-unit-files proxmox-backup-proxy.service 2>/dev/null | grep -q proxmox-backup-proxy.service || [ -x /usr/lib/x86_64-linux-gnu/proxmox-backup/proxmox-backup-proxy ]) && has_pbs=1 || true
ver=$(dpkg-query -W -f='${Version}' proxmox-widget-toolkit 2>/dev/null || true)
has_js=0; [ -f /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js ] && has_js=1 || true
has_bak=0; [ -f /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.bak ] && has_bak=1 || true
has_meta=0; [ -f /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.meta ] && has_meta=1 || true
printf 'pve=%s\npbs=%s\ntoolkit=%s\nhas_js=%s\nhas_bak=%s\nhas_meta=%s\n' "$has_pve" "$has_pbs" "$ver" "$has_js" "$has_bak" "$has_meta"`

	cmdReadTargetJS = "cat /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js"
	cmdReadBackupJS = "cat /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.bak"
	cmdReadMeta     = "cat /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.meta"

	// cmdAtomicPatch reads 4 framing header lines + patched payload from stdin:
	//   Line 1: expected original SHA-256
	//   Line 2: expected patched SHA-256
	//   Line 3: expected patched byte length
	//   Line 4: single-line backup companion metadata JSON
	//   Body  : exact patched proxmoxlib.js bytes
	// Uses per-node flock serialization, mktemp unique temp files, pre-swap source SHA-256 re-verification,
	// and atomic backup+metadata+target swap. Never executes an inline blind rollback on post-swap
	// SHA-256 mismatch (which could overwrite a concurrent apt/dpkg upgrade); instead emits
	// ERR_POST_VERIFY_MISMATCH so Go Stage 2 performs locked read-back + version/legality inspection.
	cmdAtomicPatch = `set -eu
DIR=/usr/share/javascript/proxmox-widget-toolkit
TARGET="$DIR/proxmoxlib.js"
BAK="$DIR/proxmoxlib.js.brideck.bak"
META="$DIR/proxmoxlib.js.brideck.meta"
LOCK="$DIR/.proxmoxlib.js.brideck.lock"

IFS= read -r EXP_ORIG_SHA
IFS= read -r EXP_PATCH_SHA
IFS= read -r EXP_LEN
IFS= read -r META_LINE

TMP_JS="$(mktemp "$DIR/.proxmoxlib.js.brideck.tmp.XXXXXX")"
TMP_BAK="$(mktemp "$DIR/.proxmoxlib.js.brideck.bak.XXXXXX")"
TMP_META="$(mktemp "$DIR/.proxmoxlib.js.brideck.meta.XXXXXX")"
cleanup() { rm -f "$TMP_JS" "$TMP_BAK" "$TMP_META"; }
trap cleanup EXIT

cat > "$TMP_JS"
GOT_LEN="$(wc -c < "$TMP_JS" | tr -d '[:space:]')"
if [ "$GOT_LEN" != "$EXP_LEN" ]; then
  echo "ERR_STAGE_LEN:$GOT_LEN" >&2
  exit 11
fi
GOT_STAGE_SHA="$(sha256sum "$TMP_JS" | awk '{print $1}')"
if [ "$GOT_STAGE_SHA" != "$EXP_PATCH_SHA" ]; then
  echo "ERR_STAGE_SHA:$GOT_STAGE_SHA" >&2
  exit 12
fi

exec 9>"$LOCK"
flock -w 10 9

CUR_SHA="$(sha256sum "$TARGET" | awk '{print $1}')"
if [ "$CUR_SHA" != "$EXP_ORIG_SHA" ]; then
  echo "ERR_SOURCE_DRIFT:$CUR_SHA" >&2
  exit 21
fi

cp -p "$TARGET" "$TMP_BAK"
printf '%s\n' "$META_LINE" > "$TMP_META"
chmod 0644 "$TMP_META"
chmod --reference="$TARGET" "$TMP_JS" 2>/dev/null || chmod 0644 "$TMP_JS"

mv -f "$TMP_BAK" "$BAK"
mv -f "$TMP_META" "$META"
mv -f "$TMP_JS" "$TARGET"

AFTER_SHA="$(sha256sum "$TARGET" | awk '{print $1}')"
if [ "$AFTER_SHA" != "$EXP_PATCH_SHA" ]; then
  echo "ERR_POST_VERIFY_MISMATCH:$AFTER_SHA" >&2
  exit 22
fi
printf 'OK_PATCHED:%s\n' "$AFTER_SHA"`

	// cmdLockedReadVerify acquires the node flock and atomically reads the current
	// proxmox-widget-toolkit version, proxmoxlib.js SHA-256, and exact raw file bytes.
	cmdLockedReadVerify = `set -eu
DIR=/usr/share/javascript/proxmox-widget-toolkit
TARGET="$DIR/proxmoxlib.js"
LOCK="$DIR/.proxmoxlib.js.brideck.lock"

exec 9>"$LOCK"
flock -w 10 9

CUR_VER="$(dpkg-query -W -f='${Version}' proxmox-widget-toolkit 2>/dev/null || true)"
CUR_SHA="$(sha256sum "$TARGET" | awk '{print $1}')"
printf 'TOOLKIT_VER:%s\nTARGET_SHA:%s\n' "$CUR_VER" "$CUR_SHA"
cat "$TARGET"`

	// cmdAtomicRollback restores proxmoxlib.js from .brideck.bak under the node flock using mktemp,
	// after triple-verifying that neither proxmox-widget-toolkit nor the observed bad target drifted
	// (preventing stale rollback from overwriting a concurrent apt upgrade) and verifying the post-rollback SHA-256.
	// Stdin:
	//   Line 1: expected backup SHA-256
	//   Line 2: expected installed proxmox-widget-toolkit version
	//   Line 3: expected observed corrupted target SHA-256
	cmdAtomicRollback = `set -eu
DIR=/usr/share/javascript/proxmox-widget-toolkit
TARGET="$DIR/proxmoxlib.js"
BAK="$DIR/proxmoxlib.js.brideck.bak"
LOCK="$DIR/.proxmoxlib.js.brideck.lock"

IFS= read -r EXP_BAK_SHA
IFS= read -r EXP_TOOLKIT_VER
IFS= read -r EXP_OBSERVED_BAD_SHA

TMP_RB="$(mktemp "$DIR/.proxmoxlib.js.brideck.rb.XXXXXX")"
cleanup() { rm -f "$TMP_RB"; }
trap cleanup EXIT

exec 9>"$LOCK"
flock -w 10 9

CUR_VER="$(dpkg-query -W -f='${Version}' proxmox-widget-toolkit 2>/dev/null || true)"
if [ "$CUR_VER" != "$EXP_TOOLKIT_VER" ]; then
  echo "ERR_ROLLBACK_TOOLKIT_DRIFT:$CUR_VER" >&2
  exit 25
fi
CUR_SHA="$(sha256sum "$TARGET" | awk '{print $1}')"
if [ "$CUR_SHA" != "$EXP_OBSERVED_BAD_SHA" ]; then
  echo "ERR_ROLLBACK_TARGET_DRIFT:$CUR_SHA" >&2
  exit 26
fi
BAK_SHA="$(sha256sum "$BAK" | awk '{print $1}')"
if [ "$BAK_SHA" != "$EXP_BAK_SHA" ]; then
  echo "ERR_BACKUP_SHA:$BAK_SHA" >&2
  exit 24
fi
cp -p "$BAK" "$TMP_RB"
mv -f "$TMP_RB" "$TARGET"
RB_SHA="$(sha256sum "$TARGET" | awk '{print $1}')"
if [ "$RB_SHA" != "$EXP_BAK_SHA" ]; then
  echo "ERR_ROLLBACK_SHA_MISMATCH:$RB_SHA" >&2
  exit 27
fi
printf 'OK_ROLLED_BACK:%s\n' "$RB_SHA"`

	// cmdAtomicRestore restores proxmoxlib.js from .brideck.bak under node flock after re-verifying
	// toolkit version, current target SHA-256, and backup SHA-256. Never executes an inline blind
	// rollback on post-swap mismatch; emits ERR_POST_VERIFY_MISMATCH so Go Stage 2 inspects version
	// and file legality under lock without overwriting a concurrent apt/dpkg upgrade.
	// Stdin:
	//   Line 1: expected current target SHA-256
	//   Line 2: expected backup SHA-256
	//   Line 3: expected installed proxmox-widget-toolkit version
	cmdAtomicRestore = `set -eu
DIR=/usr/share/javascript/proxmox-widget-toolkit
TARGET="$DIR/proxmoxlib.js"
BAK="$DIR/proxmoxlib.js.brideck.bak"
LOCK="$DIR/.proxmoxlib.js.brideck.lock"

IFS= read -r EXP_CUR_SHA
IFS= read -r EXP_BAK_SHA
IFS= read -r EXP_TOOLKIT_VER

TMP_RESTORE="$(mktemp "$DIR/.proxmoxlib.js.brideck.restore.XXXXXX")"
cleanup() { rm -f "$TMP_RESTORE"; }
trap cleanup EXIT

exec 9>"$LOCK"
flock -w 10 9

CUR_VER="$(dpkg-query -W -f='${Version}' proxmox-widget-toolkit 2>/dev/null || true)"
if [ "$CUR_VER" != "$EXP_TOOLKIT_VER" ]; then
  echo "ERR_TOOLKIT_DRIFT:$CUR_VER" >&2
  exit 23
fi
CUR_SHA="$(sha256sum "$TARGET" | awk '{print $1}')"
if [ "$CUR_SHA" != "$EXP_CUR_SHA" ]; then
  echo "ERR_SOURCE_DRIFT:$CUR_SHA" >&2
  exit 21
fi
BAK_SHA="$(sha256sum "$BAK" | awk '{print $1}')"
if [ "$BAK_SHA" != "$EXP_BAK_SHA" ]; then
  echo "ERR_BACKUP_SHA:$BAK_SHA" >&2
  exit 24
fi

cp -p "$BAK" "$TMP_RESTORE"
chmod --reference="$TARGET" "$TMP_RESTORE" 2>/dev/null || chmod 0644 "$TMP_RESTORE"
mv -f "$TMP_RESTORE" "$TARGET"

AFTER_SHA="$(sha256sum "$TARGET" | awk '{print $1}')"
if [ "$AFTER_SHA" != "$EXP_BAK_SHA" ]; then
  echo "ERR_POST_VERIFY_MISMATCH:$AFTER_SHA" >&2
  exit 22
fi
printf 'OK_RESTORED:%s\n' "$AFTER_SHA"`

	cmdReloadPVE = "systemctl reload-or-restart pveproxy"
	cmdReloadPBS = "systemctl reload-or-restart proxmox-backup-proxy"
)

// HostKeyError represents a fail-closed SSH host key verification failure.
type HostKeyError struct {
	Code     string // hostkey_mismatch | hostkey_untrusted
	Expected string
	Actual   string
}

func (e *HostKeyError) Error() string {
	if e.Code == "hostkey_mismatch" {
		return fmt.Sprintf("SSH host key mismatch (expected %s, got %s): possible MITM or host reinstall", e.Expected, e.Actual)
	}
	return fmt.Sprintf("SSH host key untrusted (got %s) and TOFU is disabled", e.Actual)
}

// HostKeyPolicy configures strict host key verification (explicit pin -> TOFU -> fail-closed).
type HostKeyPolicy struct {
	ExpectedFingerprint string
	TOFUEnabled         bool
	PinnedFingerprint   string
	HasPinned           bool
	DryRun              bool
	OnTOFUTrust         func(fingerprint string) error
}

// ExecuteOptions carries all inputs for operating on a single Proxmox node.
type ExecuteOptions struct {
	Target        config.ResolvedTarget
	ResolvedIP    netip.Addr // optional pre-resolved & validated IP to avoid duplicate DNS lookup
	Username      string
	Auth          ssh.AuthMethod
	Mode          string
	ReloadProxy   bool
	DryRun        bool
	Timeout       time.Duration
	HostKeyPolicy HostKeyPolicy
	Secrets       []string
}

// NodeResult is the sanitized per-target outcome embedded in RunResult.Detail
// with structured before/after state fields for persistent Core auditing.
type NodeResult struct {
	Target             string   `json:"target"`
	NodeType           string   `json:"node_type,omitempty"` // pve | pbs | pve+pbs | unknown
	PackageVersion     string   `json:"package_version"`
	ToolkitVersion     string   `json:"toolkit_version,omitempty"`
	FilePath           string   `json:"file_path"`
	BackupPath         string   `json:"backup_path"`
	BeforeSHA256       string   `json:"before_sha256"`
	AfterSHA256        string   `json:"after_sha256"`
	Status             string   `json:"status"` // ok | warn | error
	Action             string   `json:"action"` // patched | already_patched | unpatched | would_patch | restored | would_restore | failed
	ActionTaken        string   `json:"action_taken"`
	Mutated            bool     `json:"mutated"`
	RolledBack         bool     `json:"rolled_back"`
	Reloaded           bool     `json:"reloaded"`
	PatchSource        string   `json:"patch_source,omitempty"`
	HostKeyStatus      string   `json:"host_key_status,omitempty"` // pinned_match | tofu_match | tofu_pinned | tofu_preview | hostkey_mismatch | hostkey_untrusted
	HostKeyFingerprint string   `json:"host_key_fingerprint,omitempty"`
	BackupPresent      bool     `json:"backup_present"`
	ReloadedServices   []string `json:"reloaded_services,omitempty"`
	DurationMs         int64    `json:"duration_ms"`
	Message            string   `json:"message,omitempty"`
	ErrorCode          string   `json:"error_code"`
	Error              string   `json:"error,omitempty"`
}

type nodeProbe struct {
	HasPVE         bool
	HasPBS         bool
	ToolkitVersion string
	HasJS          bool
	HasBackup      bool
	HasMeta        bool
}

type managedSSHClient struct {
	client    *ssh.Client
	rawConn   net.Conn
	done      chan struct{}
	closeOnce sync.Once
}

func (m *managedSSHClient) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		close(m.done)
		_ = m.rawConn.SetDeadline(time.Now())
		_ = m.client.Close()
		_ = m.rawConn.Close()
	})
}

// BuildAuthMethod constructs an in-memory ssh.AuthMethod from an M19 CredentialSecret.
func BuildAuthMethod(cred bridge.CredentialSecret) (ssh.AuthMethod, error) {
	switch cred.Kind {
	case "ssh_key":
		if strings.TrimSpace(cred.Secret) == "" {
			return nil, errors.New("ssh_key credential secret is empty")
		}
		var (
			signer ssh.Signer
			err    error
		)
		if cred.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(cred.Secret), []byte(cred.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(cred.Secret))
		}
		if err != nil {
			return nil, errors.New("failed to parse SSH private key (check key format and passphrase)")
		}
		return ssh.PublicKeys(signer), nil
	case "ssh_password":
		if cred.Secret == "" {
			return nil, errors.New("ssh_password credential secret is empty")
		}
		return ssh.Password(cred.Secret), nil
	default:
		return nil, fmt.Errorf("unsupported credential kind %q (only ssh_key and ssh_password are supported)", cred.Kind)
	}
}

// Operator executes SSH operations against a Proxmox node.
type Operator struct {
	LookupIP func(ctx context.Context, host string) ([]netip.Addr, error)
}

// NewOperator returns an Operator using the system DNS resolver with SSRF IP validation.
func NewOperator() *Operator {
	return &Operator{}
}

// ResolveTargetIP resolves a target host and validates every returned IP against SSRF rules.
func (o *Operator) ResolveTargetIP(ctx context.Context, host string) (netip.Addr, error) {
	return o.resolveAndValidateIP(ctx, host)
}

// ExecuteTarget connects to a single PVE/PBS node over SSH and performs check_only, patch, or restore.
func (o *Operator) ExecuteTarget(ctx context.Context, opts ExecuteOptions) NodeResult {
	start := time.Now()
	res := NodeResult{
		Target:     opts.Target.Address,
		FilePath:   TargetJSPath,
		BackupPath: BackupJSPath,
		Status:     StatusError,
		Action:     "failed",
	}
	finish := func(r NodeResult) NodeResult {
		r.FilePath = TargetJSPath
		r.BackupPath = BackupJSPath
		r.ActionTaken = r.Action
		r.Reloaded = len(r.ReloadedServices) > 0
		if r.PackageVersion == "" && r.ToolkitVersion != "" {
			r.PackageVersion = r.ToolkitVersion
		}
		r.DurationMs = time.Since(start).Milliseconds()
		r.Error = redact.Sanitize(r.Error, opts.Secrets...)
		r.Message = redact.Sanitize(r.Message, opts.Secrets...)
		return r
	}

	opCtx := ctx
	var cancel context.CancelFunc = func() {}
	if opts.Timeout > 0 {
		opCtx, cancel = context.WithTimeout(ctx, opts.Timeout)
	}
	defer cancel()

	var (
		dialIP netip.Addr
		err    error
	)
	if opts.ResolvedIP.IsValid() {
		if err = config.ValidateTargetIP(opts.ResolvedIP); err == nil {
			dialIP = opts.ResolvedIP.Unmap()
		}
	} else {
		dialIP, err = o.resolveAndValidateIP(opCtx, opts.Target.Host)
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			res.ErrorCode = "timeout"
		} else if strings.Contains(err.Error(), "blocked") {
			res.ErrorCode = "ssrf_blocked"
		} else {
			res.ErrorCode = "dns_lookup_failed"
		}
		res.Error = err.Error()
		return finish(res)
	}

	var (
		hkMu          sync.Mutex
		observedFP    string
		hostKeyStatus string
		tofuFirstUse  bool
		hkErr         *HostKeyError
	)

	hostKeyCB := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		gotFP := ssh.FingerprintSHA256(key)
		hkMu.Lock()
		defer hkMu.Unlock()
		observedFP = gotFP

		if opts.HostKeyPolicy.ExpectedFingerprint != "" {
			if subtle.ConstantTimeCompare([]byte(gotFP), []byte(opts.HostKeyPolicy.ExpectedFingerprint)) == 1 {
				hostKeyStatus = "pinned_match"
				return nil
			}
			hostKeyStatus = "hostkey_mismatch"
			hkErr = &HostKeyError{
				Code:     "hostkey_mismatch",
				Expected: opts.HostKeyPolicy.ExpectedFingerprint,
				Actual:   gotFP,
			}
			return hkErr
		}

		if opts.HostKeyPolicy.TOFUEnabled {
			if opts.HostKeyPolicy.HasPinned {
				if subtle.ConstantTimeCompare([]byte(gotFP), []byte(opts.HostKeyPolicy.PinnedFingerprint)) == 1 {
					hostKeyStatus = "tofu_match"
					return nil
				}
				hostKeyStatus = "hostkey_mismatch"
				hkErr = &HostKeyError{
					Code:     "hostkey_mismatch",
					Expected: opts.HostKeyPolicy.PinnedFingerprint,
					Actual:   gotFP,
				}
				return hkErr
			}
			tofuFirstUse = true
			if opts.HostKeyPolicy.DryRun {
				hostKeyStatus = "tofu_preview"
			} else {
				hostKeyStatus = "tofu_pinned"
			}
			return nil
		}

		hostKeyStatus = "hostkey_untrusted"
		hkErr = &HostKeyError{
			Code:   "hostkey_untrusted",
			Actual: gotFP,
		}
		return hkErr
	}

	sshCfg := &ssh.ClientConfig{
		User:            opts.Username,
		Auth:            []ssh.AuthMethod{opts.Auth},
		HostKeyCallback: hostKeyCB,
		Timeout:         opts.Timeout,
	}

	managed, err := dialSSHContext(opCtx, net.JoinHostPort(dialIP.String(), strconv.Itoa(opts.Target.Port)), sshCfg)
	hkMu.Lock()
	res.HostKeyFingerprint = observedFP
	res.HostKeyStatus = hostKeyStatus
	capturedHKErr := hkErr
	capturedTOFUFirst := tofuFirstUse
	hkMu.Unlock()

	if err != nil {
		if capturedHKErr != nil {
			res.ErrorCode = capturedHKErr.Code
			res.Error = capturedHKErr.Error()
			return finish(res)
		}
		if errors.Is(opCtx.Err(), context.DeadlineExceeded) {
			res.ErrorCode = "timeout"
			res.Error = "SSH connection timed out"
		} else if errors.Is(opCtx.Err(), context.Canceled) {
			res.ErrorCode = "canceled"
			res.Error = "SSH connection canceled"
		} else {
			res.ErrorCode = "ssh_connect_failed"
			res.Error = "SSH handshake or authentication failed: " + err.Error()
		}
		return finish(res)
	}
	defer managed.Close()
	client := managed.client

	// Lock TOFU fingerprint in KV immediately after handshake (strictly forbidden during dry_run).
	if capturedTOFUFirst && !opts.DryRun && opts.HostKeyPolicy.OnTOFUTrust != nil {
		if err := opts.HostKeyPolicy.OnTOFUTrust(res.HostKeyFingerprint); err != nil {
			res.ErrorCode = "tofu_persist_failed"
			res.Error = "failed to persist TOFU host key fingerprint: " + err.Error()
			return finish(res)
		}
	}

	// Step 1: Read-only node & toolkit probe.
	probeOut, _, err := runSSHCommand(opCtx, client, cmdProbeNode, nil, MaxProbeOutBytes)
	if err != nil {
		res.ErrorCode = classifySSHError(opCtx, "probe_failed")
		res.Error = "remote node probe failed: " + err.Error()
		return finish(res)
	}
	probe := parseNodeProbe(string(probeOut))
	res.NodeType = probe.nodeType()
	res.ToolkitVersion = probe.ToolkitVersion
	res.PackageVersion = probe.ToolkitVersion
	res.BackupPresent = probe.HasBackup

	if !probe.HasJS {
		res.ErrorCode = "target_js_missing"
		res.Error = "proxmoxlib.js not found on target host (is this a PVE/PBS node?)"
		return finish(res)
	}

	// Handle restore mode separately.
	if opts.Mode == config.ModeRestore {
		return finish(o.executeRestore(opCtx, client, probe, opts, res))
	}

	// Step 2: Read proxmoxlib.js into Go memory (bounded at 2 MiB).
	rawJS, _, err := runSSHCommand(opCtx, client, cmdReadTargetJS, nil, MaxJSBytes)
	if err != nil {
		if errors.Is(err, errOutputLimitExceeded) {
			res.ErrorCode = "file_too_large"
			res.Error = "proxmoxlib.js exceeds 2 MiB safety limit"
		} else {
			res.ErrorCode = classifySSHError(opCtx, "read_js_failed")
			res.Error = "failed to read proxmoxlib.js: " + err.Error()
		}
		return finish(res)
	}

	// Step 3: Pure Go in-memory analysis & patch generation.
	analysis := patcher.AnalyzeAndPatch(rawJS)
	res.BeforeSHA256 = analysis.OriginalSHA256
	res.AfterSHA256 = analysis.OriginalSHA256
	res.PatchSource = analysis.PatchSource

	switch analysis.Status {
	case patcher.StatusAlreadyPatched:
		res.Status = StatusOK
		res.Action = "already_patched"
		res.Mutated = false
		res.Message = "已去除订阅弹窗（幂等跳过）"
		return finish(res)

	case patcher.StatusPatternUnmatched:
		res.Status = StatusError
		res.Action = "failed"
		res.ErrorCode = "pattern_unmatched"
		res.Error = "proxmoxlib.js pattern unmatched (fail-closed): " + analysis.Reason
		return finish(res)

	case patcher.StatusUnpatched:
		if opts.Mode == config.ModeCheckOnly {
			res.Status = StatusWarn
			res.Action = "unpatched"
			res.Mutated = false
			res.Message = "检测到未去除订阅弹窗（check_only 模式未修改文件）"
			return finish(res)
		}
		if opts.DryRun {
			res.Status = StatusWarn
			res.Action = "would_patch"
			res.Mutated = false
			res.Message = "检测到未去除订阅弹窗（dry_run 预演模式，未修改远端文件或重启服务）"
			return finish(res)
		}

		// Require known proxmox-widget-toolkit package version so backup metadata is strictly version-bound.
		if strings.TrimSpace(probe.ToolkitVersion) == "" {
			res.Status = StatusError
			res.Action = "failed"
			res.ErrorCode = "toolkit_version_unknown"
			res.Error = "proxmox-widget-toolkit version could not be determined (fail-closed)"
			return finish(res)
		}

		// Mode == patch && !DryRun: flock-serialized pre-swap SHA re-check + atomic backup/meta/swap + verify/rollback.
		outcome := applyPatchAtomically(opCtx, client, probe.ToolkitVersion, analysis)
		if outcome.err != nil {
			res.Status = StatusError
			res.Action = "failed"
			res.Mutated = outcome.mutated
			res.RolledBack = outcome.rolledBack
			if outcome.afterSHA256 != "" {
				res.AfterSHA256 = outcome.afterSHA256
			}
			if outcome.backupWritten {
				res.BackupPresent = true
			}
			res.ErrorCode = outcome.errorCode
			if res.ErrorCode == "" {
				res.ErrorCode = classifySSHError(opCtx, "patch_write_failed")
			}
			res.Error = outcome.err.Error()
			return finish(res)
		}

		res.BackupPresent = true
		res.Mutated = true
		res.RolledBack = false
		res.AfterSHA256 = analysis.PatchedSHA256
		res.PatchSource = patcher.PatchSourceBriDeck

		if opts.ReloadProxy {
			reloaded, reloadErr := reloadDetectedProxies(opCtx, client, probe)
			res.ReloadedServices = reloaded
			if reloadErr != nil {
				res.Status = StatusWarn
				res.Action = "patched"
				res.ErrorCode = "proxy_reload_failed"
				res.Error = "补丁已写入校验通过，但代理重载失败: " + reloadErr.Error()
				res.Message = "已去除订阅弹窗并校验通过（代理重载异常）"
				return finish(res)
			}
		}

		res.Status = StatusOK
		res.Action = "patched"
		res.Message = "已自动备份原文件并完成去订阅弹窗补丁与回读校验"
		return finish(res)

	default:
		res.Status = StatusError
		res.Action = "failed"
		res.ErrorCode = "internal_error"
		res.Error = "unexpected patcher status"
		return finish(res)
	}
}

func (o *Operator) executeRestore(ctx context.Context, client *ssh.Client, probe nodeProbe, opts ExecuteOptions, res NodeResult) NodeResult {
	curJS, _, err := runSSHCommand(ctx, client, cmdReadTargetJS, nil, MaxJSBytes)
	if err != nil {
		if errors.Is(err, errOutputLimitExceeded) {
			res.ErrorCode = "file_too_large"
			res.Error = "proxmoxlib.js exceeds 2 MiB safety limit"
		} else {
			res.ErrorCode = classifySSHError(ctx, "read_js_failed")
			res.Error = "failed to read current proxmoxlib.js: " + err.Error()
		}
		return res
	}
	beforeSHA := patcher.SHA256Hex(curJS)
	res.BeforeSHA256 = beforeSHA
	res.AfterSHA256 = beforeSHA

	if !probe.HasBackup {
		res.Status = StatusError
		res.Action = "failed"
		res.ErrorCode = "backup_missing"
		res.Error = "backup file proxmoxlib.js.brideck.bak not found on target host"
		return res
	}
	if !probe.HasMeta {
		res.Status = StatusError
		res.Action = "failed"
		res.ErrorCode = "backup_meta_missing"
		res.Error = "backup metadata file proxmoxlib.js.brideck.meta not found; refusing unverified restore (fail-closed)"
		return res
	}

	metaBytes, _, err := runSSHCommand(ctx, client, cmdReadMeta, nil, MaxProbeOutBytes)
	if err != nil {
		res.Status = StatusError
		res.Action = "failed"
		res.ErrorCode = classifySSHError(ctx, "read_meta_failed")
		res.Error = "failed to read backup metadata: " + err.Error()
		return res
	}

	bakBytes, _, err := runSSHCommand(ctx, client, cmdReadBackupJS, nil, MaxJSBytes)
	if err != nil {
		if errors.Is(err, errOutputLimitExceeded) {
			res.ErrorCode = "file_too_large"
			res.Error = "backup file exceeds 2 MiB safety limit"
		} else {
			res.ErrorCode = classifySSHError(ctx, "read_backup_failed")
			res.Error = "failed to read backup file: " + err.Error()
		}
		return res
	}

	meta, err := patcher.ParseAndValidateBackupMeta(metaBytes, probe.ToolkitVersion, bakBytes)
	if err != nil {
		res.Status = StatusError
		res.Action = "failed"
		if strings.Contains(err.Error(), "does not match installed proxmox-widget-toolkit") || strings.Contains(err.Error(), "version is unknown") {
			res.ErrorCode = "backup_version_mismatch"
		} else {
			res.ErrorCode = "backup_invalid"
		}
		res.Error = err.Error()
		return res
	}

	if opts.DryRun {
		res.Status = StatusOK
		res.Action = "would_restore"
		res.Mutated = false
		res.Message = "备份文件与当前工具包版本校验一致（dry_run 预演模式，未执行远端还原或重启服务）"
		return res
	}

	var stdinBuf bytes.Buffer
	stdinBuf.WriteString(beforeSHA)
	stdinBuf.WriteByte('\n')
	stdinBuf.WriteString(meta.OriginalSHA256)
	stdinBuf.WriteByte('\n')
	stdinBuf.WriteString(probe.ToolkitVersion)
	stdinBuf.WriteByte('\n')

	_, stderrBytes, err := runSSHCommand(ctx, client, cmdAtomicRestore, &stdinBuf, MaxProbeOutBytes)
	mismatchSHA := ""
	if err != nil {
		stderrStr := string(stderrBytes)
		if tok := extractPrefixedToken(stderrStr, "ERR_POST_VERIFY_MISMATCH:"); tok != "" {
			// Fall through to Stage 2 locked read-back + toolkit version + patcher.Analyze guard
			// so a concurrent apt/dpkg upgrade after mv is preserved rather than overwritten.
			mismatchSHA = tok
		} else {
			res.Status = StatusError
			res.Action = "failed"
			errCode, afterSHA, mutated, detailMsg := parseRemoteMutationError(stderrStr, ctx, "restore_write_failed", err)
			res.ErrorCode = errCode
			res.RolledBack = false
			res.Mutated = mutated
			if afterSHA != "" {
				res.AfterSHA256 = afterSHA
			}
			res.Error = detailMsg
			return res
		}
	}

	curVer, gotAfterSHA, readBack, err := readTargetUnderLock(ctx, client)
	if err != nil {
		res.Status = StatusError
		res.Action = "failed"
		res.Mutated = true
		res.RolledBack = false
		if gotAfterSHA != "" {
			res.AfterSHA256 = gotAfterSHA
		} else if mismatchSHA != "" {
			res.AfterSHA256 = mismatchSHA
		}
		res.ErrorCode = classifySSHError(ctx, "restore_verify_failed")
		res.Error = "failed to read back restored proxmoxlib.js under lock: " + err.Error()
		return res
	}
	res.AfterSHA256 = gotAfterSHA
	if gotAfterSHA != meta.OriginalSHA256 {
		res.Status = StatusError
		res.Action = "failed"
		res.RolledBack = false
		// 1) Concurrent apt upgrade detected via toolkit version change -> preserve upgraded file.
		if curVer != probe.ToolkitVersion {
			res.Mutated = false
			res.ErrorCode = "concurrent_package_upgrade"
			res.Error = fmt.Sprintf("concurrent proxmox-widget-toolkit upgrade detected during post-restore verify (before=%q, now=%q); preserved upgraded file without rollback", probe.ToolkitVersion, curVer)
			return res
		}
		// 2) Concurrent unpack/replacement window with valid proxmoxlib.js -> preserve current file.
		recheck := patcher.Analyze(readBack)
		if recheck.Status == patcher.StatusUnpatched || recheck.Status == patcher.StatusAlreadyPatched {
			res.Mutated = false
			res.ErrorCode = "concurrent_target_replaced"
			res.Error = fmt.Sprintf("proxmoxlib.js was concurrently replaced with another valid Proxmox file during restore verify (status=%s, sha256=%s); preserved current file without rollback", recheck.Status, gotAfterSHA)
			return res
		}
		// 3) Genuinely corrupted/unexpected file: fail explicitly without blind rollback or false rolled_back=true.
		res.Mutated = true
		res.ErrorCode = "post_verify_mismatch"
		res.Error = fmt.Sprintf("restored proxmoxlib.js SHA-256 mismatch against backup (expected %s, got %s)", meta.OriginalSHA256, gotAfterSHA)
		return res
	}
	res.Mutated = true

	if opts.ReloadProxy {
		reloaded, reloadErr := reloadDetectedProxies(ctx, client, probe)
		res.ReloadedServices = reloaded
		if reloadErr != nil {
			res.Status = StatusWarn
			res.Action = "restored"
			res.ErrorCode = "proxy_reload_failed"
			res.Error = "原文件已还原校验通过，但代理重载失败: " + reloadErr.Error()
			res.Message = "已从备份还原原文件（代理重载异常）"
			return res
		}
	}

	res.Status = StatusOK
	res.Action = "restored"
	res.Message = "已校验版本元数据并从自动备份原子还原原文件"
	return res
}

type patchOutcome struct {
	mutated       bool
	rolledBack    bool
	backupWritten bool
	afterSHA256   string
	errorCode     string
	err           error
}

func applyPatchAtomically(ctx context.Context, client *ssh.Client, toolkitVersion string, analysis patcher.Result) patchOutcome {
	metaLine, err := patcher.MarshalBackupMeta(patcher.BackupMeta{
		PackageVersion: toolkitVersion,
		OriginalSHA256: analysis.OriginalSHA256,
		PatchedSHA256:  analysis.PatchedSHA256,
		UpdatedAt:      time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return patchOutcome{errorCode: "meta_encode_failed", err: err}
	}

	var stdinBuf bytes.Buffer
	stdinBuf.Grow(len(analysis.PatchedBytes) + len(metaLine) + 256)
	stdinBuf.WriteString(analysis.OriginalSHA256)
	stdinBuf.WriteByte('\n')
	stdinBuf.WriteString(analysis.PatchedSHA256)
	stdinBuf.WriteByte('\n')
	stdinBuf.WriteString(strconv.Itoa(len(analysis.PatchedBytes)))
	stdinBuf.WriteByte('\n')
	stdinBuf.WriteString(metaLine)
	stdinBuf.WriteByte('\n')
	stdinBuf.Write(analysis.PatchedBytes)

	_, stderrBytes, err := runSSHCommand(ctx, client, cmdAtomicPatch, &stdinBuf, MaxProbeOutBytes)
	mismatchSHA := ""
	if err != nil {
		stderrStr := string(stderrBytes)
		if tok := extractPrefixedToken(stderrStr, "ERR_POST_VERIFY_MISMATCH:"); tok != "" {
			// Do NOT fail early or blindly roll back: a concurrent apt/dpkg upgrade may have
			// replaced proxmoxlib.js between mv and sha256sum. Proceed directly to Stage 2 locked
			// read-back + toolkit version + patcher.Analyze inspection below.
			mismatchSHA = tok
		} else {
			errCode, afterSHA, mutated, detailMsg := parseRemoteMutationError(stderrStr, ctx, "patch_write_failed", err)
			return patchOutcome{
				mutated:       mutated,
				rolledBack:    false,
				backupWritten: mutated,
				afterSHA256:   afterSHA,
				errorCode:     errCode,
				err:           errors.New(detailMsg),
			}
		}
	}

	// Locked post-swap read-back: atomically inspect current toolkit version + target SHA-256 + bytes
	// under the node flock so a concurrent apt upgrade is never mistaken for corruption and overwritten.
	curVer, observedAfter, readBack, readErr := readTargetUnderLock(ctx, client)
	if readErr != nil {
		if observedAfter == "" {
			observedAfter = mismatchSHA
		}
		return patchOutcome{
			mutated:       true,
			rolledBack:    false,
			backupWritten: true,
			afterSHA256:   observedAfter,
			errorCode:     classifySSHError(ctx, "post_verify_read_failed"),
			err:           fmt.Errorf("failed to read back patched proxmoxlib.js under lock (skipping blind rollback to avoid overwriting concurrent changes): %w", readErr),
		}
	}

	verifyErr := patcher.ValidatePatched(readBack, analysis.PatchedSHA256)
	if verifyErr == nil {
		return patchOutcome{
			mutated:       true,
			backupWritten: true,
			afterSHA256:   analysis.PatchedSHA256,
		}
	}

	// 1) Concurrent apt upgrade detected via toolkit version change -> NEVER roll back; preserve upgraded file!
	if curVer != toolkitVersion {
		return patchOutcome{
			mutated:       false,
			rolledBack:    false,
			backupWritten: true,
			afterSHA256:   observedAfter,
			errorCode:     "concurrent_package_upgrade",
			err:           fmt.Errorf("concurrent proxmox-widget-toolkit upgrade detected during post-write verify (before=%q, now=%q); preserved upgraded file without rollback", toolkitVersion, curVer),
		}
	}

	// 2) Concurrent unpack/replacement window (dpkg --unpack replaced proxmoxlib.js before updating dpkg status):
	// if readBack still parses as a valid Proxmox file, NEVER overwrite it with an older backup!
	recheck := patcher.Analyze(readBack)
	if recheck.Status == patcher.StatusUnpatched || recheck.Status == patcher.StatusAlreadyPatched {
		return patchOutcome{
			mutated:       false,
			rolledBack:    false,
			backupWritten: true,
			afterSHA256:   observedAfter,
			errorCode:     "concurrent_target_replaced",
			err:           fmt.Errorf("proxmoxlib.js was concurrently replaced with another valid Proxmox file (status=%s, sha256=%s); preserved current file without rollback", recheck.Status, observedAfter),
		}
	}

	// 3) Version unchanged AND file is genuinely corrupted/unparseable: attempt triple-guarded locked rollback.
	var rbStdin bytes.Buffer
	rbStdin.WriteString(analysis.OriginalSHA256)
	rbStdin.WriteByte('\n')
	rbStdin.WriteString(toolkitVersion)
	rbStdin.WriteByte('\n')
	rbStdin.WriteString(observedAfter)
	rbStdin.WriteByte('\n')

	rbOut, rbStderr, rbErr := runSSHCommand(ctx, client, cmdAtomicRollback, &rbStdin, MaxProbeOutBytes)
	if rbErr != nil {
		rbErrStr := string(rbStderr)
		if tok := extractPrefixedToken(rbErrStr, "ERR_ROLLBACK_TOOLKIT_DRIFT:"); tok != "" {
			return patchOutcome{
				mutated:       false,
				rolledBack:    false,
				backupWritten: true,
				afterSHA256:   observedAfter,
				errorCode:     "concurrent_package_upgrade",
				err:           fmt.Errorf("concurrent proxmox-widget-toolkit upgrade detected before rollback lock (before=%q, now=%q); refused rollback and preserved upgraded file", toolkitVersion, tok),
			}
		}
		if tok := extractPrefixedToken(rbErrStr, "ERR_ROLLBACK_TARGET_DRIFT:"); tok != "" {
			return patchOutcome{
				mutated:       false,
				rolledBack:    false,
				backupWritten: true,
				afterSHA256:   tok,
				errorCode:     "concurrent_target_replaced",
				err:           fmt.Errorf("proxmoxlib.js changed before rollback lock (expected bad=%s, now=%s); refused rollback and preserved current file", observedAfter, tok),
			}
		}
		if tok := extractPrefixedToken(rbErrStr, "ERR_ROLLBACK_SHA_MISMATCH:"); tok != "" {
			return patchOutcome{
				mutated:       true,
				rolledBack:    false,
				backupWritten: true,
				afterSHA256:   tok,
				errorCode:     "post_verify_rollback_failed",
				err:           fmt.Errorf("post-write verification failed (%v) and rollback verification SHA-256 mismatch (got %s, expected %s)", verifyErr, tok, analysis.OriginalSHA256),
			}
		}
		return patchOutcome{
			mutated:       true,
			rolledBack:    false,
			backupWritten: true,
			afterSHA256:   observedAfter,
			errorCode:     "post_verify_rollback_failed",
			err:           fmt.Errorf("post-write verification failed (%v) and automatic rollback failed (%v)", verifyErr, rbErr),
		}
	}

	rbSHA := extractPrefixedToken(string(rbOut), "OK_ROLLED_BACK:")
	if rbSHA != "" && rbSHA == analysis.OriginalSHA256 {
		return patchOutcome{
			mutated:       false,
			rolledBack:    true,
			backupWritten: true,
			afterSHA256:   rbSHA,
			errorCode:     "post_verify_rolled_back",
			err:           fmt.Errorf("post-write verification failed (%v); automatically rolled back to original backup (%s)", verifyErr, rbSHA),
		}
	}
	afterReport := rbSHA
	if afterReport == "" {
		afterReport = observedAfter
	}
	return patchOutcome{
		mutated:       true,
		rolledBack:    false,
		backupWritten: true,
		afterSHA256:   afterReport,
		errorCode:     "post_verify_rollback_failed",
		err:           fmt.Errorf("post-write verification failed (%v) and rollback did not confirm original SHA-256 (got %q, expected %s)", verifyErr, rbSHA, analysis.OriginalSHA256),
	}
}

func readTargetUnderLock(ctx context.Context, client *ssh.Client) (string, string, []byte, error) {
	out, _, err := runSSHCommand(ctx, client, cmdLockedReadVerify, nil, MaxJSBytes+1024)
	if err != nil {
		return "", "", nil, err
	}
	return parseLockedReadVerify(out)
}

func parseLockedReadVerify(out []byte) (string, string, []byte, error) {
	nl1 := bytes.IndexByte(out, '\n')
	if nl1 < 0 {
		return "", "", nil, errors.New("malformed locked read-back header (missing TOOLKIT_VER)")
	}
	line1 := strings.TrimSuffix(string(out[:nl1]), "\r")
	if !strings.HasPrefix(line1, "TOOLKIT_VER:") {
		return "", "", nil, errors.New("malformed locked read-back header (unexpected line 1)")
	}
	toolkitVer := strings.TrimSpace(strings.TrimPrefix(line1, "TOOLKIT_VER:"))

	rest := out[nl1+1:]
	nl2 := bytes.IndexByte(rest, '\n')
	if nl2 < 0 {
		return "", "", nil, errors.New("malformed locked read-back header (missing TARGET_SHA)")
	}
	line2 := strings.TrimSuffix(string(rest[:nl2]), "\r")
	if !strings.HasPrefix(line2, "TARGET_SHA:") {
		return "", "", nil, errors.New("malformed locked read-back header (unexpected line 2)")
	}
	reportedSHA := strings.TrimSpace(strings.TrimPrefix(line2, "TARGET_SHA:"))
	body := rest[nl2+1:]
	actualSHA := patcher.SHA256Hex(body)
	if reportedSHA != "" && actualSHA != reportedSHA {
		return toolkitVer, actualSHA, body, fmt.Errorf("locked read-back SHA-256 mismatch (header=%s, stream=%s)", reportedSHA, actualSHA)
	}
	return toolkitVer, actualSHA, body, nil
}

func parseRemoteMutationError(stderrStr string, ctx context.Context, fallbackCode string, rawErr error) (string, string, bool, string) {
	if tok := extractPrefixedToken(stderrStr, "ERR_SOURCE_DRIFT:"); tok != "" {
		return "source_file_drifted", tok, false, fmt.Sprintf("target proxmoxlib.js changed on disk before swap (current sha256=%s, possible concurrent apt upgrade); aborted without modifying target", tok)
	}
	if tok := extractPrefixedToken(stderrStr, "ERR_TOOLKIT_DRIFT:"); tok != "" {
		return "backup_version_mismatch", "", false, fmt.Sprintf("proxmox-widget-toolkit version changed under lock (current=%s); aborted restore", tok)
	}
	if tok := extractPrefixedToken(stderrStr, "ERR_BACKUP_SHA:"); tok != "" {
		return "backup_invalid", "", false, fmt.Sprintf("backup file SHA-256 changed under lock (current=%s); aborted", tok)
	}
	if tok := extractPrefixedToken(stderrStr, "ERR_POST_VERIFY_MISMATCH:"); tok != "" {
		return "post_verify_mismatch", tok, true, fmt.Sprintf("post-swap SHA-256 verification mismatch (observed=%s)", tok)
	}
	if tok := extractPrefixedToken(stderrStr, "ERR_STAGE_LEN:"); tok != "" {
		return "stage_verify_failed", "", false, fmt.Sprintf("staged byte count mismatch (written=%s)", tok)
	}
	if tok := extractPrefixedToken(stderrStr, "ERR_STAGE_SHA:"); tok != "" {
		return "stage_verify_failed", "", false, fmt.Sprintf("staged SHA-256 mismatch (got=%s)", tok)
	}
	return classifySSHError(ctx, fallbackCode), "", false, rawErr.Error()
}

func extractPrefixedToken(text, prefix string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

func reloadDetectedProxies(ctx context.Context, client *ssh.Client, probe nodeProbe) ([]string, error) {
	var reloaded []string
	var errs []string
	if probe.HasPVE {
		if _, _, err := runSSHCommand(ctx, client, cmdReloadPVE, nil, MaxProbeOutBytes); err != nil {
			errs = append(errs, "pveproxy: "+err.Error())
		} else {
			reloaded = append(reloaded, "pveproxy")
		}
	}
	if probe.HasPBS {
		if _, _, err := runSSHCommand(ctx, client, cmdReloadPBS, nil, MaxProbeOutBytes); err != nil {
			errs = append(errs, "proxmox-backup-proxy: "+err.Error())
		} else {
			reloaded = append(reloaded, "proxmox-backup-proxy")
		}
	}
	if len(errs) > 0 {
		return reloaded, errors.New(strings.Join(errs, "; "))
	}
	return reloaded, nil
}

func (o *Operator) resolveAndValidateIP(ctx context.Context, host string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if err := config.ValidateTargetIP(addr); err != nil {
			return netip.Addr{}, err
		}
		return addr.Unmap(), nil
	}
	var addrs []netip.Addr
	var err error
	if o != nil && o.LookupIP != nil {
		addrs, err = o.LookupIP(ctx, host)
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

// dialSSHContext dials and authenticates an SSH connection while binding opCtx's deadline and
// cancellation to the underlying net.Conn across the entire SSH session lifecycle (never cleared!).
func dialSSHContext(ctx context.Context, addr string, cfg *ssh.ClientConfig) (*managedSSHClient, error) {
	var d net.Dialer
	rawConn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		// Give ctx.Done() a 5ms head start so ctx.Err() is already DeadlineExceeded before
		// rawConn's OS deadline fires, while keeping rawConn's deadline as a hard safety net.
		_ = rawConn.SetDeadline(deadline.Add(5 * time.Millisecond))
	}

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = rawConn.SetDeadline(time.Now())
			_ = rawConn.Close()
		case <-done:
		}
	}()

	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
	if err != nil {
		close(done)
		_ = rawConn.SetDeadline(time.Now())
		_ = rawConn.Close()
		return nil, err
	}

	// Keep rawConn deadline & ctx cancellation watcher active for NewSession/Start/Wait/Close!
	return &managedSSHClient{
		client:  ssh.NewClient(c, chans, reqs),
		rawConn: rawConn,
		done:    done,
	}, nil
}

var errOutputLimitExceeded = errors.New("remote command output exceeded limit")

func runSSHCommand(ctx context.Context, client *ssh.Client, cmd string, stdin io.Reader, maxStdout int64) ([]byte, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	sess, err := client.NewSession()
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, err
	}
	defer sess.Close()

	if stdin != nil {
		sess.Stdin = stdin
	}
	stdoutPipe, err := sess.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	stderrPipe, err := sess.StderrPipe()
	if err != nil {
		return nil, nil, err
	}

	cmdDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = sess.Close()
		case <-cmdDone:
		}
	}()

	if err := sess.Start(cmd); err != nil {
		close(cmdDone)
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, err
	}

	var (
		outBytes []byte
		errBytes []byte
		outErr   error
		errErr   error
		readWG   sync.WaitGroup
	)
	readWG.Add(2)
	go func() {
		defer readWG.Done()
		outBytes, outErr = io.ReadAll(io.LimitReader(stdoutPipe, maxStdout+1))
	}()
	go func() {
		defer readWG.Done()
		errBytes, errErr = io.ReadAll(io.LimitReader(stderrPipe, MaxProbeOutBytes+1))
	}()

	waitErr := sess.Wait()
	close(cmdDone)
	readWG.Wait()

	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if outErr != nil {
		return nil, nil, outErr
	}
	if errErr != nil {
		return nil, nil, errErr
	}
	if int64(len(outBytes)) > maxStdout {
		return nil, nil, errOutputLimitExceeded
	}
	if waitErr != nil {
		errMsg := strings.TrimSpace(string(errBytes))
		if errMsg != "" {
			return outBytes, errBytes, fmt.Errorf("%v (%s)", waitErr, errMsg)
		}
		return outBytes, errBytes, waitErr
	}
	return outBytes, errBytes, nil
}

func parseNodeProbe(out string) nodeProbe {
	var p nodeProbe
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "pve":
			p.HasPVE = v == "1"
		case "pbs":
			p.HasPBS = v == "1"
		case "toolkit":
			p.ToolkitVersion = strings.TrimSpace(v)
		case "has_js":
			p.HasJS = v == "1"
		case "has_bak":
			p.HasBackup = v == "1"
		case "has_meta":
			p.HasMeta = v == "1"
		}
	}
	return p
}

func (p nodeProbe) nodeType() string {
	switch {
	case p.HasPVE && p.HasPBS:
		return "pve+pbs"
	case p.HasPVE:
		return "pve"
	case p.HasPBS:
		return "pbs"
	default:
		return "unknown"
	}
}

func classifySSHError(ctx context.Context, fallback string) string {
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
