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
	TempJSPath       = "/usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.tmp"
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
printf 'pve=%s\npbs=%s\ntoolkit=%s\nhas_js=%s\nhas_bak=%s\n' "$has_pve" "$has_pbs" "$ver" "$has_js" "$has_bak"`

	cmdReadTargetJS = "cat /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js"
	cmdReadBackupJS = "cat /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.bak"

	cmdStagePatch = `set -eu
cp -p /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.bak.tmp
mv -f /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.bak.tmp /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.bak
cat > /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.tmp
chmod --reference=/usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.tmp 2>/dev/null || chmod 0644 /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.tmp
wc -c < /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.tmp`

	cmdSwapStaged    = "mv -f /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.tmp /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js"
	cmdCleanupStaged = "rm -f /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.tmp"

	cmdRestoreBackup = `set -eu
cp -p /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.bak /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.tmp
mv -f /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js.brideck.tmp /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js`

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
	Username      string
	Auth          ssh.AuthMethod
	Mode          string
	ReloadProxy   bool
	DryRun        bool
	Timeout       time.Duration
	HostKeyPolicy HostKeyPolicy
	Secrets       []string
}

// NodeResult is the sanitized per-target outcome embedded in RunResult.Detail.
type NodeResult struct {
	Target             string   `json:"target"`
	NodeType           string   `json:"node_type,omitempty"` // pve | pbs | pve+pbs | unknown
	ToolkitVersion     string   `json:"toolkit_version,omitempty"`
	Status             string   `json:"status"` // ok | warn | error
	Action             string   `json:"action"` // patched | already_patched | unpatched | would_patch | restored | would_restore | failed
	PatchSource        string   `json:"patch_source,omitempty"`
	HostKeyStatus      string   `json:"host_key_status,omitempty"` // pinned_match | tofu_match | tofu_pinned | tofu_preview | hostkey_mismatch | hostkey_untrusted
	HostKeyFingerprint string   `json:"host_key_fingerprint,omitempty"`
	BackupPresent      bool     `json:"backup_present"`
	ReloadedServices   []string `json:"reloaded_services,omitempty"`
	DurationMs         int64    `json:"duration_ms"`
	Message            string   `json:"message,omitempty"`
	ErrorCode          string   `json:"error_code,omitempty"`
	Error              string   `json:"error,omitempty"`
}

type nodeProbe struct {
	HasPVE         bool
	HasPBS         bool
	ToolkitVersion string
	HasJS          bool
	HasBackup      bool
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

// ExecuteTarget connects to a single PVE/PBS node over SSH and performs check_only, patch, or restore.
func (o *Operator) ExecuteTarget(ctx context.Context, opts ExecuteOptions) NodeResult {
	start := time.Now()
	res := NodeResult{
		Target: opts.Target.Address,
		Status: StatusError,
		Action: "failed",
	}
	finish := func(r NodeResult) NodeResult {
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

	dialIP, err := o.resolveAndValidateIP(opCtx, opts.Target.Host)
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

	client, err := dialSSHContext(opCtx, net.JoinHostPort(dialIP.String(), strconv.Itoa(opts.Target.Port)), sshCfg)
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
		} else {
			res.ErrorCode = "ssh_connect_failed"
			res.Error = "SSH handshake or authentication failed: " + err.Error()
		}
		return finish(res)
	}
	defer client.Close()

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
	res.PatchSource = analysis.PatchSource

	switch analysis.Status {
	case patcher.StatusAlreadyPatched:
		res.Status = StatusOK
		res.Action = "already_patched"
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
			res.Message = "检测到未去除订阅弹窗（check_only 模式未修改文件）"
			return finish(res)
		}
		if opts.DryRun {
			res.Status = StatusWarn
			res.Action = "would_patch"
			res.Message = "检测到未去除订阅弹窗（dry_run 预演模式，未修改远端文件或重启服务）"
			return finish(res)
		}

		// Mode == patch && !DryRun: atomic backup + stage + byte count check + swap + read-back SHA-256 verify.
		if err := applyPatchAtomically(opCtx, client, analysis.PatchedBytes, analysis.PatchedSHA256); err != nil {
			res.Status = StatusError
			res.Action = "failed"
			res.ErrorCode = classifySSHError(opCtx, "patch_write_failed")
			res.Error = err.Error()
			return finish(res)
		}
		res.BackupPresent = true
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
	if !probe.HasBackup {
		res.Status = StatusError
		res.Action = "failed"
		res.ErrorCode = "backup_missing"
		res.Error = "backup file proxmoxlib.js.brideck.bak not found on target host"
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

	if err := patcher.ValidateBackup(bakBytes); err != nil {
		res.Status = StatusError
		res.Action = "failed"
		res.ErrorCode = "backup_invalid"
		res.Error = err.Error()
		return res
	}

	if opts.DryRun {
		res.Status = StatusOK
		res.Action = "would_restore"
		res.Message = "备份文件校验完整（dry_run 预演模式，未执行远端还原或重启服务）"
		return res
	}

	if _, _, err := runSSHCommand(ctx, client, cmdRestoreBackup, nil, MaxProbeOutBytes); err != nil {
		res.Status = StatusError
		res.Action = "failed"
		res.ErrorCode = classifySSHError(ctx, "restore_write_failed")
		res.Error = "failed to restore backup: " + err.Error()
		return res
	}

	readBack, _, err := runSSHCommand(ctx, client, cmdReadTargetJS, nil, MaxJSBytes)
	if err != nil {
		res.Status = StatusError
		res.Action = "failed"
		res.ErrorCode = classifySSHError(ctx, "restore_verify_failed")
		res.Error = "failed to read back restored proxmoxlib.js: " + err.Error()
		return res
	}
	if patcher.SHA256Hex(readBack) != patcher.SHA256Hex(bakBytes) {
		res.Status = StatusError
		res.Action = "failed"
		res.ErrorCode = "restore_verify_failed"
		res.Error = "restored proxmoxlib.js SHA-256 mismatch against backup"
		return res
	}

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
	res.Message = "已从自动备份原子还原原文件并校验通过"
	return res
}

func applyPatchAtomically(ctx context.Context, client *ssh.Client, patchedBytes []byte, expectedSHA256 string) error {
	out, _, err := runSSHCommand(ctx, client, cmdStagePatch, bytes.NewReader(patchedBytes), MaxProbeOutBytes)
	if err != nil {
		_, _, _ = runSSHCommand(ctx, client, cmdCleanupStaged, nil, MaxProbeOutBytes)
		return fmt.Errorf("failed to backup and stage patched file: %w", err)
	}
	writtenBytes, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || writtenBytes != len(patchedBytes) {
		_, _, _ = runSSHCommand(ctx, client, cmdCleanupStaged, nil, MaxProbeOutBytes)
		return fmt.Errorf("staged byte count mismatch (expected %d, got %q)", len(patchedBytes), strings.TrimSpace(string(out)))
	}

	if _, _, err := runSSHCommand(ctx, client, cmdSwapStaged, nil, MaxProbeOutBytes); err != nil {
		_, _, _ = runSSHCommand(ctx, client, cmdCleanupStaged, nil, MaxProbeOutBytes)
		return fmt.Errorf("failed to atomically swap patched proxmoxlib.js: %w", err)
	}

	readBack, _, err := runSSHCommand(ctx, client, cmdReadTargetJS, nil, MaxJSBytes)
	if err != nil {
		return fmt.Errorf("failed to read back patched proxmoxlib.js: %w", err)
	}
	if patcher.SHA256Hex(readBack) != expectedSHA256 || !bytes.Contains(readBack, []byte(patcher.PatchMarker)) {
		return errors.New("read-back verification failed: patched proxmoxlib.js checksum or marker mismatch")
	}
	return nil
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

func dialSSHContext(ctx context.Context, addr string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	var d net.Dialer
	rawConn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}

	handshakeDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = rawConn.Close()
		case <-handshakeDone:
		}
	}()

	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
	close(handshakeDone)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

var errOutputLimitExceeded = errors.New("remote command output exceeded limit")

func runSSHCommand(ctx context.Context, client *ssh.Client, cmd string, stdin io.Reader, maxStdout int64) ([]byte, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	sess, err := client.NewSession()
	if err != nil {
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

	if err := sess.Start(cmd); err != nil {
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
	return fallback
}
