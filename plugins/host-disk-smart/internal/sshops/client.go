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

	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/bridge"
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/config"
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/parser"
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/redact"
)

const (
	MaxOutputBytes = 2 << 20 // 2 MiB
	MaxStderrBytes = 64 << 10

	StatusOK               = "ok"
	StatusWarn             = "warn"
	StatusError            = "error"
	SmartStatusUnavailable = "smart_unavailable"

	// Strictly read-only compile-time fixed commands (zero user-controlled shell interpolation).
	cmdDF                = "df -P -k -T"
	cmdSmartScan         = "smartctl --scan-open"
	cmdSmartDevicePrefix = "smartctl -H -A -j "
)

// HostKeyError represents a fail-closed SSH host key verification failure.
type HostKeyError struct {
	Code     string // hostkey_mismatch | hostkey_untrusted | hostkey_kv_read_failed | hostkey_kv_invalid
	Expected string
	Actual   string
	Message  string
}

func (e *HostKeyError) Error() string {
	if e.Message != "" {
		return e.Message
	}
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
	PinLoadErrorCode    string // fail-closed before SSH auth if KV lookup failed or stored value is invalid
	PinLoadError        string
	DryRun              bool
	OnTOFUTrust         func(fingerprint string) error
}

// InspectOptions configures a single-host strictly read-only SSH disk & SMART inspection.
type InspectOptions struct {
	Target        config.ResolvedTarget
	ResolvedIP    netip.Addr
	Username      string
	Auth          ssh.AuthMethod
	DiskWarnPct   int
	DiskCritPct   int
	TempWarnC     int
	TempCritC     int
	Timeout       time.Duration
	HostKeyPolicy HostKeyPolicy
	Secrets       []string
}

// HostResult is the sanitized per-target inspection result.
type HostResult struct {
	Target             string                     `json:"target"`
	Status             string                     `json:"status"`       // ok | warn | error
	SmartStatus        string                     `json:"smart_status"` // ok | warn | error | smart_unavailable
	SmartDetail        string                     `json:"smart_detail,omitempty"`
	HostKeyStatus      string                     `json:"host_key_status,omitempty"`
	HostKeyFingerprint string                     `json:"host_key_fingerprint,omitempty"`
	Filesystems        []parser.FilesystemUsage   `json:"filesystems"`
	SmartDevices       []parser.SmartDeviceHealth `json:"smart_devices"`
	SkippedDevices     int                        `json:"skipped_devices,omitempty"`
	TruncatedDevices   bool                       `json:"truncated_devices,omitempty"`
	DurationMs         int64                      `json:"duration_ms"`
	ErrorCode          string                     `json:"error_code,omitempty"`
	Error              string                     `json:"error,omitempty"`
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
// Strictly accepts only ssh_key (with optional passphrase) or ssh_password.
func BuildAuthMethod(cred bridge.CredentialSecret) (ssh.AuthMethod, error) {
	switch strings.TrimSpace(cred.Kind) {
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

// Operator executes strictly read-only SSH disk & SMART inspections.
type Operator struct {
	LookupIP func(ctx context.Context, host string) ([]netip.Addr, error)
}

// NewOperator returns a default Operator using the system DNS resolver with SSRF IP validation.
func NewOperator() *Operator {
	return &Operator{}
}

// ResolveTargetIP resolves a target host and validates every returned IP against SSRF rules.
func (o *Operator) ResolveTargetIP(ctx context.Context, host string) (netip.Addr, error) {
	return o.resolveAndValidateIP(ctx, host)
}

// InspectTarget connects to a single host over SSH and executes df + whitelisted smartctl read-only checks.
func (o *Operator) InspectTarget(ctx context.Context, opts InspectOptions) HostResult {
	start := time.Now()
	res := HostResult{
		Target:       opts.Target.Address,
		Status:       StatusError,
		SmartStatus:  SmartStatusUnavailable,
		Filesystems:  []parser.FilesystemUsage{},
		SmartDevices: []parser.SmartDeviceHealth{},
	}
	finish := func(r HostResult) HostResult {
		r.DurationMs = time.Since(start).Milliseconds()
		r.Error = redact.Sanitize(r.Error, opts.Secrets...)
		r.SmartDetail = redact.Sanitize(r.SmartDetail, opts.Secrets...)
		for i := range r.SmartDevices {
			r.SmartDevices[i].Detail = redact.Sanitize(r.SmartDevices[i].Detail, opts.Secrets...)
		}
		return r
	}

	opCtx := ctx
	var cancel context.CancelFunc = func() {}
	if opts.Timeout > 0 {
		opCtx, cancel = context.WithTimeout(ctx, opts.Timeout)
	}
	defer cancel()

	// Fail-closed BEFORE opening SSH connection / authentication if KV host key lookup failed
	// or returned an invalid stored fingerprint (explicit expected_host_keys branch remains independent).
	if opts.HostKeyPolicy.ExpectedFingerprint == "" {
		if opts.HostKeyPolicy.PinLoadErrorCode != "" || opts.HostKeyPolicy.PinLoadError != "" {
			code := opts.HostKeyPolicy.PinLoadErrorCode
			if code == "" {
				code = "hostkey_kv_read_failed"
			}
			msg := opts.HostKeyPolicy.PinLoadError
			if msg == "" {
				msg = "SSH host key pin verification aborted before authentication"
			}
			res.HostKeyStatus = code
			res.ErrorCode = code
			res.Error = msg
			return finish(res)
		}
		if opts.HostKeyPolicy.HasPinned {
			normPinned, normErr := config.NormalizeSHA256Fingerprint(opts.HostKeyPolicy.PinnedFingerprint)
			if normErr != nil {
				res.HostKeyStatus = "hostkey_kv_invalid"
				res.ErrorCode = "hostkey_kv_invalid"
				res.Error = "stored SSH host key fingerprint is invalid (refusing TOFU re-registration): " + normErr.Error()
				return finish(res)
			}
			opts.HostKeyPolicy.PinnedFingerprint = normPinned
		}
	}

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
		} else if strings.Contains(err.Error(), "blocked") || strings.Contains(err.Error(), "forbidden") {
			res.ErrorCode = "ssrf_blocked"
		} else {
			res.ErrorCode = "dns_error"
		}
		res.Error = err.Error()
		return finish(res)
	}

	var (
		hkMu       sync.Mutex
		hkStatus   string
		hkFP       string
		hkErrState *HostKeyError
	)
	hostKeyCB := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		actualFP := ssh.FingerprintSHA256(key)
		hkMu.Lock()
		defer hkMu.Unlock()
		hkFP = actualFP

		if opts.HostKeyPolicy.ExpectedFingerprint != "" {
			if subtle.ConstantTimeCompare([]byte(actualFP), []byte(opts.HostKeyPolicy.ExpectedFingerprint)) == 1 {
				hkStatus = "pinned_match"
				return nil
			}
			hkStatus = "hostkey_mismatch"
			hkErrState = &HostKeyError{
				Code:     "hostkey_mismatch",
				Expected: opts.HostKeyPolicy.ExpectedFingerprint,
				Actual:   actualFP,
			}
			return hkErrState
		}

		if opts.HostKeyPolicy.PinLoadErrorCode != "" || opts.HostKeyPolicy.PinLoadError != "" {
			code := opts.HostKeyPolicy.PinLoadErrorCode
			if code == "" {
				code = "hostkey_kv_read_failed"
			}
			msg := opts.HostKeyPolicy.PinLoadError
			if msg == "" {
				msg = "SSH host key pin unavailable; refusing TOFU registration"
			}
			hkStatus = code
			hkErrState = &HostKeyError{
				Code:    code,
				Actual:  actualFP,
				Message: msg,
			}
			return hkErrState
		}

		if opts.HostKeyPolicy.HasPinned {
			if opts.HostKeyPolicy.PinnedFingerprint == "" {
				hkStatus = "hostkey_kv_invalid"
				hkErrState = &HostKeyError{
					Code:    "hostkey_kv_invalid",
					Actual:  actualFP,
					Message: "stored SSH host key fingerprint is empty or invalid (refusing TOFU re-registration)",
				}
				return hkErrState
			}
			if subtle.ConstantTimeCompare([]byte(actualFP), []byte(opts.HostKeyPolicy.PinnedFingerprint)) == 1 {
				hkStatus = "tofu_match"
				return nil
			}
			hkStatus = "hostkey_mismatch"
			hkErrState = &HostKeyError{
				Code:     "hostkey_mismatch",
				Expected: opts.HostKeyPolicy.PinnedFingerprint,
				Actual:   actualFP,
			}
			return hkErrState
		}

		if opts.HostKeyPolicy.TOFUEnabled {
			if opts.HostKeyPolicy.DryRun {
				hkStatus = "tofu_preview"
				return nil
			}
			if opts.HostKeyPolicy.OnTOFUTrust != nil {
				if err := opts.HostKeyPolicy.OnTOFUTrust(actualFP); err != nil {
					hkStatus = "tofu_persist_failed"
					return fmt.Errorf("failed to persist TOFU host key: %w", err)
				}
			}
			hkStatus = "tofu_pinned"
			return nil
		}

		hkStatus = "hostkey_untrusted"
		hkErrState = &HostKeyError{
			Code:   "hostkey_untrusted",
			Actual: actualFP,
		}
		return hkErrState
	}

	sshUser := strings.TrimSpace(opts.Username)
	if sshUser == "" {
		sshUser = config.DefaultSSHUser
	}
	sshCfg := &ssh.ClientConfig{
		User:            sshUser,
		Auth:            []ssh.AuthMethod{opts.Auth},
		HostKeyCallback: hostKeyCB,
		Timeout:         opts.Timeout,
	}

	dialAddr := net.JoinHostPort(dialIP.String(), strconv.Itoa(opts.Target.Port))
	managed, err := dialSSHContext(opCtx, dialAddr, sshCfg)
	hkMu.Lock()
	res.HostKeyStatus = hkStatus
	res.HostKeyFingerprint = hkFP
	capturedHKErr := hkErrState
	hkMu.Unlock()

	if err != nil {
		if capturedHKErr != nil {
			res.ErrorCode = capturedHKErr.Code
			res.Error = capturedHKErr.Error()
			return finish(res)
		}
		if res.HostKeyStatus == "tofu_persist_failed" {
			res.ErrorCode = "tofu_persist_failed"
			res.Error = err.Error()
			return finish(res)
		}
		res.ErrorCode = classifySSHError(opCtx, "ssh_connect_failed")
		res.Error = err.Error()
		return finish(res)
	}
	defer managed.Close()
	client := managed.client

	// 1) Read-only filesystem usage via `df -P -k -T`
	dfOut, _, dfErr := runSSHCommand(opCtx, client, cmdDF, nil, MaxOutputBytes)
	if dfErr != nil {
		res.Status = StatusError
		res.ErrorCode = classifySSHError(opCtx, "df_failed")
		res.Error = "df -P -k -T failed: " + dfErr.Error()
		return finish(res)
	}
	filesystems, parseErr := parser.ParseDF(string(dfOut), opts.DiskWarnPct, opts.DiskCritPct)
	if parseErr != nil {
		res.Status = StatusError
		res.ErrorCode = "df_parse_failed"
		res.Error = parseErr.Error()
		return finish(res)
	}

	res.Status = StatusOK
	res.Filesystems = filesystems
	for _, fs := range filesystems {
		res.Status = escalate(res.Status, fs.Health)
		if fs.ErrorCode != "" && res.ErrorCode == "" {
			res.ErrorCode = fs.ErrorCode
		}
	}

	// 2) Read-only SMART scan via `smartctl --scan-open` (graceful degradation if unavailable)
	scanOut, scanStderr, scanErr := runSSHCommand(opCtx, client, cmdSmartScan, nil, MaxOutputBytes)
	if opCtx.Err() != nil {
		res.Status = StatusError
		res.SmartStatus = StatusError
		res.ErrorCode = classifySSHError(opCtx, "timeout")
		res.Error = "smartctl --scan-open timed out"
		return finish(res)
	}
	if scanErr != nil && len(bytes.TrimSpace(scanOut)) == 0 {
		res.SmartStatus = SmartStatusUnavailable
		if isPermissionDenied(scanOut, scanStderr, scanErr) {
			res.SmartDetail = "smartctl permission denied on target host"
		} else if isSmartctlNotInstalled(scanOut, scanStderr, scanErr) {
			res.SmartDetail = "smartctl not installed on target host"
		} else {
			res.SmartDetail = "smartctl scan unavailable: " + scanErr.Error()
		}
		return finish(res)
	}

	devices, skipped, truncated := parser.ParseSmartScan(string(scanOut))
	res.SkippedDevices = skipped
	res.TruncatedDevices = truncated

	if len(devices) == 0 {
		res.SmartStatus = SmartStatusUnavailable
		if isPermissionDenied(scanOut, scanStderr, scanErr) {
			res.SmartDetail = "smartctl permission denied (no accessible devices)"
		} else {
			res.SmartDetail = "no whitelisted SMART block devices detected"
		}
		return finish(res)
	}

	// 3) Inspect each whitelisted block device via `smartctl -H -A -j <dev>`
	smartHealth := StatusOK
	unavailableCount := 0
	for _, dev := range devices {
		// Defense-in-depth re-validation directly before exec.
		if !parser.ValidSmartDeviceRe.MatchString(dev) {
			res.SkippedDevices++
			continue
		}
		devOut, devStderr, devErr := runSSHCommand(opCtx, client, cmdSmartDevicePrefix+dev, nil, MaxOutputBytes)
		if opCtx.Err() != nil {
			res.Status = StatusError
			res.SmartStatus = StatusError
			res.ErrorCode = classifySSHError(opCtx, "timeout")
			res.Error = fmt.Sprintf("smartctl inspection timed out on %s", dev)
			return finish(res)
		}

		// Note: smartctl returns non-zero bitmask exit codes even when outputting valid JSON
		// for failing disks (e.g., exit 8/16/32/64). Always attempt JSON parsing first if stdout is present.
		trimmedOut := bytes.TrimSpace(devOut)
		if len(trimmedOut) > 0 {
			devHealth, jsonErr := parser.ParseSmartDeviceJSON(dev, trimmedOut, opts.TempWarnC, opts.TempCritC)
			if jsonErr == nil {
				res.SmartDevices = append(res.SmartDevices, devHealth)
				if devHealth.Health == SmartStatusUnavailable {
					unavailableCount++
				} else {
					smartHealth = escalate(smartHealth, devHealth.Health)
					if devHealth.ErrorCode != "" && res.ErrorCode == "" {
						res.ErrorCode = devHealth.ErrorCode
					}
				}
				continue
			}
			// Stdout was non-empty but malformed JSON
			if isPermissionDenied(devOut, devStderr, devErr) {
				unavailableCount++
				res.SmartDevices = append(res.SmartDevices, parser.SmartDeviceHealth{
					Device:         dev,
					Health:         SmartStatusUnavailable,
					ErrorCode:      "smart_permission_denied",
					Detail:         "smartctl lacks permission to inspect device",
					PermissionDeny: true,
				})
				continue
			}
			smartHealth = escalate(smartHealth, StatusError)
			if res.ErrorCode == "" {
				res.ErrorCode = "smart_invalid_json"
			}
			res.SmartDevices = append(res.SmartDevices, parser.SmartDeviceHealth{
				Device:    dev,
				Health:    StatusError,
				ErrorCode: "smart_invalid_json",
				Detail:    jsonErr.Error(),
			})
			continue
		}

		// Empty stdout
		if isPermissionDenied(devOut, devStderr, devErr) || isSmartctlNotInstalled(devOut, devStderr, devErr) {
			unavailableCount++
			res.SmartDevices = append(res.SmartDevices, parser.SmartDeviceHealth{
				Device:         dev,
				Health:         SmartStatusUnavailable,
				ErrorCode:      "smart_permission_denied",
				Detail:         "smartctl unavailable or permission denied",
				PermissionDeny: true,
			})
			continue
		}
		smartHealth = escalate(smartHealth, StatusError)
		if res.ErrorCode == "" {
			res.ErrorCode = "smart_query_failed"
		}
		errText := "smartctl returned empty output"
		if devErr != nil {
			errText = devErr.Error()
		}
		res.SmartDevices = append(res.SmartDevices, parser.SmartDeviceHealth{
			Device:    dev,
			Health:    StatusError,
			ErrorCode: "smart_query_failed",
			Detail:    errText,
		})
	}

	if len(res.SmartDevices) > 0 && unavailableCount == len(res.SmartDevices) {
		res.SmartStatus = SmartStatusUnavailable
		res.SmartDetail = "SMART metrics unavailable (permission denied or unsupported on all detected devices)"
	} else {
		res.SmartStatus = smartHealth
		res.Status = escalate(res.Status, smartHealth)
	}
	return finish(res)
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
// cancellation to the underlying net.Conn across the entire SSH session lifecycle.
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
		errBytes, errErr = io.ReadAll(io.LimitReader(stderrPipe, MaxStderrBytes+1))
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

func isSmartctlNotInstalled(stdout, stderr []byte, err error) bool {
	combined := strings.ToLower(string(stdout) + "\n" + string(stderr))
	if err != nil {
		combined += "\n" + strings.ToLower(err.Error())
	}
	return strings.Contains(combined, "command not found") ||
		strings.Contains(combined, "exit status 127") ||
		strings.Contains(combined, "no such file or directory") ||
		strings.Contains(combined, "not found")
}

func isPermissionDenied(stdout, stderr []byte, err error) bool {
	combined := strings.ToLower(string(stdout) + "\n" + string(stderr))
	if err != nil {
		combined += "\n" + strings.ToLower(err.Error())
	}
	return strings.Contains(combined, "permission denied") ||
		strings.Contains(combined, "operation not permitted") ||
		strings.Contains(combined, "access denied")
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
