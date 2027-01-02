package patcher

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const (
	// PatchMarker is the idempotent marker embedded inside patched proxmoxlib.js.
	PatchMarker = "/* brideck:pve-nag-guard */"

	StatusAlreadyPatched   = "already_patched"
	StatusUnpatched        = "unpatched"
	StatusPatternUnmatched = "pattern_unmatched"

	PatchSourceBriDeck  = "brideck"
	PatchSourceExternal = "external"

	MaxFileBytes = 2 << 20 // 2 MiB
)

// Result describes the analysis and optional patched payload for proxmoxlib.js.
type Result struct {
	Status         string
	PatchSource    string
	Reason         string
	OriginalSHA256 string
	PatchedSHA256  string
	PatchedBytes   []byte
}

// SHA256Hex returns the lowercase 64-char hex SHA-256 of b.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Analyze inspects proxmoxlib.js in memory without returning a patch payload.
// StatusUnpatched and StatusAlreadyPatched indicate a valid, uncorrupted Proxmox file;
// StatusPatternUnmatched indicates a corrupted or unrecognized file.
func Analyze(raw []byte) Result {
	res := AnalyzeAndPatch(raw)
	res.PatchedBytes = nil
	res.PatchedSHA256 = ""
	return res
}

// AnalyzeAndPatch inspects proxmoxlib.js in memory and produces a safe, idempotent
// patch for Proxmox VE (7/8/9) and Proxmox Backup Server (2/3/4) subscription popups.
// If the structure does not match expected Proxmox patterns, it fails closed with
// StatusPatternUnmatched rather than risking WebUI corruption.
func AnalyzeAndPatch(raw []byte) Result {
	origHash := SHA256Hex(raw)
	if len(raw) == 0 {
		return Result{
			Status:         StatusPatternUnmatched,
			Reason:         "proxmoxlib.js is empty",
			OriginalSHA256: origHash,
		}
	}
	if len(raw) > MaxFileBytes {
		return Result{
			Status:         StatusPatternUnmatched,
			Reason:         "proxmoxlib.js exceeds 2 MiB safety cap",
			OriginalSHA256: origHash,
		}
	}

	src := string(raw)

	// 1. Idempotent fast path: our own marker is already present inside a valid Proxmox file.
	if strings.Contains(src, PatchMarker) {
		if strings.Contains(src, "checked_command") && containsNoSubAnchor(src) {
			return Result{
				Status:         StatusAlreadyPatched,
				PatchSource:    PatchSourceBriDeck,
				Reason:         "already patched with brideck:pve-nag-guard marker",
				OriginalSHA256: origHash,
			}
		}
		return Result{
			Status:         StatusPatternUnmatched,
			Reason:         "marker found but expected checked_command/subscription anchor missing",
			OriginalSHA256: origHash,
		}
	}

	// 2. Locate exact single subscription popup anchor.
	anchors := findNoSubAnchors(src)
	if len(anchors) != 1 {
		return Result{
			Status:         StatusPatternUnmatched,
			Reason:         fmt.Sprintf("expected exactly 1 subscription popup anchor, found %d", len(anchors)),
			OriginalSHA256: origHash,
		}
	}
	anchorIdx := anchors[0]

	// 3. Verify we are inside Proxmox checked_command (bounded search window before anchor).
	windowStart := anchorIdx - 1600
	if windowStart < 0 {
		windowStart = 0
	}
	if !strings.Contains(src[windowStart:anchorIdx], "checked_command") {
		return Result{
			Status:         StatusPatternUnmatched,
			Reason:         "checked_command anchor not found near subscription dialog",
			OriginalSHA256: origHash,
		}
	}

	// 4. Locate Ext.Msg.show( or external void({ patch preceding the anchor.
	msgWindowStart := anchorIdx - 500
	if msgWindowStart < windowStart {
		msgWindowStart = windowStart
	}
	msgRegion := src[msgWindowStart:anchorIdx]

	extShowRel := strings.LastIndex(msgRegion, "Ext.Msg.show")
	if extShowRel < 0 {
		// Detect common community patch: void({ //Ext.Msg.show or void({ title: gettext('No valid subscription')
		if hasExternalVoidPatch(msgRegion) {
			return Result{
				Status:         StatusAlreadyPatched,
				PatchSource:    PatchSourceExternal,
				Reason:         "external void({ patch already applied",
				OriginalSHA256: origHash,
			}
		}
		return Result{
			Status:         StatusPatternUnmatched,
			Reason:         "Ext.Msg.show call not found before subscription anchor",
			OriginalSHA256: origHash,
		}
	}
	extShowIdx := msgWindowStart + extShowRel

	// Check if Ext.Msg.show was commented out and replaced by void({ in external patch.
	if isInsideCommentAt(src, msgWindowStart, extShowIdx) && hasExternalVoidPatch(msgRegion) {
		return Result{
			Status:         StatusAlreadyPatched,
			PatchSource:    PatchSourceExternal,
			Reason:         "external void({ patch already applied",
			OriginalSHA256: origHash,
		}
	}

	// 5. Find the opening '{' of the enclosing `if (...) {` block immediately before Ext.Msg.show.
	ifBodyOpen := findPrecedingBlockOpen(src, windowStart, extShowIdx)
	if ifBodyOpen < 0 {
		return Result{
			Status:         StatusPatternUnmatched,
			Reason:         "enclosing if-block opening brace not found before Ext.Msg.show",
			OriginalSHA256: origHash,
		}
	}

	// 6. Locate balanced `if (<cond>)` immediately preceding ifBodyOpen.
	condOpen, condClose, ok := findPrecedingIfCondition(src, windowStart, ifBodyOpen)
	if !ok {
		return Result{
			Status:         StatusPatternUnmatched,
			Reason:         "enclosing if (...) condition not found before subscription dialog block",
			OriginalSHA256: origHash,
		}
	}

	condBody := stripJSCommentsAndSpace(src[condOpen+1 : condClose])
	if condBody == "false" || condBody == "!true" || condBody == "0" {
		return Result{
			Status:         StatusAlreadyPatched,
			PatchSource:    PatchSourceExternal,
			Reason:         "subscription popup if-condition already disabled externally",
			OriginalSHA256: origHash,
		}
	}

	lowerCond := strings.ToLower(condBody)
	if !strings.Contains(lowerCond, "status") || !strings.Contains(lowerCond, "active") {
		return Result{
			Status:         StatusPatternUnmatched,
			Reason:         "if-condition does not match Proxmox subscription status check",
			OriginalSHA256: origHash,
		}
	}

	// 7. Find balanced closing '}' of the if-body and verify anchor lies inside it.
	ifBodyClose := findMatchingBrace(src, ifBodyOpen)
	if ifBodyClose < 0 || anchorIdx < ifBodyOpen || anchorIdx > ifBodyClose {
		return Result{
			Status:         StatusPatternUnmatched,
			Reason:         "failed to match balanced if-body containing subscription dialog",
			OriginalSHA256: origHash,
		}
	}

	// 8. Verify `else { ... orig_cmd() ... }` immediately follows ifBodyClose so
	// switching the condition to `false` safely invokes orig_cmd().
	elseOpen, elseClose, ok := findFollowingElseBlock(src, ifBodyClose+1)
	if !ok {
		return Result{
			Status:         StatusPatternUnmatched,
			Reason:         "expected else { orig_cmd(); } branch after subscription dialog if-block",
			OriginalSHA256: origHash,
		}
	}
	if !strings.Contains(src[elseOpen:elseClose+1], "orig_cmd") {
		return Result{
			Status:         StatusPatternUnmatched,
			Reason:         "else branch does not invoke orig_cmd(); refusing unsafe patch",
			OriginalSHA256: origHash,
		}
	}

	// 9. Construct safe patched JS in memory.
	var buf bytes.Buffer
	buf.Grow(len(raw) + 64)
	buf.WriteString(src[:condOpen+1])
	buf.WriteString("false ")
	buf.WriteString(PatchMarker)
	buf.WriteString(src[condClose:])
	patched := buf.Bytes()

	return Result{
		Status:         StatusUnpatched,
		Reason:         "unpatched Proxmox subscription dialog detected; ready to patch",
		OriginalSHA256: origHash,
		PatchedSHA256:  SHA256Hex(patched),
		PatchedBytes:   patched,
	}
}

var hex64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// BackupMeta is stored atomically alongside proxmoxlib.js.brideck.bak so restore
// can strictly bind the backup to the installed proxmox-widget-toolkit version.
type BackupMeta struct {
	PackageVersion string `json:"package_version"`
	OriginalSHA256 string `json:"original_sha256"`
	PatchedSHA256  string `json:"patched_sha256"`
	UpdatedAt      string `json:"updated_at"`
}

// MarshalBackupMeta encodes BackupMeta as a compact single-line JSON string (safe for stdin framing).
func MarshalBackupMeta(meta BackupMeta) (string, error) {
	meta.PackageVersion = strings.TrimSpace(meta.PackageVersion)
	meta.OriginalSHA256 = strings.ToLower(strings.TrimSpace(meta.OriginalSHA256))
	meta.PatchedSHA256 = strings.ToLower(strings.TrimSpace(meta.PatchedSHA256))
	if meta.PackageVersion == "" || strings.ContainsAny(meta.PackageVersion, "\r\n") {
		return "", errors.New("invalid package_version for backup metadata")
	}
	if !hex64Re.MatchString(meta.OriginalSHA256) || !hex64Re.MatchString(meta.PatchedSHA256) {
		return "", errors.New("invalid sha256 digest in backup metadata")
	}
	if strings.TrimSpace(meta.UpdatedAt) == "" {
		meta.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// ParseAndValidateBackupMeta validates backup companion metadata against the current
// proxmox-widget-toolkit package version and the backup file bytes (fail-closed).
func ParseAndValidateBackupMeta(metaRaw []byte, currentPkgVersion string, backupBytes []byte) (BackupMeta, error) {
	if len(bytes.TrimSpace(metaRaw)) == 0 {
		return BackupMeta{}, errors.New("backup metadata file is empty")
	}
	var meta BackupMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return BackupMeta{}, fmt.Errorf("backup metadata JSON is invalid: %w", err)
	}
	meta.PackageVersion = strings.TrimSpace(meta.PackageVersion)
	meta.OriginalSHA256 = strings.ToLower(strings.TrimSpace(meta.OriginalSHA256))
	currentPkgVersion = strings.TrimSpace(currentPkgVersion)

	if meta.PackageVersion == "" {
		return BackupMeta{}, errors.New("backup metadata missing package_version")
	}
	if !hex64Re.MatchString(meta.OriginalSHA256) {
		return BackupMeta{}, errors.New("backup metadata has invalid original_sha256")
	}
	if currentPkgVersion == "" {
		return BackupMeta{}, errors.New("current proxmox-widget-toolkit version is unknown; refusing unsafe restore")
	}
	if meta.PackageVersion != currentPkgVersion {
		return BackupMeta{}, fmt.Errorf("backup package_version %q does not match installed proxmox-widget-toolkit %q; refusing restore", meta.PackageVersion, currentPkgVersion)
	}
	if err := ValidateBackup(backupBytes); err != nil {
		return BackupMeta{}, err
	}
	gotBackupSHA := SHA256Hex(backupBytes)
	if gotBackupSHA != meta.OriginalSHA256 {
		return BackupMeta{}, fmt.Errorf("backup SHA-256 mismatch (metadata=%s, file=%s); refusing restore", meta.OriginalSHA256, gotBackupSHA)
	}
	return meta, nil
}

// ValidatePatched verifies post-write read-back matches both expected SHA-256 and patched JS structure.
func ValidatePatched(raw []byte, expectedSHA256 string) error {
	if len(raw) == 0 {
		return errors.New("read-back proxmoxlib.js is empty")
	}
	if len(raw) > MaxFileBytes {
		return errors.New("read-back proxmoxlib.js exceeds 2 MiB safety cap")
	}
	gotSHA := SHA256Hex(raw)
	if gotSHA != strings.ToLower(strings.TrimSpace(expectedSHA256)) {
		return fmt.Errorf("read-back SHA-256 mismatch (expected %s, got %s)", expectedSHA256, gotSHA)
	}
	if !bytes.Contains(raw, []byte(PatchMarker)) {
		return errors.New("read-back proxmoxlib.js missing patch marker")
	}
	analysis := AnalyzeAndPatch(raw)
	if analysis.Status != StatusAlreadyPatched {
		return fmt.Errorf("read-back proxmoxlib.js structural check failed (status=%s)", analysis.Status)
	}
	return nil
}

// ValidateBackup ensures a .brideck.bak file is non-empty, within size limits,
// unpatched, and structurally resembles a Proxmox proxmoxlib.js file before restoring.
func ValidateBackup(raw []byte) error {
	if len(raw) == 0 {
		return errors.New("backup file is empty")
	}
	if len(raw) > MaxFileBytes {
		return errors.New("backup file exceeds 2 MiB safety cap")
	}
	src := string(raw)
	if strings.Contains(src, PatchMarker) {
		return errors.New("backup file unexpectedly contains patch marker; refusing restore")
	}
	if !strings.Contains(src, "checked_command") || !containsNoSubAnchor(src) {
		return errors.New("backup file does not resemble Proxmox proxmoxlib.js; refusing restore")
	}
	return nil
}

func containsNoSubAnchor(src string) bool {
	return len(findNoSubAnchors(src)) > 0
}

func findNoSubAnchors(src string) []int {
	patterns := []string{
		"gettext('No valid subscription')",
		`gettext("No valid subscription")`,
	}
	var out []int
	for _, pat := range patterns {
		start := 0
		for {
			idx := strings.Index(src[start:], pat)
			if idx < 0 {
				break
			}
			out = append(out, start+idx)
			start += idx + len(pat)
		}
	}
	return out
}

func hasExternalVoidPatch(region string) bool {
	lower := strings.ToLower(region)
	idx := strings.LastIndex(lower, "void")
	if idx < 0 {
		return false
	}
	rest := strings.TrimSpace(region[idx+4:])
	if !strings.HasPrefix(rest, "(") {
		return false
	}
	rest = strings.TrimSpace(rest[1:])
	return strings.HasPrefix(rest, "{")
}

// findPrecedingBlockOpen scans backward from beforeIdx skipping whitespace and comments
// to find the opening '{' directly preceding Ext.Msg.show.
func findPrecedingBlockOpen(src string, minIdx, beforeIdx int) int {
	i := skipBackwardWSAndComments(src, minIdx, beforeIdx)
	if i > minIdx && src[i-1] == '{' {
		return i - 1
	}
	return -1
}

// findPrecedingIfCondition finds `if (<cond>)` immediately before braceIdx.
func findPrecedingIfCondition(src string, minIdx, braceIdx int) (int, int, bool) {
	i := skipBackwardWSAndComments(src, minIdx, braceIdx)
	if i <= minIdx || src[i-1] != ')' {
		return 0, 0, false
	}
	condClose := i - 1
	condOpen := findMatchingOpenParenBackward(src, minIdx, condClose)
	if condOpen < 0 {
		return 0, 0, false
	}
	j := skipBackwardWSAndComments(src, minIdx, condOpen)
	if j-2 < minIdx || src[j-2:j] != "if" {
		return 0, 0, false
	}
	if j-2 > 0 && isIdentChar(rune(src[j-3])) {
		return 0, 0, false
	}
	return condOpen, condClose, true
}

func skipBackwardWSAndComments(src string, minIdx, idx int) int {
	i := idx
	for i > minIdx {
		// Skip whitespace.
		for i > minIdx && unicode.IsSpace(rune(src[i-1])) {
			i--
		}
		// Skip /* ... */ block comments.
		if i-2 >= minIdx && src[i-2:i] == "*/" {
			open := strings.LastIndex(src[minIdx:i-2], "/*")
			if open < 0 {
				break
			}
			i = minIdx + open
			continue
		}
		// Skip // line comments if the current line has one ending at i.
		lineStart := strings.LastIndexByte(src[minIdx:i], '\n')
		if lineStart < 0 {
			lineStart = minIdx
		} else {
			lineStart = minIdx + lineStart + 1
		}
		line := src[lineStart:i]
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			i = lineStart
			continue
		}
		break
	}
	return i
}

func isInsideCommentAt(src string, start, target int) bool {
	i := start
	for i < target {
		c := src[i]
		if c == '\'' || c == '"' || c == '`' {
			i = skipJSString(src, i)
			continue
		}
		if i+1 < len(src) && src[i] == '/' && src[i+1] == '/' {
			nl := strings.IndexByte(src[i:], '\n')
			if nl < 0 || i+nl >= target {
				return true
			}
			i += nl + 1
			continue
		}
		if i+1 < len(src) && src[i] == '/' && src[i+1] == '*' {
			end := strings.Index(src[i+2:], "*/")
			if end < 0 || i+2+end+2 > target {
				return true
			}
			i += 2 + end + 2
			continue
		}
		i++
	}
	return false
}

func findMatchingOpenParenBackward(src string, minIdx, closeIdx int) int {
	// Forward-scan tokens from minIdx to closeIdx to avoid string/comment traps.
	var stack []int
	i := minIdx
	for i <= closeIdx {
		c := src[i]
		if c == '\'' || c == '"' || c == '`' {
			i = skipJSString(src, i)
			continue
		}
		if i+1 <= closeIdx && src[i] == '/' && src[i+1] == '/' {
			nl := strings.IndexByte(src[i:], '\n')
			if nl < 0 {
				break
			}
			i += nl + 1
			continue
		}
		if i+1 <= closeIdx && src[i] == '/' && src[i+1] == '*' {
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				break
			}
			i += 2 + end + 2
			continue
		}
		if c == '(' {
			stack = append(stack, i)
		} else if c == ')' {
			if len(stack) == 0 {
				return -1
			}
			open := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if i == closeIdx {
				return open
			}
		}
		i++
	}
	return -1
}

func findMatchingBrace(src string, openIdx int) int {
	if openIdx < 0 || openIdx >= len(src) || src[openIdx] != '{' {
		return -1
	}
	depth := 0
	i := openIdx
	for i < len(src) {
		c := src[i]
		if c == '\'' || c == '"' || c == '`' {
			i = skipJSString(src, i)
			continue
		}
		if i+1 < len(src) && src[i] == '/' && src[i+1] == '/' {
			nl := strings.IndexByte(src[i:], '\n')
			if nl < 0 {
				return -1
			}
			i += nl + 1
			continue
		}
		if i+1 < len(src) && src[i] == '/' && src[i+1] == '*' {
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return -1
			}
			i += 2 + end + 2
			continue
		}
		if c == '{' {
			depth++
		} else if c == '}' {
			depth--
			if depth == 0 {
				return i
			}
		}
		i++
	}
	return -1
}

func findFollowingElseBlock(src string, fromIdx int) (int, int, bool) {
	i := skipForwardWSAndComments(src, fromIdx)
	if i+4 > len(src) || src[i:i+4] != "else" {
		return 0, 0, false
	}
	if i+4 < len(src) && isIdentChar(rune(src[i+4])) {
		return 0, 0, false
	}
	i = skipForwardWSAndComments(src, i+4)
	if i >= len(src) || src[i] != '{' {
		return 0, 0, false
	}
	closeIdx := findMatchingBrace(src, i)
	if closeIdx < 0 {
		return 0, 0, false
	}
	return i, closeIdx, true
}

func skipForwardWSAndComments(src string, idx int) int {
	i := idx
	for i < len(src) {
		for i < len(src) && unicode.IsSpace(rune(src[i])) {
			i++
		}
		if i+1 < len(src) && src[i] == '/' && src[i+1] == '/' {
			nl := strings.IndexByte(src[i:], '\n')
			if nl < 0 {
				return len(src)
			}
			i += nl + 1
			continue
		}
		if i+1 < len(src) && src[i] == '/' && src[i+1] == '*' {
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return len(src)
			}
			i += 2 + end + 2
			continue
		}
		break
	}
	return i
}

func skipJSString(src string, quoteIdx int) int {
	quote := src[quoteIdx]
	i := quoteIdx + 1
	for i < len(src) {
		if src[i] == '\\' {
			i += 2
			continue
		}
		if src[i] == quote {
			return i + 1
		}
		i++
	}
	return len(src)
}

func stripJSCommentsAndSpace(s string) string {
	var b strings.Builder
	i := 0
	for i < len(s) {
		if i+1 < len(s) && s[i] == '/' && s[i+1] == '/' {
			nl := strings.IndexByte(s[i:], '\n')
			if nl < 0 {
				break
			}
			i += nl + 1
			continue
		}
		if i+1 < len(s) && s[i] == '/' && s[i+1] == '*' {
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				break
			}
			i += 2 + end + 2
			continue
		}
		if !unicode.IsSpace(rune(s[i])) {
			b.WriteByte(s[i])
		}
		i++
	}
	return b.String()
}

func isIdentChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '$'
}
