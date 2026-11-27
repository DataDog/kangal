// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
	"github.com/DataDog/kangal/internal/workpool"
)

const (
	launchdModuleName = "launch_items"
	launchdCategory   = "system"
	launchctlTimeout  = 3 * time.Second
	dsclTimeout       = 3 * time.Second
)

type launchdModule struct{}

func (launchdModule) Name() string { return launchdModuleName }
func (launchdModule) Description() string {
	return "Enumerate LaunchAgents and LaunchDaemons with status."
}
func (launchdModule) Category() string { return launchdCategory }

func (launchdModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{Lazy: []collection.LazyService{
		collection.LazyServiceSHA1,
		collection.LazyServiceCodeSign,
		collection.LazyServiceNotarization,
	}}
}

func init() { registry.Register(launchdModule{}) }

// Compile-time interface verification.
var _ registry.Module = launchdModule{}

func (m launchdModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:   launchdModuleName,
		Category: launchdCategory,
		Hostname: cachedHostname(),
	}, fn)
	return st.Finish(ctx, m.collect(ctx, run, st))
}

// collect emits the launch item records through st and writes the counters
// to st.
func (m launchdModule) collect(ctx context.Context, run *collection.Run, st *collection.Status) error {
	for _, counter := range []string{"directories_count", "directories_excluded", "items_emitted", "plist_errors", "plist_unparsed_count", "plist_truncated_skipped", collection.DataVaultCounter, collection.ProtectedByMacOSCounter} {
		st.Add(counter, 0)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	sha1Handle, codeSignHandle, notarizationHandle, err := acquireSHA1CodeSignNotarization(run, launchdModuleName)
	if err != nil {
		return fmt.Errorf("launch_items: acquire shared enrichment services: %w", err)
	}

	log.Debug().
		Msg("launch_items: starting collection")

	seen := make(map[string]struct{})
	overrides, overrideFailures := loadLaunchdOverrides()
	for _, failure := range overrideFailures {
		if err := st.SourceFailure(failure.Path, failure.Path, failure.Stage, failure.Err); err != nil {
			return err
		}
	}
	homes, homeIssues := launchdUserHomes(ctx)
	addHomeDiscovery(st, homeIssues)
	if err := emitHomeDiscoveryFailures(ctx, st, homeIssues); err != nil {
		return err
	}
	targets := resolveTargets(homes)
	st.Add("directories_count", len(targets))
	resolveStatus := newLaunchctlStatusResolver()
	log.Debug().Int("candidate_targets", len(targets)).Msg("launch_items: built target list")

	emit := func(rec types.Record) error {
		if err := st.Emit(rec); err != nil {
			return err
		}
		launchdCountRecord(st, rec)
		return nil
	}

	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := launchItemsReadDir(target.Dir)
		if err != nil {
			log.Debug().Err(err).Str("dir", target.Dir).Msg("launch_items: skip directory")
			if errors.Is(err, fs.ErrNotExist) {
				// Most homes have no LaunchAgents directory (R6).
				if err := st.Excluded("directories_excluded", target.Dir, "absent"); err != nil {
					return err
				}
				continue
			}
			// A directory that macOS protects is not partial (R6).
			protection, denied, protected := macOSProtectionBelow(ctx, err, target.Dir, target.Home, launchItemsEntryFlags, launchItemsRootWithFullDiskAccess)
			if protected {
				read := collection.ProtectedRead{Path: denied, Username: target.Username, Stage: "list", Error: err.Error()}
				if err := st.Exclude(protection.Exclusion(read)); err != nil {
					return err
				}
				continue
			}
			if err := st.SourceFailureWith(target.Dir, target.Dir, "list", err, protection.FailureFields()); err != nil {
				return err
			}
			continue
		}
		var paths []string
		for _, ent := range entries {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if ent.IsDir() || filepath.Ext(ent.Name()) != ".plist" {
				continue
			}
			full := filepath.Join(target.Dir, ent.Name())
			key := canonicalPath(full)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			paths = append(paths, full)
		}
		// The codesign, spctl and launchctl runs of one directory run
		// workpool.Workers at a time. The records keep the directory order.
		err = workpool.Ordered(ctx, workpool.Workers, paths, func(ctx context.Context, full string) (launchdOutcome, error) {
			var out launchdOutcome
			err := emitLaunchdRecord(ctx, full, target, overrides, sha1Handle, codeSignHandle, notarizationHandle, resolveStatus, func(rec types.Record) error {
				out.rec = rec
				return nil
			})
			if errors.As(err, &out.statErr) {
				return out, nil
			}
			return out, err
		}, func(full string, out launchdOutcome) error {
			if out.statErr != nil {
				// The directory listed this plist, so a failed lstat is a
				// failed source (R2, OUT-7).
				return st.SourceFailure(full, full, "lstat", out.statErr.Err)
			}
			return emit(out.rec)
		})
		if err != nil {
			return err
		}
	}

	log.Debug().Int("items_processed", len(seen)).Msg("launch_items: finished processing launch items")
	return nil
}

// launchdCountRecord writes one emitted launch item record to the status.
// A plist that does not decode but whose bytes the record keeps loses no
// evidence: it counts in plist_unparsed_count (R4). A record with
// evidence_partial lost part of its plist: a cut plist counts in
// plist_truncated_skipped and adds a file_truncated issue, and a plist that
// could not be read counts in plist_errors and adds a plist issue.
func launchdCountRecord(st *collection.Status, rec types.Record) {
	st.Add("items_emitted", 1)
	text, _ := rec.Data["plist_error"].(string)
	if text == "" {
		text, _ = rec.Data["parse_error"].(string)
	}
	switch {
	case rec.Data["evidence_partial"] == true && rec.Data["plist_raw_truncated"] == true:
		st.Add("plist_truncated_skipped", 1)
		st.Issue(collection.Issue{Kind: "file_truncated", Path: rec.SourcePath, Error: text, Account: rec.Username})
	case rec.Data["evidence_partial"] == true:
		st.Add("plist_errors", 1)
		st.Issue(collection.Issue{Kind: "plist", Path: rec.SourcePath, Error: text, Account: rec.Username})
	case rec.Data["plist_error"] != nil:
		st.Add("plist_unparsed_count", 1)
	}
}

// launchdOutcome is the result of one plist: its record, or the failed
// lstat.
type launchdOutcome struct {
	rec     types.Record
	statErr *launchdPlistStatError
}

// launchdPlistStatError is the error of emitLaunchdRecord when lstat of a
// listed plist fails. The caller records it as a failed source.
type launchdPlistStatError struct{ Err error }

func (e *launchdPlistStatError) Error() string { return e.Err.Error() }

func (e *launchdPlistStatError) Unwrap() error { return e.Err }

type launchdKind string

const (
	launchdAgent  launchdKind = "agent"
	launchdDaemon launchdKind = "daemon"
)

type launchdTarget struct {
	Dir    string
	Kind   launchdKind
	Domain string // launchctl domain (e.g., system, gui/501)
	UID    uint64 // UID used for gui domains
	// Home and Username are set on a per-user target: the home and its
	// directory-service account ("" for a home with no account, ACQ-6).
	Home     string
	Username string
}

// homeRecordUsername is the username of a record for a file: for a file in
// a home, the home's directory-service account ("" for a home with no
// account), never an account from the file owner's UID (ACQ-6). Only a file
// outside any home (home "") falls back to its owner.
func homeRecordUsername(home, username string, meta fileMetadata) string {
	if home != "" {
		return username
	}
	return meta.OwnerUser
}

type launchdOverrides struct {
	disabled map[string]struct{}
}

// userHome returns the home of a per-user target, or the zero userHome.
func (t launchdTarget) userHome() userHome {
	return userHome{Home: t.Home, Username: t.Username}
}

func resolveTargets(userHomes []userHome) []launchdTarget {
	agentDirs := launchdAgentDirs()
	daemonDirs := launchdDaemonDirs()

	var targets []launchdTarget
	seen := map[string]struct{}{}
	add := func(t launchdTarget) {
		key := t.Dir + "|" + string(t.Kind) + "|" + t.Domain
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		targets = append(targets, t)
	}

	guiUID := activeGUIUserUID()

	for _, dir := range agentDirs {
		// A global LaunchAgent is loaded in the active user's GUI bootstrap. Its
		// root-owned plist location does not make it a system service.
		add(launchdTarget{
			Dir:    dir,
			Kind:   launchdAgent,
			Domain: launchctlDomain(launchdAgent, guiUID, ""),
			UID:    guiUID,
		})
	}

	for _, dir := range daemonDirs {
		add(launchdTarget{Dir: dir, Kind: launchdDaemon, Domain: "system"})
	}

	for _, uh := range userHomes {
		dir := filepath.Join(uh.Home, "Library", "LaunchAgents")
		add(launchdTarget{
			Dir:      dir,
			Kind:     launchdAgent,
			Domain:   launchctlDomain(launchdAgent, uh.UID, ""),
			UID:      uh.UID,
			Home:     uh.Home,
			Username: uh.Username,
		})
	}

	return targets
}

// launchdOverrideFailure is one override source that could not be read.
type launchdOverrideFailure struct {
	Path  string
	Stage string
	Err   error
}

// loadLaunchdOverrides reads the disabled labels from the launchd override
// databases. It returns each source that could not be read. An absent
// overrides directory or overrides.plist is not a failure.
func loadLaunchdOverrides() (launchdOverrides, []launchdOverrideFailure) {
	ov := launchdOverrides{
		disabled: make(map[string]struct{}),
	}

	baseDir := launchdOverridesDir
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		log.Debug().Err(err).Str("dir", baseDir).Msg("launch_items: overrides enumeration failed")
		if errors.Is(err, fs.ErrNotExist) {
			return ov, nil
		}
		return ov, []launchdOverrideFailure{{Path: baseDir, Stage: "list", Err: err}}
	}

	currentUID := uint64(os.Getuid())
	var failures []launchdOverrideFailure

	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasPrefix(name, "com.apple.launchd") {
			continue
		}

		overrideUID := parseOverrideUID(name)
		if overrideUID > 500 && overrideUID != currentUID {
			continue
		}

		overridePath := filepath.Join(baseDir, name, "overrides.plist")
		info, err := os.Stat(overridePath)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				log.Debug().Err(err).Str("path", overridePath).Msg("launch_items: override stat failed")
				failures = append(failures, launchdOverrideFailure{Path: overridePath, Stage: "stat", Err: err})
			}
			continue
		}
		if info.IsDir() {
			continue
		}

		labels, stage, err := parseDisabledOverrides(overridePath)
		if err != nil {
			failures = append(failures, launchdOverrideFailure{Path: overridePath, Stage: stage, Err: err})
			continue
		}
		for _, lbl := range labels {
			ov.disabled[lbl] = struct{}{}
		}
	}

	return ov, failures
}

// launchdAfterLstat, when set, runs between the lstat of a plist and its
// read. Tests use it to replace the file in that window.
var launchdAfterLstat func(path string)

func emitLaunchdRecord(
	ctx context.Context,
	path string,
	target launchdTarget,
	overrides launchdOverrides,
	sha1Handle collection.SHA1Handle,
	codeSignHandle collection.CodeSignHandle,
	notarizationHandle collection.NotarizationHandle,
	resolveStatus launchdStatusResolver,
	fn func(types.Record) error,
) error {
	fi, err := os.Lstat(path)
	if err != nil {
		// The directory listed this plist, so the caller records a failed
		// lstat as a failed source (OUT-7).
		log.Debug().Err(err).Str("path", path).Msg("launch_items: cannot stat plist; emitting error record")
		return &launchdPlistStatError{Err: err}
	}

	meta := buildFileMetadata(path, fi)
	eventTime, eventDesc := meta.eventTime()

	if launchdAfterLstat != nil {
		launchdAfterLstat(path)
	}

	plistData, plistRaw, opened, plistErr := decodePlistOpened(path)

	label := labelFromPlist(plistData, path)
	program, programArgs := programFromPlist(plistData)
	binaryPath := resolveBinaryPath(program, programArgs)
	runAtLoad := boolFromAny(plistData["RunAtLoad"])
	keepAlive := plistData["KeepAlive"]
	disabled := boolFromAny(plistData["Disabled"])
	autorun := autorunFromPlist(plistData, label, overrides)
	tag := classifyTag(path, label, program, programArgs)

	var binaryMeta binaryInfo
	if tag == "custom" && binaryPath != "" {
		binaryMeta, err = buildBinaryInfo(ctx, binaryPath, sha1Handle, codeSignHandle, notarizationHandle, true)
		if err != nil {
			return err
		}
	}

	// The read follows a symbolic link and opens by path, so the bytes can
	// be those of a link target or of a file that replaced the plist after
	// the lstat. The object gets their SHA-1 only when the read descriptor is
	// the lstat inode with the same size; otherwise it is only in
	// plist_raw_sha1.
	if tag == "custom" && len(plistRaw) > 0 && safefile.SameFile(fi, opened) && int64(len(plistRaw)) == fi.Size() {
		meta.SHA1 = sha1Sum(plistRaw)
	}

	ownerUID := target.UID
	if ownerUID == 0 {
		ownerUID = meta.UID
	}
	if target.Kind == launchdDaemon {
		ownerUID = 0
	}
	status := statusInfo{CheckStatus: "not_checked", Source: "skipped: autorun false"}
	if autorun {
		status = resolveStatus(ctx, label, target.Kind, ownerUID, target.Domain)
	}

	data := map[string]any{
		"label":             label,
		"type":              string(target.Kind),
		"path":              path,
		"domain":            target.Domain,
		"tag":               tag,
		"program":           program,
		"program_arguments": programArgs,
		"run_at_load":       runAtLoad,
		"keep_alive":        keepAlive,
		"disabled":          disabled,
		"autorun":           autorun,
		"file":              meta.toMap(),
		"status":            status.toMap(),
	}

	if binaryMeta.Path != "" {
		data["binary"] = binaryMeta.toMap()
		data["binary_file"] = binaryMeta.fileObject()
	}

	if plistData != nil {
		data["plist"] = plistData
	}

	if plistErr != nil {
		data["plist_error"] = plistErr.Error()
		if len(plistRaw) > 0 {
			data["plist_raw_base64"] = base64.StdEncoding.EncodeToString(plistRaw)
		}
		log.Debug().Err(plistErr).Str("path", path).Str("label", label).Msg("launch_items: plist decode failed; raw plist captured")
	}

	addPlistReadEvidence(data, "plist_raw", plistRaw, plistErr)
	if plistErr != nil && len(plistRaw) > 0 {
		// The plist does not decode, but the record keeps all of its bytes:
		// no evidence is lost (R4).
		delete(data, "evidence_partial")
	}

	rec := types.Record{
		Module:        launchdModuleName,
		Category:      launchdCategory,
		Hostname:      meta.Hostname,
		Username:      homeRecordUsername(target.Home, target.Username, meta),
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    path,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}

	keepPlistBytesForLargeValue(&rec, plistRaw)
	return fn(rec)
}

func labelFromPlist(pl map[string]any, path string) string {
	if pl != nil {
		if lbl, ok := pl["Label"].(string); ok && lbl != "" {
			return lbl
		}
	}
	return strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
}

func programFromPlist(pl map[string]any) (string, []string) {
	if pl == nil {
		return "", nil
	}
	var program string
	if p, ok := pl["Program"].(string); ok {
		program = p
	}
	args := stringSliceFromAny(pl["ProgramArguments"])
	return program, args
}

func resolveBinaryPath(program string, programArgs []string) string {
	if program != "" {
		return program
	}
	if len(programArgs) > 0 {
		return programArgs[0]
	}
	return ""
}

func boolFromAny(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case int:
		return t != 0
	case int64:
		return t != 0
	case uint64:
		return t != 0
	case string:
		lower := strings.ToLower(strings.TrimSpace(t))
		return lower == "1" || lower == "true" || lower == "yes"
	default:
		return false
	}
}

func stringSliceFromAny(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		var out []string
		for _, item := range t {
			switch s := item.(type) {
			case string:
				out = append(out, s)
			case fmt.Stringer:
				out = append(out, s.String())
			default:
				out = append(out, fmt.Sprint(s))
			}
		}
		return out
	default:
		return nil
	}
}

type statusInfo struct {
	Loaded         bool
	Checked        bool
	CheckStatus    string
	PID            int
	LastExitStatus *int
	State          string
	Source         string
	Error          string
}

func (s statusInfo) toMap() map[string]any {
	out := make(map[string]any)
	if s.CheckStatus == "" || s.Checked {
		out["loaded"] = s.Loaded
	}
	if s.CheckStatus != "" {
		out["checked"] = s.Checked
		out["check_status"] = s.CheckStatus
	}
	if s.PID > 0 {
		out["pid"] = s.PID
	}
	if s.LastExitStatus != nil {
		out["last_exit_status"] = *s.LastExitStatus
	}
	if s.State != "" {
		out["state"] = s.State
	}
	if s.Source != "" {
		out["source"] = s.Source
	}
	if s.Error != "" {
		out["error"] = s.Error
	}
	return out
}

// Test injection points. Tests can swap these to inject deterministic
// behavior. If any test ever calls t.Parallel() while mutating these,
// add a mutex — concurrent reads in production are otherwise safe because
// today these are only written before init.
var (
	launchdUserHomes = userHomes
	activeGUIUserUID = consoleUserUID
	// launchItemsReadDir lists one launch item directory.
	// launchItemsEntryFlags and launchItemsRootWithFullDiskAccess run only
	// after an EPERM on a directory (collection.MacOSProtectionFor).
	launchItemsReadDir                = os.ReadDir
	launchItemsEntryFlags             = collection.EntryFlags
	launchItemsRootWithFullDiskAccess = collection.RootWithFullDiskAccess
	// launchdOverridesDir holds the launchd override databases.
	launchdOverridesDir = "/private/var/db/launchd.db"
	launchdAgentDirs    = func() []string {
		return []string{
			"/Library/LaunchAgents",
			"/System/Library/LaunchAgents",
		}
	}
	launchdDaemonDirs = func() []string {
		return []string{
			"/Library/LaunchDaemons",
			"/System/Library/LaunchDaemons",
		}
	}
	launchctlCommand = func(ctx context.Context, args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "launchctl", args...)
	}
)

type launchdStatusResolver func(context.Context, string, launchdKind, uint64, string) statusInfo

func newLaunchctlStatusResolver() launchdStatusResolver {
	// The launch item workers share the cache. The lock is held during the
	// check, so that each domain is checked once.
	var mu sync.Mutex
	domainResults := make(map[string]error)
	verifyDomain := func(ctx context.Context, domain string) error {
		mu.Lock()
		defer mu.Unlock()
		if err, ok := domainResults[domain]; ok {
			return err
		}
		err := verifyLaunchctlDomain(ctx, domain)
		domainResults[domain] = err
		return err
	}
	return func(ctx context.Context, label string, kind launchdKind, uid uint64, domain string) statusInfo {
		return resolveStatusWithLaunchctlDomainVerifier(ctx, label, kind, uid, domain, verifyDomain)
	}
}

func resolveStatusWithLaunchctl(ctx context.Context, label string, kind launchdKind, uid uint64, domain string) statusInfo {
	return resolveStatusWithLaunchctlDomainVerifier(ctx, label, kind, uid, domain, verifyLaunchctlDomain)
}

func resolveStatusWithLaunchctlDomainVerifier(ctx context.Context, label string, kind launchdKind, uid uint64, domain string, verifyDomain func(context.Context, string) error) statusInfo {
	if label == "" {
		return statusInfo{CheckStatus: "not_checked", Error: "missing label"}
	}

	domain = launchctlDomain(kind, uid, domain)
	if domain == "" {
		return statusInfo{
			CheckStatus: "not_checked",
			Error:       "no valid GUI/user launchd domain is available for LaunchAgent status",
		}
	}

	source := fmt.Sprintf("launchctl print %s", domain)
	callCtx, cancel := context.WithTimeout(ctx, launchctlTimeout)
	output, err := runLaunchctl(callCtx, "print", fmt.Sprintf("%s/%s", domain, label))
	cancel()
	if info, ok := parseLaunchctlOutput(string(output)); ok {
		info.Checked = true
		info.CheckStatus = "checked"
		info.Source = source
		return info
	}
	if err == nil {
		return statusInfo{CheckStatus: "indeterminate", Source: source, Error: "launchctl output did not contain status fields"}
	}
	if launchctlServiceMissing(string(output)) {
		if kind == launchdAgent {
			if domainErr := verifyDomain(ctx, domain); domainErr != nil {
				return statusInfo{
					CheckStatus: "not_checked",
					Source:      source,
					Error:       fmt.Sprintf("%v; launchd domain unavailable: %v", err, domainErr),
				}
			}
		}
		return statusInfo{Checked: true, CheckStatus: "checked", Source: source, Error: err.Error()}
	}
	if isLaunchctlScopeUnavailable(string(output)) {
		return statusInfo{CheckStatus: "not_checked", Source: source, Error: err.Error()}
	}
	return statusInfo{CheckStatus: "indeterminate", Source: source, Error: err.Error()}
}

func launchctlDomain(kind launchdKind, uid uint64, requested string) string {
	if kind == launchdDaemon {
		return "system"
	}
	if strings.HasPrefix(requested, "gui/") || strings.HasPrefix(requested, "user/") {
		return requested
	}
	if uid > 0 {
		return fmt.Sprintf("gui/%d", uid)
	}
	return ""
}

func launchctlServiceMissing(output string) bool {
	return strings.Contains(strings.ToLower(output), "could not find service")
}

func verifyLaunchctlDomain(ctx context.Context, domain string) error {
	callCtx, cancel := context.WithTimeout(ctx, launchctlTimeout)
	defer cancel()
	_, err := runLaunchctl(callCtx, "print", domain)
	return err
}

func runLaunchctl(ctx context.Context, args ...string) ([]byte, error) {
	cmd := launchctlCommand(ctx, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return output, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(output)))
	}
	return output, nil
}

func parseLaunchctlOutput(out string) (statusInfo, bool) {
	var info statusInfo
	lines := strings.Split(out, "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "pid ="):
			if pid := parseTrailingInt(line, "pid ="); pid > 0 {
				info.PID = pid
				info.Loaded = pid > 0
			}
		case strings.HasPrefix(line, "\"PID\""):
			if pid := parseTrailingInt(line, "\"PID\""); pid > 0 {
				info.PID = pid
				info.Loaded = pid > 0
			}
		case strings.HasPrefix(line, "state ="):
			state := strings.TrimSpace(strings.TrimPrefix(line, "state ="))
			info.State = state
			if state == "running" || state == "active" {
				info.Loaded = true
			}
		case strings.Contains(line, "LastExitStatus"):
			if val := parseTrailingInt(line, "LastExitStatus"); val >= 0 {
				valCopy := val
				info.LastExitStatus = &valCopy
			}
		case strings.Contains(line, "last exit code"):
			if val := parseTrailingInt(line, "last exit code"); val >= 0 {
				valCopy := val
				info.LastExitStatus = &valCopy
			}
		}
	}

	if info.PID > 0 || info.State != "" || info.LastExitStatus != nil {
		return info, true
	}
	return statusInfo{}, false
}

func parseTrailingInt(line, prefix string) int {
	trimmed := strings.TrimSpace(strings.TrimPrefix(line, prefix))
	// Handle separators like "=" or ";" or quotes
	trimmed = strings.TrimPrefix(trimmed, "=")
	trimmed = strings.TrimSpace(trimmed)
	trimmed = strings.TrimSuffix(trimmed, ";")
	trimmed = strings.Trim(trimmed, "\"")
	if strings.Contains(trimmed, "\t") {
		fields := strings.Fields(trimmed)
		if len(fields) > 0 {
			trimmed = fields[0]
		}
	}
	val, err := strconv.Atoi(trimmed)
	if err != nil {
		return -1
	}
	return val
}

type userHome struct {
	Home     string
	UID      uint64
	Username string
}

func consoleUserUID() uint64 {
	fi, err := os.Stat("/dev/console")
	if err != nil {
		return 0
	}
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid < 500 {
		return 0
	}
	return uint64(stat.Uid)
}

func classifyTag(path, label, program string, programArgs []string) string {
	if strings.HasPrefix(path, "/System/Library/LaunchAgents") || strings.HasPrefix(path, "/System/Library/LaunchDaemons") {
		return "system_builtin"
	}

	progPath := program
	if progPath == "" && len(programArgs) > 0 {
		progPath = programArgs[0]
	}

	if strings.HasPrefix(label, "com.apple.") ||
		strings.HasPrefix(progPath, "/System/Library/") ||
		strings.HasPrefix(progPath, "/usr/libexec/") {
		return "apple_builtin"
	}

	return "custom"
}

func (o launchdOverrides) isDisabled(label string) bool {
	if label == "" {
		return false
	}
	_, ok := o.disabled[label]
	return ok
}

func autorunFromPlist(pl map[string]any, label string, overrides launchdOverrides) bool {
	if pl == nil {
		return false
	}

	lower := lowerCaseKeys(pl)

	if overrides.isDisabled(label) {
		return false
	}

	if val, ok := lower["disabled"]; ok {
		if state, _ := triStateBool(val); state == 1 {
			return false
		}
	}

	runAtLoad, runAtLoadSet := triStateBool(lower["runatload"])
	keepAlive, keepAliveSet := triStateBool(lower["keepalive"])
	onDemand, onDemandSet := triStateBool(lower["ondemand"])

	startInterval := lower["startinterval"] != nil || lower["startcalendarinterval"] != nil

	if (runAtLoadSet && runAtLoad == 1) || (keepAliveSet && keepAlive == 1) {
		return true
	}
	if startInterval {
		return true
	}
	if runAtLoad == -1 && keepAlive == -1 && onDemand == 0 && onDemandSet {
		return true
	}
	return false
}

func lowerCaseKeys(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[strings.ToLower(k)] = v
	}
	return out
}

func triStateBool(val any) (int, bool) {
	if val == nil {
		return -1, false
	}
	switch t := val.(type) {
	case bool:
		if t {
			return 1, true
		}
		return 0, true
	case int:
		if t != 0 {
			return 1, true
		}
		return 0, true
	case int64:
		if t != 0 {
			return 1, true
		}
		return 0, true
	case uint64:
		if t != 0 {
			return 1, true
		}
		return 0, true
	case string:
		lower := strings.ToLower(strings.TrimSpace(t))
		if lower == "1" || lower == "true" || lower == "yes" {
			return 1, true
		}
		if lower == "0" || lower == "false" || lower == "no" {
			return 0, true
		}
		return -1, true
	default:
		return -1, true
	}
}

// userHomes discovers user homes per ACQ-6: every directory-service home,
// then every filesystem home the directory service does not list, with
// Username "" (the current user's fallback home keeps its account-database
// name). The issues say what discovery did not turn into a home; each
// consumer surfaces them (emitHomeDiscoveryFailures, addHomeDiscovery).
func userHomes(ctx context.Context) ([]userHome, []dsclDiscoveryIssue) {
	var homes []userHome
	seen := map[string]struct{}{}
	add := func(uh userHome) bool {
		if uh.Home == "" {
			return false
		}
		uh.Home = filepath.Clean(uh.Home)
		key := homeKey(uh.Home)
		if _, ok := seen[key]; ok {
			return false
		}
		seen[key] = struct{}{}
		homes = append(homes, uh)
		return true
	}

	dsclHomes, issues := homeDiscoveryDscl(ctx)
	// A cancelled dscl call did not answer either: no home is then known to
	// lack an account.
	_, dsclFailed := homeDiscoveryFailures(issues)["dscl"]
	dsclFailed = dsclFailed || ctx.Err() != nil
	// When several accounts share a home, discovery keeps it once, for the
	// account with the lowest UniqueID, and records every other account as a
	// shared_home issue (ACQ-6).
	dsclHomes = slices.Clone(dsclHomes)
	sort.SliceStable(dsclHomes, func(i, j int) bool { return dsclHomes[i].UID < dsclHomes[j].UID })
	for _, uh := range dsclHomes {
		if !add(uh) {
			issues = append(issues, dsclDiscoveryIssue{Home: filepath.Clean(uh.Home), UIDRaw: strconv.FormatUint(uh.UID, 10), Reason: "shared_home", Account: uh.Username})
		}
	}
	// A home the directory service published as an issue is not found again
	// on the filesystem.
	for _, issue := range issues {
		if issue.Home != "" {
			seen[homeKey(issue.Home)] = struct{}{}
		}
	}

	fsHomes, fsIssues := usersDirHomes(listUsersDir(homeDiscoveryUsersDir), seen)
	issues = append(issues, fsIssues...)
	// A fallback issue on a path already reported is the same issue.
	reported := maps.Clone(seen)
	for _, issue := range fsIssues {
		reported[homeKey(issue.Home)] = struct{}{}
	}
	fallbackHomes, fallbackIssues := homeDiscoveryFallback()
	for _, issue := range fallbackIssues {
		if _, dup := reported[homeKey(issue.Home)]; issue.Home == "" || !dup {
			issues = append(issues, issue)
		}
	}
	// Only the current user's fallback home has a name, from the account
	// database; no name ever comes from an owner UID (ACQ-6). The named
	// fallback entry upgrades the same path from the /Users listing, which
	// has no name (D6), with its account-database UID: a home_without_account
	// issue is then not emitted.
	merged := make([]userHome, 0, len(fsHomes)+len(fallbackHomes))
	index := make(map[string]int, len(fsHomes)+len(fallbackHomes))
	for _, uh := range append(fsHomes, fallbackHomes...) {
		key := homeKey(uh.Home)
		if i, ok := index[key]; ok {
			if uh.Username != "" && merged[i].Username == "" {
				merged[i].Username = uh.Username
				merged[i].UID = uh.UID
			}
			continue
		}
		index[key] = len(merged)
		merged = append(merged, uh)
	}
	for _, uh := range merged {
		if add(uh) && uh.Username == "" && !dsclFailed {
			issues = append(issues, dsclDiscoveryIssue{Home: filepath.Clean(uh.Home), UIDRaw: strconv.FormatUint(uh.UID, 10), Reason: "home_without_account"})
		}
	}
	sort.Slice(homes, func(i, j int) bool { return homes[i].Home < homes[j].Home })
	protectHomes(ctx, issues)
	return homes, issues
}

// protectHomes sets Excluded on each home_unreadable home that macOS
// protects (macOSProtection): the lstat of the home got EPERM, and the home
// has the UF_DATAVAULT flag in the listing of its parent, or Kangal runs as
// root with Full Disk Access.
func protectHomes(ctx context.Context, issues []dsclDiscoveryIssue) {
	for i := range issues {
		issue := &issues[i]
		if issue.Reason != "home_unreadable" || issue.cause == nil {
			continue
		}
		if protection, denied, ok := macOSProtection(ctx, issue.cause, issue.Home, homeDiscoveryEntryFlags, homeDiscoveryRootWithFullDiskAccess); ok {
			exclusion := protection.Exclusion(collection.ProtectedRead{Path: denied, Username: issue.Account, Stage: "lstat", Error: issue.ParseError})
			issue.Excluded = &exclusion
		}
	}
}

// homeKey is the dedup key for a home path: the cleaned path with the fixed,
// root-owned macOS aliases (/var, /tmp, /etc -> /private/...) folded, so
// /var/root and /private/var/root are one home. It is lexical only and never
// resolves symlinks, which a user could plant.
func homeKey(home string) string {
	home = filepath.Clean(home)
	for _, alias := range [...]string{"/var", "/tmp", "/etc"} {
		if home == alias || strings.HasPrefix(home, alias+"/") {
			return "/private" + home
		}
	}
	return home
}

// Private discovery seams keep command and filesystem fixtures off the host.
var (
	homeDiscoveryDscl     = dsclUsersDetailed
	homeDiscoveryUsersDir = "/Users"
	homeDiscoveryFallback = filesystemHomesFallback
	homeDiscoveryCommand  = exec.CommandContext
	homeDiscoveryTimeout  = dsclTimeout
	homeDiscoveryReadDir  = os.ReadDir
	homeDiscoveryLstat    = os.Lstat
	// homeDiscoveryEntryFlags and homeDiscoveryRootWithFullDiskAccess run
	// only after an EPERM on a home (collection.MacOSProtectionFor).
	homeDiscoveryEntryFlags             = collection.EntryFlags
	homeDiscoveryRootWithFullDiskAccess = collection.RootWithFullDiskAccess
)

// plausiblyLocalHome reports whether a home path is on the local disk by
// its prefix: under /Users, or root's home, also through the
// /System/Volumes/Data firmlink. Discovery runs a metadata syscall only on
// such a path. Another path can be a network home, where lstat(2) can block
// beyond the reach of context cancellation (D3).
func plausiblyLocalHome(home string) bool {
	clean := strings.TrimPrefix(filepath.Clean(home), "/System/Volumes/Data")
	return clean == "/var/root" ||
		clean == "/private/var/root" ||
		strings.HasPrefix(clean, "/Users/")
}

// usersDirListing is one listing of the users directory (no links followed).
type usersDirListing struct {
	dir     string
	entries []os.DirEntry
	err     error
}

func listUsersDir(dir string) usersDirListing {
	entries, err := homeDiscoveryReadDir(dir)
	return usersDirListing{dir: dir, entries: entries, err: err}
}

// dsclDiscoveryIssue describes one candidate that discovery did not turn
// into a home, or a home with no account record, so discovery gaps stay
// durable evidence instead of silent drops. addHomeDiscovery and
// homeDiscoveryFailures own the ACQ-6 class of each Reason.
type dsclDiscoveryIssue struct {
	Home       string // the candidate home, when there is one
	UIDRaw     string
	Reason     string // "dscl_exec_failed" | "dscl_deadline_exceeded" | "dscl_decode_failed" | "missing_home" | "var_empty_home" | "relative_home" | "home_absent" | "users_shared" | "users_entry_not_directory" | "shared_home" | "home_without_account" | "unusable_uid" | "home_symlink" | "home_not_directory" | "home_unreadable" | "unlisted_home_symlink" | "users_dir_unreadable" | "current_user_unavailable"
	ParseError string // the error text
	// Account is the other account's RecordName of a shared_home issue,
	// and the account of a home_unreadable directory-service home.
	Account string
	// Excluded is set on a home_unreadable home that macOS protects
	// (protectHomes): the home is then this excluded_entry, not an issue.
	Excluded *collection.Exclusion
	cause    error // the lstat error of a home_unreadable home
}

// usersDirHomes classifies the users directory listing (/Users in
// production) per ACQ-6, skipping the homes in listed. It follows no link.
// A listing that failed is a failed source, and the entries it returned
// before the failure are still classified.
func usersDirHomes(users usersDirListing, listed map[string]struct{}) ([]userHome, []dsclDiscoveryIssue) {
	var homes []userHome
	var issues []dsclDiscoveryIssue
	if users.err != nil {
		issues = append(issues, dsclDiscoveryIssue{Home: users.dir, Reason: "users_dir_unreadable", ParseError: users.err.Error()})
	}
	for _, e := range users.entries {
		home := filepath.Join(users.dir, e.Name())
		if _, ok := listed[homeKey(home)]; ok {
			continue
		}
		switch {
		case e.Name() == "Shared":
			issues = append(issues, dsclDiscoveryIssue{Home: home, Reason: "users_shared"})
		case e.Type()&os.ModeSymlink != 0:
			issues = append(issues, dsclDiscoveryIssue{Home: home, Reason: "unlisted_home_symlink"})
		case !e.IsDir():
			issues = append(issues, dsclDiscoveryIssue{Home: home, Reason: "users_entry_not_directory"})
		default:
			uid, reason, err := lstatHome(home)
			switch {
			case reason == "":
				homes = append(homes, userHome{Home: home, UID: uid})
			case reason != "home_absent": // an entry removed since the listing is no home
				issues = append(issues, newHomeIssue(home, "", reason, err))
			}
		}
	}
	return homes, issues
}

// lstatHome applies the ACQ-6 no-follow check to one candidate home. reason
// is "" for a home; otherwise it is the dsclDiscoveryIssue reason.
func lstatHome(home string) (uid uint64, reason string, err error) {
	fi, err := homeDiscoveryLstat(home)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return 0, "home_absent", nil
	case err != nil:
		return 0, "home_unreadable", err
	case fi.Mode()&os.ModeSymlink != 0:
		return 0, "home_symlink", nil
	case !fi.IsDir():
		return 0, "home_not_directory", nil
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		uid = uint64(st.Uid)
	}
	return uid, "", nil
}

func newHomeIssue(home, uidRaw, reason string, err error) dsclDiscoveryIssue {
	issue := dsclDiscoveryIssue{Home: home, UIDRaw: uidRaw, Reason: reason}
	if err != nil {
		issue.ParseError = err.Error()
	}
	if reason == "home_unreadable" {
		issue.cause = err
	}
	return issue
}

func dsclUsersDetailed(ctx context.Context) ([]userHome, []dsclDiscoveryIssue) {
	callCtx, cancel := context.WithTimeout(ctx, homeDiscoveryTimeout)
	defer cancel()

	// Absolute path: a privileged collector must not resolve dscl through
	// a hostile PATH. -readall with -plist returns complete records:
	// the plain -list form omits NFSHomeDirectory for records that do not
	// publish it as a listable attribute, which silently dropped every
	// account and fell back to filesystem enumeration.
	out, err := homeDiscoveryCommand(callCtx, "/usr/bin/dscl", "-plist", ".", "-readall", "/Users", "RecordName", "UniqueID", "NFSHomeDirectory").Output()
	if err != nil {
		log.Debug().Err(err).Msg("system: dscl enumeration failed")
		if ctx.Err() != nil {
			// The run was cancelled: the consumer returns the cause.
			return nil, nil
		}
		reason := "dscl_exec_failed"
		if errors.Is(callCtx.Err(), context.DeadlineExceeded) {
			reason = "dscl_deadline_exceeded"
		}
		// Output may contain partial records on failure. They do not establish
		// a complete enumeration. Keep the cause and let discovery fall back.
		if cause := context.Cause(callCtx); !errors.Is(err, cause) {
			err = errors.Join(err, cause)
		}
		// The directory-service error code is on stderr.
		if exitErr := (*exec.ExitError)(nil); errors.As(err, &exitErr) {
			if stderr := bytes.TrimSpace(exitErr.Stderr); len(stderr) > 0 {
				err = fmt.Errorf("%w; %s", err, dsclStderrDetail(stderr))
			}
		}
		return nil, []dsclDiscoveryIssue{{Reason: reason, ParseError: err.Error()}}
	}
	return parseDsclUsers(out)
}

// dsclStderrDetail is dscl's stderr for the error text: at most 512 bytes,
// kept verbatim (quoted, or base64 when not valid UTF-8), with a marker
// when cut (OUT-7).
func dsclStderrDetail(stderr []byte) string {
	const maxPreview = 512
	preview, marker := stderr, ""
	if len(preview) > maxPreview {
		preview, marker = preview[:maxPreview], fmt.Sprintf(" [truncated after %d bytes]", maxPreview)
	}
	if !utf8.Valid(preview) {
		return "stderr_base64: " + base64.StdEncoding.EncodeToString(preview) + marker
	}
	return fmt.Sprintf("stderr: %q", preview) + marker
}

// parseDsclUsers decodes the record array emitted by
// `dscl -plist . -readall /Users RecordName UniqueID NFSHomeDirectory`.
// Every published home of every account is a candidate (ACQ-6), named by the
// account's first RecordName. A record with no home, /var/empty, a relative
// home or an absent home is not a home (an accounts_skipped issue). Any other
// candidate that cannot become a home is an issue that loses evidence.
func parseDsclUsers(out []byte) ([]userHome, []dsclDiscoveryIssue) {
	var records []map[string]any
	if _, err := plist.Unmarshal(out, &records); err != nil {
		log.Debug().Err(err).Msg("system: cannot decode dscl plist output")
		return nil, []dsclDiscoveryIssue{{Reason: "dscl_decode_failed", ParseError: err.Error()}}
	}
	var homes []userHome
	var issues []dsclDiscoveryIssue
	for _, record := range records {
		uidStr := firstDsclValue(record, "dsAttrTypeStandard:UniqueID")
		uid, uidErr := parseDsclUID(uidStr)
		if uidErr != nil {
			// The rejected input can carry arbitrary text. Log and keep only
			// the failure category, never the unvalidated value.
			log.Debug().Err(uidErr).Str("attribute", "UniqueID").Msg("system: skip dscl entry with unusable uid")
		}
		name := firstDsclValue(record, "dsAttrTypeStandard:RecordName")
		published := dsclValues(record, "dsAttrTypeStandard:NFSHomeDirectory")
		if len(published) == 0 {
			issues = append(issues, dsclDiscoveryIssue{UIDRaw: uidStr, Reason: "missing_home"})
			continue
		}
		recordSeen := map[string]struct{}{}
		for _, home := range published {
			// One record listing a home under two fixed aliases is one
			// home, not a shared one.
			key := homeKey(home)
			if _, dup := recordSeen[key]; dup {
				continue
			}
			recordSeen[key] = struct{}{}
			if home == "/var/empty" || home == "/private/var/empty" {
				issues = append(issues, dsclDiscoveryIssue{Home: home, UIDRaw: uidStr, Reason: "var_empty_home"})
				continue
			}
			if !filepath.IsAbs(home) {
				// Callers join artifact paths onto the home, so a relative
				// one can collect the working directory. Never a home.
				issues = append(issues, dsclDiscoveryIssue{Home: home, UIDRaw: uidStr, Reason: "relative_home"})
				continue
			}
			// A home that is not plausibly local is kept unchecked (D3);
			// the consumer's own reads surface its absence.
			if plausiblyLocalHome(home) {
				if _, reason, err := lstatHome(home); reason != "" {
					issue := newHomeIssue(home, uidStr, reason, err)
					if reason == "home_unreadable" {
						issue.Account = name
					}
					issues = append(issues, issue)
					continue
				}
			}
			if uidErr != nil {
				issues = append(issues, dsclDiscoveryIssue{Home: home, UIDRaw: uidStr, Reason: "unusable_uid", ParseError: uidErr.Error()})
				continue
			}
			homes = append(homes, userHome{Home: home, UID: uid, Username: name})
		}
	}
	return homes, issues
}

// parseDsclUID parses a directory-service UniqueID. dscl prints Darwin's
// 32-bit uid_t signed (nobody is -2), so a value in either the signed or the
// unsigned 32-bit range maps to the same uid_t. The error is the failure
// category only, never the rejected text.
func parseDsclUID(raw string) (uint64, error) {
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		var numErr *strconv.NumError
		if errors.As(err, &numErr) {
			return 0, numErr.Err
		}
		return 0, err
	}
	if v < math.MinInt32 || v > math.MaxUint32 {
		return 0, strconv.ErrRange
	}
	return uint64(uint32(v)), nil
}

// firstDsclValue returns the first value of one dscl plist attribute array.
func firstDsclValue(record map[string]any, key string) string {
	if values := dsclValues(record, key); len(values) > 0 {
		return values[0]
	}
	return ""
}

// dsclValues returns every non-empty string value of one dscl plist
// attribute array.
func dsclValues(record map[string]any, key string) []string {
	raw, _ := record[key].([]any)
	var values []string
	for _, v := range raw {
		if s, ok := v.(string); ok && s != "" {
			values = append(values, s)
		}
	}
	return values
}

func filesystemHomesFallback() ([]userHome, []dsclDiscoveryIssue) {
	return filesystemHomesFallbackFrom(user.Current, "/var/root")
}

// filesystemHomesFallbackFrom returns the current user's home, named by the
// account database, and root's home, which the union keeps even when the
// directory service fails. Each gets the no-follow check, the current home
// only where it is plausibly local (D3). Tests pass fixture paths, never
// host homes.
func filesystemHomesFallbackFrom(current func() (*user.User, error), rootHome string) ([]userHome, []dsclDiscoveryIssue) {
	var homes []userHome
	var issues []dsclDiscoveryIssue
	if cur, err := current(); err != nil {
		issues = append(issues, newHomeIssue("", "", "current_user_unavailable", err))
	} else if uid, err := parseDsclUID(cur.Uid); err != nil {
		issues = append(issues, newHomeIssue(cur.HomeDir, cur.Uid, "unusable_uid", err))
	} else if cur.HomeDir == "" {
		issues = append(issues, dsclDiscoveryIssue{UIDRaw: cur.Uid, Reason: "missing_home"})
	} else if !filepath.IsAbs(cur.HomeDir) {
		// As for a directory-service home: never a home.
		issues = append(issues, dsclDiscoveryIssue{Home: cur.HomeDir, UIDRaw: cur.Uid, Reason: "relative_home"})
	} else {
		var reason string
		if plausiblyLocalHome(cur.HomeDir) {
			_, reason, err = lstatHome(cur.HomeDir)
		}
		switch reason {
		case "":
			homes = append(homes, userHome{Home: cur.HomeDir, UID: uid, Username: cur.Username})
		case "home_absent":
		default:
			issue := newHomeIssue(cur.HomeDir, cur.Uid, reason, err)
			if reason == "home_unreadable" {
				issue.Account = cur.Username
			}
			issues = append(issues, issue)
		}
	}
	if uid, reason, err := lstatHome(rootHome); reason == "" {
		homes = append(homes, userHome{Home: rootHome, UID: uid})
	} else if reason != "home_absent" {
		issues = append(issues, newHomeIssue(rootHome, "", reason, err))
	}
	return homes, issues
}

func parseOverrideUID(name string) uint64 {
	parts := strings.Split(name, ".")
	last := parts[len(parts)-1]
	uid, err := strconv.ParseUint(last, 10, 64)
	if err != nil {
		return 0
	}
	return uid
}

// parseDisabledOverrides returns the disabled labels of one overrides.plist.
// It returns an error when the file cannot be read or decoded.
func parseDisabledOverrides(path string) ([]string, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		log.Debug().Err(err).Str("path", path).Msg("launch_items: override read failed")
		return nil, "read", err
	}

	var parsed map[string]any
	if err := plist.NewDecoder(bytes.NewReader(data)).Decode(&parsed); err != nil {
		log.Debug().Err(err).Str("path", path).Msg("launch_items: override decode failed")
		return nil, "decode", err
	}

	var disabled []string
	for label, raw := range parsed {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		val, ok := entry["Disabled"]
		if !ok {
			continue
		}
		if state, _ := triStateBool(val); state == 1 {
			disabled = append(disabled, label)
		}
	}

	return disabled, "", nil
}
