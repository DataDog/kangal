// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/sysretry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	hooksModuleName = "login_hooks"
	hooksCategory   = "system"
	hooksTool       = "kangal"
	hooksCmdTimeout = 5 * time.Second

	appleLoginwindowDomain = "com.apple.loginwindow"
	mcxScriptsDomain       = "com.apple.mcxloginscripts"
	appleLoginwindowPlist  = appleLoginwindowDomain + ".plist"
	mcxScriptsPlist        = mcxScriptsDomain + ".plist"

	rootPrivatePrefs       = "/private/var/root/Library/Preferences/" + appleLoginwindowPlist
	rootVarPrefs           = "/var/root/Library/Preferences/" + appleLoginwindowPlist
	systemLoginwindowPrefs = "/Library/Preferences/" + appleLoginwindowPlist
)

var (
	prefExtractKeys = []string{
		"LoginHook", "LogoutHook", "EnableMCXLoginScripts", "MCXScriptTrust",
		"skipLoginHook", "skipLogoutHook", "loginscripts", "logoutscripts",
	}
	profileScalarKeys = []string{
		"PayloadType", "PayloadIdentifier", "PayloadUUID", "PayloadDisplayName",
		"LoginHook", "LogoutHook", "EnableMCXLoginScripts", "MCXScriptTrust",
		"skipLoginHook", "skipLogoutHook",
	}
	scriptItemKeys = []string{
		"filename", "skipLoginHook", "skipLogoutHook",
		"PayloadIdentifier", "PayloadUUID", "PayloadDisplayName", "PayloadType",
	}
)

type hooksModule struct {
	targetsResolver func(context.Context) hooksTargets
	homesResolver   func(context.Context) []userHome
	profilesRunner  func(context.Context) profilesCommandResult
	// profilesDisabled lets tests skip `profiles show`. Production always runs it.
	profilesDisabled bool
}

// Compile-time interface verification.
var _ registry.Module = hooksModule{}

func (m hooksModule) Name() string { return hooksModuleName }

func (m hooksModule) Description() string {
	return "Enumerate macOS LoginHook / LogoutHook preferences, managed login script payloads, referenced hook targets, and profile-command evidence."
}

func (m hooksModule) Category() string { return hooksCategory }

func (m hooksModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(hooksModule{}) }

type loginHookScope string

const (
	scopeRootUser       loginHookScope = "root_user"
	scopeSystemGlobal   loginHookScope = "system_global"
	scopeUserPreference loginHookScope = "user_preference"
	scopeManagedGlobal  loginHookScope = "managed_global"
	scopeManagedUser    loginHookScope = "managed_user"
)

type loginHookSourceType string

const (
	sourceProfilesOutput   loginHookSourceType = "profiles_output"
	sourceLoginwindowPrefs loginHookSourceType = "loginwindow_preferences"
	sourceManagedPrefs     loginHookSourceType = "managed_preferences"
	sourceLoginHook        loginHookSourceType = "login_hook"
	sourceLogoutHook       loginHookSourceType = "logout_hook"
	sourceMCXLogin         loginHookSourceType = "mcx_login_script"
	sourceMCXLogout        loginHookSourceType = "mcx_logout_script"
	sourceProfilePayload   loginHookSourceType = "profile_payload"
)

type loginHookKind string

const (
	kindStatus        loginHookKind = collection.StatusRecordKind
	kindProfiles      loginHookKind = "profiles_output"
	kindFile          loginHookKind = "file"
	kindHook          loginHookKind = "hook"
	kindManagedScript loginHookKind = "managed_script"
	kindProfile       loginHookKind = "profile_payload"
)

type prefTarget struct {
	Path       string
	Scope      loginHookScope
	SourceType loginHookSourceType
	ShortName  string
	Home       string // the home of a per-user target, "" outside any home
}

type hookRecord struct {
	target      prefTarget
	meta        fileMetadata
	collectedAt time.Time
	eventTime   time.Time
	eventDesc   string
}

func commandBaseRecord(hostname, username string, collectedAt, eventTime time.Time, eventDesc, sourcePath string, data map[string]any) types.Record {
	return newRecord(hooksModuleName, hooksCategory, hooksTool, collectedAt, eventTime, eventDesc, sourcePath, hostname, username, data)
}

func baseRecord(rctx hookRecord, data map[string]any) types.Record {
	username := homeRecordUsername(rctx.target.Home, rctx.target.ShortName, rctx.meta)
	return commandBaseRecord(rctx.meta.Hostname, username, rctx.collectedAt, rctx.eventTime, rctx.eventDesc, rctx.target.Path, data)
}

func systemRecord(collectedAt, eventTime time.Time, eventDesc, sourcePath string, data map[string]any) types.Record {
	return commandBaseRecord(cachedHostname(), "", collectedAt, eventTime, eventDesc, sourcePath, data)
}

// targetDebugEvent returns a partially-built zerolog event pre-filled with path and scope.
// Callers MUST terminate the chain with .Msg() or .Msgf(); omitting it silently drops the event.
func targetDebugEvent(path string, scope loginHookScope) *zerolog.Event {
	return log.Debug().Str("path", path).Str("scope", string(scope))
}

type hooksTargets struct {
	PreferencePaths []prefTarget
	ManagedPaths    []prefTarget
	HomeIssues      []dsclDiscoveryIssue // home discovery, for the status record
}

type profilesCommandResult struct {
	Attempted  bool
	Invocation string
	Stdout     string
	Stderr     string
	InvokedAt  time.Time
	err        error // assigned only within this package
}

type hooksStats struct {
	targetsConsidered      int
	pathsExcluded          int // absent preference paths
	pathErrors             int // preference paths whose Lstat failed otherwise
	filesSeen              int
	filesParsed            int
	hooksEmitted           int
	managedScriptsEmitted  int
	profilePayloadsEmitted int
}

// addTo writes the counters to the status record.
func (s hooksStats) addTo(st *collection.Status) {
	st.Add("targets_count", s.targetsConsidered)
	st.Add("paths_excluded", s.pathsExcluded)
	st.Add("path_errors", s.pathErrors)
	st.Add("files_count", s.filesSeen)
	st.Add("files_parsed_count", s.filesParsed)
	st.Add("hooks_emitted", s.hooksEmitted)
	st.Add("managed_scripts_emitted", s.managedScriptsEmitted)
	st.Add("profile_payloads_emitted", s.profilePayloadsEmitted)
}

type hooksState struct {
	stats             hooksStats
	enableMCXObserved map[string]any
	profilesRes       profilesCommandResult
	profilesParseErr  string
	deduper           hooksDeduper
	collectedAt       time.Time
	itemFailures      int // emitted records that carry an item failure (D7)
	plistUnparsed     int // file records whose plist does not decode, bytes kept
	// exclude writes the excluded_entry of a path that macOS protects
	// (st.Exclude). When it is nil, such a path stays a failure.
	exclude func(collection.Exclusion) error
}

// itemFailure returns the first item failure of a record, in key order: an
// acquisition error or a value of an unexpected shape (D7). Below the top
// level it walks only the Kangal-built decoded containers (plist, extracted,
// payload), including their arrays, for example
// payload.loginscripts.scripts_parse_error. A plist_error and a
// filedata_type_issue are not failures, because the record keeps the plist
// bytes and the non-byte filedata (R4).
func itemFailure(data map[string]any) (key string, value any, ok bool) {
	for _, k := range slices.Sorted(maps.Keys(data)) {
		v := data[k]
		if failureKey(k) {
			return k, v, true
		}
		if k == "plist" || k == "extracted" || k == "payload" {
			if ck, cv, found := containerFailure(v); found {
				return ck, cv, true
			}
		}
	}
	return "", nil, false
}

func failureKey(k string) bool {
	switch k {
	case "read_error", "target_read_error", "stat_error", "scripts_parse_error":
		return true
	}
	return false
}

func containerFailure(v any) (string, any, bool) {
	switch n := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(n)) {
			child := n[k]
			if failureKey(k) {
				return k, child, true
			}
			if ck, cv, ok := containerFailure(child); ok {
				return ck, cv, true
			}
		}
	case []any:
		for _, child := range n {
			if ck, cv, ok := containerFailure(child); ok {
				return ck, cv, true
			}
		}
	}
	return "", nil, false
}

// itemIssue returns the status issue for one item failure. The kind is the
// failure key without its _error or _issue suffix.
func itemIssue(path, key string, value any) collection.Issue {
	kind := strings.TrimSuffix(strings.TrimSuffix(key, "_error"), "_issue")
	return collection.Issue{Kind: kind, Path: path, Error: fmt.Sprint(value)}
}

type hooksDeduper map[string]struct{}

func newHooksDeduper() hooksDeduper {
	return make(hooksDeduper)
}

// shouldProcess marks path as seen and returns true the first time it is called
// for a given canonical key; subsequent calls for the same key return false.
// Value receiver is intentional: hooksDeduper is a map (reference type), so
// mutations are visible to the caller without a pointer receiver.
func (d hooksDeduper) shouldProcess(path string, fi os.FileInfo) bool {
	key := canonicalHookPath(path, fi)
	if _, ok := d[key]; ok {
		return false
	}
	d[key] = struct{}{}
	return true
}

// Stream emits the login hook records, the profiles_output record and one
// collection_status record. The status record comes from st.Finish on every
// exit path.
func (m hooksModule) Stream(ctx context.Context, _ *collection.Run, fn func(types.Record) error) error {
	collectedAt := time.Now().UTC()
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      hooksModuleName,
		Category:    hooksCategory,
		Hostname:    cachedHostname(),
		CollectedAt: collectedAt,
	}, fn)
	state := &hooksState{
		enableMCXObserved: make(map[string]any),
		deduper:           newHooksDeduper(),
		collectedAt:       collectedAt,
		exclude:           st.Exclude,
	}
	err := m.stream(ctx, st, state)
	state.stats.addTo(st)
	st.Add("item_errors", state.itemFailures)
	st.Add("plist_unparsed_count", state.plistUnparsed)
	return st.Finish(ctx, err)
}

func (m hooksModule) stream(ctx context.Context, st *collection.Status, state *hooksState) error {
	log.Debug().Msg("login_hooks: starting collection")
	if err := ctx.Err(); err != nil {
		return err
	}

	targets := m.resolveTargets(ctx)
	addHomeDiscovery(st, targets.HomeIssues)
	if err := emitHomeDiscoveryFailures(ctx, st, targets.HomeIssues); err != nil {
		return err
	}

	// emit marks a record with an item failure as evidence_partial and
	// records the failure in item_errors and as an issue (R2).
	emit := func(rec types.Record) error {
		key, value, failed := itemFailure(rec.Data)
		if failed {
			rec.Data["evidence_partial"] = true
		}
		if err := st.Emit(rec); err != nil {
			return err
		}
		if failed {
			state.itemFailures++
			st.Issue(itemIssue(rec.SourcePath, key, value))
		}
		if _, ok := rec.Data["plist_error"]; ok {
			state.plistUnparsed++
		}
		return nil
	}

	allTargets := len(targets.PreferencePaths) + len(targets.ManagedPaths)
	state.stats.targetsConsidered = allTargets
	log.Debug().
		Int("preference_paths", len(targets.PreferencePaths)).
		Int("managed_paths", len(targets.ManagedPaths)).
		Int("targets_considered", allTargets).
		Msg("login_hooks: built target list")

	for _, batch := range [][]prefTarget{targets.PreferencePaths, targets.ManagedPaths} {
		for _, target := range batch {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := processPrefTarget(ctx, target, state, emit); err != nil {
				return err
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	state.profilesRes = m.runProfilesCommand(ctx, m.profilesDisabled)
	if err := ctx.Err(); err != nil {
		return err
	}

	profileCount, err := emitProfilePayloads(ctx, state, emit)
	if err != nil {
		return err
	}
	state.stats.profilePayloadsEmitted = profileCount

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := emitProfilesOutput(st, state, m.profilesDisabled); err != nil {
		return err
	}

	log.Debug().
		Int("targets_considered", state.stats.targetsConsidered).
		Int("paths_excluded", state.stats.pathsExcluded).
		Int("path_errors", state.stats.pathErrors).
		Int("files_seen", state.stats.filesSeen).
		Int("files_parsed", state.stats.filesParsed).
		Int("hooks_emitted", state.stats.hooksEmitted).
		Int("managed_scripts_emitted", state.stats.managedScriptsEmitted).
		Int("profile_payloads_emitted", state.stats.profilePayloadsEmitted).
		Msg("login_hooks: finished collection")
	return nil
}

func (m hooksModule) resolveTargets(ctx context.Context) hooksTargets {
	if m.targetsResolver != nil {
		return m.targetsResolver(ctx)
	}
	homes, issues := m.resolveHomes(ctx)
	targets := resolveHookTargets(homes)
	targets.HomeIssues = issues
	return targets
}

func (m hooksModule) resolveHomes(ctx context.Context) ([]userHome, []dsclDiscoveryIssue) {
	if m.homesResolver != nil {
		return m.homesResolver(ctx), nil
	}
	return userHomes(ctx)
}

func resolveHookTargets(homes []userHome) hooksTargets {
	// The root targets belong to root's home when discovery found it, so
	// their records name its account, not the file owner.
	var root userHome
	for _, uh := range homes {
		if homeKey(uh.Home) == "/private/var/root" {
			root = uh
		}
	}
	prefPaths := make([]prefTarget, 0, 3+len(homes))
	prefPaths = append(prefPaths,
		prefTarget{Path: rootPrivatePrefs, Scope: scopeRootUser, SourceType: sourceLoginwindowPrefs, ShortName: root.Username, Home: root.Home},
		prefTarget{Path: rootVarPrefs, Scope: scopeRootUser, SourceType: sourceLoginwindowPrefs, ShortName: root.Username, Home: root.Home},
		prefTarget{Path: systemLoginwindowPrefs, Scope: scopeSystemGlobal, SourceType: sourceLoginwindowPrefs},
	)
	// The shortname is the directory service's account name, "" for a home
	// with no account record (ACQ-6).
	for _, uh := range homes {
		prefPaths = append(prefPaths, prefTarget{
			Path:       filepath.Join(uh.Home, "Library", "Preferences", appleLoginwindowPlist),
			Scope:      scopeUserPreference,
			SourceType: sourceLoginwindowPrefs,
			ShortName:  uh.Username,
			Home:       uh.Home,
		})
	}

	managedPaths := make([]prefTarget, 0, 2+2*len(homes))
	managedPaths = append(managedPaths,
		prefTarget{Path: "/Library/Managed Preferences/" + appleLoginwindowPlist, Scope: scopeManagedGlobal, SourceType: sourceManagedPrefs},
		prefTarget{Path: "/Library/Managed Preferences/" + mcxScriptsPlist, Scope: scopeManagedGlobal, SourceType: sourceManagedPrefs},
	)
	for _, uh := range homes {
		// Managed preferences are keyed by account name. A home with no
		// account keeps its basename path, but the record names no user.
		dir := filepath.Join("/Library/Managed Preferences", cmp.Or(uh.Username, filepath.Base(uh.Home)))
		managedPaths = append(managedPaths,
			prefTarget{
				Path:       filepath.Join(dir, appleLoginwindowPlist),
				Scope:      scopeManagedUser,
				SourceType: sourceManagedPrefs,
				ShortName:  uh.Username,
				Home:       uh.Home,
			},
			prefTarget{
				Path:       filepath.Join(dir, mcxScriptsPlist),
				Scope:      scopeManagedUser,
				SourceType: sourceManagedPrefs,
				ShortName:  uh.Username,
				Home:       uh.Home,
			},
		)
	}

	return hooksTargets{
		PreferencePaths: prefPaths,
		ManagedPaths:    managedPaths,
	}
}

func processPrefTarget(ctx context.Context, target prefTarget, state *hooksState, fn func(types.Record) error) error {
	targetDebugEvent(target.Path, target.Scope).Msg("login_hooks: checking preference path")
	fi, err := loginHooksLstat(target.Path)
	if errors.Is(err, fs.ErrNotExist) {
		state.stats.pathsExcluded++
		targetDebugEvent(target.Path, target.Scope).Msg("login_hooks: preference path absent; skipping")
		return nil
	}
	if err != nil {
		// A path that macOS protects is not partial (R6).
		protection, excluded, err := excludeProtectedPrefRead(ctx, state, target, "lstat", err, nil)
		if excluded || err == nil {
			return err
		}
		// Not absence: the location may hold evidence that was not read.
		state.stats.pathErrors++
		targetDebugEvent(target.Path, target.Scope).
			Err(err).
			Msg("login_hooks: preference path unreadable; emitting placeholder record")
		rec := statPlaceholderRecord(target, state.collectedAt, err)
		maps.Copy(rec.Data, protection.FailureFields())
		return fn(rec)
	}
	if !state.deduper.shouldProcess(target.Path, fi) {
		targetDebugEvent(target.Path, target.Scope).Msg("login_hooks: preference path deduplicated; skipping")
		return nil
	}
	state.stats.filesSeen++

	meta := buildFileMetadata(target.Path, fi)
	eventTime, eventDesc := meta.eventTime()
	rctx := hookRecord{
		target:      target,
		meta:        meta,
		collectedAt: state.collectedAt,
		eventTime:   eventTime,
		eventDesc:   eventDesc,
	}

	read := readPreferencePlist(target.Path, fi)
	var readProtection collection.MacOSProtection
	if read.err != nil && isPrefOpenError(read.err) {
		protection, excluded, err := excludeProtectedPrefRead(ctx, state, target, "read", read.err, meta.toMap())
		if excluded {
			return err
		}
		readProtection = protection
	}
	if read.err != nil {
		if isReadIssue(read.err) {
			targetDebugEvent(target.Path, target.Scope).
				Err(read.err).
				Msg("login_hooks: preference plist file read failed")
		} else {
			targetDebugEvent(target.Path, target.Scope).
				Err(read.err).
				Msg("login_hooks: preference plist decode failed")
		}
	} else if read.parsed != nil {
		// parsed and err are mutually exclusive from readPreferencePlist.
		state.stats.filesParsed++
		targetDebugEvent(target.Path, target.Scope).
			Int("plist_keys", len(read.parsed)).
			Msg("login_hooks: preference plist parsed")
	}
	if read.parsed != nil {
		if v, ok := read.parsed["EnableMCXLoginScripts"]; ok {
			state.enableMCXObserved[target.Path] = v
		}
	}

	if err := emitFileRecord(rctx, fi, read, readProtection.FailureFields(), fn); err != nil {
		return err
	}

	if read.parsed != nil {
		for _, hookKey := range []string{"LoginHook", "LogoutHook"} {
			hookPath, ok := read.parsed[hookKey].(string)
			if !ok || strings.TrimSpace(hookPath) == "" {
				continue
			}
			targetDebugEvent(target.Path, target.Scope).
				Str("hook_key", hookKey).
				Str("hook_path", hookPath).
				Msg("login_hooks: found hook reference")
			rec := classicHookRecord(rctx, hookKey, hookPath)
			state.stats.hooksEmitted++
			if err := fn(rec); err != nil {
				return err
			}
		}
	}

	scriptCount, err := emitManagedScripts(ctx, rctx, read.parsed, state, fn)
	if err != nil {
		return err
	}
	state.stats.managedScriptsEmitted += scriptCount
	return nil
}

// Test seams of the preference plist reads and of the macOS protected-path
// rule. loginHooksEntryFlags and loginHooksRootWithFullDiskAccess run only
// after an EPERM (collection.MacOSProtectionFor).
var (
	loginHooksLstat                  = os.Lstat
	loginHooksReadFile               = readAtJobFileNoFollow
	loginHooksEntryFlags             = collection.EntryFlags
	loginHooksRootWithFullDiskAccess = collection.RootWithFullDiskAccess
)

var (
	errPrefPlistSymlink = errors.New("preference plist is a symbolic link")
	errPrefNotRegular   = errors.New("preference plist is not a regular file")
	errPrefPlistRead    = errors.New("preference plist read failed")
	errHookNotRegular   = errors.New("hook target is not a regular file after open")
)

func isReadIssue(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, errPrefPlistSymlink) ||
		errors.Is(err, errPrefNotRegular) ||
		errors.Is(err, errPrefPlistRead)
}

type plistReadResult struct {
	parsed          map[string]any
	raw             []byte
	integrityIssues []string
	err             error
}

func readPreferencePlist(path string, fi os.FileInfo) plistReadResult {
	if fi.Mode()&os.ModeSymlink != 0 {
		return plistReadResult{
			integrityIssues: []string{"symbolic_link"},
			err:             fmt.Errorf("preference plist %s: %w", path, errPrefPlistSymlink),
		}
	}
	if !fi.Mode().IsRegular() {
		return plistReadResult{
			integrityIssues: []string{"non_regular_file"},
			err:             fmt.Errorf("preference plist %s: %w", path, errPrefNotRegular),
		}
	}
	// readAtJobFileNoFollow opens with O_NOFOLLOW and O_NONBLOCK and reads
	// only a regular file: a per-user preference plist is in a user-writable
	// home.
	content, openIssues, err := loginHooksReadFile(path, fi)
	if err != nil {
		// Chain both sentinels so callers can unwrap either the domain wrapper or
		// the underlying I/O error. A *partialFileReadError keeps the bytes read
		// before the error.
		return plistReadResult{
			integrityIssues: openIssues,
			err:             fmt.Errorf("%w: %w", errPrefPlistRead, err),
		}
	}
	parsed, decErr := decodePlistBytes(content)
	if decErr != nil {
		return plistReadResult{
			raw:             content,
			integrityIssues: openIssues,
			err:             fmt.Errorf("decode plist %s: %w", path, decErr),
		}
	}
	return plistReadResult{parsed: parsed, raw: content, integrityIssues: openIssues}
}

func decodePlistBytes(raw []byte) (map[string]any, error) {
	var parsed map[string]any
	if err := plist.NewDecoder(bytes.NewReader(raw)).Decode(&parsed); err != nil {
		return nil, err
	}
	return parsed, nil
}

// excludeProtectedPrefRead applies the macOS protected-path rule
// (macOSProtectionBelow) to err, the error of stage on the per-user
// preference plist of target. It runs only on the failure path, and only
// for a path below the home of target. When macOS protects the path, it
// writes the excluded_entry (with file when it is not nil) and excluded is
// true; the returned error is then only a sink error. Otherwise it returns
// err and the protection, whose FailureFields go on the failure record.
func excludeProtectedPrefRead(ctx context.Context, state *hooksState, target prefTarget, stage string, err error, file map[string]any) (collection.MacOSProtection, bool, error) {
	if state.exclude == nil || target.Home == "" || !strings.HasPrefix(target.Path, target.Home+string(filepath.Separator)) {
		return collection.MacOSProtection{}, false, err
	}
	protection, denied, ok := macOSProtectionBelow(ctx, err, target.Path, target.Home, loginHooksEntryFlags, loginHooksRootWithFullDiskAccess)
	if !ok {
		return protection, false, err
	}
	targetDebugEvent(target.Path, target.Scope).Err(err).Msg("login_hooks: preference path protected by macOS; excluded")
	read := collection.ProtectedRead{Path: denied, Username: target.ShortName, Stage: stage, Error: err.Error()}
	if denied == target.Path {
		read.File = file
	}
	return protection, true, state.exclude(protection.Exclusion(read))
}

// isPrefOpenError tells if err, from readPreferencePlist, is a failed open
// or fstat of the plist: an I/O failure that is not a read of the opened
// file. Only such an error can be a path that macOS protects.
func isPrefOpenError(err error) bool {
	var pathErr *fs.PathError
	return errors.Is(err, errPrefPlistRead) && !(errors.As(err, &pathErr) && pathErr.Op == "read")
}

func emitFileRecord(rctx hookRecord, fi os.FileInfo, read plistReadResult, failureFields map[string]any, fn func(types.Record) error) error {
	target := rctx.target
	data := map[string]any{
		"source_type":           string(target.SourceType),
		"record_kind":           string(kindFile),
		"scope":                 string(target.Scope),
		"source_path":           target.Path,
		"canonical_source_path": canonicalHookPath(target.Path, fi),
		"file":                  rctx.meta.toMap(),
	}
	if target.ShortName != "" {
		data["shortname"] = target.ShortName
	}
	if len(read.integrityIssues) > 0 {
		data["integrity_issues"] = read.integrityIssues
	}
	maps.Copy(data, failureFields)
	if isReadIssue(read.err) {
		data["read_error"] = read.err.Error()
		addReadFailurePrefix(data, "plist_raw", read.err)
	} else if read.err != nil {
		data["plist_error"] = read.err.Error()
		if len(read.raw) > 0 {
			setBytesField(data, "plist_raw", read.raw)
		}
	}
	if read.parsed != nil {
		addPlistValues(data, "plist", sanitizePrefPlist(read.parsed))
		extractedPrefFields(data, read.parsed)
	}
	return fn(baseRecord(rctx, data))
}

// statPlaceholderRecord is the file record of a preference path whose Lstat
// failed for a reason other than absence. No stat is available, so
// event_time is the collection time.
func statPlaceholderRecord(target prefTarget, collectedAt time.Time, err error) types.Record {
	data := map[string]any{
		"source_type":      string(target.SourceType),
		"record_kind":      string(kindFile),
		"scope":            string(target.Scope),
		"source_path":      target.Path,
		"stat_error":       err.Error(),
		"evidence_partial": true,
	}
	if target.ShortName != "" {
		data["shortname"] = target.ShortName
	}
	rctx := hookRecord{target: target, meta: fileMetadata{Hostname: cachedHostname()}, collectedAt: collectedAt, eventTime: collectedAt, eventDesc: "collection_time (lstat failed)"}
	return baseRecord(rctx, data)
}

func extractedPrefFields(data map[string]any, parsed map[string]any) {
	extracted := make(map[string]any, len(prefExtractKeys))
	for _, k := range prefExtractKeys {
		if v, ok := parsed[k]; ok {
			extracted[k] = encodePayloadValue(sanitizeExtractedValue(k, v))
		}
	}
	if len(extracted) > 0 {
		data["extracted"] = extracted
	}
}

// sanitizePrefPlist returns a shallow copy of parsed with each loginscripts
// and logoutscripts item through sanitizeScriptItem: every key is kept, and
// filedata bytes become the filedata_* fields.
func sanitizePrefPlist(parsed map[string]any) map[string]any {
	if parsed == nil {
		return nil
	}
	out := maps.Clone(parsed)
	for _, k := range []string{"loginscripts", "logoutscripts"} {
		if v, ok := out[k]; ok {
			out[k] = sanitizeExtractedValue(k, v)
		}
	}
	return out
}

func sanitizeExtractedValue(key string, v any) any {
	if key != "loginscripts" && key != "logoutscripts" {
		return v
	}
	items, err := anySlice(v)
	if err != nil {
		log.Debug().Err(err).Str("key", key).Msg("login_hooks: unexpected scripts array type; skipping sanitize")
		return v
	}
	if items == nil {
		return v
	}
	out := make([]any, 0, len(items))
	for _, item := range items {
		itemMap, ok := item.(map[string]any)
		if !ok {
			out = append(out, item)
			continue
		}
		out = append(out, sanitizeScriptItem(itemMap))
	}
	return out
}

func classicHookRecord(rctx hookRecord, hookKey, hookPath string) types.Record {
	sourceType := sourceLoginHook
	if hookKey == "LogoutHook" {
		sourceType = sourceLogoutHook
	}
	data := map[string]any{
		"source_type":            string(sourceType),
		"record_kind":            string(kindHook),
		"hook_key":               hookKey,
		"hook_path":              hookPath,
		"hook_path_is_absolute":  filepath.IsAbs(hookPath),
		"preference_source_path": rctx.target.Path,
		"preference_scope":       string(rctx.target.Scope),
	}
	enrichTarget(data, hookPath)
	return baseRecord(rctx, data)
}

func enrichTarget(data map[string]any, hookPath string) {
	if !filepath.IsAbs(hookPath) {
		return
	}
	fi, err := os.Lstat(hookPath)
	if err != nil {
		data["target_read_error"] = err.Error()
		return
	}
	targetMeta := buildFileMetadata(hookPath, fi)
	data["target_file"] = targetMeta.toMap()
	if fi.Mode()&os.ModeSymlink != 0 {
		appendIntegrity(data, "symbolic_link")
		data["target_read_error"] = "hook target is a symbolic link; content not read"
		return
	}
	if !fi.Mode().IsRegular() {
		data["target_read_error"] = "hook target is not a regular file"
		return
	}
	content, openedSize, openIssues, readErr := readHookTarget(hookPath, fi)
	appendIntegrity(data, openIssues...)
	if readErr != nil {
		data["target_read_error"] = readErr.Error()
		addReadFailurePrefix(data, "target_content", readErr)
		return
	}
	setBytesField(data, "target_content", content)
	data["target_content_size"] = openedSize
	if len(openIssues) == 0 {
		// The descriptor matched the lstat, so target_sha1 is the hash of the
		// whole file of that lstat and also goes in its file object.
		sha := data["target_content_sha1"].(string)
		data["target_sha1"] = sha
		setFileObjectSHA1(data, "target_file", sha)
	}
}

// readHookTarget reads the whole hook target at path. openedSize is the
// fstat size of the opened file.
func readHookTarget(path string, fi os.FileInfo) (content []byte, openedSize int64, openIssues []string, err error) {
	// O_NOFOLLOW rejects the open at the kernel level if path is a symlink between lstat and open.
	// O_NONBLOCK guards against blocking on a FIFO substituted between lstat and open; it has no
	// effect on regular file reads, so the flag is harmless after fstat confirms a regular file below.
	fd, err := sysretry.Open(context.Background(), path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("open %s (O_NOFOLLOW): %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() {
		if cerr := f.Close(); cerr != nil {
			log.Debug().Err(cerr).Str("path", path).Msg("login_hooks: close of hook target failed")
		}
	}()

	fst, err := f.Stat()
	if err != nil {
		return nil, 0, nil, fmt.Errorf("fstat %s: %w", path, err)
	}
	if !fst.Mode().IsRegular() {
		return nil, 0, nil, fmt.Errorf("hook target %s: %w", path, errHookNotRegular)
	}
	lstatSnap, ok := atFileStatSnapshotFrom(fi)
	if !ok {
		return nil, 0, nil, fmt.Errorf("missing lstat metadata for %s", path)
	}
	openedSnap, ok := atFileStatSnapshotFrom(fst)
	if !ok {
		return nil, 0, nil, fmt.Errorf("missing fstat metadata for %s", path)
	}
	openIssues = atOpenedFileIntegrityIssues(lstatSnap, openedSnap)
	openedSize = openedSnap.Size
	content, err = io.ReadAll(f)
	if err != nil {
		return nil, openedSize, openIssues, &partialFileReadError{cause: fmt.Errorf("read %s: %w", path, err), raw: content, originalLength: openedSize}
	}
	return content, openedSize, openIssues, nil
}

func emitManagedScripts(ctx context.Context, rctx hookRecord, parsed map[string]any, state *hooksState, fn func(types.Record) error) (int, error) {
	if parsed == nil {
		return 0, nil
	}
	count := 0
	for _, spec := range []struct {
		key        string
		sourceType loginHookSourceType
	}{
		{"loginscripts", sourceMCXLogin},
		{"logoutscripts", sourceMCXLogout},
	} {
		raw := parsed[spec.key]
		if raw == nil {
			continue
		}
		items, itemErr := anySlice(raw)
		if itemErr != nil {
			log.Debug().
				Err(itemErr).
				Str("path", rctx.target.Path).
				Str("key", spec.key).
				Msg("login_hooks: malformed scripts array; emitting malformed record")
			rec := malformedScriptRecord(rctx, spec.sourceType, spec.key, -1, itemErr.Error(), state)
			count++
			if err := fn(rec); err != nil {
				return count, err
			}
			continue
		}
		for idx, item := range items {
			if err := ctx.Err(); err != nil {
				return count, err
			}
			itemMap, ok := item.(map[string]any)
			if !ok {
				log.Debug().
					Str("path", rctx.target.Path).
					Str("key", spec.key).
					Int("index", idx).
					Str("actual_type", fmt.Sprintf("%T", item)).
					Msg("login_hooks: malformed script item; emitting malformed record")
				rec := malformedScriptRecord(rctx, spec.sourceType, spec.key, idx, fmt.Sprintf("expected dictionary script item, got %T", item), state)
				count++
				if err := fn(rec); err != nil {
					return count, err
				}
				continue
			}
			rec := scriptItemRecord(rctx, spec.sourceType, spec.key, idx, itemMap, state)
			count++
			if err := fn(rec); err != nil {
				return count, err
			}
		}
	}
	return count, nil
}

func managedScriptRecord(rctx hookRecord, sourceType loginHookSourceType, scriptsKey string, index int, state *hooksState, extra map[string]any) types.Record {
	data := map[string]any{
		"source_type":            string(sourceType),
		"record_kind":            string(kindManagedScript),
		"scripts_key":            scriptsKey,
		"preference_source_path": rctx.target.Path,
		"preference_scope":       string(rctx.target.Scope),
	}
	if index >= 0 {
		data["script_index"] = index
	}
	for k, v := range extra {
		data[k] = v
	}
	addMCXFields(data, rctx.target, state)
	return baseRecord(rctx, data)
}

func malformedScriptRecord(rctx hookRecord, sourceType loginHookSourceType, scriptsKey string, index int, parseMsg string, state *hooksState) types.Record {
	return managedScriptRecord(rctx, sourceType, scriptsKey, index, state, map[string]any{
		"malformed":           true,
		"scripts_parse_error": parseMsg,
	})
}

// scriptItemRecord promotes the scriptItemKeys and the filedata fields of
// item to the record, and keeps every other key of item in
// item_other_keys, so no key of the item is lost.
func scriptItemRecord(rctx hookRecord, sourceType loginHookSourceType, scriptsKey string, index int, item map[string]any, state *hooksState) types.Record {
	extra := make(map[string]any, len(scriptItemKeys)+4)
	other := map[string]any{}
	for k, v := range sanitizeScriptItem(item) {
		if slices.Contains(scriptItemKeys, k) || strings.HasPrefix(k, "filedata_") {
			extra[k] = encodePayloadValue(v)
			continue
		}
		other[k] = encodePayloadValue(v)
	}
	if len(other) > 0 {
		extra["item_other_keys"] = other
	}
	return managedScriptRecord(rctx, sourceType, scriptsKey, index, state, extra)
}

func addMCXFields(data map[string]any, target prefTarget, state *hooksState) {
	if enable, sourcePath, ok := state.mcxEnableFor(target); ok {
		data["EnableMCXLoginScripts_observed"] = enable
		data["EnableMCXLoginScripts_source_path"] = sourcePath
	}
}

func (s *hooksState) mcxEnableFor(target prefTarget) (any, string, bool) {
	if len(s.enableMCXObserved) == 0 {
		return nil, "", false
	}

	candidates := []string{target.Path}
	if filepath.Base(target.Path) == mcxScriptsPlist {
		candidates = append(candidates, filepath.Join(filepath.Dir(target.Path), appleLoginwindowPlist))
	}
	candidates = append(candidates, rootPrivatePrefs, rootVarPrefs, systemLoginwindowPrefs)

	for _, path := range candidates {
		if v, ok := s.enableMCXObserved[path]; ok {
			return v, path, true
		}
	}
	return nil, "", false
}

func (m hooksModule) runProfilesCommand(ctx context.Context, disabled bool) profilesCommandResult {
	if disabled {
		log.Debug().Msg("login_hooks: profiles command disabled; skipping")
		return profilesCommandResult{}
	}
	if m.profilesRunner != nil {
		return m.profilesRunner(ctx)
	}
	return defaultProfilesRunner(ctx)
}

func profilesShowArgs(runAsRoot bool) []string {
	args := []string{"show", "-type", "configuration", "-output", "stdout-xml"}
	if runAsRoot {
		args = append(args, "-all")
	}
	return args
}

// profilesBinaryPath is the path of the profiles command.
const profilesBinaryPath = "/usr/bin/profiles"

func profilesInvocation(args []string) string {
	return profilesBinaryPath + " " + strings.Join(args, " ")
}

// defaultProfilesRunner invokes /usr/bin/profiles, appending -all when running as root.
func defaultProfilesRunner(ctx context.Context) profilesCommandResult {
	runAsRoot := os.Geteuid() == 0
	args := profilesShowArgs(runAsRoot)
	invocation := profilesInvocation(args)
	callCtx, cancel := context.WithTimeout(ctx, hooksCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(callCtx, profilesBinaryPath, args...)
	cmd.WaitDelay = hooksCmdTimeout / 5
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf
	log.Debug().Str("invocation", invocation).Msg("login_hooks: running profiles command")
	invokedAt := time.Now().UTC()
	err := cmd.Run()
	res := profilesCommandResult{
		Attempted:  true,
		Invocation: invocation,
		Stdout:     stdoutBuf.String(),
		Stderr:     stderrBuf.String(),
		InvokedAt:  invokedAt,
	}
	if err != nil {
		res.err = err
		log.Debug().
			Err(err).
			Str("invocation", invocation).
			Int("stderr_bytes", len(res.Stderr)).
			Msg("login_hooks: profiles command failed")
	} else {
		log.Debug().
			Str("invocation", invocation).
			Int("stdout_bytes", len(res.Stdout)).
			Msg("login_hooks: profiles command completed")
	}
	return res
}

// stdoutLooksPlist reports whether stdout appears to be plist XML.
func stdoutLooksPlist(stdout string) bool {
	s := strings.TrimSpace(stdout)
	if s == "" {
		return false
	}
	return strings.HasPrefix(s, "<?xml") || strings.HasPrefix(s, "<plist")
}

func profilesSkipReason(res profilesCommandResult) string {
	stdout := strings.TrimSpace(res.Stdout)
	if stdout == "" {
		return ""
	}
	if !stdoutLooksPlist(stdout) {
		return "profiles stdout is not plist XML; payload parsing skipped"
	}
	return ""
}

func emitProfilePayloads(ctx context.Context, state *hooksState, fn func(types.Record) error) (int, error) {
	if reason := profilesSkipReason(state.profilesRes); reason != "" {
		state.profilesParseErr = reason
		log.Debug().
			Str("reason", reason).
			Str("invocation", state.profilesRes.Invocation).
			Msg("login_hooks: skipping profiles payload parse")
		return 0, nil
	}
	stdout := strings.TrimSpace(state.profilesRes.Stdout)
	if stdout == "" {
		return 0, nil
	}
	var root any
	if err := plist.NewDecoder(strings.NewReader(stdout)).Decode(&root); err != nil {
		log.Debug().
			Err(err).
			Str("invocation", state.profilesRes.Invocation).
			Msg("login_hooks: profiles stdout plist decode failed")
		// Non-fatal: decode failure is surfaced in the status record, not returned to Stream.
		state.profilesParseErr = err.Error()
		return 0, nil
	}
	walker := profilePayloadWalker{
		state: state,
		fn:    fn,
		seen:  make(map[string]struct{}),
	}
	if err := walker.walk(ctx, root, "root"); err != nil {
		return walker.count, err
	}
	return walker.count, nil
}

type profilePayloadWalker struct {
	state *hooksState
	fn    func(types.Record) error
	seen  map[string]struct{}
	count int
}

func (w *profilePayloadWalker) walk(ctx context.Context, node any, path string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	switch n := node.(type) {
	case []any:
		for i, item := range n {
			if err := w.walk(ctx, item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		payloadType, _ := n["PayloadType"].(string)
		if payloadType == mcxScriptsDomain || payloadType == appleLoginwindowDomain {
			key := payloadDedupeKey(n, path)
			if _, exists := w.seen[key]; !exists {
				w.seen[key] = struct{}{}
				log.Debug().Str("payload_type", payloadType).Str("walk_path", path).
					Msg("login_hooks: emitting profile payload record")
				rec := payloadProfileRecord(n, payloadType, path, w.state)
				if err := w.fn(rec); err != nil {
					return err
				}
				w.count++
			}
		}
		// sorted for deterministic walk paths in emitted records
		for _, childKey := range slices.Sorted(maps.Keys(n)) {
			if err := w.walk(ctx, n[childKey], path+"."+childKey); err != nil {
				return err
			}
		}
		return nil
	default:
		return nil
	}
}

func payloadDedupeKey(dict map[string]any, path string) string {
	id, _ := dict["PayloadIdentifier"].(string)
	uuid, _ := dict["PayloadUUID"].(string)
	pt, _ := dict["PayloadType"].(string)
	if id != "" || uuid != "" {
		return pt + "|" + id + "|" + uuid
	}
	return path + "|" + pt
}

func payloadProfileRecord(payload map[string]any, payloadType, walkPath string, state *hooksState) types.Record {
	sanitized := sanitizeProfilePayload(payload)
	data := map[string]any{
		"source_type":       string(sourceProfilePayload),
		"record_kind":       string(kindProfile),
		"PayloadType":       payloadType,
		"payload":           encodePayloadValue(sanitized),
		"payload_walk_path": walkPath,
	}
	for _, k := range []string{"PayloadIdentifier", "PayloadUUID", "PayloadDisplayName"} {
		if v, ok := sanitized[k]; ok {
			data[k] = encodePayloadValue(v)
		}
	}
	extractedPrefFields(data, sanitized)
	if !state.profilesRes.InvokedAt.IsZero() {
		data["profiles_invoked_at"] = state.profilesRes.InvokedAt.UTC().Format(time.RFC3339Nano)
	}
	return systemRecord(state.collectedAt, state.collectedAt, "profiles command collection time", profilesBinaryPath, data)
}

func sanitizeProfilePayload(payload map[string]any) map[string]any {
	out := make(map[string]any, len(profileScalarKeys)+2)
	for _, k := range profileScalarKeys {
		if v, ok := payload[k]; ok {
			out[k] = v
		}
	}
	for _, key := range []string{"loginscripts", "logoutscripts"} {
		if raw, ok := payload[key]; ok {
			out[key] = sanitizeScriptArray(raw)
		}
	}
	return out
}

func sanitizeScriptArray(raw any) any {
	items, err := anySlice(raw)
	if err != nil {
		return map[string]any{"scripts_parse_error": err.Error()}
	}
	out := make([]any, 0, len(items))
	for _, item := range items {
		itemMap, ok := item.(map[string]any)
		if !ok {
			out = append(out, item)
			continue
		}
		out = append(out, sanitizeScriptItem(itemMap))
	}
	return out
}

// sanitizeScriptItem returns a copy of a login script item with every key.
// A []byte filedata becomes filedata_size, filedata_sha1 and
// filedata_base64; a filedata of another type stays and gets
// filedata_type_issue.
func sanitizeScriptItem(item map[string]any) map[string]any {
	out := maps.Clone(item)
	if filedata, ok := item["filedata"].([]byte); ok {
		delete(out, "filedata")
		setBytesField(out, "filedata", filedata)
	} else if filedata, ok := item["filedata"]; ok {
		out["filedata_type_issue"] = fmt.Sprintf("unexpected filedata type %T", filedata)
	}
	return out
}

// emitProfilesOutput emits the profiles_output evidence record and writes
// the profiles outcome to the status (U2). A failed command goes to
// source_errors["profiles"]. When the command printed no usable output, it
// also gets a collection_error record (R2). An output that does not decode as a plist
// counts in profiles_output_unparsed_count, because the record keeps the
// output (R4).
func emitProfilesOutput(st *collection.Status, state *hooksState, commandDisabled bool) error {
	res := state.profilesRes
	if !commandDisabled && res.Attempted {
		invocation := cmp.Or(res.Invocation, "profiles")
		unparsed := 0
		if state.profilesParseErr != "" {
			unparsed = 1
		}
		st.Add("profiles_output_unparsed_count", unparsed)
		if res.err != nil {
			usable := strings.TrimSpace(res.Stdout) != "" && state.profilesParseErr == ""
			if usable {
				st.SourceError("profiles", "run: "+res.err.Error())
			} else if err := st.SourceFailure("profiles", profilesBinaryPath, "run", res.err); err != nil {
				return err
			}
		} else if stderr := strings.TrimSpace(res.Stderr); stderr != "" {
			// A5: stderr of a command that succeeded loses no evidence.
			st.Issue(collection.Issue{Kind: "stderr", Path: invocation, Error: stderr})
		}
	}

	data := map[string]any{
		"source_type": string(sourceProfilesOutput),
		"record_kind": string(kindProfiles),
	}
	addProfilesStatus(data, commandDisabled, res)
	if state.profilesParseErr != "" {
		data["profiles_output_plist_error"] = state.profilesParseErr
	}
	return st.Emit(systemRecord(state.collectedAt, state.collectedAt, "profiles command collection time", profilesBinaryPath, data))
}

func addProfilesStatus(data map[string]any, commandDisabled bool, res profilesCommandResult) {
	if commandDisabled {
		data["profiles_command_attempted"] = false
		return
	}
	data["profiles_command_attempted"] = res.Attempted
	if res.Invocation != "" {
		data["profiles_command_invocation"] = res.Invocation
	}
	if res.err != nil {
		data["profiles_command_error"] = res.err.Error()
	}
	if strings.TrimSpace(res.Stderr) != "" {
		setTextField(data, "profiles_command_stderr", trimValidText(res.Stderr))
	}
	if strings.TrimSpace(res.Stdout) != "" {
		setTextField(data, "profiles_output_raw", trimValidText(res.Stdout))
	}
}

// trimValidText trims the white space of text that is valid UTF-8. Other
// text stays exact, so its _base64 keeps every byte.
func trimValidText(text string) string {
	if utf8.ValidString(text) {
		return strings.TrimSpace(text)
	}
	return text
}

func canonicalHookPath(path string, fi os.FileInfo) string {
	if fi != nil && fi.Mode()&os.ModeSymlink != 0 {
		return filepath.Clean(path)
	}
	return canonicalPath(path)
}

// setBytesField stores the size, the SHA-1 and the base64 of all of raw as
// <prefix>_size, <prefix>_sha1 and <prefix>_base64.
func setBytesField(data map[string]any, prefix string, raw []byte) {
	data[prefix+"_size"] = len(raw)
	data[prefix+"_sha1"] = sha1Sum(raw)
	data[prefix+"_base64"] = base64.StdEncoding.EncodeToString(raw)
}

func appendIntegrity(data map[string]any, issues ...string) {
	if len(issues) == 0 {
		return
	}
	existing, _ := data["integrity_issues"].([]string)
	data["integrity_issues"] = append(existing, issues...)
}
