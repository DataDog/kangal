// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
	"github.com/DataDog/kangal/internal/workpool"
)

const (
	dyldEnvironmentModuleName = "dyld_environment"
	dyldEnvironmentCategory   = "system"

	dyldRecordKindVariable = "dyld_variable"
	// dyldRecordKindSkipped is the item record of a path that a limit
	// leaves out of the DYLD check, fully or in part (R11).
	dyldRecordKindSkipped = "skipped_path"

	dyldSourceLaunchd          = "launchd_environment"
	dyldSourceAppLSEnvironment = "app_lsenvironment"
	dyldSourceShell            = "shell_startup_file"
	dyldSourceLaunchctl        = "launchctl_environment"

	dyldRoleInsertedLibrary              = "inserted_library"
	dyldRoleLibrarySearchPath            = "library_search_path"
	dyldRoleFrameworkSearchPath          = "framework_search_path"
	dyldRoleFallbackLibrarySearchPath    = "fallback_library_search_path"
	dyldRoleFallbackFrameworkSearchPath  = "fallback_framework_search_path"
	dyldRoleVersionedLibrarySearchPath   = "versioned_library_search_path"
	dyldRoleVersionedFrameworkSearchPath = "versioned_framework_search_path"
	dyldRoleNonPathVariable              = "non_path_dyld_variable"

	maxDyldAppWalkDepth     = 12
	maxDyldDylibEnrichments = 32
)

var (
	errDyldLaunchctlScopeUnavailable = errors.New("launchctl scope unavailable")

	dyldDefaultAppRoots = []string{
		"/Applications",
		"/System/Applications",
		"/System/Library/CoreServices",
	}

	dyldCollectedVariables = []string{
		"DYLD_INSERT_LIBRARIES",
		"DYLD_LIBRARY_PATH",
		"DYLD_FRAMEWORK_PATH",
		"DYLD_FALLBACK_LIBRARY_PATH",
		"DYLD_FALLBACK_FRAMEWORK_PATH",
		"DYLD_VERSIONED_LIBRARY_PATH",
		"DYLD_VERSIONED_FRAMEWORK_PATH",
	}
)

type dyldEnvironmentModule struct {
	overrides dyldEnvironmentScanOverrides
}

func (dyldEnvironmentModule) Name() string { return dyldEnvironmentModuleName }
func (dyldEnvironmentModule) Description() string {
	return "Enumerate persisted and live DYLD insertion and search-path environment variables across launchd plists, app LSEnvironment, shell startup files, and launchctl."
}
func (dyldEnvironmentModule) Category() string { return dyldEnvironmentCategory }

func (dyldEnvironmentModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{Lazy: []collection.LazyService{
		collection.LazyServiceSHA1,
		collection.LazyServiceCodeSign,
		collection.LazyServiceNotarization,
	}}
}

func init() { registry.Register(dyldEnvironmentModule{}) }

var _ registry.Module = dyldEnvironmentModule{}

func (m dyldEnvironmentModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	collectedAt := time.Now().UTC()
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      dyldEnvironmentModuleName,
		Category:    dyldEnvironmentCategory,
		Hostname:    cachedHostname(),
		CollectedAt: collectedAt,
	}, fn)
	if err := ctx.Err(); err != nil {
		return st.Finish(ctx, err)
	}
	sha1Handle, codeSignHandle, notarizationHandle, err := acquireSHA1CodeSignNotarization(run, dyldEnvironmentModuleName)
	if err != nil {
		err = fmt.Errorf("dyld_environment: acquire shared enrichment services: %w", err)
		st.SourceError("enrichment_services", err.Error())
		return st.Finish(ctx, err)
	}
	w := &dyldEnvironmentWalk{
		collectedAt:  collectedAt,
		run:          run,
		sha1:         sha1Handle,
		codeSign:     codeSignHandle,
		notarization: notarizationHandle,
		stats:        &dyldEnvironmentStats{},
		st:           st,
		overrides:    m.overrides.clone(),
	}

	log.Debug().Msg("dyld_environment: starting collection")
	err = w.scan(ctx)
	w.addStatus()
	log.Debug().
		Int("dyld_variables_found", w.stats.dyldVariablesFound).
		Int("launchd_plists_checked", w.stats.launchdPlistsChecked).
		Int("app_bundles_checked", w.stats.appBundlesChecked).
		Int("shell_files_checked", w.stats.shellFilesChecked).
		Int("launchctl_variables_checked", w.stats.launchctlVariablesChecked).
		Int("launchctl_scopes_checked", w.stats.launchctlScopesChecked).
		Int("launchctl_getenv_calls", w.stats.launchctlGetenvCalls).
		Int("dylibs_enriched", w.stats.dylibsEnriched).
		Msg("dyld_environment: finished collection")
	return st.Finish(ctx, err)
}

// scan reads every source in turn. It stops on cancellation or a sink
// failure.
func (w *dyldEnvironmentWalk) scan(ctx context.Context) error {
	if err := w.scanLaunchd(ctx); err != nil {
		return err
	}
	if err := w.scanApps(ctx); err != nil {
		return err
	}
	if err := w.scanShellStartupFiles(ctx); err != nil {
		return err
	}
	if err := w.scanLaunchctlEnvironment(ctx); err != nil {
		return err
	}
	return ctx.Err()
}

type dyldEnvironmentStats struct {
	plistErrorRecords             int
	launchdDirsScanned            int
	launchdDirsAbsent             int
	launchdPlistsChecked          int
	appRootsScanned               int
	appRootsAbsent                int
	appBundlesChecked             int
	appInfoPlistsChecked          int
	shellFilesChecked             int
	launchctlVariablesChecked     int
	launchctlScopesChecked        int
	launchctlGetenvCalls          int
	launchctlGUIScopesUnavailable int
	dyldVariablesFound            int
	dylibsEnriched                int
	dylibEnrichmentsCapped        int
	checksumFailed                int
	malformedEnvironmentBlocks    int
	plistUnparsed                 int
	plistReadErrors               int
	depthSkipped                  int
	shellTruncatedSkipped         int
	shellLimitSkipped             int
	shellSymlinks                 int
	shellNonRegularFiles          int
	errorRecords                  int
	shellStartupStatus            map[string]any
}

type dyldEnvironmentScanOverrides struct {
	launchdPlists       []string
	appRoots            []string
	shellStartupTargets func(context.Context) shellStartupTargets
	launchctlVariables  []string
	launchctlScopes     []dyldLaunchctlScope
	launchctlGetenv     func(context.Context, dyldLaunchctlScope, string) (string, error)
}

func (o dyldEnvironmentScanOverrides) clone() dyldEnvironmentScanOverrides {
	return dyldEnvironmentScanOverrides{
		launchdPlists:       slices.Clone(o.launchdPlists),
		appRoots:            slices.Clone(o.appRoots),
		shellStartupTargets: o.shellStartupTargets,
		launchctlVariables:  slices.Clone(o.launchctlVariables),
		launchctlScopes:     slices.Clone(o.launchctlScopes),
		launchctlGetenv:     o.launchctlGetenv,
	}
}

type dyldLaunchctlScope struct {
	Name string
	UID  uint64
	Home string
	User string
}

func (s dyldLaunchctlScope) carrier() map[string]any {
	carrier := map[string]any{"scope": s.Name}
	if s.UID != 0 {
		carrier["uid"] = s.UID
	}
	if s.Home != "" {
		carrier["home"] = s.Home
	}
	if s.User != "" {
		carrier["home_user"] = s.User
	}
	return carrier
}

// sourceFailure records a whole source (a directory, a file or a command)
// that the run cannot inspect. st.SourceFailure writes source_errors[source]
// and one collection_error record (R1, R2). The returned error is non-nil
// only on cancellation or a sink failure.
func (w *dyldEnvironmentWalk) sourceFailure(ctx context.Context, source, path, stage string, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if emitErr := w.st.SourceFailure(source, path, stage, err); emitErr != nil {
		return emitErr
	}
	w.stats.errorRecords++
	return nil
}

// Test seams of the reads below a home and of the macOS protected-path
// rule. dyldEntryFlags and dyldRootWithFullDiskAccess run only after an
// EPERM (collection.MacOSProtectionFor).
var (
	dyldReadDir                = os.ReadDir
	dyldLstat                  = os.Lstat
	dyldEntryFlags             = collection.EntryFlags
	dyldRootWithFullDiskAccess = collection.RootWithFullDiskAccess
)

// failOrExclude records a failed read of path at stage. For a path below
// the home of home, it first applies the macOS protected-path rule
// (macOSProtectionBelow), only on this failure path: a path that macOS
// protects is one excluded_entry (with file, the file object of path, when
// it is not nil) and does not set partial (R6). Any other error is a failed
// source with the FailureFields of the rule (R1, R2). The returned error is
// non-nil only on cancellation or a sink failure.
func (w *dyldEnvironmentWalk) failOrExclude(ctx context.Context, path, stage string, err error, home userHome, file map[string]any) error {
	var fields map[string]any
	if home.Home != "" && strings.HasPrefix(path, home.Home+string(filepath.Separator)) {
		protection, denied, ok := macOSProtectionBelow(ctx, err, path, home.Home, dyldEntryFlags, dyldRootWithFullDiskAccess)
		if ok {
			read := collection.ProtectedRead{Path: denied, Username: home.Username, Stage: stage, Error: err.Error()}
			if denied == path {
				read.File = file
			}
			return w.st.Exclude(protection.Exclusion(read))
		}
		fields = protection.FailureFields()
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if emitErr := w.st.SourceFailureWith(path, path, stage, err, fields); emitErr != nil {
		return emitErr
	}
	w.stats.errorRecords++
	return nil
}

// emitDataRecord emits one record of this module for path with the run's
// collection time.
func (w *dyldEnvironmentWalk) emitDataRecord(path, eventDesc string, data map[string]any) error {
	return w.st.Emit(newRecord(dyldEnvironmentModuleName, dyldEnvironmentCategory, "kangal", w.collectedAt, w.collectedAt,
		eventDesc, path, cachedHostname(), "", data))
}

// reportPlistError reports a plist that Kangal cannot decode. A read that
// gives no bytes is a failed source (collection_error), or an excluded_entry
// when macOS protects the plist below home (failOrExclude). Otherwise a
// plist_error record keeps the raw bytes. When it keeps all bytes, the plist
// is a neutral plist_unparsed_count (R4). When it keeps only a prefix, the
// record has evidence_partial, and the status gets a read issue and
// plist_read_errors (R2).
func (w *dyldEnvironmentWalk) reportPlistError(ctx context.Context, path string, readErr error, raw []byte, meta fileMetadata, home userHome) error {
	var partial *partialFileReadError
	isPartial := errors.As(readErr, &partial)
	if len(raw) == 0 && !isPartial {
		return w.failOrExclude(ctx, path, "read", readErr, home, meta.toMap())
	}
	errMsg := "plist decode failed: " + readErr.Error()
	data := map[string]any{}
	addPlistReadEvidence(data, "raw", raw, readErr)
	if len(raw) > 0 {
		data["raw_size"] = len(raw)
	}
	if isPartial {
		errMsg = "plist read failed: " + readErr.Error()
		w.stats.plistReadErrors++
		w.st.Issue(collection.Issue{Kind: "read", Path: path, Error: readErr.Error()})
	} else {
		// The record keeps every byte of the file (R4).
		delete(data, "evidence_partial")
		w.stats.plistUnparsed++
	}
	data["path"] = path
	data["error"] = errMsg
	data["record_kind"] = "plist_error"
	data["file"] = meta.toMap()
	if err := context.Cause(ctx); err != nil {
		return err
	}
	eventTime, eventDesc := meta.eventTime()
	record := newRecord(dyldEnvironmentModuleName, dyldEnvironmentCategory, "kangal", w.collectedAt, eventTime, eventDesc, path, meta.Hostname, meta.OwnerUser, data)
	if err := w.st.Emit(record); err != nil {
		return err
	}
	w.stats.plistErrorRecords++
	return nil
}

// emitMalformedEnvironment writes one malformed_environment record that
// keeps the raw value of an environment block that is not a dictionary (R4).
func (w *dyldEnvironmentWalk) emitMalformedEnvironment(path, sourceType, field string, raw any, errMsg string) error {
	w.stats.malformedEnvironmentBlocks++
	return w.emitDataRecord(path, "collection_time (malformed environment block)", map[string]any{
		"record_kind": "malformed_environment",
		"source_type": sourceType,
		"path":        path,
		"error":       errMsg,
		field:         raw,
	})
}

type dyldEnvironmentWalk struct {
	collectedAt     time.Time
	run             *collection.Run
	sha1            collection.SHA1Handle
	codeSign        collection.CodeSignHandle
	notarization    collection.NotarizationHandle
	appRoots        []string
	launchctlScopes []string
	stats           *dyldEnvironmentStats
	st              *collection.Status

	overrides dyldEnvironmentScanOverrides

	// One home discovery per run serves every source, so the run reports
	// its issues once.
	homesDiscovered    bool
	discoveryCancelled bool
	discoveredHomes    []userHome
	homeIssues         []dsclDiscoveryIssue
}

// homes returns this run's discovered homes, discovering them on first use.
// The first discovery emits the failed sources at once, so no later error
// return can drop them.
func (w *dyldEnvironmentWalk) homes(ctx context.Context) ([]userHome, error) {
	if !w.homesDiscovered {
		w.discoveredHomes, w.homeIssues = userHomes(ctx)
		w.homesDiscovered = true
		w.discoveryCancelled = ctx.Err() != nil
		if err := emitHomeDiscoveryFailures(ctx, w.st, w.homeIssues); err != nil {
			return nil, err
		}
	}
	return w.discoveredHomes, nil
}

type dyldSource struct {
	SourceType string
	SourcePath string
	Hostname   string
	Username   string
	EventTime  time.Time
	EventDesc  string
	File       map[string]any
	Carrier    map[string]any
	EnvBlock   map[string]any
	Assignment string
	Home       string
}

type dyldVariableMatch struct {
	Name      string
	Value     any
	ValueText string
	ValueType string
	PathRole  string
}

func (w *dyldEnvironmentWalk) scanLaunchd(ctx context.Context) error {
	if len(w.overrides.launchdPlists) > 0 {
		for _, path := range w.overrides.launchdPlists {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := w.processLaunchdPlist(ctx, path, launchdTarget{Kind: launchdAgent, Domain: "override"}); err != nil {
				return err
			}
		}
		return nil
	}

	homes, err := w.homes(ctx)
	if err != nil {
		return err
	}
	targets := resolveTargets(homes)
	log.Debug().Int("candidate_targets", len(targets)).Msg("dyld_environment: built launchd target list")

	seen := map[string]struct{}{}
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := dyldReadDir(target.Dir)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				w.stats.launchdDirsAbsent++
				log.Debug().Err(err).Str("dir", target.Dir).Msg("dyld_environment: launchd directory absent; skipping")
				continue
			}
			log.Debug().Err(err).Str("dir", target.Dir).Msg("dyld_environment: cannot read launchd directory; launchd DYLD variables there are uncollected")
			if err := w.failOrExclude(ctx, target.Dir, "read_dir", err, target.userHome(), nil); err != nil {
				return err
			}
			continue
		}
		w.stats.launchdDirsScanned++
		for _, ent := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if ent.IsDir() || filepath.Ext(ent.Name()) != ".plist" {
				continue
			}
			path := filepath.Join(target.Dir, ent.Name())
			key := canonicalPath(path)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			if err := w.processLaunchdPlist(ctx, path, target); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *dyldEnvironmentWalk) processLaunchdPlist(ctx context.Context, path string, target launchdTarget) error {
	fi, err := dyldLstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			log.Debug().Err(err).Str("path", path).Msg("dyld_environment: launchd plist absent; skipping")
			return nil
		}
		log.Debug().Err(err).Str("path", path).Msg("dyld_environment: launchd plist disappeared before stat; cannot inspect")
		return w.failOrExclude(ctx, path, "lstat", err, target.userHome(), nil)
	}
	meta := buildFileMetadata(path, fi)
	eventTime, eventDesc := meta.eventTime()

	w.stats.launchdPlistsChecked++
	pl, raw, err := decodePlist(path)
	if err != nil {
		log.Debug().Err(err).Str("path", path).Msg("dyld_environment: launchd plist decode failed; DYLD EnvironmentVariables cannot be inspected")
		return w.reportPlistError(ctx, path, err, raw, meta, target.userHome())
	}
	env, ok, malformed := environmentMapFromAny(pl["EnvironmentVariables"])
	if malformed {
		log.Debug().Str("path", path).Msg("dyld_environment: launchd EnvironmentVariables is not a dictionary")
		if err := w.emitMalformedEnvironment(path, dyldSourceLaunchd, "environment_variables_raw", pl["EnvironmentVariables"], "EnvironmentVariables is not a dictionary"); err != nil {
			return err
		}
	}
	if !ok {
		return nil
	}
	matches := dyldVariablesFromEnvironment(env)
	for _, f := range matches {
		source := dyldSource{
			SourceType: dyldSourceLaunchd,
			SourcePath: path,
			Hostname:   meta.Hostname,
			Username:   homeRecordUsername(target.Home, target.Username, meta),
			EventTime:  eventTime,
			EventDesc:  eventDesc,
			File:       meta.toMap(),
			EnvBlock:   env,
			Carrier: map[string]any{
				"launchd_label": labelFromPlist(pl, path),
				"launchd_type":  string(target.Kind),
				"domain":        target.Domain,
			},
		}
		if err := w.emitVariableRecord(ctx, source, f); err != nil {
			return err
		}
	}
	return nil
}

func (w *dyldEnvironmentWalk) scanApps(ctx context.Context) error {
	roots, err := dyldAppRoots(ctx, w.overrides.appRoots, w.homes)
	if err != nil {
		return err
	}
	w.appRoots = roots
	log.Debug().Int("roots", len(roots)).Msg("dyld_environment: built app root list")

	// The apps under a home's Applications belong to that home.
	appHomes := map[string]userHome{}
	for _, uh := range w.discoveredHomes {
		appHomes[filepath.Join(uh.Home, "Applications")] = uh
	}
	for _, root := range roots {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := w.walkAppRoot(ctx, root, appHomes[root]); err != nil {
			return err
		}
	}
	return nil
}

func dyldAppRoots(ctx context.Context, override []string, homes func(context.Context) ([]userHome, error)) ([]string, error) {
	if len(override) > 0 {
		return dedupeCleanPaths(override), nil
	}
	discovered, err := homes(ctx)
	if err != nil {
		return nil, err
	}
	roots := slices.Clone(dyldDefaultAppRoots)
	for _, uh := range discovered {
		roots = append(roots, filepath.Join(uh.Home, "Applications"))
	}
	return dedupeCleanPaths(roots), nil
}

func (w *dyldEnvironmentWalk) walkAppRoot(ctx context.Context, root string, home userHome) error {
	info, err := dyldLstat(root)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			w.stats.appRootsAbsent++
			log.Debug().Err(err).Str("root", root).Msg("dyld_environment: app root absent; skipping")
			return nil
		}
		log.Debug().Err(err).Str("root", root).Msg("dyld_environment: cannot stat app root; app LSEnvironment values there are uncollected")
		return w.failOrExclude(ctx, root, "lstat", err, home, nil)
	}
	if !info.IsDir() {
		log.Debug().Str("root", root).Msg("dyld_environment: configured app root is not a directory")
		return w.sourceFailure(ctx, root, root, "lstat", errors.New("configured app root is not a directory"))
	}
	w.stats.appRootsScanned++

	return filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			log.Debug().Err(walkErr).Str("path", path).Msg("dyld_environment: app root walk error; subtree may be incomplete")
			return w.failOrExclude(ctx, path, "walk", walkErr, home, nil)
		}
		if path == root {
			return nil
		}
		depth := pathDepth(root, path)
		if depth > maxDyldAppWalkDepth {
			if d.IsDir() {
				log.Debug().Str("path", path).Int("depth", depth).Msg("dyld_environment: max app walk depth reached; not descending further")
				if err := w.depthSkipped(path, fmt.Sprintf("max app walk depth %d reached; directory not read", maxDyldAppWalkDepth), home); err != nil {
					return err
				}
				return filepath.SkipDir
			}
			if strings.HasSuffix(strings.ToLower(d.Name()), ".app") {
				log.Debug().Str("path", path).Int("depth", depth).Msg("dyld_environment: max app walk depth reached; app entry not inspected")
				return w.depthSkipped(path, fmt.Sprintf("max app walk depth %d reached; app entry not inspected", maxDyldAppWalkDepth), home)
			}
			return nil
		}

		if !strings.HasSuffix(strings.ToLower(d.Name()), ".app") {
			return nil
		}
		if d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			if err := w.processAppBundle(ctx, path, home); err != nil {
				return err
			}
			if d.IsDir() {
				return filepath.SkipDir
			}
		}
		return nil
	})
}

func (w *dyldEnvironmentWalk) processAppBundle(ctx context.Context, appPath string, home userHome) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	w.stats.appBundlesChecked++

	infoPath := filepath.Join(appPath, "Contents", "Info.plist")
	fi, err := dyldLstat(infoPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			log.Debug().Str("app", appPath).Msg("dyld_environment: app has no Info.plist; skipping")
			return nil
		}
		log.Debug().Err(err).Str("path", infoPath).Msg("dyld_environment: cannot stat app Info.plist; LSEnvironment cannot be inspected")
		return w.failOrExclude(ctx, infoPath, "lstat", err, home, nil)
	}
	meta := buildFileMetadata(infoPath, fi)
	eventTime, eventDesc := meta.eventTime()

	w.stats.appInfoPlistsChecked++
	pl, raw, err := decodePlist(infoPath)
	if err != nil {
		log.Debug().Err(err).Str("path", infoPath).Msg("dyld_environment: app Info.plist decode failed; LSEnvironment cannot be inspected")
		return w.reportPlistError(ctx, infoPath, err, raw, meta, home)
	}
	env, ok, malformed := environmentMapFromAny(pl["LSEnvironment"])
	if malformed {
		log.Debug().Str("path", infoPath).Msg("dyld_environment: app LSEnvironment is not a dictionary")
		if err := w.emitMalformedEnvironment(infoPath, dyldSourceAppLSEnvironment, "ls_environment_raw", pl["LSEnvironment"], "LSEnvironment is not a dictionary"); err != nil {
			return err
		}
	}
	if !ok {
		return nil
	}
	matches := dyldVariablesFromEnvironment(env)
	for _, f := range matches {
		source := dyldSource{
			SourceType: dyldSourceAppLSEnvironment,
			SourcePath: infoPath,
			Hostname:   meta.Hostname,
			Username:   homeRecordUsername(home.Home, home.Username, meta),
			EventTime:  eventTime,
			EventDesc:  eventDesc,
			File:       meta.toMap(),
			EnvBlock:   env,
			Carrier: map[string]any{
				"bundle_path":       appPath,
				"bundle_id":         dyldStringFromAny(pl["CFBundleIdentifier"]),
				"bundle_name":       dyldStringFromAny(pl["CFBundleName"]),
				"bundle_executable": dyldStringFromAny(pl["CFBundleExecutable"]),
			},
		}
		if err := w.emitVariableRecord(ctx, source, f); err != nil {
			return err
		}
	}
	return nil
}

func (w *dyldEnvironmentWalk) scanShellStartupFiles(ctx context.Context) error {
	resolver := w.overrides.shellStartupTargets
	if resolver == nil {
		// Reuse this run's homes. This module reports discovery failures.
		homes, err := w.homes(ctx)
		if err != nil {
			return err
		}
		targets := shellStartupTargetsFor(homes, nil)
		targets.ReportDiscovery = false
		resolver = func(context.Context) shellStartupTargets { return targets }
	}
	shellStartup := shellStartupModule{targetsResolver: resolver}
	err := shellStartup.Stream(ctx, w.run, func(r types.Record) error {
		if r.Data == nil {
			return nil
		}
		if r.Data["record_kind"] == collection.StatusRecordKind {
			// Keep the nested status also after cancellation.
			w.stats.shellStartupStatus = cloneMapAny(r.Data)
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		switch r.Data["record_kind"] {
		case collection.ErrorRecordKind:
			return w.forwardShellStartupError(r)
		case collection.ExcludedRecordKind:
			// A path that the shell startup scan leaves out by design is
			// left out here too (R6).
			return w.forwardShellStartupExclusion(r)
		case shellStartupKindFile:
		default:
			log.Debug().
				Str("source_path", r.SourcePath).
				Interface("record_kind", r.Data["record_kind"]).
				Msg("dyld_environment: shell startup record kind not inspected for DYLD assignments")
			return w.shellFileFailure(ctx, r, "inspect", fmt.Errorf("shell startup record kind %v not inspected for DYLD assignments", r.Data["record_kind"]))
		}
		if reason, ok := r.Data["skip_reason"].(string); ok && reason != "" {
			// The shell startup scan left the path out because of a limit:
			// the path is skipped here too (R11).
			w.stats.shellLimitSkipped++
			return w.emitSkippedPath(r.SourcePath, "shell startup file not collected: "+reason, r.Username, shellFileFields(r))
		}
		if issue := shellNotReadByDesign(r.Data); issue != "" {
			// The nested scan does not read a symbolic link or a file that is
			// not regular, by design. Its record is complete and the nested
			// scan queues the link target, so this is not a failed source.
			log.Debug().Str("path", r.SourcePath).Str("integrity_issue", issue).Msg("dyld_environment: shell startup entry not read by design; no DYLD check")
			if issue == "symbolic_link" {
				w.stats.shellSymlinks++
			} else {
				w.stats.shellNonRegularFiles++
			}
			return nil
		}
		content, ok, contentErr := shellRecordContent(r.Data)
		if !ok {
			return w.addShellStartupFileIssue(ctx, r, contentErr)
		}
		w.stats.shellFilesChecked++
		sourceTruncated := boolFromAny(r.Data["content_truncated"]) || boolFromAny(r.Data["directives_possibly_incomplete"])
		if sourceTruncated {
			log.Debug().Str("path", r.SourcePath).Msg("dyld_environment: shell startup content truncated; DYLD assignments may be incomplete")
			// The DYLD check reads only the captured prefix (U6).
			w.stats.shellTruncatedSkipped++
			msg := "shell startup content truncated; DYLD assignments after captured content may be missed"
			w.st.Issue(collection.Issue{Kind: "file_truncated", Path: r.SourcePath, Error: msg, Account: r.Username})
			if err := w.emitSkippedPath(r.SourcePath, msg, r.Username, shellFileFields(r)); err != nil {
				return err
			}
		}
		assignments := parseDyldShellAssignments(content)
		if len(assignments) == 0 {
			return nil
		}
		carrier := map[string]any{
			"scope":        r.Data["scope"],
			"load_phase":   r.Data["load_phase"],
			"shell_family": r.Data["shell_family"],
			"home":         r.Data["home"],
			"home_user":    r.Data["home_user"],
		}
		for _, key := range []string{"source_type", "referenced_by", "reference_kind", "reference_directive", "ref_depth"} {
			if v, ok := r.Data[key]; ok {
				carrier[key] = v
			}
		}
		if sourceTruncated {
			carrier["source_content_truncated"] = true
		}
		file, _ := r.Data["file"].(map[string]any)
		home, _ := r.Data["home"].(string)
		for _, a := range assignments {
			source := dyldSource{
				SourceType: dyldSourceShell,
				SourcePath: r.SourcePath,
				Hostname:   r.Hostname,
				Username:   r.Username,
				EventTime:  r.EventTime,
				EventDesc:  r.EventTimeDesc,
				File:       file,
				Carrier:    carrier,
				Assignment: a.Raw,
				Home:       home,
			}
			if err := w.emitVariableRecord(ctx, source, dyldVariableMatch{
				Name:      a.Variable,
				Value:     a.Value,
				ValueText: stripMatchingQuotes(a.Value),
				ValueType: "string",
				PathRole:  dyldPathRole(a.Variable),
			}); err != nil {
				return err
			}
		}
		return nil
	})
	w.addShellStartupPartial()
	return err
}

// forwardShellStartupError records a failed source of the nested shell
// startup scan as a failed source of this module. The error text of the
// nested record already holds the stage.
func (w *dyldEnvironmentWalk) forwardShellStartupError(r types.Record) error {
	source, _ := r.Data["source"].(string)
	path, _ := r.Data["path"].(string)
	errMsg, _ := r.Data["error"].(string)
	// Keep every descriptive key of the nested record, for example the
	// unchecked_files of an unreadable home (R10).
	fields := map[string]any{}
	for key, value := range r.Data {
		switch key {
		case "record_kind", "source", "error", "path":
			continue
		}
		fields[key] = value
	}
	if err := w.st.Fail(collection.Failure{Source: source, Path: path, Err: errors.New(errMsg), Username: r.Username, Fields: fields}); err != nil {
		return err
	}
	w.stats.errorRecords++
	return nil
}

// forwardShellStartupExclusion records an excluded_entry of the nested shell
// startup scan as an excluded_entry of this module (shell_entries_excluded).
// A path that macOS protects is not forwarded: shell_startup_files records
// it, and no DYLD evidence is lost, so this module stays complete.
func (w *dyldEnvironmentWalk) forwardShellStartupExclusion(r types.Record) error {
	path, _ := r.Data["path"].(string)
	reason, _ := r.Data["reason"].(string)
	if reason == collection.DataVaultReason || reason == collection.ProtectedByMacOSReason {
		log.Debug().Str("path", path).Msg("dyld_environment: shell startup path protected by macOS; recorded by shell_startup_files, not forwarded")
		return nil
	}
	return w.st.Excluded("shell_entries_excluded", path, reason)
}

// depthSkipped records a path that the app walk leaves out because of the
// depth limit (U5): an issue, app_depth_limit_skipped and a skipped_path
// item record (R11).
func (w *dyldEnvironmentWalk) depthSkipped(path, errMsg string, home userHome) error {
	w.stats.depthSkipped++
	w.st.Issue(collection.Issue{Kind: "max_depth", Path: path, Error: errMsg, Account: home.Username})
	fields := map[string]any{"source_type": dyldSourceAppLSEnvironment}
	if home.Home != "" {
		fields["home"] = home.Home
	}
	if home.Username != "" {
		fields["home_user"] = home.Username
	}
	return w.emitSkippedPath(path, errMsg, home.Username, fields)
}

// emitSkippedPath emits one skipped_path item record for a path that a limit
// leaves out of the DYLD check, fully or in part (R11). The record has
// skip_reason and evidence_partial, so the status is partial (R5). fields
// are more descriptive keys.
func (w *dyldEnvironmentWalk) emitSkippedPath(path, reason, username string, fields map[string]any) error {
	data := make(map[string]any, len(fields)+4)
	maps.Copy(data, fields)
	data["record_kind"] = dyldRecordKindSkipped
	data["path"] = path
	data["skip_reason"] = reason
	data["evidence_partial"] = true
	return w.st.Emit(newRecord(dyldEnvironmentModuleName, dyldEnvironmentCategory, "kangal", w.collectedAt, w.collectedAt,
		"collection_time (path skipped by a limit)", path, cachedHostname(), username, data))
}

// dyldShellRecordFields maps the keys of a nested shell startup record to
// the keys that this module keeps for the file (R10).
var dyldShellRecordFields = map[string]string{
	"source_type":         "shell_source_type",
	"record_kind":         "shell_record_kind",
	"file":                "file",
	"read_error":          "read_error",
	"skip_reason":         "shell_skip_reason",
	"integrity_issues":    "integrity_issues",
	"content_truncated":   "content_truncated",
	"scope":               "shell_scope",
	"load_phase":          "shell_load_phase",
	"shell_family":        "shell_family",
	"home":                "home",
	"home_user":           "home_user",
	"referenced_by":       "referenced_by",
	"reference_kind":      "reference_kind",
	"reference_directive": "reference_directive",
	"ref_depth":           "ref_depth",
}

// shellFileFields returns the descriptive keys of a nested shell startup
// record that this module keeps when it records the file (R10).
func shellFileFields(r types.Record) map[string]any {
	fields := map[string]any{"source_type": dyldSourceShell}
	for sourceKey, targetKey := range dyldShellRecordFields {
		if value, ok := r.Data[sourceKey]; ok {
			fields[targetKey] = value
		}
	}
	return fields
}

// addShellStartupPartial adds one issue when the nested shell startup scan is
// partial. The issue text lists the partial reasons of the nested status, so
// this status is partial too (OUT-4).
func (w *dyldEnvironmentWalk) addShellStartupPartial() {
	nested := w.stats.shellStartupStatus
	if nested == nil || nested["partial"] != true {
		return
	}
	reasons := collection.PartialReasons(nested)
	parts := make([]string, 0, len(reasons))
	for _, r := range reasons {
		part := r.Source
		// PartialReasons sets Path to Source for a path key: name it once.
		if r.Path != "" && r.Path != r.Source {
			part += " " + r.Path
		}
		if r.Text != "" {
			part += ": " + r.Text
		}
		parts = append(parts, part)
	}
	w.st.Issue(collection.Issue{Kind: "shell_startup_partial", Error: "the shell startup scan is partial: " + strings.Join(parts, "; ")})
}

func (w *dyldEnvironmentWalk) scanLaunchctlEnvironment(ctx context.Context) error {
	variables := w.dyldLaunchctlVariableList()
	scopes, err := w.dyldLaunchctlScopeList(ctx)
	if err != nil {
		return err
	}
	w.stats.launchctlVariablesChecked = len(variables)
	w.launchctlScopes = dyldLaunchctlScopeNames(scopes)

	// The launchctl getenv runs of the scopes run workpool.Workers at a time.
	// Each scope keeps its variable order, and the records and counters keep
	// the scope order.
	return workpool.Ordered(ctx, workpool.Workers, scopes, func(ctx context.Context, scope dyldLaunchctlScope) ([]dyldGetenvResult, error) {
		return w.launchctlScopeValues(ctx, scope, variables)
	}, func(scope dyldLaunchctlScope, results []dyldGetenvResult) error {
		w.stats.launchctlScopesChecked++
		for _, result := range results {
			if err := w.emitGetenvResult(ctx, scope, result); err != nil {
				return err
			}
		}
		return nil
	})
}

// dyldGetenvResult is the result of one launchctl getenv run.
type dyldGetenvResult struct {
	variable string
	value    string
	err      error
}

// launchctlScopeValues runs launchctl getenv for each variable of one scope.
// It stops after the variable that shows the scope is unavailable.
func (w *dyldEnvironmentWalk) launchctlScopeValues(ctx context.Context, scope dyldLaunchctlScope, variables []string) ([]dyldGetenvResult, error) {
	results := make([]dyldGetenvResult, 0, len(variables))
	for _, variable := range variables {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		value, err := w.launchctlGetenv(ctx, scope, variable)
		results = append(results, dyldGetenvResult{variable: variable, value: value, err: err})
		if errors.Is(err, errDyldLaunchctlScopeUnavailable) {
			break
		}
	}
	return results, nil
}

// emitGetenvResult records one launchctl getenv result of scope.
func (w *dyldEnvironmentWalk) emitGetenvResult(ctx context.Context, scope dyldLaunchctlScope, result dyldGetenvResult) error {
	variable, value, err := result.variable, result.value, result.err
	w.stats.launchctlGetenvCalls++
	if err != nil {
		if errors.Is(err, errDyldLaunchctlScopeUnavailable) {
			w.stats.launchctlGUIScopesUnavailable++
			log.Debug().
				Err(err).
				Str("scope", scope.Name).
				Str("variable", variable).
				Msg("dyld_environment: launchctl scope unavailable; skipping remaining variables for scope")
			return nil
		}
		path := "launchctl getenv " + variable
		if scope.Name != "" {
			path = "launchctl " + scope.Name + " getenv " + variable
		}
		log.Debug().Err(err).Str("scope", scope.Name).Str("variable", variable).Msg("dyld_environment: launchctl getenv failed")
		return w.sourceFailure(ctx, "launchctl", "", path, err)
	}
	if strings.TrimSpace(value) == "" {
		return nil
	}
	source := dyldSource{
		SourceType: dyldSourceLaunchctl,
		Hostname:   cachedHostname(),
		Username:   scope.User,
		EventTime:  w.collectedAt,
		EventDesc:  "launchctl environment at collection time",
		Carrier:    scope.carrier(),
		Home:       scope.Home,
	}
	return w.emitVariableRecord(ctx, source, dyldVariableMatch{
		Name:      variable,
		Value:     value,
		ValueText: value,
		ValueType: "string",
		PathRole:  dyldPathRole(variable),
	})
}

func (w *dyldEnvironmentWalk) launchctlGetenv(ctx context.Context, scope dyldLaunchctlScope, variable string) (string, error) {
	if w.overrides.launchctlGetenv != nil {
		return w.overrides.launchctlGetenv(ctx, scope, variable)
	}
	return resolveLaunchctlEnvironmentVariable(ctx, scope, variable)
}

func (w *dyldEnvironmentWalk) emitVariableRecord(ctx context.Context, source dyldSource, match dyldVariableMatch) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	role := match.PathRole
	if role == "" {
		role = dyldPathRole(match.Name)
	}
	if role == "" && strings.HasPrefix(match.Name, "DYLD_") {
		role = dyldRoleNonPathVariable
	}
	var paths []dyldParsedPath
	if dyldVariableHasPathList(role) {
		paths = parseDyldPaths(match.ValueText, source.Home)
	}
	data := map[string]any{
		"record_kind": dyldRecordKindVariable,
		"source_type": source.SourceType,
		"variable":    match.Name,
		"value":       match.ValueText,
		"value_type":  match.ValueType,
		"path_role":   role,
	}
	if dyldVariableHasPathList(role) {
		data["path_separator"] = ":"
	}
	if match.Value != nil {
		if rawString, ok := match.Value.(string); !ok || rawString != match.ValueText {
			data["value_raw"] = match.Value
		}
	}
	if source.File != nil {
		data["file"] = source.File
	}
	if source.Carrier != nil {
		data["carrier"] = source.Carrier
	}
	if source.EnvBlock != nil {
		data["environment_variables"] = source.EnvBlock
	}
	if source.Assignment != "" {
		data["assignment"] = source.Assignment
	}
	if len(paths) > 0 {
		data["parsed_paths"] = pathsToMaps(paths)
	}

	var anomalyReasons []string
	if match.ValueText == "" {
		anomalyReasons = append(anomalyReasons, "empty_value")
	}
	if role == dyldRoleInsertedLibrary {
		var dylibs []map[string]any
		seenDylibs := map[string]struct{}{}
		skippedEnrichments := 0
		for _, p := range paths {
			if err := ctx.Err(); err != nil {
				return err
			}
			if p.ResolutionError != "" {
				anomalyReasons = append(anomalyReasons, "dylib_path_unresolved")
				continue
			}
			canon := canonicalPath(p.Path)
			if _, ok := seenDylibs[canon]; ok {
				continue
			}
			seenDylibs[canon] = struct{}{}
			if len(dylibs) >= maxDyldDylibEnrichments {
				skippedEnrichments++
				continue
			}
			info, reasons := w.buildDyldDylibInfo(ctx, p.Path)
			if err := ctx.Err(); err != nil {
				return err
			}
			dylibs = append(dylibs, info)
			anomalyReasons = append(anomalyReasons, reasons...)
			w.stats.dylibsEnriched++
		}
		if skippedEnrichments > 0 {
			// The record keeps every dylib path in the variable value. The
			// cap only stops the enrichment of more dylibs, so it does not
			// set evidence_partial (R20).
			data["dylib_enrichment_truncated"] = true
			data["dylib_enrichment_skipped_count"] = skippedEnrichments
			w.stats.dylibEnrichmentsCapped += skippedEnrichments
			log.Debug().
				Str("source_path", source.SourcePath).
				Int("max_enrichments", maxDyldDylibEnrichments).
				Int("skipped", skippedEnrichments).
				Msg("dyld_environment: inserted dylib enrichment cap reached")
		}
		if len(dylibs) > 0 {
			data["dylibs"] = dylibs
		}
	}
	if len(anomalyReasons) > 0 {
		slices.Sort(anomalyReasons)
		anomalyReasons = slices.Compact(anomalyReasons)
		data["anomalous"] = true
		data["anomaly_reasons"] = anomalyReasons
	} else {
		data["anomalous"] = false
	}

	w.stats.dyldVariablesFound++
	return w.st.Emit(newRecord(
		dyldEnvironmentModuleName,
		dyldEnvironmentCategory,
		"kangal",
		w.collectedAt,
		source.EventTime,
		source.EventDesc,
		source.SourcePath,
		source.Hostname,
		source.Username,
		data,
	))
}

// addStatus writes the scanned sources and the counters to the status. A
// capped dylib enrichment and a checksum failure are enrichment (R20): they
// are neutral counts and do not set partial.
func (w *dyldEnvironmentWalk) addStatus() {
	st := w.st
	st.Set("dyld_source_types", []string{dyldSourceLaunchd, dyldSourceAppLSEnvironment, dyldSourceShell, dyldSourceLaunchctl})
	st.Set("variables_matched", dyldCollectedVariableList())
	st.Set("launchctl_variables", w.dyldLaunchctlVariableList())
	st.Set("launchctl_scopes", w.launchctlScopes)
	st.Set("app_roots", w.appRoots)
	st.Set("uses_shell_startup_collection", true)
	if w.stats.shellStartupStatus != nil {
		st.Set("shell_startup_status", w.stats.shellStartupStatus)
	}
	st.Add("plist_error_records_emitted", w.stats.plistErrorRecords)
	st.Add("error_records_emitted", w.stats.errorRecords)
	st.Add("launchd_dirs_scanned_count", w.stats.launchdDirsScanned)
	st.Add("launchd_dirs_excluded", w.stats.launchdDirsAbsent)
	st.Add("launchd_plists_checked_count", w.stats.launchdPlistsChecked)
	st.Add("app_roots_scanned_count", w.stats.appRootsScanned)
	st.Add("app_roots_excluded", w.stats.appRootsAbsent)
	st.Add("app_bundles_checked_count", w.stats.appBundlesChecked)
	st.Add("app_info_plists_checked_count", w.stats.appInfoPlistsChecked)
	st.Add("shell_files_checked_count", w.stats.shellFilesChecked)
	st.Add("launchctl_variables_checked_count", w.stats.launchctlVariablesChecked)
	st.Add("launchctl_scopes_checked_count", w.stats.launchctlScopesChecked)
	st.Add("launchctl_getenv_calls_count", w.stats.launchctlGetenvCalls)
	st.Add("launchctl_gui_scopes_excluded", w.stats.launchctlGUIScopesUnavailable)
	st.Add("dyld_variables_emitted", w.stats.dyldVariablesFound)
	st.Add("dylibs_enriched_count", w.stats.dylibsEnriched)
	st.Add("dylib_enrichments_capped_count", w.stats.dylibEnrichmentsCapped)
	st.Add("checksum_failed_count", w.stats.checksumFailed)
	st.Add("malformed_environment_emitted", w.stats.malformedEnvironmentBlocks)
	st.Add("plist_unparsed_count", w.stats.plistUnparsed)
	st.Add("plist_read_errors", w.stats.plistReadErrors)
	st.Add("app_depth_limit_skipped", w.stats.depthSkipped)
	st.Add("shell_truncated_files_skipped", w.stats.shellTruncatedSkipped)
	st.Add("shell_limit_skipped", w.stats.shellLimitSkipped)
	st.Add("shell_symlinks_count", w.stats.shellSymlinks)
	st.Add("shell_non_regular_files_count", w.stats.shellNonRegularFiles)
	st.Add("shell_entries_excluded", 0)
	// The two counters of the macOS protected-path rule are present also
	// when no home was discovered (OUT-4).
	st.Add(collection.DataVaultCounter, 0)
	st.Add(collection.ProtectedByMacOSCounter, 0)
	// A discovery that the context stopped is not a source failure.
	if w.homesDiscovered && !w.discoveryCancelled {
		addHomeDiscovery(st, w.homeIssues)
	}
}

type dyldParsedPath struct {
	Raw             string
	Path            string
	ResolutionError string
}

func pathsToMaps(paths []dyldParsedPath) []map[string]any {
	out := make([]map[string]any, 0, len(paths))
	for _, p := range paths {
		m := map[string]any{"raw": p.Raw}
		if p.Path != "" {
			m["path"] = p.Path
		}
		if p.ResolutionError != "" {
			m["resolution_error"] = p.ResolutionError
		}
		out = append(out, m)
	}
	return out
}

func parseDyldPaths(value, home string) []dyldParsedPath {
	value = stripMatchingQuotes(strings.TrimSpace(value))
	parts := strings.Split(value, ":")
	out := make([]dyldParsedPath, 0, len(parts))
	for _, raw := range parts {
		raw = strings.TrimSpace(raw)
		p := dyldParsedPath{Raw: raw}
		resolved, errMsg := resolveDyldPath(raw, home)
		p.Path = resolved
		p.ResolutionError = errMsg
		out = append(out, p)
	}
	return out
}

func resolveDyldPath(raw, home string) (string, string) {
	path := stripMatchingQuotes(strings.TrimSpace(raw))
	if path == "" {
		return "", "empty path"
	}
	if strings.Contains(path, "$(") || strings.Contains(path, "`") {
		return "", "command substitution cannot be resolved at rest"
	}
	if home != "" {
		path = strings.ReplaceAll(path, "${HOME}", home)
		path = strings.ReplaceAll(path, "$HOME", home)
		if path == "~" {
			path = home
		} else if strings.HasPrefix(path, "~/") {
			path = home + path[1:]
		}
	}
	if strings.Contains(path, "$") {
		return path, "environment variable expansion cannot be resolved at rest"
	}
	if !filepath.IsAbs(path) {
		return path, "relative path cannot be resolved at rest"
	}
	return filepath.Clean(path), ""
}

func dyldPathRole(variable string) string {
	switch variable {
	case "DYLD_INSERT_LIBRARIES":
		return dyldRoleInsertedLibrary
	case "DYLD_LIBRARY_PATH":
		return dyldRoleLibrarySearchPath
	case "DYLD_FRAMEWORK_PATH":
		return dyldRoleFrameworkSearchPath
	case "DYLD_FALLBACK_LIBRARY_PATH":
		return dyldRoleFallbackLibrarySearchPath
	case "DYLD_FALLBACK_FRAMEWORK_PATH":
		return dyldRoleFallbackFrameworkSearchPath
	case "DYLD_VERSIONED_LIBRARY_PATH":
		return dyldRoleVersionedLibrarySearchPath
	case "DYLD_VERSIONED_FRAMEWORK_PATH":
		return dyldRoleVersionedFrameworkSearchPath
	default:
		return ""
	}
}

func isCollectedDyldVariable(variable string) bool {
	return dyldPathRole(variable) != ""
}

func dyldVariableHasPathList(role string) bool {
	switch role {
	case dyldRoleInsertedLibrary,
		dyldRoleLibrarySearchPath,
		dyldRoleFrameworkSearchPath,
		dyldRoleFallbackLibrarySearchPath,
		dyldRoleFallbackFrameworkSearchPath,
		dyldRoleVersionedLibrarySearchPath,
		dyldRoleVersionedFrameworkSearchPath:
		return true
	default:
		return false
	}
}

func (w *dyldEnvironmentWalk) buildDyldDylibInfo(ctx context.Context, path string) (map[string]any, []string) {
	canon := canonicalPath(path)
	data := map[string]any{"path": path}
	if canon != path {
		data["canonical_path"] = canon
	}
	var reasons []string

	fi, err := os.Stat(canon)
	if err != nil {
		data["stat_error"] = err.Error()
		if errors.Is(err, fs.ErrNotExist) {
			reasons = append(reasons, "dylib_missing")
		} else {
			reasons = append(reasons, "dylib_stat_error")
		}
		return data, reasons
	}
	// os.Stat follows links, so the object has source stat.
	file := buildFileMetadata(canon, fi).withSource(collection.FileSourceStat).toMap()
	data["file"] = file
	if !fi.Mode().IsRegular() {
		data["stat_error"] = "path is not a regular file"
		if fi.IsDir() {
			reasons = append(reasons, "dylib_is_directory")
		} else {
			reasons = append(reasons, "dylib_non_regular")
		}
		return data, reasons
	}

	reference, err := w.sha1.Observe(ctx, canon)
	referenceReady := err == nil
	if err == nil {
		var result collection.SHA1Result
		result, err = w.sha1.Digest(ctx, reference)
		if err == nil {
			file["sha1"] = result.Digest
		}
	}
	if collection.CancelledFailure(ctx, err) {
		// A checksum that the cancellation stopped is not a failure (R12).
		return data, reasons
	}
	if err != nil {
		// The SHA-1 only adds context to the dylib record: a failure is
		// enrichment (R20). The record keeps the error text.
		data["checksum_error"] = err.Error()
		w.stats.checksumFailed++
		w.st.Issue(collection.Issue{Kind: "enrichment", Path: canon, Error: err.Error()})
		reasons = append(reasons, "dylib_checksum_error")
	}
	if err := ctx.Err(); err != nil {
		return data, reasons
	}

	var signing signedInfo
	var notarization notarizationInfo
	if referenceReady {
		signingResult, signingErr := w.codeSign.Inspect(ctx, reference)
		signing = signedInfoFromResult(signingResult, signingErr)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return data, reasons
		}
		assessmentTarget, isBundle := notarizationAssessmentTarget(reference.Path)
		var notarizationResult collection.NotarizationResult
		var notarizationErr error
		if isBundle {
			notarizationResult, notarizationErr = w.notarization.AssessBundle(
				ctx,
				assessmentTarget,
				collection.NotarizationAssessmentExecute,
			)
		} else {
			notarizationResult, notarizationErr = w.notarization.Assess(
				ctx,
				reference,
				collection.NotarizationAssessmentExecute,
			)
		}
		if notarizationResult.AssessmentTarget == "" {
			notarizationResult.AssessmentTarget = assessmentTarget
		}
		notarization = notarizationInfoFromResult(notarizationResult, notarizationErr)
	} else {
		signing.Error = "file observation failed; signing assessment skipped"
		notarization.Error = "file observation failed; notarization assessment skipped"
	}
	if err := ctx.Err(); err != nil {
		return data, reasons
	}
	data["signing"] = signing.toMap()
	data["notarization"] = notarization.toMap()
	if !signing.Signed {
		reasons = append(reasons, "dylib_unsigned")
	}
	if notarization.confirmedNotNotarized() {
		reasons = append(reasons, "dylib_not_notarized")
	}

	return data, reasons
}

func environmentMapFromAny(v any) (map[string]any, bool, bool) {
	if v == nil {
		return nil, false, false
	}
	switch t := v.(type) {
	case map[string]any:
		return t, true, false
	default:
		return nil, false, true
	}
}

func dyldVariablesFromEnvironment(env map[string]any) []dyldVariableMatch {
	out := make([]dyldVariableMatch, 0, len(env))
	seen := map[string]struct{}{}
	for _, key := range dyldCollectedVariables {
		value := env[key]
		if value == nil {
			continue
		}
		valueText := dyldStringFromAny(value)
		out = append(out, dyldVariableMatch{
			Name:      key,
			Value:     value,
			ValueText: valueText,
			ValueType: fmt.Sprintf("%T", value),
			PathRole:  dyldPathRole(key),
		})
		seen[key] = struct{}{}
	}
	var extraKeys []string
	for key := range env {
		if !strings.HasPrefix(key, "DYLD_") {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		extraKeys = append(extraKeys, key)
	}
	slices.Sort(extraKeys)
	for _, key := range extraKeys {
		value := env[key]
		out = append(out, dyldVariableMatch{
			Name:      key,
			Value:     value,
			ValueText: dyldStringFromAny(value),
			ValueType: fmt.Sprintf("%T", value),
			PathRole:  dyldRoleNonPathVariable,
		})
	}
	return out
}

func dyldStringFromAny(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case fmt.Stringer:
		return t.String()
	default:
		return fmt.Sprint(t)
	}
}

type dyldShellAssignment struct {
	Variable string
	Value    string
	Raw      string
}

var (
	dyldShellAssignRe       = regexp.MustCompile(`(?m)(?:^|[;&|])[[:space:]]*(?:export[[:space:]]+)?(DYLD_[A-Za-z0-9_]+)=("[^"]*"|'[^']*'|[^[:space:];&|<>()]+)`)
	dyldShellLaunchctlSetRe = regexp.MustCompile(`(?m)(?:^|[;&|])[[:space:]]*launchctl[[:space:]]+setenv[[:space:]]+(DYLD_[A-Za-z0-9_]+)[[:space:]]+("[^"]*"|'[^']*'|[^[:space:];&|<>()]+)`)
)

func parseDyldShellAssignments(content []byte) []dyldShellAssignment {
	var out []dyldShellAssignment
	for _, match := range dyldShellAssignRe.FindAllSubmatch(content, -1) {
		variable, value := string(match[1]), string(match[2])
		out = append(out, dyldShellAssignment{
			Variable: variable,
			Value:    value,
			Raw:      variable + "=" + value,
		})
	}
	for _, match := range dyldShellLaunchctlSetRe.FindAllSubmatch(content, -1) {
		variable, value := string(match[1]), string(match[2])
		out = append(out, dyldShellAssignment{
			Variable: variable,
			Value:    value,
			Raw:      "launchctl setenv " + variable + " " + value,
		})
	}
	return out
}

// addShellStartupFileIssue records a shell startup file whose content the
// DYLD check cannot read. This module has no record for the file, so the
// file is a failed source (collection_error, A10). The nested record keeps
// the file evidence.
func (w *dyldEnvironmentWalk) addShellStartupFileIssue(ctx context.Context, r types.Record, contentErr error) error {
	errMsg := "shell startup content unavailable; DYLD assignments cannot be inspected"
	if readErr, ok := r.Data["read_error"].(string); ok && readErr != "" {
		errMsg = readErr
	}
	if contentErr != nil {
		errMsg = contentErr.Error()
	}
	log.Debug().Str("path", r.SourcePath).Err(contentErr).Msg("dyld_environment: shell startup content unavailable; DYLD assignments cannot be inspected")
	return w.shellFileFailure(ctx, r, "read", errors.New(errMsg))
}

// shellFileFailure records a shell startup file that the DYLD check cannot
// inspect as a failed source. The collection_error record keeps the account
// and the descriptive keys of the nested record (R10).
func (w *dyldEnvironmentWalk) shellFileFailure(ctx context.Context, r types.Record, stage string, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if emitErr := w.st.Fail(collection.Failure{Source: r.SourcePath, Path: r.SourcePath, Stage: stage, Err: err, Username: r.Username, Fields: shellFileFields(r)}); emitErr != nil {
		return emitErr
	}
	w.stats.errorRecords++
	return nil
}

// shellNotReadByDesign returns symbolic_link or non_regular_file when the
// nested shell startup record is a complete record of an entry that the
// nested scan does not read by design. It returns "" otherwise, for example
// for a link whose target the nested scan cannot resolve (evidence_partial).
func shellNotReadByDesign(data map[string]any) string {
	if boolFromAny(data["evidence_partial"]) {
		return ""
	}
	if _, ok := data["content_raw"]; ok {
		return ""
	}
	if _, ok := data["content_base64"]; ok {
		return ""
	}
	issues, _ := data["integrity_issues"].([]string)
	for _, issue := range []string{"symbolic_link", "non_regular_file"} {
		if slices.Contains(issues, issue) {
			return issue
		}
	}
	return ""
}

func shellRecordContent(data map[string]any) ([]byte, bool, error) {
	if raw, ok := data["content_raw"].(string); ok {
		return []byte(raw), true, nil
	}
	if encoded, ok := data["content_base64"].(string); ok {
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err == nil {
			return decoded, true, nil
		}
		return nil, false, fmt.Errorf("shell startup content_base64 decode failed: %w", err)
	}
	return nil, false, errors.New("shell startup record missing both content_raw and content_base64")
}

func cloneMapAny(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = cloneAny(v)
	}
	return out
}

func cloneAny(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return cloneMapAny(t)
	case []map[string]any:
		out := make([]map[string]any, len(t))
		for i, item := range t {
			out[i] = cloneMapAny(item)
		}
		return out
	case []string:
		return slices.Clone(t)
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = cloneAny(item)
		}
		return out
	default:
		return v
	}
}

func resolveLaunchctlEnvironmentVariable(ctx context.Context, scope dyldLaunchctlScope, variable string) (string, error) {
	callCtx, cancel := context.WithTimeout(ctx, launchctlTimeout)
	defer cancel()
	args := []string{"getenv", variable}
	if strings.HasPrefix(scope.Name, "gui/") {
		args = []string{"asuser", strconv.FormatUint(scope.UID, 10), "launchctl", "getenv", variable}
	}
	cmd := launchctlCommand(callCtx, args...)
	output, err := cmd.CombinedOutput()
	value := strings.TrimSpace(string(output))
	if err != nil {
		if strings.HasPrefix(scope.Name, "gui/") && isLaunchctlScopeUnavailable(value) {
			return value, fmt.Errorf("%w: launchctl %s getenv %s: %v: %s", errDyldLaunchctlScopeUnavailable, scope.Name, variable, err, value)
		}
		scopeText := scope.Name
		if scopeText == "" {
			scopeText = "current_bootstrap"
		}
		if value != "" {
			return value, fmt.Errorf("launchctl %s getenv %s: %w: %s", scopeText, variable, err, value)
		}
		return value, fmt.Errorf("launchctl %s getenv %s: %w", scopeText, variable, err)
	}
	return value, nil
}

func isLaunchctlScopeUnavailable(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "could not find domain") ||
		strings.Contains(lower, "no such process") ||
		strings.Contains(lower, "bootstrap failed") ||
		strings.Contains(lower, "domain does not exist")
}

func (w *dyldEnvironmentWalk) dyldLaunchctlVariableList() []string {
	if len(w.overrides.launchctlVariables) > 0 {
		out := make([]string, 0, len(w.overrides.launchctlVariables))
		seen := map[string]struct{}{}
		for _, variable := range w.overrides.launchctlVariables {
			if !isCollectedDyldVariable(variable) {
				continue
			}
			if _, ok := seen[variable]; ok {
				continue
			}
			seen[variable] = struct{}{}
			out = append(out, variable)
		}
		return out
	}
	return dyldCollectedVariableList()
}

func (w *dyldEnvironmentWalk) dyldLaunchctlScopeList(ctx context.Context) ([]dyldLaunchctlScope, error) {
	if len(w.overrides.launchctlScopes) > 0 {
		return slices.Clone(w.overrides.launchctlScopes), nil
	}
	homes, err := w.homes(ctx)
	if err != nil {
		return nil, err
	}
	scopes := []dyldLaunchctlScope{{Name: "current_bootstrap"}}
	for _, uh := range homes {
		if uh.UID == 0 {
			continue
		}
		// The gui domain is a UID fact; the account name comes from the
		// directory service ("" for a home with no account, ACQ-6); the
		// current user's fallback home keeps its account-database name (D6).
		scopes = append(scopes, dyldLaunchctlScope{
			Name: fmt.Sprintf("gui/%d", uh.UID),
			UID:  uh.UID,
			Home: uh.Home,
			User: uh.Username,
		})
	}
	return scopes, nil
}

func dyldLaunchctlScopeNames(scopes []dyldLaunchctlScope) []string {
	names := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		names = append(names, scope.Name)
	}
	return names
}

func dyldCollectedVariableList() []string {
	return slices.Clone(dyldCollectedVariables)
}

func dedupeCleanPaths(paths []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, path := range paths {
		if path == "" {
			continue
		}
		path = filepath.Clean(path)
		if _, ok := seen[path]; ok {
			continue
		}
		seen[path] = struct{}{}
		out = append(out, path)
	}
	return out
}

func pathDepth(root, path string) int {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." {
		return 0
	}
	return strings.Count(rel, string(os.PathSeparator)) + 1
}
