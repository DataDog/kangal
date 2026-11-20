// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package packages

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- SHA-1 is the required forensic evidence contract.
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	npmModuleName              = "npm_packages"
	npmModuleCategory          = "packages"
	npmPackageRecordKind       = "package"
	npmManifestName            = "package.json"
	npmManifestRetainedBytes   = 8 << 20
	npmManifestReadBufferBytes = 64 << 10
	npmNameCacheCapacity       = 1024
	npmUsernameCacheCapacity   = 256
	npmInstalledByNameBytes    = 4 << 10
	npmRequiredCandidateFields = collection.FilesystemMetadataDevice | collection.FilesystemMetadataInode
	npmTimestampDirectory      = "directory"
	npmTimestampObservedEntry  = "observed filesystem entry"
)

var (
	npmFstat           = unix.Fstat
	npmLstat           = unix.Lstat
	npmReadlink        = os.Readlink
	npmFileClose       = (*os.File).Close
	npmDescriptorClose = unix.Close

	npmParentDirectoryPostFstat = unix.Fstat
	npmCandidatePostFstat       = unix.Fstat
	npmCandidatePostLstat       = unix.Lstat
	npmCandidatePostReadlink    = os.Readlink
)

type module struct{}

var _ registry.Module = module{}

func (module) Name() string        { return npmModuleName }
func (module) Description() string { return "Enumerate global and local npm packages" }
func (module) Category() string    { return npmModuleCategory }

func (module) Plan() collection.ModulePlan {
	return collection.ModulePlan{
		Filesystem: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests},
	}
}

func init() { registry.Register(module{}) }

type npmStats struct {
	candidates         int
	evidenceRecords    int
	packageRecords     int
	partialRecords     int
	observationErrors  int
	anchors            int
	scopeContainers    int
	unexpandedPkgLinks int
	symlinks           int
	nonRegular         int
	openErrors         int
	readErrors         int
	parseErrors        int
	validationErrors   int
	integrityErrors    int
	truncatedManifests int
	parentLookupErrors int
}

type npmOutcome struct {
	record            types.Record
	packageRecord     bool
	partial           bool
	observationError  bool
	anchor            bool
	scopeContainer    bool
	unexpandedPkgLink bool
	symlink           bool
	nonRegular        bool
	openError         bool
	readError         bool
	parseError        bool
	validationError   bool
	integrityError    bool
	truncated         bool
	parentLookupError bool
}

func (s *npmStats) apply(outcome npmOutcome) {
	if outcome.packageRecord {
		s.packageRecords++
	}
	if outcome.partial {
		s.partialRecords++
	}
	if outcome.observationError {
		s.observationErrors++
	}
	if outcome.anchor {
		s.anchors++
	}
	if outcome.scopeContainer {
		s.scopeContainers++
	}
	if outcome.unexpandedPkgLink {
		s.unexpandedPkgLinks++
	}
	if outcome.symlink {
		s.symlinks++
	}
	if outcome.nonRegular {
		s.nonRegular++
	}
	if outcome.openError {
		s.openErrors++
	}
	if outcome.readError {
		s.readErrors++
	}
	if outcome.parseError {
		s.parseErrors++
	}
	if outcome.validationError {
		s.validationErrors++
	}
	if outcome.integrityError {
		s.integrityErrors++
	}
	if outcome.truncated {
		s.truncatedManifests++
	}
	if outcome.parentLookupError {
		s.parentLookupErrors++
	}
}

// Stream consumes package-directory candidates from the shared Darwin walker.
// It keeps no candidate catalog and performs no fallback filesystem walk. The
// last record is always the collection_status record, except after a sink
// failure.
func (m module) Stream(ctx context.Context, run *collection.Run, emit func(types.Record) error) error {
	log.Debug().Str("module", m.Name()).Msg("npm_packages: starting collection")
	snapshot := collection.Snapshot{}
	if run != nil {
		snapshot = run.Snapshot()
	}
	hostname := snapshot.Hostname()
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:       npmModuleName,
		Category:     npmModuleCategory,
		Hostname:     hostname,
		CollectionID: snapshot.CollectionID(),
	}, emit)
	stats := &npmStats{}
	if ctx.Err() != nil {
		return finishNPM(ctx, st, stats, nil)
	}
	handle, err := run.Filesystem(m.Name())
	if err != nil {
		return npmSourceFailure(ctx, st, stats, hostname, "acquire: "+err.Error(), err)
	}

	installedByNames := newNPMBoundedCache[npmInstalledByCacheEntry](npmNameCacheCapacity)
	usernames := newNPMBoundedCache[string](npmUsernameCacheCapacity)
	summary, consumeErr := handle.Consume(ctx, collection.FilesystemCallbacks{Candidate: func(candidate collection.FilesystemCandidate) error {
		if err := context.Cause(ctx); err != nil {
			return err
		}
		stats.candidates++
		outcome, err := inspectNPMCandidate(ctx, candidate, hostname, installedByNames, usernames)
		if err != nil {
			return err
		}
		stats.apply(outcome)
		if outcome.partial {
			log.Debug().Str("path", candidate.Path()).Msg("npm_packages: captured partial candidate evidence")
		}
		if err := st.Emit(outcome.record); err != nil {
			return err
		}
		stats.evidenceRecords++
		return nil
	}})
	st.AddFilesystemSummary(summary)

	var sinkErr *collection.SinkError
	if errors.As(consumeErr, &sinkErr) || ctx.Err() != nil {
		return finishNPM(ctx, st, stats, consumeErr)
	}
	if consumeErr != nil {
		return npmSourceFailure(ctx, st, stats, hostname, "consume: "+consumeErr.Error(), consumeErr)
	}
	// AddFilesystemSummary wrote the prepare and walk errors to
	// source_errors. Each one also gets a collection_error record.
	for _, text := range npmFilesystemSummaryErrors(summary) {
		if err := st.Emit(npmCollectionErrorRecord(hostname, text)); err != nil {
			return finishNPM(ctx, st, stats, err)
		}
	}
	log.Debug().Int("candidates_count", stats.candidates).Int("packages_emitted", stats.packageRecords).
		Int("evidence_partial_emitted", stats.partialRecords).Msg("npm_packages: collection complete")
	return finishNPM(ctx, st, stats, nil)
}

// npmSourceFailure records a failed stage of the shared filesystem source. It
// writes text to source_errors["filesystem"], emits one collection_error
// record and then the status record. The module result is sourceErr.
func npmSourceFailure(ctx context.Context, st *collection.Status, stats *npmStats, hostname, text string, sourceErr error) error {
	log.Debug().Err(sourceErr).Msg("npm_packages: filesystem source failed")
	st.SourceError("filesystem", text)
	if err := st.Emit(npmCollectionErrorRecord(hostname, text)); err != nil {
		return finishNPM(ctx, st, stats, err)
	}
	return finishNPM(ctx, st, stats, sourceErr)
}

// npmFilesystemSummaryErrors returns the prepare and walk errors of the shared
// walker summary, with the same text as in source_errors.
func npmFilesystemSummaryErrors(summary collection.FilesystemSummary) []string {
	var texts []string
	if summary.PrepareError != "" {
		texts = append(texts, "prepare: "+summary.PrepareError)
	}
	if summary.WalkError != "" {
		texts = append(texts, "walk: "+summary.WalkError)
	}
	return texts
}

// npmCollectionErrorRecord is the collection_error record of a failed
// filesystem source stage.
func npmCollectionErrorRecord(hostname, text string) types.Record {
	now := time.Now().UTC()
	return types.Record{Module: npmModuleName, Category: npmModuleCategory, Hostname: hostname, Collected: now,
		EventTime: now, EventTimeDesc: "collection_time (source error)", Tool: "kangal", ToolVersion: types.Version,
		Data: map[string]any{"record_kind": collection.ErrorRecordKind, "source": "filesystem", "error": text}}
}

// finishNPM adds the module counters and writes the status record.
func finishNPM(ctx context.Context, st *collection.Status, stats *npmStats, err error) error {
	for _, counter := range []struct {
		name  string
		value int
	}{
		{"candidates_count", stats.candidates},
		{"evidence_emitted", stats.evidenceRecords},
		{"packages_emitted", stats.packageRecords},
		{"evidence_partial_emitted", stats.partialRecords},
		{"observation_errors", stats.observationErrors},
		{"anchors_emitted", stats.anchors},
		{"scope_containers_emitted", stats.scopeContainers},
		{"unexpanded_package_links_emitted", stats.unexpandedPkgLinks},
		{"symlinks_emitted", stats.symlinks},
		{"non_regular_emitted", stats.nonRegular},
		{"open_errors", stats.openErrors},
		{"read_errors", stats.readErrors},
		{"parse_errors", stats.parseErrors},
		{"validation_errors", stats.validationErrors},
		{"integrity_errors", stats.integrityErrors},
		{"truncated_manifests_skipped", stats.truncatedManifests},
		{"installed_by_lookup_errors", stats.parentLookupErrors},
	} {
		st.Add(counter.name, counter.value)
	}
	return st.Finish(ctx, err)
}

type npmBoundedCache[T any] struct {
	values   map[string]T
	order    []string
	next     int
	capacity int
}

func newNPMBoundedCache[T any](capacity int) *npmBoundedCache[T] {
	return &npmBoundedCache[T]{
		values:   make(map[string]T, capacity),
		order:    make([]string, 0, capacity),
		capacity: capacity,
	}
}

func (c *npmBoundedCache[T]) get(key string) (T, bool) {
	value, ok := c.values[key]
	return value, ok
}

func (c *npmBoundedCache[T]) put(key string, value T) {
	if key == "" || c.capacity <= 0 {
		return
	}
	if _, ok := c.values[key]; ok {
		c.values[key] = value
		return
	}
	if len(c.order) < c.capacity {
		c.order = append(c.order, key)
	} else {
		delete(c.values, c.order[c.next])
		c.order[c.next] = key
		c.next = (c.next + 1) % c.capacity
	}
	c.values[key] = value
}

type npmInstalledByCacheEntry struct {
	name      string
	errorText string
}

type npmPackageAccess struct {
	displayPath        string
	directory          *os.File
	directoryBefore    collection.FileIdentity
	candidateFile      *os.File
	candidateBefore    collection.FileIdentity
	anchor             bool
	symlink            bool
	symlinkTarget      string
	resolvedTargetPath string
}

func (a *npmPackageAccess) close() error {
	if a == nil {
		return nil
	}
	var errs []error
	if a.directory != nil {
		if err := npmFileClose(a.directory); err != nil {
			errs = append(errs, fmt.Errorf("close package directory: %w", err))
		}
	}
	if a.candidateFile != nil && a.candidateFile != a.directory {
		if err := npmFileClose(a.candidateFile); err != nil {
			errs = append(errs, fmt.Errorf("close candidate directory: %w", err))
		}
	}
	return errors.Join(errs...)
}

func npmCloseFileError(file *os.File, description string) error {
	if err := npmFileClose(file); err != nil {
		return fmt.Errorf("close %s: %w", description, err)
	}
	return nil
}

func npmCloseDescriptorError(fd int, description string) error {
	if err := npmDescriptorClose(fd); err != nil {
		return fmt.Errorf("close %s: %w", description, err)
	}
	return nil
}

func inspectNPMCandidate(
	ctx context.Context,
	candidate collection.FilesystemCandidate,
	hostname string,
	names *npmBoundedCache[npmInstalledByCacheEntry],
	usernames *npmBoundedCache[string],
) (npmOutcome, error) {
	data := map[string]any{
		"record_kind":            npmPackageRecordKind,
		"filesystem_observation": candidate.ObservationData(),
		"path_installed":         candidate.Path(),
		"evidence_partial":       false,
	}
	outcome := npmOutcome{
		observationError: candidate.ObservationError() != "",
		symlink:          candidate.Type()&fs.ModeSymlink != 0,
	}
	if candidate.ObservationError() != "" {
		data["observation_error"] = candidate.ObservationError()
		data["evidence_partial"] = true
		outcome.partial = true
	}

	anchor := candidate.Name() == "node_modules" && candidate.Path() != candidate.Root()
	outcome.anchor = anchor
	if anchor {
		data["discovery_role"] = "local_node_modules_anchor"
		data["node_modules_path"] = candidate.Path()
	} else {
		data["discovery_role"] = "package_directory"
	}
	if npmIsNonDirectoryScopeContainer(candidate) {
		return npmScopeContainerOutcome(candidate, hostname, data, outcome), nil
	}
	if !anchor && candidate.Type()&fs.ModeSymlink != 0 {
		data["target_packages_unexpanded"] = true
		data["evidence_partial"] = true
		outcome.unexpandedPkgLink = true
		outcome.partial = true
	}
	if !candidate.Metadata().Has(npmRequiredCandidateFields) {
		outcome.observationError = true
		return npmPlaceholder(candidate, hostname, data, outcome, "observation_error", npmIncompleteObservationError(candidate)), nil
	}

	access, field, err := openNPMPackageCandidate(candidate, anchor)
	if err != nil {
		switch field {
		case "integrity_error":
			outcome.integrityError = true
		case "non_regular_reason":
			outcome.nonRegular = true
		default:
			outcome.openError = true
		}
		return npmPlaceholder(candidate, hostname, data, outcome, field, err.Error()), nil
	}
	data["path_installed"] = access.displayPath
	if access.symlink {
		outcome.symlink = true
		data["symlink"] = true
		data["symlink_target"] = access.symlinkTarget
		data["resolved_package_path"] = access.resolvedTargetPath
		data["target_followed"] = true
	}
	addNPMDirectoryMetadata(data, access.directoryBefore)
	username := npmUsername(access.directoryBefore.UID, usernames)

	isDependency, installedByPath := npmDependencyContext(candidate, anchor)
	data["is_dependency"] = isDependency
	data["installed_by"] = ""
	if isDependency {
		installedBy, lookupErr := npmInstalledByName(ctx, installedByPath, npmPackageNameFromPath(installedByPath), names)
		data["installed_by"] = installedBy
		if lookupErr != nil {
			data["installed_by_lookup_error"] = lookupErr.Error()
			data["evidence_partial"] = true
			outcome.partial = true
			outcome.parentLookupError = true
		}
	}

	readResult, manifestBefore, manifestAfter, readErr := readNPMManifest(ctx, access.directory)
	if cause := context.Cause(ctx); cause != nil {
		return npmOutcome{}, errors.Join(cause, readErr, access.close())
	}
	if errors.Is(readErr, context.Canceled) || errors.Is(readErr, context.DeadlineExceeded) {
		return npmOutcome{}, errors.Join(readErr, access.close())
	}
	data["manifest_path"] = filepath.Join(access.displayPath, npmManifestName)
	data["manifest_bytes"] = readResult.bytesRead
	if readResult.sha1 != "" {
		data["manifest_sha1"] = readResult.sha1
	}
	if readResult.truncated {
		data["manifest_truncated"] = true
		data["manifest_retained_bytes"] = len(readResult.retained)
		addNPMManifestRaw(data, readResult.retained)
		data["evidence_partial"] = true
		outcome.partial, outcome.truncated = true, true
	}
	if readErr != nil {
		data["read_error"] = readErr.Error()
		addNPMManifestRaw(data, readResult.retained)
		data["evidence_partial"] = true
		outcome.partial, outcome.readError = true, true
	}

	integrityIssues := make([]string, 0)
	if !manifestBefore.IsZero() && !manifestAfter.IsZero() {
		integrityIssues = append(integrityIssues, npmPrefixIssues("manifest_", npmFileIdentityIssues(manifestBefore, manifestAfter, false))...)
	}
	var directoryAfter unix.Stat_t
	if err := npmFstat(int(access.directory.Fd()), &directoryAfter); err != nil {
		data["directory_post_stat_error"] = fmt.Sprintf(
			"fstat opened package directory %q after manifest read: %v",
			access.displayPath,
			err,
		)
		integrityIssues = append(integrityIssues, "directory_post_stat_failed")
	} else {
		integrityIssues = append(integrityIssues, npmPrefixIssues("directory_", npmFileIdentityIssues(access.directoryBefore, npmIdentityFromStat(directoryAfter), true))...)
	}
	candidateIssues, candidateErrorField, candidateError := npmCandidatePostReadIssues(candidate, access)
	integrityIssues = append(integrityIssues, candidateIssues...)
	if candidateErrorField != "" {
		data[candidateErrorField] = candidateError
	}
	if closeErr := access.close(); closeErr != nil {
		data["close_error"] = closeErr.Error()
		data["evidence_partial"] = true
		outcome.partial, outcome.readError = true, true
	}
	if len(integrityIssues) > 0 {
		data["integrity_error"] = "package candidate changed during collection"
		data["integrity_issues"] = integrityIssues
		data["evidence_partial"] = true
		outcome.partial, outcome.integrityError = true, true
	}

	if readErr == nil && !readResult.truncated {
		raw, err := decodeNPMManifest(readResult.retained)
		if err != nil {
			data["parse_error"] = err.Error()
			addNPMManifestRaw(data, readResult.retained)
			data["evidence_partial"] = true
			outcome.partial, outcome.parseError = true, true
		} else {
			addNPMManifestData(data, raw)
			name, nameOK := raw["name"].(string)
			version, versionOK := raw["version"].(string)
			var validation []string
			if !nameOK || name == "" {
				validation = append(validation, "package name is missing or is not a non-empty string")
			}
			if !versionOK || version == "" {
				validation = append(validation, "package version is missing or is not a non-empty string")
			}
			if len(validation) > 0 {
				data["validation_errors"] = validation
				data["evidence_partial"] = true
				outcome.partial, outcome.validationError = true, true
			} else {
				var cacheErr error
				if outcome.integrityError {
					cacheErr = fmt.Errorf("parent package candidate %q failed integrity validation", access.displayPath)
				}
				_, _ = cacheNPMObservedInstalledByName(
					names,
					access.displayPath,
					npmPackageNameFromPath(access.displayPath),
					name,
					cacheErr,
				)
				outcome.packageRecord = true
			}
		}
	}
	outcome.record = npmRecord(hostname, username, access.displayPath, access.directoryBefore, true, true, npmTimestampDirectory, data)
	return outcome, nil
}

func npmIsNonDirectoryScopeContainer(candidate collection.FilesystemCandidate) bool {
	return !candidate.Type().IsDir() &&
		strings.HasPrefix(candidate.Name(), "@") &&
		len(candidate.Name()) > 1 &&
		filepath.Base(filepath.Dir(candidate.Path())) == "node_modules"
}

func npmScopeContainerOutcome(
	candidate collection.FilesystemCandidate,
	hostname string,
	data map[string]any,
	outcome npmOutcome,
) npmOutcome {
	data["discovery_role"] = "scope_container"
	data["target_followed"] = false
	data["scope_packages_unexpanded"] = true
	data["non_regular_reason"] = "scope container is not a directory; packages under it were not expanded"
	outcome.scopeContainer = true
	outcome.nonRegular = true
	outcome.partial = true
	if candidate.Type()&fs.ModeSymlink != 0 {
		data["symlink"] = true
		if target := candidate.SymlinkTarget(); target != "" {
			data["symlink_target"] = target
		}
	}
	if !candidate.Metadata().Has(npmRequiredCandidateFields) {
		outcome.observationError = true
		return npmPlaceholder(
			candidate,
			hostname,
			data,
			outcome,
			"observation_error",
			npmIncompleteObservationError(candidate),
		)
	}
	return npmPlaceholder(
		candidate,
		hostname,
		data,
		outcome,
		"non_regular_reason",
		data["non_regular_reason"].(string),
	)
}

func openNPMPackageCandidate(candidate collection.FilesystemCandidate, anchor bool) (*npmPackageAccess, string, error) {
	if candidate.Type()&fs.ModeSymlink != 0 {
		if anchor {
			return nil, "non_regular_reason", fmt.Errorf("local node_modules anchor is a symlink")
		}
		return openNPMSymlinkPackage(candidate)
	}
	if !candidate.Type().IsDir() {
		return nil, "non_regular_reason", fmt.Errorf("candidate is not a directory")
	}
	candidateFile, identity, err := openNPMDirectory(candidate.Path())
	if err != nil {
		return nil, "open_error", err
	}
	if issues := npmFilesystemMetadataIssues(candidate.Metadata(), identity, true); len(issues) > 0 {
		integrityErr := fmt.Errorf("candidate identity changed before read: %s", strings.Join(issues, ", "))
		closeErr := npmCloseFileError(candidateFile, fmt.Sprintf("changed candidate directory %q", candidate.Path()))
		return nil, "integrity_error", errors.Join(integrityErr, closeErr)
	}
	access := &npmPackageAccess{displayPath: candidate.Path(), directory: candidateFile, directoryBefore: identity,
		candidateFile: candidateFile, candidateBefore: identity, anchor: anchor}
	if !anchor {
		return access, "", nil
	}
	parentFD, err := unix.Openat(int(candidateFile.Fd()), "..", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		openErr := fmt.Errorf("open package directory from node_modules anchor: %w", err)
		return nil, "open_error", errors.Join(openErr, access.close())
	}
	parent := os.NewFile(uintptr(parentFD), filepath.Dir(candidate.Path()))
	if parent == nil {
		wrapperErr := fmt.Errorf("create package directory descriptor wrapper")
		parentCloseErr := npmCloseDescriptorError(parentFD, "package directory descriptor")
		return nil, "open_error", errors.Join(wrapperErr, parentCloseErr, access.close())
	}
	var stat unix.Stat_t
	if err := npmFstat(parentFD, &stat); err != nil {
		statErr := fmt.Errorf("stat package directory from node_modules anchor: %w", err)
		parentCloseErr := npmCloseFileError(parent, fmt.Sprintf("package directory %q", filepath.Dir(candidate.Path())))
		return nil, "open_error", errors.Join(statErr, parentCloseErr, access.close())
	}
	access.displayPath, access.directory, access.directoryBefore = filepath.Dir(candidate.Path()), parent, npmIdentityFromStat(stat)
	return access, "", nil
}

func openNPMSymlinkPackage(candidate collection.FilesystemCandidate) (*npmPackageAccess, string, error) {
	var before unix.Stat_t
	if err := npmLstat(candidate.Path(), &before); err != nil {
		return nil, "symlink_resolution_error", fmt.Errorf("inspect package symlink: %w", err)
	}
	beforeIdentity := npmIdentityFromStat(before)
	issues := npmFilesystemMetadataIssues(candidate.Metadata(), beforeIdentity, false)
	if uint32(before.Mode)&uint32(unix.S_IFMT) != uint32(unix.S_IFLNK) {
		issues = append(issues, "entry_type_changed")
	}
	if len(issues) > 0 {
		return nil, "integrity_error", fmt.Errorf("package symlink changed before resolution: %s", strings.Join(issues, ", "))
	}
	linkText, err := npmReadlink(candidate.Path())
	if err != nil {
		return nil, "symlink_resolution_error", fmt.Errorf("read package symlink: %w", err)
	}
	if candidate.SymlinkTarget() != "" && linkText != candidate.SymlinkTarget() {
		return nil, "integrity_error", fmt.Errorf("package symlink target changed before resolution")
	}
	resolved, err := filepath.EvalSymlinks(candidate.Path())
	if err != nil {
		return nil, "symlink_resolution_error", fmt.Errorf("resolve package symlink: %w", err)
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return nil, "symlink_resolution_error", fmt.Errorf("make resolved package path absolute: %w", err)
	}
	resolved = filepath.Clean(resolved)
	directory, identity, err := openNPMDirectory(resolved)
	if err != nil {
		return nil, "symlink_resolution_error", fmt.Errorf("open resolved package directory: %w", err)
	}
	return &npmPackageAccess{displayPath: candidate.Path(), directory: directory, directoryBefore: identity,
		candidateBefore: beforeIdentity, symlink: true, symlinkTarget: linkText, resolvedTargetPath: resolved}, "", nil
}

func openNPMDirectory(path string) (*os.File, collection.FileIdentity, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, collection.FileIdentity{}, fmt.Errorf("open directory with no-follow: %w", err)
	}
	directory := os.NewFile(uintptr(fd), path)
	if directory == nil {
		wrapperErr := fmt.Errorf("create directory descriptor wrapper")
		return nil, collection.FileIdentity{}, errors.Join(wrapperErr, npmCloseDescriptorError(fd, fmt.Sprintf("directory descriptor for %q", path)))
	}
	var stat unix.Stat_t
	if err := npmFstat(fd, &stat); err != nil {
		return nil, collection.FileIdentity{}, errors.Join(
			fmt.Errorf("stat opened directory: %w", err),
			npmCloseFileError(directory, fmt.Sprintf("directory %q after stat failure", path)),
		)
	}
	if uint32(stat.Mode)&uint32(unix.S_IFMT) != uint32(unix.S_IFDIR) {
		return nil, collection.FileIdentity{}, errors.Join(
			fmt.Errorf("opened path is not a directory"),
			npmCloseFileError(directory, fmt.Sprintf("non-directory path %q", path)),
		)
	}
	return directory, npmIdentityFromStat(stat), nil
}

type npmManifestReadResult struct {
	retained  []byte
	bytesRead int64
	sha1      string
	truncated bool
}

func readNPMManifest(ctx context.Context, directory *os.File) (npmManifestReadResult, collection.FileIdentity, collection.FileIdentity, error) {
	var result npmManifestReadResult
	fd, err := unix.Openat(int(directory.Fd()), npmManifestName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return result, collection.FileIdentity{}, collection.FileIdentity{}, fmt.Errorf("open package.json relative to package directory: %w", err)
	}
	manifest := os.NewFile(uintptr(fd), npmManifestName)
	if manifest == nil {
		wrapperErr := fmt.Errorf("create package.json descriptor wrapper")
		return result, collection.FileIdentity{}, collection.FileIdentity{}, errors.Join(
			wrapperErr,
			npmCloseDescriptorError(fd, "package.json descriptor"),
		)
	}
	var before unix.Stat_t
	if err := npmFstat(fd, &before); err != nil {
		return result, collection.FileIdentity{}, collection.FileIdentity{}, errors.Join(
			fmt.Errorf("stat opened package.json: %w", err),
			npmCloseFileError(manifest, "package.json after initial stat failure"),
		)
	}
	beforeIdentity := npmIdentityFromStat(before)
	if uint32(before.Mode)&uint32(unix.S_IFMT) != uint32(unix.S_IFREG) {
		return result, beforeIdentity, collection.FileIdentity{}, errors.Join(
			fmt.Errorf("opened package.json is not a regular file"),
			npmCloseFileError(manifest, "non-regular package.json"),
		)
	}
	hasher := sha1.New() // #nosec G401 -- SHA-1 is the required forensic evidence contract.
	buffer := make([]byte, npmManifestReadBufferBytes)
	for {
		if err := context.Cause(ctx); err != nil {
			return result, beforeIdentity, collection.FileIdentity{}, errors.Join(
				err,
				npmCloseFileError(manifest, "package.json after canceled read"),
			)
		}
		count, readErr := manifest.Read(buffer)
		if count > 0 {
			chunk := buffer[:count]
			_, _ = hasher.Write(chunk)
			result.bytesRead += int64(count)
			remaining := npmManifestRetainedBytes - len(result.retained)
			if remaining > 0 {
				if count < remaining {
					remaining = count
				}
				result.retained = append(result.retained, chunk[:remaining]...)
			}
			result.truncated = result.bytesRead > int64(npmManifestRetainedBytes)
		}
		if readErr == nil {
			continue
		}
		if !errors.Is(readErr, io.EOF) {
			return result, beforeIdentity, collection.FileIdentity{}, errors.Join(
				readErr,
				npmCloseFileError(manifest, "package.json after read failure"),
			)
		}
		result.sha1 = hex.EncodeToString(hasher.Sum(nil))
		break
	}
	var after unix.Stat_t
	postErr := npmFstat(fd, &after)
	closeErr := npmCloseFileError(manifest, "package.json")
	if postErr != nil {
		return result, beforeIdentity, collection.FileIdentity{}, errors.Join(fmt.Errorf("stat package.json after read: %w", postErr), closeErr)
	}
	return result, beforeIdentity, npmIdentityFromStat(after), closeErr
}

func npmInstalledByName(
	ctx context.Context,
	path, fallback string,
	cache *npmBoundedCache[npmInstalledByCacheEntry],
) (string, error) {
	if entry, ok := cache.get(path); ok {
		return npmInstalledByCacheResult(entry)
	}
	directory, directoryBefore, err := openNPMDirectory(path)
	if err != nil {
		return cacheNPMInstalledByResult(cache, path, fallback, err)
	}
	readResult, before, after, readErr := readNPMManifest(ctx, directory)
	var directoryAfter unix.Stat_t
	var directoryIntegrityErr error
	if err := npmParentDirectoryPostFstat(int(directory.Fd()), &directoryAfter); err != nil {
		directoryIntegrityErr = fmt.Errorf("fstat parent package directory %q after manifest read: %w", path, err)
	} else if issues := npmFileIdentityIssues(directoryBefore, npmIdentityFromStat(directoryAfter), true); len(issues) > 0 {
		directoryIntegrityErr = fmt.Errorf(
			"parent package directory %q changed during manifest read: %s",
			path,
			strings.Join(issues, ", "),
		)
	}
	closeErr := npmCloseFileError(directory, fmt.Sprintf("parent package directory %q", path))
	if err := errors.Join(readErr, directoryIntegrityErr, closeErr); err != nil {
		return cacheNPMInstalledByResult(cache, path, fallback, err)
	}
	if issues := npmFileIdentityIssues(before, after, false); len(issues) > 0 {
		return cacheNPMInstalledByResult(
			cache,
			path,
			fallback,
			fmt.Errorf("parent package.json changed during read: %s", strings.Join(issues, ", ")),
		)
	}
	if readResult.truncated {
		return cacheNPMInstalledByResult(
			cache,
			path,
			fallback,
			fmt.Errorf("parent package.json exceeds retained limit of %d bytes", npmManifestRetainedBytes),
		)
	}
	raw, err := decodeNPMManifest(readResult.retained)
	if err != nil {
		return cacheNPMInstalledByResult(cache, path, fallback, fmt.Errorf("parse parent package.json: %w", err))
	}
	name, ok := raw["name"].(string)
	if !ok || name == "" {
		return cacheNPMInstalledByResult(
			cache,
			path,
			fallback,
			fmt.Errorf("parent package name is missing or is not a non-empty string"),
		)
	}
	return cacheNPMObservedInstalledByName(cache, path, fallback, name, nil)
}

func cacheNPMObservedInstalledByName(
	cache *npmBoundedCache[npmInstalledByCacheEntry],
	path, fallback, observedName string,
	err error,
) (string, error) {
	if len(observedName) > npmInstalledByNameBytes {
		err = errors.Join(err, fmt.Errorf(
			"parent package name at %q is %d bytes; installed-by cache limit is %d bytes",
			path,
			len(observedName),
			npmInstalledByNameBytes,
		))
		return cacheNPMInstalledByResult(cache, path, fallback, err)
	}
	return cacheNPMInstalledByResult(cache, path, observedName, err)
}

func cacheNPMInstalledByResult(
	cache *npmBoundedCache[npmInstalledByCacheEntry],
	path, name string,
	err error,
) (string, error) {
	entry := npmInstalledByCacheEntry{name: name}
	if err != nil {
		entry.errorText = err.Error()
	}
	cache.put(path, entry)
	return npmInstalledByCacheResult(entry)
}

func npmInstalledByCacheResult(entry npmInstalledByCacheEntry) (string, error) {
	if entry.errorText != "" {
		return entry.name, errors.New(entry.errorText)
	}
	return entry.name, nil
}

func decodeNPMManifest(data []byte) (map[string]any, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("package.json is not valid UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var raw map[string]any
	if err := decoder.Decode(&raw); err != nil {
		return nil, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, fmt.Errorf("package.json contains more than one JSON value")
		}
		return nil, fmt.Errorf("parse trailing package.json data: %w", err)
	}
	return raw, nil
}

func addNPMManifestRaw(data map[string]any, raw []byte) {
	if utf8.Valid(raw) {
		data["manifest_raw"] = string(raw)
		data["manifest_raw_encoding"] = "utf-8"
		return
	}
	data["manifest_raw"] = base64.StdEncoding.EncodeToString(raw)
	data["manifest_raw_encoding"] = "base64"
}

// addNPMManifestData retains every manifest key under manifest. It also keeps
// the legacy top-level shape when a key does not collide with collector data.
func addNPMManifestData(data, manifest map[string]any) {
	data["manifest"] = manifest
	for key, value := range manifest {
		if npmCollectorOwnsPackageDataKey(key) {
			continue
		}
		if _, exists := data[key]; exists {
			continue
		}
		data[key] = value
	}
}

// npmCollectorOwnsPackageDataKey protects both required and optional evidence
// fields. A package.json key must not create a false collector diagnostic when
// that diagnostic is absent from the real observation.
func npmCollectorOwnsPackageDataKey(key string) bool {
	switch key {
	case "record_kind",
		"filesystem_observation",
		"path_installed",
		"evidence_partial",
		"observation_error",
		"discovery_role",
		"node_modules_path",
		"scope_packages_unexpanded",
		"scope_container_records",
		"target_packages_unexpanded",
		"unexpanded_package_link_records",
		"non_regular_reason",
		"open_error",
		"symlink_resolution_error",
		"symlink",
		"symlink_target",
		"resolved_package_path",
		"target_followed",
		"dir_created",
		"dir_modified",
		"directory_identity",
		"is_dependency",
		"installed_by",
		"installed_by_lookup_error",
		"manifest",
		"manifest_path",
		"manifest_bytes",
		"manifest_sha1",
		"manifest_truncated",
		"manifest_retained_bytes",
		"manifest_raw",
		"manifest_raw_encoding",
		"read_error",
		"directory_post_stat_error",
		"candidate_post_stat_error",
		"candidate_post_lstat_error",
		"symlink_post_lstat_error",
		"symlink_post_readlink_error",
		"close_error",
		"parse_error",
		"validation_errors",
		"integrity_error",
		"integrity_issues":
		return true
	default:
		return false
	}
}

func npmDependencyContext(candidate collection.FilesystemCandidate, anchor bool) (bool, string) {
	if anchor {
		return false, ""
	}
	relative, err := filepath.Rel(candidate.Root(), candidate.Path())
	if err == nil && filepath.Base(candidate.Root()) == "node_modules" {
		parts := strings.Split(relative, string(filepath.Separator))
		if len(parts) == 1 || len(parts) == 2 && strings.HasPrefix(parts[0], "@") {
			return false, ""
		}
	}
	return true, npmOwningPackagePath(candidate.Path())
}

func npmOwningPackagePath(path string) string {
	for directory := filepath.Dir(path); directory != string(filepath.Separator) && directory != "."; directory = filepath.Dir(directory) {
		if filepath.Base(directory) == "node_modules" {
			return filepath.Dir(directory)
		}
	}
	return filepath.Dir(path)
}

func npmPackageNameFromPath(path string) string {
	name, parent := filepath.Base(path), filepath.Base(filepath.Dir(path))
	if strings.HasPrefix(parent, "@") && filepath.Base(filepath.Dir(filepath.Dir(path))) == "node_modules" {
		return parent + "/" + name
	}
	return name
}

func npmCandidatePostReadIssues(
	candidate collection.FilesystemCandidate,
	access *npmPackageAccess,
) ([]string, string, string) {
	if access.symlink {
		var after unix.Stat_t
		if err := npmCandidatePostLstat(candidate.Path(), &after); err != nil {
			return []string{"symlink_post_lstat_failed"},
				"symlink_post_lstat_error",
				fmt.Sprintf("lstat package symlink %q after manifest read: %v", candidate.Path(), err)
		}
		issues := npmPrefixIssues("symlink_", npmFileIdentityIssues(access.candidateBefore, npmIdentityFromStat(after), false))
		target, err := npmCandidatePostReadlink(candidate.Path())
		if err != nil {
			return append(issues, "symlink_post_readlink_failed"),
				"symlink_post_readlink_error",
				fmt.Sprintf("read package symlink %q after manifest read: %v", candidate.Path(), err)
		}
		if target != access.symlinkTarget {
			issues = append(issues, "symlink_target_changed")
		}
		return issues, "", ""
	}
	var issues []string
	if access.candidateFile != access.directory {
		// An anchor keeps separate descriptors for node_modules and its parent
		// project. An ordinary package uses one descriptor, which the caller has
		// already checked after the manifest read.
		var after unix.Stat_t
		if err := npmCandidatePostFstat(int(access.candidateFile.Fd()), &after); err != nil {
			return []string{"candidate_post_stat_failed"},
				"candidate_post_stat_error",
				fmt.Sprintf("fstat opened candidate directory %q after manifest read: %v", candidate.Path(), err)
		}
		issues = npmPrefixIssues("candidate_", npmFileIdentityIssues(access.candidateBefore, npmIdentityFromStat(after), true))
	}
	var pathStat unix.Stat_t
	if err := npmCandidatePostLstat(candidate.Path(), &pathStat); err != nil {
		return append(issues, "candidate_post_lstat_failed"),
			"candidate_post_lstat_error",
			fmt.Sprintf("lstat candidate directory %q after manifest read: %v", candidate.Path(), err)
	}
	issues = append(issues, npmPrefixIssues("candidate_path_", npmFilesystemMetadataIssues(candidate.Metadata(), npmIdentityFromStat(pathStat), true))...)
	return issues, "", ""
}

func npmFilesystemMetadataIssues(expected collection.FilesystemMetadata, observed collection.FileIdentity, directory bool) []string {
	identity := expected.Identity()
	accessMask, _ := expected.AccessMask()
	checks := []struct {
		field   collection.FilesystemMetadataField
		changed bool
		issue   string
	}{
		{collection.FilesystemMetadataDevice, identity.Device != observed.Device, "device_changed"},
		{collection.FilesystemMetadataInode, identity.Inode != observed.Inode, "inode_changed"},
		{collection.FilesystemMetadataStatGeneration, identity.Generation != observed.Generation, "generation_changed"},
		{collection.FilesystemMetadataAccessMask, accessMask != observed.Mode&^uint32(unix.S_IFMT), "access_mask_changed"},
		{collection.FilesystemMetadataMode, identity.Mode != observed.Mode, "mode_changed"},
		{collection.FilesystemMetadataUID, identity.UID != observed.UID, "uid_changed"},
		{collection.FilesystemMetadataGID, identity.GID != observed.GID, "gid_changed"},
		{collection.FilesystemMetadataLogicalSize, identity.Size != observed.Size, "size_changed"},
		{collection.FilesystemMetadataFlags, identity.Flags != observed.Flags, "flags_changed"},
		{collection.FilesystemMetadataModificationTime, identity.MTimeSec != observed.MTimeSec || identity.MTimeNsec != observed.MTimeNsec, "mtime_changed"},
		{collection.FilesystemMetadataChangeTime, identity.CTimeSec != observed.CTimeSec || identity.CTimeNsec != observed.CTimeNsec, "ctime_changed"},
		{collection.FilesystemMetadataBirthTime, identity.BTimeSec != observed.BTimeSec || identity.BTimeNsec != observed.BTimeNsec, "birth_time_changed"},
	}
	if !directory {
		checks = append(checks, struct {
			field   collection.FilesystemMetadataField
			changed bool
			issue   string
		}{collection.FilesystemMetadataLinkCount, identity.LinkCount != observed.LinkCount, "link_count_changed"})
	}
	var issues []string
	for _, check := range checks {
		if expected.Has(check.field) && check.changed {
			issues = append(issues, check.issue)
		}
	}
	return issues
}

func npmFileIdentityIssues(expected, observed collection.FileIdentity, directory bool) []string {
	checks := []struct {
		changed bool
		issue   string
	}{
		{expected.Device != observed.Device, "device_changed"}, {expected.Inode != observed.Inode, "inode_changed"},
		{expected.Generation != observed.Generation, "generation_changed"}, {expected.Mode != observed.Mode, "mode_changed"},
		{expected.UID != observed.UID, "uid_changed"}, {expected.GID != observed.GID, "gid_changed"},
		{expected.Size != observed.Size, "size_changed"}, {expected.Flags != observed.Flags, "flags_changed"},
		{expected.MTimeSec != observed.MTimeSec || expected.MTimeNsec != observed.MTimeNsec, "mtime_changed"},
		{expected.CTimeSec != observed.CTimeSec || expected.CTimeNsec != observed.CTimeNsec, "ctime_changed"},
		{expected.BTimeSec != observed.BTimeSec || expected.BTimeNsec != observed.BTimeNsec, "birth_time_changed"},
	}
	if !directory {
		checks = append(checks, struct {
			changed bool
			issue   string
		}{expected.LinkCount != observed.LinkCount, "link_count_changed"})
	}
	var issues []string
	for _, check := range checks {
		if check.changed {
			issues = append(issues, check.issue)
		}
	}
	return issues
}

func npmPrefixIssues(prefix string, issues []string) []string {
	result := make([]string, len(issues))
	for i, issue := range issues {
		result[i] = prefix + issue
	}
	return result
}

func npmIdentityFromStat(stat unix.Stat_t) collection.FileIdentity {
	return collection.FileIdentity{
		Device: uint64(stat.Dev), Inode: stat.Ino, Generation: stat.Gen, Mode: uint32(stat.Mode), LinkCount: uint64(stat.Nlink),
		UID: stat.Uid, GID: stat.Gid, Size: stat.Size, Flags: stat.Flags,
		ATimeSec: stat.Atim.Sec, ATimeNsec: stat.Atim.Nsec, MTimeSec: stat.Mtim.Sec, MTimeNsec: stat.Mtim.Nsec,
		CTimeSec: stat.Ctim.Sec, CTimeNsec: stat.Ctim.Nsec, BTimeSec: stat.Btim.Sec, BTimeNsec: stat.Btim.Nsec,
	}
}

func addNPMDirectoryMetadata(data map[string]any, identity collection.FileIdentity) {
	data["dir_created"] = time.Unix(identity.BTimeSec, identity.BTimeNsec).UTC().Format(time.RFC3339Nano)
	data["dir_modified"] = time.Unix(identity.MTimeSec, identity.MTimeNsec).UTC().Format(time.RFC3339Nano)
	data["directory_identity"] = npmIdentityData(identity)
}

func npmIdentityData(i collection.FileIdentity) map[string]any {
	return map[string]any{"device": i.Device, "inode": i.Inode, "generation": i.Generation, "mode": i.Mode,
		"link_count": i.LinkCount, "uid": i.UID, "gid": i.GID, "size": i.Size, "flags": i.Flags,
		"atime_sec": i.ATimeSec, "atime_nsec": i.ATimeNsec, "mtime_sec": i.MTimeSec, "mtime_nsec": i.MTimeNsec,
		"ctime_sec": i.CTimeSec, "ctime_nsec": i.CTimeNsec, "btime_sec": i.BTimeSec, "btime_nsec": i.BTimeNsec}
}

func npmUsername(uid uint32, cache *npmBoundedCache[string]) string {
	key := strconv.FormatUint(uint64(uid), 10)
	if value, ok := cache.get(key); ok {
		return value
	}
	name := key
	if entry, err := user.LookupId(key); err == nil {
		name = entry.Username
	}
	cache.put(key, name)
	return name
}

func npmMissingIdentityError(metadata collection.FilesystemMetadata) string {
	var missing []string
	if !metadata.Has(collection.FilesystemMetadataDevice) {
		missing = append(missing, collection.FilesystemMetadataDevice.String())
	}
	if !metadata.Has(collection.FilesystemMetadataInode) {
		missing = append(missing, collection.FilesystemMetadataInode.String())
	}
	return "filesystem observation is missing required identity metadata: " + strings.Join(missing, ", ")
}

func npmIncompleteObservationError(candidate collection.FilesystemCandidate) string {
	missing := npmMissingIdentityError(candidate.Metadata())
	if observed := candidate.ObservationError(); observed != "" {
		return observed + "; " + missing
	}
	return missing
}

func npmPlaceholder(candidate collection.FilesystemCandidate, hostname string, data map[string]any, outcome npmOutcome, field, message string) npmOutcome {
	data[field], data["evidence_partial"] = message, true
	outcome.partial = true
	identity := candidate.Identity()
	username := ""
	if candidate.Metadata().Has(collection.FilesystemMetadataUID) {
		username = strconv.FormatUint(uint64(identity.UID), 10)
	}
	outcome.record = npmRecord(
		hostname,
		username,
		data["path_installed"].(string),
		identity,
		candidate.Metadata().Has(collection.FilesystemMetadataBirthTime),
		candidate.Metadata().Has(collection.FilesystemMetadataModificationTime),
		npmTimestampObservedEntry,
		data,
	)
	return outcome
}

func npmRecord(
	hostname, username, sourcePath string,
	identity collection.FileIdentity,
	birthTimeAvailable, modificationTimeAvailable bool,
	timestampSubject string,
	data map[string]any,
) types.Record {
	collected := time.Now().UTC()
	eventTime := collected
	eventDesc := "collection time (" + timestampSubject + " timestamps unavailable)"
	if birthTimeAvailable {
		eventTime, eventDesc = time.Unix(identity.BTimeSec, identity.BTimeNsec).UTC(), timestampSubject+" creation time"
	} else if modificationTimeAvailable {
		eventTime, eventDesc = time.Unix(identity.MTimeSec, identity.MTimeNsec).UTC(), timestampSubject+" modification time"
	}
	return types.Record{Module: npmModuleName, Category: npmModuleCategory, Hostname: hostname, Username: username,
		Collected: collected, EventTime: eventTime, EventTimeDesc: eventDesc, SourcePath: sourcePath, Tool: "kangal", ToolVersion: types.Version, Data: data}
}
