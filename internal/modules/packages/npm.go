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
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/sysretry"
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
	npmTimestampStoreLink      = "pnpm store link"

	// npmAnchorLinkTargetsExcluded counts node_modules anchors that are
	// symlinks. Kangal does not follow such a link, so the packages behind it
	// are out of scope by design (not partial).
	npmAnchorLinkTargetsExcluded = "anchor_link_targets_excluded"
	// npmNonDirectorySlotsExcluded counts files and other non-directory
	// entries in a package slot. Such an entry is not a package.
	npmNonDirectorySlotsExcluded = "non_directory_slot_entries_excluded"
	npmNonDirectorySlotReason    = "entry in a package slot is not a directory; it is not a package"
)

var (
	npmFstat           = unix.Fstat
	npmLstat           = unix.Lstat
	npmOpenDirectory   = unix.Open
	npmReadlink        = os.Readlink
	npmEvalSymlinks    = filepath.EvalSymlinks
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
	observationErrors  int
	anchors            int
	scopeContainers    int
	unexpandedPkgLinks int
	symlinks           int
	nonRegular         int
	openErrors         int
	readErrors         int
	manifestUnparsed   int
	missingIdentity    int
	manifestAbsent     int
	integrityErrors    int
	truncatedManifests int
	parentLookupFailed int
	storePackages      int
	storePackageLinks  int
	storeLinks         int
	storeLinksRetained int
	anchorLinks        int
	anchorLinkFailures int
}

type npmOutcome struct {
	record             types.Record
	packageRecord      bool
	partial            bool
	observationError   bool
	anchor             bool
	scopeContainer     bool
	unexpandedPkgLink  bool
	symlink            bool
	nonRegular         bool
	openError          bool
	readError          bool
	manifestUnparsed   bool
	missingIdentity    bool
	manifestAbsent     bool
	integrityError     bool
	truncated          bool
	parentLookupFailed bool
	storePackage       bool
	storePackageLink   bool
	// storeLink is the compact record of a link in a pnpm store to a package
	// directory of the same store (npmStoreLinkOutcome).
	storeLink         bool
	storeLinkRetained bool
	// anchorLink is a node_modules anchor that is a symlink.
	anchorLink bool
	// anchorLinkFailed is an anchor link whose target description failed
	// (target_resolution_error). It is an enrichment failure, not partial.
	anchorLinkFailed bool
	// exclusion, when set, is written with Status.Exclude instead of record.
	exclusion *collection.Exclusion
}

func (s *npmStats) apply(outcome npmOutcome) {
	if outcome.packageRecord {
		s.packageRecords++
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
	if outcome.manifestUnparsed {
		s.manifestUnparsed++
	}
	if outcome.missingIdentity {
		s.missingIdentity++
	}
	if outcome.manifestAbsent {
		s.manifestAbsent++
	}
	if outcome.integrityError {
		s.integrityErrors++
	}
	if outcome.truncated {
		s.truncatedManifests++
	}
	if outcome.parentLookupFailed {
		s.parentLookupFailed++
	}
	if outcome.storePackage {
		s.storePackages++
	}
	if outcome.storePackageLink {
		s.storePackageLinks++
	}
	if outcome.storeLink {
		s.storeLinks++
	}
	if outcome.storeLinkRetained {
		s.storeLinksRetained++
	}
	if outcome.anchorLink {
		s.anchorLinks++
	}
	if outcome.anchorLinkFailed {
		s.anchorLinkFailures++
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
	// Exclude adds to this counter, so it starts at 0 here.
	st.Add(npmNonDirectorySlotsExcluded, 0)
	if ctx.Err() != nil {
		return finishNPM(ctx, st, stats, nil)
	}
	handle, err := run.Filesystem(m.Name())
	if err != nil {
		return npmSourceFailure(ctx, st, stats, "acquire", err)
	}

	installedByNames := newNPMBoundedCache[npmInstalledByCacheEntry](npmNameCacheCapacity)
	usernames := newNPMBoundedCache[string](npmUsernameCacheCapacity)
	// storeTargets caches, by store package path, whether the walker routes
	// that store package (npmStorePackageChain).
	storeTargets := newNPMBoundedCache[bool](npmNameCacheCapacity)
	summary, consumeErr := handle.Consume(ctx, collection.FilesystemCallbacks{Candidate: func(candidate collection.FilesystemCandidate) error {
		if err := context.Cause(ctx); err != nil {
			return err
		}
		stats.candidates++
		outcome, err := inspectNPMCandidate(ctx, candidate, hostname, installedByNames, usernames, storeTargets)
		if err != nil {
			return err
		}
		stats.apply(outcome)
		if outcome.exclusion != nil {
			return st.Exclude(*outcome.exclusion)
		}
		if outcome.partial {
			log.Debug().Str("path", candidate.Path()).Msg("npm_packages: captured partial candidate evidence")
		}
		if err := st.Emit(outcome.record); err != nil {
			return err
		}
		stats.evidenceRecords++
		return nil
	},
		// A path that the walker excluded by design, for example a
		// directory that macOS protects (collection.FilesystemIssueExclusion).
		Exclusion: func(exclusion collection.Exclusion) error {
			if err := context.Cause(ctx); err != nil {
				return err
			}
			return st.Exclude(exclusion)
		},
	})
	// A walker prepare or walk failure goes only to
	// source_errors["filesystem"]. The provider owns it, so this module
	// writes no collection_error record for it.
	st.AddFilesystemSummary(summary)
	var sinkErr *collection.SinkError
	if errors.As(consumeErr, &sinkErr) || ctx.Err() != nil {
		return finishNPM(ctx, st, stats, consumeErr)
	}
	if consumeErr != nil {
		return npmSourceFailure(ctx, st, stats, "consume", consumeErr)
	}
	log.Debug().Int("candidates_count", stats.candidates).Int("packages_emitted", stats.packageRecords).
		Msg("npm_packages: collection complete")
	return finishNPM(ctx, st, stats, nil)
}

// npmSourceFailure records a failed stage of the shared filesystem source.
// st.SourceFailure writes "<stage>: <err>" to source_errors["filesystem"] and
// emits one collection_error record. Then the status record follows. The
// module result is sourceErr.
func npmSourceFailure(ctx context.Context, st *collection.Status, stats *npmStats, stage string, sourceErr error) error {
	log.Debug().Err(sourceErr).Str("stage", stage).Msg("npm_packages: filesystem source failed")
	if err := st.SourceFailure("filesystem", "", stage, sourceErr); err != nil {
		return finishNPM(ctx, st, stats, err)
	}
	return finishNPM(ctx, st, stats, sourceErr)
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
		{"observation_errors", stats.observationErrors},
		{"anchors_emitted", stats.anchors},
		{"scope_containers_emitted", stats.scopeContainers},
		{"unexpanded_package_links_emitted", stats.unexpandedPkgLinks},
		{"symlinks_emitted", stats.symlinks},
		{"non_regular_emitted", stats.nonRegular},
		{"open_errors", stats.openErrors},
		{"read_errors", stats.readErrors},
		{"manifest_unparsed_count", stats.manifestUnparsed},
		{"manifests_missing_identity_count", stats.missingIdentity},
		{"manifests_absent_count", stats.manifestAbsent},
		{"integrity_errors", stats.integrityErrors},
		{"truncated_manifests_skipped", stats.truncatedManifests},
		{"installed_by_lookup_failed_count", stats.parentLookupFailed},
		{"pnpm_store_packages_emitted", stats.storePackages},
		{"pnpm_store_package_links_emitted", stats.storePackageLinks},
		{"pnpm_store_links_emitted", stats.storeLinks},
		{"pnpm_store_retained_links_emitted", stats.storeLinksRetained},
		{npmAnchorLinkTargetsExcluded, stats.anchorLinks},
		{"anchor_link_resolution_failed_count", stats.anchorLinkFailures},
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
	// anchorLink is true for a node_modules anchor that is a symlink. Then
	// directory is the project directory, candidateFile is nil, and
	// candidateBefore and symlinkTarget describe the link.
	anchorLink bool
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
	storeTargets *npmBoundedCache[bool],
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

	anchor := collection.NPMNodeModulesName(candidate.Name()) && candidate.Path() != candidate.Root()
	outcome.anchor = anchor
	if anchor {
		data["discovery_role"] = "local_node_modules_anchor"
		data["node_modules_path"] = candidate.Path()
		if candidate.Type()&fs.ModeSymlink != 0 {
			// Kangal does not follow the link. The packages behind it are
			// out of scope by design, so this alone is not partial.
			data["anchor_link_not_followed"] = true
			data["target_followed"] = false
			outcome.anchorLink = true
		}
	} else {
		data["discovery_role"] = "package_directory"
	}
	store, inStore := npmStore{}, false
	if !anchor {
		store, inStore = npmPNPMStoreLocation(candidate.Path())
	}
	if inStore {
		data["pnpm_store_path"] = store.path
		if store.entry != "" {
			data["pnpm_store_entry"] = store.entry
		}
	}
	if npmIsNonDirectoryScopeContainer(candidate) {
		return npmScopeContainerOutcome(candidate, hostname, data, outcome, usernames), nil
	}
	if !anchor && npmIsNonDirectorySlotEntry(candidate) {
		return npmNonDirectorySlotOutcome(candidate, usernames), nil
	}
	linkSlot := !anchor && candidate.Type()&fs.ModeSymlink != 0
	// A store package directory counts also when a later step fails.
	outcome.storePackage = inStore && !linkSlot
	if linkSlot && inStore {
		if candidate.ObservationError() == "" && candidate.Metadata().Has(npmRequiredCandidateFields) {
			if linkOutcome, ok := npmStoreLinkOutcome(candidate, hostname, store, data, outcome, storeTargets, usernames); ok {
				return linkOutcome, nil
			}
		}
		data["pnpm_store_link_retained"] = true
		outcome.storeLinkRetained = true
	}
	if !candidate.Metadata().Has(npmRequiredCandidateFields) {
		outcome.observationError = true
		if linkSlot {
			npmMarkTargetUnexpanded(data, &outcome)
		}
		return npmPlaceholder(candidate, hostname, data, outcome, usernames, "observation_error", npmIncompleteObservationError(candidate)), nil
	}

	access, field, err := openNPMPackageCandidate(candidate, anchor)
	if linkSlot && (err != nil || !npmRecordLinkTargetStore(candidate, access.resolvedTargetPath, data, &outcome, storeTargets)) {
		npmMarkTargetUnexpanded(data, &outcome)
	}
	if err != nil {
		switch field {
		case "integrity_error":
			outcome.integrityError = true
		case "non_regular_reason":
			outcome.nonRegular = true
		default:
			outcome.openError = true
		}
		return npmPlaceholder(candidate, hostname, data, outcome, usernames, field, err.Error()), nil
	}
	data["path_installed"] = access.displayPath
	if access.anchorLink {
		data["symlink"] = true
		data["symlink_target"] = access.symlinkTarget
		outcome.anchorLinkFailed = !npmDescribeAnchorLinkTarget(candidate.Path(), access.symlinkTarget, data)
	}
	if access.symlink {
		outcome.symlink = true
		data["symlink"] = true
		data["symlink_target"] = access.symlinkTarget
		data["resolved_package_path"] = access.resolvedTargetPath
		data["target_followed"] = true
	}
	data["file"] = npmDirectoryFileObject(access)
	username := npmUsername(access.directoryBefore.UID, usernames)

	isDependency, installedByPath := npmDependencyContext(candidate, anchor, store, inStore)
	data["is_dependency"] = isDependency
	data["installed_by"] = ""
	if isDependency {
		installedBy, lookupErr := npmInstalledByName(ctx, installedByPath, npmPackageNameFromPath(installedByPath), names)
		data["installed_by"] = installedBy
		if lookupErr != nil {
			// installed_by is enrichment (R20): the package evidence is
			// complete, so a failed lookup does not set evidence_partial.
			data["installed_by_lookup_error"] = lookupErr.Error()
			outcome.parentLookupFailed = true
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
	if readResult.absent {
		// The package directory has no package.json. Nothing is lost: the
		// record keeps the directory evidence.
		data["manifest_absent"] = true
		outcome.manifestAbsent = true
	} else if readErr != nil {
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
			// The raw manifest is kept, so a parse failure alone does
			// not make the record partial.
			data["parse_error"] = err.Error()
			addNPMManifestRaw(data, readResult.retained)
			outcome.manifestUnparsed = true
		} else {
			addNPMManifestData(data, raw)
			name, nameOK := raw["name"].(string)
			version, versionOK := raw["version"].(string)
			// npm requires name and version only for a published package. A
			// private project or an application bundle can omit them. The
			// manifest is kept in full, so this is not partial evidence.
			var missing []string
			if !nameOK || name == "" {
				missing = append(missing, "name")
			}
			if !versionOK || version == "" {
				missing = append(missing, "version")
			}
			if len(missing) > 0 {
				data["missing_identity_fields"] = missing
				outcome.missingIdentity = true
			}
			if nameOK && name != "" {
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
			}
			outcome.packageRecord = true
		}
	}
	outcome.record = npmRecord(hostname, username, access.displayPath, access.directoryBefore, true, true, npmTimestampDirectory, data)
	return outcome, nil
}

// npmMarkTargetUnexpanded marks a package link whose target subtree the
// walker does not route.
func npmMarkTargetUnexpanded(data map[string]any, outcome *npmOutcome) {
	data["target_packages_unexpanded"] = true
	data["evidence_partial"] = true
	outcome.unexpandedPkgLink = true
	outcome.partial = true
}

// npmStore is the pnpm virtual store that holds a package slot: path is the
// .pnpm directory, and entry is the store entry (for example
// "left-pad@1.3.0"). entry is empty for the hoisted .pnpm/node_modules.
type npmStore struct {
	path  string
	entry string
}

// npmPNPMStoreLocation reports the pnpm store of a package slot path:
// <node_modules>/.pnpm/<entry>/node_modules/<slot> or
// <node_modules>/.pnpm/node_modules/<slot>, where <slot> is a name or
// @scope/name. It uses the npm layout names that the walker routes
// (collection.NPMPackageSlotName, collection.NPMScopeName and
// collection.PNPMStoreEntryName). It is lexical and makes no system call.
//
// node_modules and .pnpm match in any letter case, as in the walker. The
// store path and entry keep the names in path.
func npmPNPMStoreLocation(path string) (npmStore, bool) {
	if !collection.NPMPackageSlotName(filepath.Base(path)) {
		return npmStore{}, false
	}
	slotParent := filepath.Dir(path)
	if collection.NPMScopeName(filepath.Base(slotParent)) {
		slotParent = filepath.Dir(slotParent)
	}
	if !collection.NPMNodeModulesName(filepath.Base(slotParent)) {
		return npmStore{}, false
	}
	parent := filepath.Dir(slotParent)
	if collection.PNPMStoreName(filepath.Base(parent)) && collection.NPMNodeModulesName(filepath.Base(filepath.Dir(parent))) {
		return npmStore{path: parent}, true
	}
	storePath := filepath.Dir(parent)
	if collection.PNPMStoreName(filepath.Base(storePath)) && collection.NPMNodeModulesName(filepath.Base(filepath.Dir(storePath))) &&
		collection.PNPMStoreEntryName(filepath.Base(parent)) {
		return npmStore{path: storePath, entry: filepath.Base(parent)}, true
	}
	return npmStore{}, false
}

// npmStoreLinkOutcome returns the compact record of a link in a pnpm store.
// The link text must resolve to a package directory of a store entry in the
// same store. The walker routes that directory as its own candidate, so the
// link record reads no manifest. pnpm puts the dependencies of a store
// package next to it as these links, so each link shows which store package
// uses which.
//
// A fresh lstat of the link must match the walker observation.
// A fresh readlink must match the walker link text. When a check fails, it
// returns false and adds nothing to data. The link then gets a normal link
// record.
func npmStoreLinkOutcome(
	candidate collection.FilesystemCandidate,
	hostname string,
	store npmStore,
	data map[string]any,
	outcome npmOutcome,
	targets *npmBoundedCache[bool],
	usernames *npmBoundedCache[string],
) (npmOutcome, bool) {
	var stat unix.Stat_t
	if err := npmLstat(candidate.Path(), &stat); err != nil || uint32(stat.Mode)&uint32(unix.S_IFMT) != uint32(unix.S_IFLNK) {
		return outcome, false
	}
	identity := npmIdentityFromStat(stat)
	if len(npmFilesystemMetadataIssues(candidate.Metadata(), identity, false)) > 0 {
		return outcome, false
	}
	linkText, err := npmReadlink(candidate.Path())
	if err != nil || linkText != candidate.SymlinkTarget() {
		return outcome, false
	}
	target, ok := npmStoreLinkTarget(candidate.Path(), linkText, store, targets)
	if !ok {
		return outcome, false
	}
	data["discovery_role"] = "pnpm_store_link"
	data["symlink"] = true
	data["symlink_target"] = linkText
	data["resolved_package_path"] = target
	data["target_followed"] = false
	data["target_pnpm_store_path"] = store.path
	fields := npmStatFields
	if !candidate.Metadata().Has(collection.FilesystemMetadataBirthTime) {
		// The volume has no birth time, so the lstat value is not one.
		fields &^= collection.FilesystemMetadataBirthTime
	}
	data["file"] = npmStatFileObject(candidate.Path(), collection.FileSourceLstat, identity, linkText, fields)
	outcome.storeLink = true
	username := npmUsername(identity.UID, usernames)
	outcome.record = npmRecord(
		hostname,
		username,
		candidate.Path(),
		identity,
		candidate.Metadata().Has(collection.FilesystemMetadataBirthTime),
		candidate.Metadata().Has(collection.FilesystemMetadataModificationTime),
		npmTimestampStoreLink,
		data,
	)
	return outcome, true
}

// npmStoreLinkTarget returns the package directory that a link in a pnpm
// store resolves to. The directory must be a package slot of a store entry in
// the same store, and the walker must route it. linkText is a fresh readlink
// of the link.
//
// The kernel resolves ".." after it follows a symlink, so a lexical clean of
// the link text is not enough. From .pnpm/a@1/node_modules, the text
// ".x/../../../dep@2.0.0/node_modules/dep" cleans to a store package. But the
// kernel follows .x first. Thus the function walks the link text from the
// directory of the link, which the walker reached through real directories.
//
// Each directory that the text enters must be a real directory.
// npmStorePackageChain checks the directories from the store to the target
// once per target. An lstat checks each other directory. A symlink or a
// missing directory on the way gives false.
func npmStoreLinkTarget(linkPath, linkText string, store npmStore, targets *npmBoundedCache[bool]) (string, bool) {
	if linkText == "" {
		return "", false
	}
	current := filepath.Dir(linkPath)
	if filepath.IsAbs(linkText) {
		current = string(filepath.Separator)
	}
	target := filepath.Join(current, linkText)
	targetStore, ok := npmPNPMStoreLocation(target)
	if !ok || targetStore.path != store.path || targetStore.entry == "" {
		return "", false
	}
	for _, part := range strings.Split(linkText, string(filepath.Separator)) {
		switch part {
		case "", ".":
			continue
		case "..":
			current = filepath.Dir(current)
			continue
		}
		current = filepath.Join(current, part)
		if len(current) > len(store.path) && npmPathWithin(target, current) {
			// npmStorePackageChain checks this directory.
			continue
		}
		var stat unix.Stat_t
		if err := npmLstat(current, &stat); err != nil || !npmStatIsDirectory(stat) {
			return "", false
		}
	}
	if current != target || !npmStorePackageChain(target, store.path, targets) {
		return "", false
	}
	return target, true
}

// npmStorePackageChain reports whether the walker routes target, a package
// slot below storePath. The walker does not follow a symlink, and it must
// list each directory above target to find it. Thus the node_modules
// directory that holds the store, the store and each directory below it
// down to the parent of target must open as directories with no-follow and
// read access. target itself must be a real directory. The verdict is cached
// by target, because many store links point at the same store package.
func npmStorePackageChain(target, storePath string, targets *npmBoundedCache[bool]) bool {
	if verdict, ok := targets.get(target); ok {
		return verdict
	}
	verdict := true
	for index := len(filepath.Dir(storePath)); verdict && index < len(target); index++ {
		if target[index] == filepath.Separator {
			verdict = npmDirectoryIsListable(target[:index])
		}
	}
	var stat unix.Stat_t
	if err := npmLstat(target, &stat); err != nil || !npmStatIsDirectory(stat) {
		verdict = false
	}
	targets.put(target, verdict)
	return verdict
}

// npmDirectoryIsListable reports whether path opens as a directory with
// no-follow and read access, as the walker opens a directory to list it.
func npmDirectoryIsListable(path string) bool {
	fd, err := npmOpenDirectory(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	// A close failure does not change what the walker could list.
	_ = npmDescriptorClose(fd)
	return true
}

func npmStatIsDirectory(stat unix.Stat_t) bool {
	return uint32(stat.Mode)&uint32(unix.S_IFMT) == uint32(unix.S_IFDIR)
}

// npmRecordLinkTargetStore reports whether the resolved target of a package
// link is a package directory in a pnpm store that the walker routes: the
// store of the project that holds the link, or of an ancestor project (a
// workspace root), inside the same walk root. npmStorePackageChain must
// report that the walker routes the target. It then records the store.
func npmRecordLinkTargetStore(
	candidate collection.FilesystemCandidate,
	resolved string,
	data map[string]any,
	outcome *npmOutcome,
	targets *npmBoundedCache[bool],
) bool {
	store, ok := npmPNPMStoreLocation(resolved)
	if !ok || store.entry == "" {
		return false
	}
	storeNodeModules := filepath.Dir(store.path)
	project := filepath.Dir(storeNodeModules)
	if !npmPathWithin(storeNodeModules, candidate.Root()) || !npmPathWithin(candidate.Path(), project) ||
		!npmStorePackageChain(resolved, store.path, targets) {
		return false
	}
	data["target_pnpm_store_path"] = store.path
	outcome.storePackageLink = true
	return true
}

func npmPathWithin(path, directory string) bool {
	return path == directory ||
		len(path) > len(directory) && path[len(directory)] == filepath.Separator && strings.HasPrefix(path, directory)
}

func npmIsNonDirectoryScopeContainer(candidate collection.FilesystemCandidate) bool {
	return !candidate.Type().IsDir() &&
		collection.NPMScopeName(candidate.Name()) &&
		collection.NPMNodeModulesName(filepath.Base(filepath.Dir(candidate.Path())))
}

func npmScopeContainerOutcome(
	candidate collection.FilesystemCandidate,
	hostname string,
	data map[string]any,
	outcome npmOutcome,
	usernames *npmBoundedCache[string],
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
			usernames,
			"observation_error",
			npmIncompleteObservationError(candidate),
		)
	}
	return npmPlaceholder(
		candidate,
		hostname,
		data,
		outcome,
		usernames,
		"non_regular_reason",
		data["non_regular_reason"].(string),
	)
}

func openNPMPackageCandidate(candidate collection.FilesystemCandidate, anchor bool) (*npmPackageAccess, string, error) {
	if candidate.Type()&fs.ModeSymlink != 0 {
		if anchor {
			return openNPMAnchorLink(candidate)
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
	parentFD, err := sysretry.Openat(context.Background(), int(candidateFile.Fd()), "..", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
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

// npmIsNonDirectorySlotEntry reports whether a package-slot candidate is a
// file or another entry that is not a directory or a symlink. Node can load
// such a file with require, but it is not a package. A candidate with an
// observation error or without identity metadata keeps its normal record.
func npmIsNonDirectorySlotEntry(candidate collection.FilesystemCandidate) bool {
	return !candidate.Type().IsDir() && candidate.Type()&fs.ModeSymlink == 0 &&
		candidate.ObservationError() == "" && candidate.Metadata().Has(npmRequiredCandidateFields)
}

// npmNonDirectorySlotOutcome returns the excluded_entry of a non-directory
// entry in a package slot. The record keeps the complete walker observation.
func npmNonDirectorySlotOutcome(candidate collection.FilesystemCandidate, usernames *npmBoundedCache[string]) npmOutcome {
	exclusion := collection.Exclusion{
		Counter: npmNonDirectorySlotsExcluded,
		Path:    candidate.Path(),
		Reason:  npmNonDirectorySlotReason,
		Fields:  map[string]any{"filesystem_observation": candidate.ObservationData()},
	}
	exclusion.Username = npmObservedUsername(candidate, usernames)
	return npmOutcome{exclusion: &exclusion}
}

// openNPMAnchorLink opens the project directory of a node_modules anchor that
// is a symlink. It does not follow the link. A fresh lstat and readlink of
// the link, relative to the opened project directory, must agree with the
// walker observation.
func openNPMAnchorLink(candidate collection.FilesystemCandidate) (*npmPackageAccess, string, error) {
	projectPath := filepath.Dir(candidate.Path())
	project, projectIdentity, err := openNPMDirectory(projectPath)
	if err != nil {
		return nil, "open_error", fmt.Errorf("open project directory of node_modules anchor link: %w", err)
	}
	name := filepath.Base(candidate.Path())
	fail := func(field string, err error) (*npmPackageAccess, string, error) {
		return nil, field, errors.Join(err, npmCloseFileError(project, fmt.Sprintf("project directory %q", projectPath)))
	}
	info, err := safefile.LstatAt(project, name)
	if err != nil {
		return fail("open_error", fmt.Errorf("inspect node_modules anchor link: %w", err))
	}
	linkIdentity := collection.FilesystemMetadataFromInfo(collection.FileSourceLstat, info).Identity()
	issues := npmFilesystemMetadataIssues(candidate.Metadata(), linkIdentity, false)
	if info.Mode()&fs.ModeSymlink == 0 {
		issues = append(issues, "entry_type_changed")
	}
	if len(issues) > 0 {
		return fail("integrity_error", fmt.Errorf("node_modules anchor link changed before read: %s", strings.Join(issues, ", ")))
	}
	linkText, readlinkErr, changed := safefile.ReadlinkSameAt(project, name, info)
	if readlinkErr != nil {
		return fail("open_error", fmt.Errorf("read node_modules anchor link: %w", readlinkErr))
	}
	if changed != nil {
		return fail("integrity_error", fmt.Errorf("node_modules anchor link changed during read: %w", changed))
	}
	if candidate.SymlinkTarget() != "" && linkText != candidate.SymlinkTarget() {
		return fail("integrity_error", fmt.Errorf("node_modules anchor link target changed before read"))
	}
	return &npmPackageAccess{displayPath: projectPath, directory: project, directoryBefore: projectIdentity,
		candidateBefore: linkIdentity, anchor: true, anchorLink: true, symlinkTarget: linkText}, "", nil
}

// npmDescribeAnchorLinkTarget adds the target of a node_modules anchor link to
// data: resolved_node_modules_path, target_exists and target_file (the lstat
// of the resolved path). It resolves the fresh link text once and does not
// open, enter or list the target. A dangling link gives target_exists=false.
// Any other failure gives only target_resolution_error and returns false. The
// target only describes the link, so a failure here is not partial.
func npmDescribeAnchorLinkTarget(linkPath, linkText string, data map[string]any) bool {
	target := linkText
	if !filepath.IsAbs(target) {
		// Not filepath.Join: a lexical clean of ".." is wrong after a symlink
		// in the text. EvalSymlinks resolves ".." after each link, as the
		// kernel does.
		target = filepath.Dir(linkPath) + string(filepath.Separator) + linkText
	}
	resolved, err := npmEvalSymlinks(target)
	if npmTargetAbsent(err) {
		data["target_exists"] = false
		return true
	}
	if err == nil {
		resolved, err = filepath.Abs(resolved)
	}
	if err != nil {
		data["target_resolution_error"] = fmt.Sprintf("resolve node_modules anchor link: %v", err)
		return false
	}
	resolved = filepath.Clean(resolved)
	var stat unix.Stat_t
	if err := npmLstat(resolved, &stat); err != nil {
		if npmTargetAbsent(err) {
			data["target_exists"] = false
			return true
		}
		data["target_resolution_error"] = fmt.Sprintf("lstat resolved node_modules anchor target %q: %v", resolved, err)
		return false
	}
	data["resolved_node_modules_path"] = resolved
	data["target_exists"] = true
	data["target_file"] = npmStatFileObject(resolved, collection.FileSourceLstat, npmIdentityFromStat(stat), "", npmStatFields)
	return true
}

// npmTargetAbsent reports whether err shows that a path does not exist.
func npmTargetAbsent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR)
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
	fd, err := sysretry.Open(context.Background(), path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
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
	// absent is true when the open of package.json failed with ENOENT.
	absent bool
}

func readNPMManifest(ctx context.Context, directory *os.File) (npmManifestReadResult, collection.FileIdentity, collection.FileIdentity, error) {
	var result npmManifestReadResult
	fd, err := sysretry.Openat(ctx, int(directory.Fd()), npmManifestName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		result.absent = errors.Is(err, unix.ENOENT)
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
	if readResult.absent && directoryIntegrityErr == nil && closeErr == nil && !npmIsPackageSlot(path) {
		// A project can have no package.json. Its anchor record keeps that
		// fact, so the path-derived name is not a failed lookup.
		return cacheNPMInstalledByResult(cache, path, fallback, nil)
	}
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
	if (!ok || name == "") && !npmIsPackageSlot(path) {
		// npm does not require a name for a project. Its anchor record has
		// missing_identity_fields, so the path-derived name is not a failed
		// lookup.
		return cacheNPMInstalledByResult(cache, path, fallback, nil)
	}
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
		"file",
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
		"missing_identity_fields",
		"manifest_absent",
		"pnpm_store_path",
		"pnpm_store_entry",
		"pnpm_store_link_retained",
		"target_pnpm_store_path",
		"anchor_link_not_followed",
		"resolved_node_modules_path",
		"target_exists",
		"target_file",
		"target_resolution_error",
		"integrity_error",
		"integrity_issues",
		// validation_errors is a retired collector field. A manifest key
		// with this name is kept only in manifest, so that it does not look
		// like the collector field.
		"validation_errors":
		return true
	default:
		return false
	}
}

// npmDependencyContext takes the pnpm store location that
// inspectNPMCandidate derived from the candidate path.
func npmDependencyContext(candidate collection.FilesystemCandidate, anchor bool, store npmStore, inStore bool) (bool, string) {
	if anchor {
		return false, ""
	}
	if inStore {
		// installed_by is the project that owns the store. The store links
		// next to a store package show which store packages use it
		// (npmStoreLinkOutcome).
		storeNodeModules := filepath.Dir(store.path)
		if storeNodeModules == candidate.Root() {
			return false, ""
		}
		return true, filepath.Dir(storeNodeModules)
	}
	relative, err := filepath.Rel(candidate.Root(), candidate.Path())
	if err == nil && collection.NPMNodeModulesName(filepath.Base(candidate.Root())) {
		parts := strings.Split(relative, string(filepath.Separator))
		if len(parts) == 1 || len(parts) == 2 && strings.HasPrefix(parts[0], "@") {
			return false, ""
		}
	}
	return true, npmOwningPackagePath(candidate.Path())
}

func npmOwningPackagePath(path string) string {
	for directory := filepath.Dir(path); directory != string(filepath.Separator) && directory != "."; directory = filepath.Dir(directory) {
		if collection.NPMNodeModulesName(filepath.Base(directory)) {
			return filepath.Dir(directory)
		}
	}
	return filepath.Dir(path)
}

// npmIsPackageSlot reports whether path is a package slot: a directory
// directly below node_modules, or below a scope directory there. Any other
// installed_by parent is a project.
func npmIsPackageSlot(path string) bool {
	parent := filepath.Base(filepath.Dir(path))
	return collection.NPMNodeModulesName(parent) ||
		collection.NPMScopeName(parent) && collection.NPMNodeModulesName(filepath.Base(filepath.Dir(filepath.Dir(path))))
}

func npmPackageNameFromPath(path string) string {
	name, parent := filepath.Base(path), filepath.Base(filepath.Dir(path))
	if collection.NPMScopeName(parent) && collection.NPMNodeModulesName(filepath.Base(filepath.Dir(filepath.Dir(path)))) {
		return parent + "/" + name
	}
	return name
}

func npmCandidatePostReadIssues(
	candidate collection.FilesystemCandidate,
	access *npmPackageAccess,
) ([]string, string, string) {
	if access.symlink || access.anchorLink {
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

// npmStatFields are the metadata fields of an fstat: every field except the
// Darwin write generation and the vnode type (the mode has the type bits).
const npmStatFields = collection.FilesystemMetadataDevice | collection.FilesystemMetadataInode |
	collection.FilesystemMetadataStatGeneration | collection.FilesystemMetadataAccessMask |
	collection.FilesystemMetadataMode | collection.FilesystemMetadataLinkCount |
	collection.FilesystemMetadataUID | collection.FilesystemMetadataGID |
	collection.FilesystemMetadataLogicalSize | collection.FilesystemMetadataFlags |
	collection.FilesystemMetadataAccessTime | collection.FilesystemMetadataModificationTime |
	collection.FilesystemMetadataChangeTime | collection.FilesystemMetadataBirthTime

// npmDirectoryFileObject returns the file object of the package directory
// that the module opened: the fstat of that descriptor (access.directoryBefore).
// The path is the directory that the descriptor opened: the resolved target
// of a package symlink, or the package directory of a node_modules anchor.
func npmDirectoryFileObject(access *npmPackageAccess) map[string]any {
	path := access.displayPath
	if access.symlink {
		path = access.resolvedTargetPath
	}
	return npmStatFileObject(path, collection.FileSourceFstat, access.directoryBefore, "", npmStatFields)
}

// npmStatFileObject returns the file object of one stat of path. linkText is
// the readlink text of a symlink, and empty for a directory. fields are the
// available stat fields.
func npmStatFileObject(path, source string, identity collection.FileIdentity, linkText string, fields collection.FilesystemMetadataField) map[string]any {
	metadata, err := collection.NewFilesystemMetadata(source, identity, 0, 0, fields)
	if err != nil {
		// The source is set and the fields are valid, so this does not occur.
		return collection.FileObjectNotObserved(path)
	}
	return collection.FileObject(path, source, metadata, collection.FileObjectOptions{SymlinkTarget: linkText})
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

// npmObservedUsername returns the account name of the walker-observed owner
// UID (npmUsername), or "" when the observation has no UID.
func npmObservedUsername(candidate collection.FilesystemCandidate, usernames *npmBoundedCache[string]) string {
	if !candidate.Metadata().Has(collection.FilesystemMetadataUID) {
		return ""
	}
	return npmUsername(candidate.Identity().UID, usernames)
}

func npmPlaceholder(
	candidate collection.FilesystemCandidate,
	hostname string,
	data map[string]any,
	outcome npmOutcome,
	usernames *npmBoundedCache[string],
	field, message string,
) npmOutcome {
	data[field], data["evidence_partial"] = message, true
	outcome.partial = true
	identity := candidate.Identity()
	outcome.record = npmRecord(
		hostname,
		npmObservedUsername(candidate, usernames),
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
