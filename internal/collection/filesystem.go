// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"math/bits"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
)

// FilesystemMetadataField identifies one value in a shared filesystem
// observation. Availability is explicit because zero is valid for values such
// as UID, size, flags, and timestamps.
type FilesystemMetadataField uint32

const (
	FilesystemMetadataDevice FilesystemMetadataField = 1 << iota
	FilesystemMetadataInode
	FilesystemMetadataStatGeneration
	FilesystemMetadataWriteGeneration
	FilesystemMetadataObjectType
	FilesystemMetadataAccessMask
	FilesystemMetadataMode
	FilesystemMetadataLinkCount
	FilesystemMetadataUID
	FilesystemMetadataGID
	FilesystemMetadataLogicalSize
	FilesystemMetadataFlags
	FilesystemMetadataAccessTime
	FilesystemMetadataModificationTime
	FilesystemMetadataChangeTime
	FilesystemMetadataBirthTime
)

const filesystemMetadataAllFields = FilesystemMetadataDevice |
	FilesystemMetadataInode |
	FilesystemMetadataStatGeneration |
	FilesystemMetadataWriteGeneration |
	FilesystemMetadataObjectType |
	FilesystemMetadataAccessMask |
	FilesystemMetadataMode |
	FilesystemMetadataLinkCount |
	FilesystemMetadataUID |
	FilesystemMetadataGID |
	FilesystemMetadataLogicalSize |
	FilesystemMetadataFlags |
	FilesystemMetadataAccessTime |
	FilesystemMetadataModificationTime |
	FilesystemMetadataChangeTime |
	FilesystemMetadataBirthTime

const filesystemUnixTypeMask uint32 = 0xf000

var filesystemMetadataFields = [...]FilesystemMetadataField{
	FilesystemMetadataDevice,
	FilesystemMetadataInode,
	FilesystemMetadataStatGeneration,
	FilesystemMetadataWriteGeneration,
	FilesystemMetadataObjectType,
	FilesystemMetadataAccessMask,
	FilesystemMetadataMode,
	FilesystemMetadataLinkCount,
	FilesystemMetadataUID,
	FilesystemMetadataGID,
	FilesystemMetadataLogicalSize,
	FilesystemMetadataFlags,
	FilesystemMetadataAccessTime,
	FilesystemMetadataModificationTime,
	FilesystemMetadataChangeTime,
	FilesystemMetadataBirthTime,
}

func (f FilesystemMetadataField) String() string {
	switch f {
	case FilesystemMetadataDevice:
		return "device"
	case FilesystemMetadataInode:
		return "inode"
	case FilesystemMetadataStatGeneration:
		return "stat_generation"
	case FilesystemMetadataWriteGeneration:
		return "write_generation"
	case FilesystemMetadataObjectType:
		return "object_type"
	case FilesystemMetadataAccessMask:
		return "access_mask"
	case FilesystemMetadataMode:
		return "mode"
	case FilesystemMetadataLinkCount:
		return "link_count"
	case FilesystemMetadataUID:
		return "uid"
	case FilesystemMetadataGID:
		return "gid"
	case FilesystemMetadataLogicalSize:
		return "logical_size"
	case FilesystemMetadataFlags:
		return "flags"
	case FilesystemMetadataAccessTime:
		return "access_time"
	case FilesystemMetadataModificationTime:
		return "modification_time"
	case FilesystemMetadataChangeTime:
		return "change_time"
	case FilesystemMetadataBirthTime:
		return "birth_time"
	default:
		return fmt.Sprintf("filesystem_metadata_field(%d)", f)
	}
}

// FilesystemMetadata is one immutable filesystem metadata observation with
// explicit field availability. WriteGeneration is Darwin's write generation
// count. It is not stat.st_gen, which remains FileIdentity.Generation.
type FilesystemMetadata struct {
	source          string
	available       FilesystemMetadataField
	identity        FileIdentity
	objectType      uint32
	accessMask      uint32
	writeGeneration uint32
}

// NewFilesystemMetadata creates one typed metadata observation. Available can
// contain any combination of the FilesystemMetadataField constants.
func NewFilesystemMetadata(
	source string,
	identity FileIdentity,
	objectType uint32,
	writeGeneration uint32,
	available FilesystemMetadataField,
) (FilesystemMetadata, error) {
	// The legacy constructor has no separate access-mask argument. Derive it
	// from Mode when a caller explicitly marks access_mask as available.
	return newFilesystemMetadata(
		source,
		identity,
		objectType,
		identity.Mode&^filesystemUnixTypeMask,
		writeGeneration,
		available,
	)
}

// NewFilesystemMetadataWithAccessMask creates one typed metadata observation
// and preserves the source access mask independently from the combined mode.
func NewFilesystemMetadataWithAccessMask(
	source string,
	identity FileIdentity,
	objectType uint32,
	accessMask uint32,
	writeGeneration uint32,
	available FilesystemMetadataField,
) (FilesystemMetadata, error) {
	return newFilesystemMetadata(source, identity, objectType, accessMask, writeGeneration, available)
}

func newFilesystemMetadata(
	source string,
	identity FileIdentity,
	objectType uint32,
	accessMask uint32,
	writeGeneration uint32,
	available FilesystemMetadataField,
) (FilesystemMetadata, error) {
	if available&^filesystemMetadataAllFields != 0 {
		return FilesystemMetadata{}, fmt.Errorf("filesystem metadata contains invalid availability bits %#x", available&^filesystemMetadataAllFields)
	}
	if available != 0 && source == "" {
		return FilesystemMetadata{}, fmt.Errorf("filesystem metadata source is required when fields are available")
	}
	if available&FilesystemMetadataWriteGeneration != 0 && writeGeneration == 0 {
		return FilesystemMetadata{}, fmt.Errorf("filesystem metadata write generation must be nonzero when available")
	}
	return FilesystemMetadata{
		source:          source,
		available:       available,
		identity:        identity,
		objectType:      objectType,
		accessMask:      accessMask &^ filesystemUnixTypeMask,
		writeGeneration: writeGeneration,
	}, nil
}

// Source returns the observation mechanism, such as getattrlistbulk,
// getattrlistbulk+fstatat, or lstat.
func (m FilesystemMetadata) Source() string { return m.source }

// HasFields reports whether at least one metadata value was observed.
func (m FilesystemMetadata) HasFields() bool { return m.available != 0 }

// Has reports whether the observation contains the requested field. When the
// caller supplies a combined mask, every requested field must be available.
func (m FilesystemMetadata) Has(field FilesystemMetadataField) bool {
	return field != 0 && field&^filesystemMetadataAllFields == 0 && m.available&field == field
}

// AvailableFields returns the observed fields in stable order.
func (m FilesystemMetadata) AvailableFields() []FilesystemMetadataField {
	fields := make([]FilesystemMetadataField, 0, bits.OnesCount32(uint32(m.available)))
	for _, field := range filesystemMetadataFields {
		if m.Has(field) {
			fields = append(fields, field)
		}
	}
	return fields
}

// UnavailableFields returns the fields not supplied by this observation in
// stable order.
func (m FilesystemMetadata) UnavailableFields() []FilesystemMetadataField {
	fields := make([]FilesystemMetadataField, 0, len(filesystemMetadataFields)-bits.OnesCount32(uint32(m.available)))
	for _, field := range filesystemMetadataFields {
		if !m.Has(field) {
			fields = append(fields, field)
		}
	}
	return fields
}

// Identity returns the identity-shaped portion of this observation. Call Has
// before using a field because unavailable fields keep their zero value.
// Darwin bulk directory link counts use source-native semantics and can differ
// from stat.st_nlink.
func (m FilesystemMetadata) Identity() FileIdentity { return m.identity }

// ObjectType returns the raw Darwin vnode type and its availability.
func (m FilesystemMetadata) ObjectType() (uint32, bool) {
	return m.objectType, m.Has(FilesystemMetadataObjectType)
}

// AccessMask returns the valid permission bits from the source access mask and
// their availability. The access mask stays available even when an observation
// cannot supply an object type and therefore cannot construct a complete mode.
func (m FilesystemMetadata) AccessMask() (uint32, bool) {
	return m.accessMask, m.Has(FilesystemMetadataAccessMask)
}

// WriteGeneration returns Darwin's write generation count and its
// availability. It must not be compared with stat.st_gen.
func (m FilesystemMetadata) WriteGeneration() (uint32, bool) {
	return m.writeGeneration, m.Has(FilesystemMetadataWriteGeneration)
}

// Evidence returns the file metadata object of this observation (see
// FileObject) with a null path, because the observation has no path. The
// source is the observation mechanism. Callers that know the path use
// FileObject.
func (m FilesystemMetadata) Evidence() map[string]any {
	source := m.source
	if source == "" && !m.HasFields() {
		source = FileSourceNotObserved
	}
	return fileObject("", source, m, FileObjectOptions{}, nil)
}

// FilesystemCandidate is one immutable entry observed by the shared Darwin
// filesystem walker. Path is the absolute, lexically canonical discovery path.
// A symlink target is evidence only; the walker does not follow it.
type FilesystemCandidate struct {
	root          string
	path          string
	entryType     fs.FileMode
	metadata      FilesystemMetadata
	symlinkTarget string
	// symlinkTargetError is the readlink error of a symlink entry.
	symlinkTargetError string
	observationError   string
	interestMask       uint8
}

// WithSymlinkTargetError returns a copy of c whose file object has the
// readlink error text in symlink_target_error.
func (c FilesystemCandidate) WithSymlinkTargetError(text string) FilesystemCandidate {
	c.symlinkTargetError = text
	return c
}

// NewFilesystemCandidate validates and creates one immutable filesystem
// candidate. It owns an independent, normalized copy of interests.
func NewFilesystemCandidate(
	root string,
	path string,
	entryType fs.FileMode,
	identity FileIdentity,
	symlinkTarget string,
	observationError string,
	interests []FilesystemInterest,
) (FilesystemCandidate, error) {
	metadata := FilesystemMetadata{}
	if !identity.IsZero() {
		var err error
		metadata, err = NewFilesystemMetadata(
			"lstat",
			identity,
			0,
			0,
			filesystemMetadataAllFields&^(FilesystemMetadataWriteGeneration|FilesystemMetadataObjectType),
		)
		if err != nil {
			return FilesystemCandidate{}, err
		}
	}
	return NewFilesystemCandidateWithMetadata(
		root,
		path,
		entryType,
		metadata,
		symlinkTarget,
		observationError,
		interests,
	)
}

// NewFilesystemCandidateWithMetadata validates and creates one immutable
// candidate from a shared filesystem observation with explicit availability.
func NewFilesystemCandidateWithMetadata(
	root string,
	path string,
	entryType fs.FileMode,
	metadata FilesystemMetadata,
	symlinkTarget string,
	observationError string,
	interests []FilesystemInterest,
) (FilesystemCandidate, error) {
	if err := validateCanonicalAbsolutePath("filesystem candidate root", root); err != nil {
		return FilesystemCandidate{}, err
	}
	if err := validateCanonicalAbsolutePath("filesystem candidate path", path); err != nil {
		return FilesystemCandidate{}, err
	}
	contained, err := pathWithinRoot(root, path)
	if err != nil {
		return FilesystemCandidate{}, fmt.Errorf("compare filesystem candidate path %q with root %q: %w", path, root, err)
	}
	if !contained {
		return FilesystemCandidate{}, fmt.Errorf("filesystem candidate path %q is outside root %q", path, root)
	}

	if len(interests) == 0 {
		return FilesystemCandidate{}, fmt.Errorf("filesystem candidate requires at least one interest")
	}
	var interestMask uint8
	for _, interest := range interests {
		if !interest.valid() {
			return FilesystemCandidate{}, fmt.Errorf("filesystem candidate interests: invalid filesystem interest %s", interest)
		}
		interestMask |= 1 << (interest - 1)
	}
	if symlinkTarget != "" && entryType&fs.ModeSymlink == 0 {
		return FilesystemCandidate{}, fmt.Errorf("filesystem candidate symlink target requires a symlink entry type")
	}

	return FilesystemCandidate{
		root:             root,
		path:             path,
		entryType:        entryType,
		metadata:         metadata,
		symlinkTarget:    symlinkTarget,
		observationError: observationError,
		interestMask:     interestMask,
	}, nil
}

func validateCanonicalAbsolutePath(label, path string) error {
	if path == "" {
		return fmt.Errorf("%s must not be empty", label)
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%s %q must be absolute", label, path)
	}
	if filepath.Clean(path) != path {
		return fmt.Errorf("%s %q must be canonical", label, path)
	}
	return nil
}

func pathWithinRoot(root, path string) (bool, error) {
	relative, err := filepath.Rel(root, path)
	if err != nil {
		return false, err
	}
	return relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)), nil
}

// Root returns the absolute root that discovered this candidate.
func (c FilesystemCandidate) Root() string { return c.root }

// Path returns the absolute, unresolved discovery path.
func (c FilesystemCandidate) Path() string { return c.path }

// Name returns the final path component of the discovery path.
func (c FilesystemCandidate) Name() string { return filepath.Base(c.path) }

// Type returns the entry type observed by the walker.
func (c FilesystemCandidate) Type() fs.FileMode { return c.entryType }

// Identity returns the identity-shaped part of the shared observation. Use
// Metadata.Has before using a field because bulk observations can be partial.
func (c FilesystemCandidate) Identity() FileIdentity { return c.metadata.Identity() }

// Metadata returns the complete shared observation with explicit field
// availability.
func (c FilesystemCandidate) Metadata() FilesystemMetadata { return c.metadata }

// SymlinkTarget returns the link text captured without following the target.
func (c FilesystemCandidate) SymlinkTarget() string { return c.symlinkTarget }

// ObservationError returns a non-fatal error captured while observing the
// candidate. Identity or symlink evidence can be partial when this is set.
func (c FilesystemCandidate) ObservationError() string { return c.observationError }

// Interests returns an independent copy of the interests matched by this
// candidate for the calling module.
func (c FilesystemCandidate) Interests() []FilesystemInterest {
	interests := make([]FilesystemInterest, 0, bits.OnesCount8(c.interestMask))
	for interest := FilesystemInterestGitHooks; interest <= FilesystemInterestTimeline; interest++ {
		if c.interestMask&(1<<(interest-1)) != 0 {
			interests = append(interests, interest)
		}
	}
	return interests
}

// ObservationData returns an independent map with all data supplied by the
// shared walker. Modules add this map to each candidate evidence record.
// metadata is the file metadata object (source walker); metadata_source is
// the walker mechanism that observed it, such as getattrlistbulk.
func (c FilesystemCandidate) ObservationData() map[string]any {
	interests := c.Interests()
	interestNames := make([]string, len(interests))
	for index, interest := range interests {
		interestNames[index] = interest.String()
	}

	var symlinkTarget any
	if c.symlinkTarget != "" || c.entryType&fs.ModeSymlink != 0 {
		symlinkTarget = c.symlinkTarget
	}
	var observationError any
	if c.observationError != "" {
		observationError = c.observationError
	}
	var metadataSource any
	if source := c.metadata.Source(); source != "" {
		metadataSource = source
	}
	entryType := c.entryType
	return map[string]any{
		"root":              c.root,
		"path":              c.path,
		"name":              c.Name(),
		"entry_type":        c.entryType.String(),
		"entry_type_raw":    uint32(c.entryType),
		"interests":         interestNames,
		"symlink_target":    symlinkTarget,
		"observation_error": observationError,
		"metadata_source":   metadataSource,
		"metadata":          fileObject(c.path, FileSourceWalker, c.metadata, c.fileObjectOptions(), &entryType),
	}
}

// fileObjectOptions returns the link facts of the file object. A symlink
// with no link text gets the readlink error, or "not read".
func (c FilesystemCandidate) fileObjectOptions() FileObjectOptions {
	options := FileObjectOptions{SymlinkTarget: c.symlinkTarget, SymlinkTargetError: c.symlinkTargetError}
	if options.SymlinkTarget == "" && options.SymlinkTargetError == "" {
		options.SymlinkTargetError = SymlinkTargetNotRead
	}
	return options
}

// FilesystemIssueKind identifies one bounded coverage or observation issue
// reported by the shared walker.
type FilesystemIssueKind string

const (
	// FilesystemIssueRootDiscovery means a requested search root could not be
	// discovered or validated.
	FilesystemIssueRootDiscovery FilesystemIssueKind = "root_discovery"
	// FilesystemIssueWalk means a directory could not be opened or enumerated.
	FilesystemIssueWalk FilesystemIssueKind = "walk"
	// FilesystemIssueStat means entry metadata could not be observed.
	FilesystemIssueStat FilesystemIssueKind = "stat"
	// FilesystemIssueReadlink means symlink text could not be read.
	FilesystemIssueReadlink FilesystemIssueKind = "readlink"
	// FilesystemIssueDataVault means macOS denied the open of a directory
	// that has the UF_DATAVAULT flag. Only its Apple service can read it.
	// The entry keeps its record; only its content is not walked. It loses
	// no evidence that a live collection can get (IssueKeepsEvidence).
	FilesystemIssueDataVault FilesystemIssueKind = "data_vault"
	// FilesystemIssueProtectedByMacOS means macOS denied the open of a
	// directory with no UF_DATAVAULT flag to root with Full Disk Access.
	// It loses no evidence that a live collection can get
	// (IssueKeepsEvidence).
	FilesystemIssueProtectedByMacOS FilesystemIssueKind = "protected_by_macos"
	// FilesystemIssueFirmlinkNotPresent means one side of a
	// /usr/share/firmlinks entry does not exist on this Mac, and the other
	// side is a directory or does not exist either (/AppleInternal). The
	// walker still walks a side that exists; only the duplicate check is not
	// set. It loses no evidence (IssueKeepsEvidence).
	FilesystemIssueFirmlinkNotPresent FilesystemIssueKind = "firmlink_not_present"
)

// FilesystemIssue describes one retained source issue. A summary keeps only a
// bounded set of issue details and reports the exact total separately. A
// symlink that the walker does not follow is not an issue. SymlinksExcluded
// counts it.
type FilesystemIssue struct {
	Kind  FilesystemIssueKind
	Path  string
	Error string
}

// FilesystemCoverageError is one immutable filesystem coverage failure. A
// candidate is present when the provider observed the affected entry and can
// preserve that complete observation with the failure. Root and directory
// enumeration failures can have no candidate.
type FilesystemCoverageError struct {
	issue        FilesystemIssue
	candidate    FilesystemCandidate
	hasCandidate bool
}

// NewFilesystemCoverageError creates one coverage failure and copies the
// optional candidate value. FilesystemCandidate is immutable and its accessors
// return caller-owned compound values.
func NewFilesystemCoverageError(
	issue FilesystemIssue,
	candidate *FilesystemCandidate,
) FilesystemCoverageError {
	result := FilesystemCoverageError{issue: issue}
	if candidate != nil {
		result.candidate = *candidate
		result.hasCandidate = true
	}
	return result
}

// Issue returns the path-specific source issue.
func (e FilesystemCoverageError) Issue() FilesystemIssue { return e.issue }

// Candidate returns the affected observed entry when one was available.
func (e FilesystemCoverageError) Candidate() (FilesystemCandidate, bool) {
	return e.candidate, e.hasCandidate
}

// FilesystemSummary is the terminal, consumer-specific result of one shared
// walk. Source counters describe the single walk. RoutedCandidates and queue
// pressure describe only this module's route.
type FilesystemSummary struct {
	Roots                          []string
	SourceEntries                  int
	SourceDirectories              int
	RoutedCandidates               int
	PrunedDirectories              int
	SymlinksExcluded               int
	MountBoundariesNotDescended    int
	FirmlinkDuplicatesNotDescended int
	QueueCapacity                  int
	BackpressureEvents             int
	BackpressureDuration           time.Duration
	IssueCount                     int
	// KeptEvidenceIssueCount counts the issues in IssueCount whose kind
	// loses no evidence (IssueKeepsEvidence). They do not set partial.
	KeptEvidenceIssueCount int
	// Excluded counts, by _excluded counter, the walker exclusions
	// (FilesystemIssueExclusion) that the module did not take with the
	// Exclusion callback. AddFilesystemSummary adds them to the counters. An
	// exclusion that the module took counts through Status.Exclude, so each
	// path counts one time.
	Excluded        map[string]int
	Issues          []FilesystemIssue
	IssuesTruncated bool
	PrepareError    string
	WalkError       string
}

// Clone returns an independent copy of the summary's retained slices and
// maps.
func (s FilesystemSummary) Clone() FilesystemSummary {
	s.Roots = slices.Clone(s.Roots)
	s.Issues = slices.Clone(s.Issues)
	s.Excluded = maps.Clone(s.Excluded)
	return s
}

// FilesystemErrorPhase identifies where the shared source failed.
type FilesystemErrorPhase string

const (
	// FilesystemErrorPrepare means the provider could not make subscriptions ready.
	FilesystemErrorPrepare FilesystemErrorPhase = "prepare"
	// FilesystemErrorWalk means the shared walker failed after it started.
	FilesystemErrorWalk FilesystemErrorPhase = "walk"
)

// FilesystemSourceError is the typed error returned once by the shared source
// worker. Modules retain the same failure in their terminal summary and do not
// return the infrastructure error a second time.
type FilesystemSourceError struct {
	Phase FilesystemErrorPhase
	Path  string
	Err   error
}

func (e *FilesystemSourceError) Error() string {
	if e == nil {
		return "filesystem source failed"
	}
	if e.Path != "" {
		return fmt.Sprintf("filesystem source %s failed for %q: %v", e.Phase, e.Path, e.Err)
	}
	return fmt.Sprintf("filesystem source %s failed: %v", e.Phase, e.Err)
}

// Unwrap returns the underlying source failure.
func (e *FilesystemSourceError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// FilesystemCallbacks receives one module's serial bounded filesystem stream.
// Candidate is required. CoverageError is optional because narrow artifact
// modules retain source failures in their terminal summary, while broad
// inventory modules can also emit each failure as it occurs. Exclusion is
// optional: it gets each path that the walker excluded by design, for
// example a directory that macOS protects (FilesystemIssueExclusion). A
// module that emits it calls Status.Exclude. Without the callback, the
// summary counts the path in Excluded. An issue that keeps evidence
// (IssueKeepsEvidence) never goes to CoverageError.
type FilesystemCallbacks struct {
	Candidate     func(FilesystemCandidate) error
	CoverageError func(FilesystemCoverageError) error
	Exclusion     func(Exclusion) error
}

// FilesystemHandle consumes one module's pre-registered bounded stream.
// Consume can be called once. It invokes callbacks serially and returns only
// after the provider delivers this consumer's terminal summary.
type FilesystemHandle interface {
	Consume(context.Context, FilesystemCallbacks) (FilesystemSummary, error)
}

type filesystemHandlesOption map[string]FilesystemHandle

func (o filesystemHandlesOption) apply(run *Run) {
	run.filesystem = make(map[string]FilesystemHandle, len(o))
	for name, handle := range o {
		run.filesystem[name] = handle
	}
}

// WithFilesystemHandles installs one module-bound stream handle for each
// selected filesystem consumer.
func WithFilesystemHandles(handles map[string]FilesystemHandle) (RunOption, error) {
	if len(handles) == 0 {
		return nil, fmt.Errorf("filesystem handles must not be empty")
	}
	names := make([]string, 0, len(handles))
	for name := range handles {
		names = append(names, name)
	}
	slices.Sort(names)

	option := make(filesystemHandlesOption, len(handles))
	for _, name := range names {
		if name == "" {
			return nil, fmt.Errorf("filesystem handle module name must not be empty")
		}
		handle := handles[name]
		if handle == nil || nilableValueIsNil(reflect.ValueOf(handle)) {
			return nil, fmt.Errorf("filesystem handle for module %q must not be nil", name)
		}
		option[name] = handle
	}
	return option, nil
}

// Filesystem returns the calling module's pre-registered candidate stream only
// when that module is selected and declared at least one filesystem interest.
func (r *Run) Filesystem(moduleName string) (FilesystemHandle, error) {
	if r == nil {
		return nil, fmt.Errorf("collection run is required")
	}
	plan, ok := r.modulePlans[moduleName]
	if !ok {
		return nil, fmt.Errorf("module %q is not selected for this run", moduleName)
	}
	if len(plan.Filesystem) == 0 {
		return nil, fmt.Errorf("module %q did not declare a filesystem interest", moduleName)
	}
	handle := r.filesystem[moduleName]
	if handle == nil {
		return nil, fmt.Errorf("shared filesystem stream for module %q is unavailable", moduleName)
	}
	return handle, nil
}
