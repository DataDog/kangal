// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

// Package collection defines the immutable metadata and shared runtime passed
// to every module selected for one collection.
package collection

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// ModulePlan declares the shared resources a module needs for a collection.
// The zero value describes a module with no shared-resource requirements.
//
// Plans are declarations only. Building one must not perform collection work.
type ModulePlan struct {
	Filesystem []FilesystemInterest
	UnifiedLog []UnifiedLogInterest
	Lazy       []LazyService
}

// FilesystemInterest identifies a class of filesystem candidates requested by
// a module. The shared filesystem collector uses the union of selected
// interests to perform one walk and route matching candidates to consumers.
type FilesystemInterest uint8

const (
	// FilesystemInterestGitHooks requests Git repository seed candidates for
	// hook inventory. The module resolves Git-specific hook paths from each seed.
	FilesystemInterestGitHooks FilesystemInterest = iota + 1
	// FilesystemInterestNPMManifests requests npm package manifest candidates.
	FilesystemInterestNPMManifests
	// FilesystemInterestIDEArtifacts requests IDE automation artifact candidates.
	FilesystemInterestIDEArtifacts
	// FilesystemInterestTimeline requests every entry needed for a filesystem timeline.
	FilesystemInterestTimeline
)

// PNPMStoreDirName is the pnpm virtual store directory directly under a
// node_modules directory. The npm route enters only its <entry>/node_modules
// package slots and its hoisted node_modules.
const PNPMStoreDirName = ".pnpm"

// NPMNodeModulesDirName is the npm package directory name.
const NPMNodeModulesDirName = "node_modules"

// The npm route of the filesystem walker and the npm_packages module share
// the npm layout names below. The walker routes a package slot only when
// these names match. The module reads the pnpm store location of a path with
// the same names. The table in internal/collection/npmlayouttest checks that
// the two agree.
//
// node_modules and .pnpm match in any letter case. The default macOS volume
// ignores letter case, so npm and Node use a directory named Node_Modules as
// node_modules. On a volume that does not ignore letter case, such a
// directory is also routed: it gives extra records, and no evidence is lost.
// Each check compares the length first, so other names cost one compare.

// NPMNodeModulesName reports whether name is node_modules in any letter case.
func NPMNodeModulesName(name string) bool {
	return len(name) == len(NPMNodeModulesDirName) && strings.EqualFold(name, NPMNodeModulesDirName)
}

// PNPMStoreName reports whether name is .pnpm in any letter case.
func PNPMStoreName(name string) bool {
	return len(name) == len(PNPMStoreDirName) && strings.EqualFold(name, PNPMStoreDirName)
}

// NPMScopeName reports whether name is an npm scope directory, such as
// "@types".
func NPMScopeName(name string) bool {
	return len(name) > 1 && name[0] == '@'
}

// NPMPackageSlotName reports whether name is an unscoped package slot below
// node_modules, or the package part of a scoped slot. A hidden name, a scope
// name and node_modules (in any letter case) are not slots: the walker starts
// a nested layout at node_modules.
func NPMPackageSlotName(name string) bool {
	return name != "" && name[0] != '.' && name[0] != '@' && !NPMNodeModulesName(name)
}

// PNPMStoreEntryName reports whether name is a pnpm store entry that the npm
// route enters, such as "left-pad@1.3.0" or "@scope+tool@1.0.0". The hoisted
// .pnpm/node_modules is not an entry.
func PNPMStoreEntryName(name string) bool {
	return name != "" && name[0] != '.' && !NPMNodeModulesName(name)
}

// String returns the stable name used in plans, diagnostics, and logs.
func (i FilesystemInterest) String() string {
	switch i {
	case FilesystemInterestGitHooks:
		return "git_hooks"
	case FilesystemInterestNPMManifests:
		return "npm_manifests"
	case FilesystemInterestIDEArtifacts:
		return "ide_artifacts"
	case FilesystemInterestTimeline:
		return "timeline"
	default:
		return fmt.Sprintf("filesystem_interest(%d)", i)
	}
}

func (i FilesystemInterest) valid() bool {
	return i >= FilesystemInterestGitHooks && i <= FilesystemInterestTimeline
}

// UnifiedLogInterest identifies a class of macOS Unified Log entries requested
// by a module.
type UnifiedLogInterest uint8

const (
	// UnifiedLogInterestAll requests every retained Unified Log entry.
	UnifiedLogInterestAll UnifiedLogInterest = iota + 1
	// UnifiedLogInterestConnectedDevices requests physical-device lifecycle entries.
	UnifiedLogInterestConnectedDevices
	// UnifiedLogInterestSudoCommands requests sudo command notices (a COMMAND=
	// segment, or a TTY= or PWD= field after a " : " or " ; " separator) and
	// the "(command continued)" parts of split notices. Only a consumer with
	// this interest receives UnifiedLogItemGap controls.
	UnifiedLogInterestSudoCommands
)

// String returns the stable name used in plans, diagnostics, and logs.
func (i UnifiedLogInterest) String() string {
	switch i {
	case UnifiedLogInterestAll:
		return "all"
	case UnifiedLogInterestConnectedDevices:
		return "connected_devices"
	case UnifiedLogInterestSudoCommands:
		return "sudo_commands"
	default:
		return fmt.Sprintf("unified_log_interest(%d)", i)
	}
}

func (i UnifiedLogInterest) valid() bool {
	return i >= UnifiedLogInterestAll && i <= UnifiedLogInterestSudoCommands
}

// LazyService identifies shared work performed only when a module requests it.
type LazyService uint8

const (
	// LazyServiceSHA1 requests SHA-1 file identity enrichment.
	LazyServiceSHA1 LazyService = iota + 1
	// LazyServiceCodeSign requests code-signing enrichment.
	LazyServiceCodeSign
	// LazyServiceNotarization requests notarization enrichment.
	LazyServiceNotarization
	// LazyServiceBundle requests application bundle enrichment.
	LazyServiceBundle
)

// String returns the stable name used in plans, diagnostics, and logs.
func (s LazyService) String() string {
	switch s {
	case LazyServiceSHA1:
		return "sha1"
	case LazyServiceCodeSign:
		return "codesign"
	case LazyServiceNotarization:
		return "notarization"
	case LazyServiceBundle:
		return "bundle"
	default:
		return fmt.Sprintf("lazy_service(%d)", s)
	}
}

func (s LazyService) valid() bool {
	return s >= LazyServiceSHA1 && s <= LazyServiceBundle
}

// NormalizeModulePlan returns an independent, canonical copy of plan. It
// validates every requirement, removes duplicates, and sorts each requirement
// list. A request for all Unified Log entries subsumes focused Unified Log
// interests.
func NormalizeModulePlan(plan ModulePlan) (ModulePlan, error) {
	filesystem, err := normalizeFilesystemInterests(plan.Filesystem)
	if err != nil {
		return ModulePlan{}, err
	}
	unifiedLog, err := normalizeUnifiedLogInterests(plan.UnifiedLog)
	if err != nil {
		return ModulePlan{}, err
	}
	lazy, err := normalizeLazyServices(plan.Lazy)
	if err != nil {
		return ModulePlan{}, err
	}

	return ModulePlan{
		Filesystem: filesystem,
		UnifiedLog: unifiedLog,
		Lazy:       lazy,
	}, nil
}

func normalizeFilesystemInterests(interests []FilesystemInterest) ([]FilesystemInterest, error) {
	if len(interests) == 0 {
		return nil, nil
	}

	normalized := slices.Clone(interests)
	for _, interest := range normalized {
		if !interest.valid() {
			return nil, fmt.Errorf("invalid filesystem interest %s", interest)
		}
	}
	slices.Sort(normalized)
	return slices.Compact(normalized), nil
}

func normalizeUnifiedLogInterests(interests []UnifiedLogInterest) ([]UnifiedLogInterest, error) {
	if len(interests) == 0 {
		return nil, nil
	}

	normalized := slices.Clone(interests)
	for _, interest := range normalized {
		if !interest.valid() {
			return nil, fmt.Errorf("invalid unified log interest %s", interest)
		}
	}
	if slices.Contains(normalized, UnifiedLogInterestAll) {
		return []UnifiedLogInterest{UnifiedLogInterestAll}, nil
	}
	slices.Sort(normalized)
	return slices.Compact(normalized), nil
}

func normalizeLazyServices(services []LazyService) ([]LazyService, error) {
	if len(services) == 0 {
		return nil, nil
	}

	normalized := slices.Clone(services)
	for _, service := range normalized {
		if !service.valid() {
			return nil, fmt.Errorf("invalid lazy service %s", service)
		}
	}
	slices.Sort(normalized)
	return slices.Compact(normalized), nil
}

// Snapshot contains the collection metadata fixed before modules start. Every
// field is a value with no exported mutator, so copying a Snapshot preserves
// immutability. Do not add a reference-typed field without restoring a
// defensive copy.
type Snapshot struct {
	collectionID string
	startedAt    time.Time
	hostname     string
}

// NewSnapshot returns an immutable snapshot of one collection. startedAt is
// normalized to UTC.
func NewSnapshot(collectionID string, startedAt time.Time, hostname string) Snapshot {
	return Snapshot{
		collectionID: collectionID,
		startedAt:    startedAt.UTC(),
		hostname:     hostname,
	}
}

// CollectionID returns the identifier shared by every record in the collection.
func (s Snapshot) CollectionID() string {
	return s.collectionID
}

// StartedAt returns the UTC time at which the collection snapshot was taken.
func (s Snapshot) StartedAt() time.Time {
	return s.startedAt
}

// Hostname returns the hostname captured for the collection.
func (s Snapshot) Hostname() string {
	return s.hostname
}

// Run is the per-collection runtime shared by all selected modules.
// Additional shared services can be added without changing the module contract.
type Run struct {
	snapshot     Snapshot
	modulePlans  map[string]ModulePlan
	filesystem   map[string]FilesystemHandle
	unifiedLog   map[string]UnifiedLogHandle
	sha1         SHA1Handle
	codeSign     CodeSignHandle
	notarization NotarizationHandle
	bundle       BundleHandle
}

// RunOption installs one typed shared-resource handle into a Run. Concrete
// options are defined alongside each shared service so modules never use a
// string-keyed service locator.
type RunOption interface {
	apply(*Run)
}

type modulePlansOption map[string]ModulePlan

// apply hands the run the option's own table. WithModulePlans built that table
// from normalized copies and never shares it with its caller, and no accessor
// returns a plan or its slices, so the run can read it directly.
func (o modulePlansOption) apply(run *Run) {
	run.modulePlans = o
}

// WithModulePlans installs the normalized requirement table for every selected
// module. The orchestrator uses this table so typed resource accessors can
// reject undeclared access by module name. Candidate data is never stored here.
func WithModulePlans(plans map[string]ModulePlan) (RunOption, error) {
	names := make([]string, 0, len(plans))
	for name := range plans {
		names = append(names, name)
	}
	slices.Sort(names)

	normalized := make(modulePlansOption, len(plans))
	for _, name := range names {
		if name == "" {
			return nil, fmt.Errorf("module plan name must not be empty")
		}
		plan, err := NormalizeModulePlan(plans[name])
		if err != nil {
			return nil, fmt.Errorf("module %q plan: %w", name, err)
		}
		normalized[name] = plan
	}
	return normalized, nil
}

// NewRun returns a collection runtime containing snapshot and the selected
// typed shared-resource handles.
func NewRun(snapshot Snapshot, options ...RunOption) *Run {
	run := &Run{snapshot: snapshot}
	for _, option := range options {
		if option != nil {
			option.apply(run)
		}
	}
	return run
}

// Snapshot returns the immutable metadata captured for this run.
func (r *Run) Snapshot() Snapshot {
	return r.snapshot
}
