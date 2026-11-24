// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// FileIdentity is the compact Darwin metadata used to distinguish one observed
// file generation and content state from another. Access time is retained as
// evidence but is deliberately not suitable for cache keys because reading a
// file may update it.
type FileIdentity struct {
	Device     uint64
	Inode      uint64
	Generation uint32
	Mode       uint32
	LinkCount  uint64
	UID        uint32
	GID        uint32
	Size       int64
	Flags      uint32

	ATimeSec  int64
	ATimeNsec int64
	MTimeSec  int64
	MTimeNsec int64
	CTimeSec  int64
	CTimeNsec int64
	BTimeSec  int64
	BTimeNsec int64
}

// IsZero reports whether no filesystem identity has been observed.
func (i FileIdentity) IsZero() bool {
	return i == (FileIdentity{})
}

// FileReference keeps analyst-facing path and symlink evidence separate from
// the comparable identity used for deduplication. Path is the absolute,
// canonical, non-symlink path a service may open; OriginalPath is the
// discovered path that should be preserved in output. A symlink target is
// evidence only and is never followed implicitly.
type FileReference struct {
	Path            string
	OriginalPath    string
	SymlinkTarget   string
	Identity        FileIdentity
	IntegrityIssues []string
}

// Clone returns an independent copy of the reference.
func (r FileReference) Clone() FileReference {
	r.IntegrityIssues = slices.Clone(r.IntegrityIssues)
	return r
}

// SHA1Result is a verified whole-file SHA-1 observation. Digest is lowercase
// hexadecimal and Reference is cloned for the requesting caller, so concurrent
// hard-link requests never inherit another caller's path metadata.
type SHA1Result struct {
	Digest    string
	Reference FileReference
}

// Clone returns an independent copy of the result.
func (r SHA1Result) Clone() SHA1Result {
	r.Reference = r.Reference.Clone()
	return r
}

// SHA1Handle performs collection-scoped, request-driven file identity and
// SHA-1 work. Observe never follows symlinks. Digest validates the supplied
// reference before and after its read and may coalesce equivalent concurrent
// requests.
type SHA1Handle interface {
	Observe(context.Context, string) (FileReference, error)
	Digest(context.Context, FileReference) (SHA1Result, error)
}

type sha1HandleOption struct {
	handle SHA1Handle
}

func (o sha1HandleOption) apply(run *Run) {
	run.sha1 = o.handle
}

// WithSHA1Handle installs the collection-scoped SHA-1 handle in a Run.
func WithSHA1Handle(handle SHA1Handle) (RunOption, error) {
	if handle == nil || nilableValueIsNil(reflect.ValueOf(handle)) {
		return nil, fmt.Errorf("SHA-1 handle must not be nil")
	}
	return sha1HandleOption{handle: handle}, nil
}

func nilableValueIsNil(value reflect.Value) bool {
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

// SHA1 returns the shared SHA-1 handle only when moduleName belongs to this run
// and declared LazyServiceSHA1 in its normalized plan.
func (r *Run) SHA1(moduleName string) (SHA1Handle, error) {
	if r == nil {
		return nil, fmt.Errorf("collection run is required")
	}
	plan, ok := r.modulePlans[moduleName]
	if !ok {
		return nil, fmt.Errorf("module %q is not selected for this run", moduleName)
	}
	if !slices.Contains(plan.Lazy, LazyServiceSHA1) {
		return nil, fmt.Errorf("module %q did not declare lazy service %s", moduleName, LazyServiceSHA1)
	}
	if r.sha1 == nil {
		return nil, fmt.Errorf("shared %s service is unavailable", LazyServiceSHA1)
	}
	return r.sha1, nil
}

// FileIntegrityError reports a stable, typed identity mismatch. Issues are
// ordered by the service so modules can surface deterministic evidence.
type FileIntegrityError struct {
	Path     string
	Stage    string
	Expected FileIdentity
	Observed FileIdentity
	Issues   []string
	Err      error
}

func (e *FileIntegrityError) Error() string {
	stage := e.Stage
	if stage == "" {
		stage = "validation"
	}
	issues := strings.Join(e.Issues, ", ")
	if issues == "" {
		issues = "identity mismatch"
	}
	message := fmt.Sprintf("file integrity check failed during %s for %q: %s", stage, e.Path, issues)
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", message, e.Err)
	}
	return message
}

// Unwrap exposes the underlying filesystem failure, when one exists.
func (e *FileIntegrityError) Unwrap() error {
	return e.Err
}

// FileSymlinkError reports a refused final or intermediate symlink without
// resolving its target. Target is the link text when a readlink succeeded.
// ReadlinkError is the failure of a readlink that was tried; both are empty
// when no readlink was tried.
type FileSymlinkError struct {
	Path          string
	Component     string
	Target        string
	Identity      FileIdentity
	ReadlinkError error
}

func (e *FileSymlinkError) Error() string {
	component := e.Component
	if component == "" {
		component = e.Path
	}
	if e.Target == "" {
		return fmt.Sprintf("refuse implicit symlink traversal for %q at %q", e.Path, component)
	}
	return fmt.Sprintf("refuse implicit symlink traversal for %q at %q -> %q", e.Path, component, e.Target)
}
