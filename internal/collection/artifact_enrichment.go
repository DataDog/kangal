// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"context"
	"fmt"
	"reflect"
	"slices"
)

// CodeSignResult contains code-signing metadata for one inspected target.
// Signed preserves the existing Kangal meaning: the inspection found a
// certificate authority chain. Adhoc reports an ad hoc signature
// (Signature=adhoc), which uses no signing certificate or authority chain.
// Unsigned reports that codesign said the target has no signature at all.
// Error contains a surfaced
// tool assessment error, when present.
type CodeSignResult struct {
	Signed      bool
	Adhoc       bool
	Unsigned    bool
	Authorities []string
	Identifier  string
	TeamID      string
	Source      string
	Error       string
}

// Clone returns an independent copy of the result.
func (r CodeSignResult) Clone() CodeSignResult {
	r.Authorities = slices.Clone(r.Authorities)
	return r
}

// CodeSignHandle performs collection-scoped code-signing inspection. Inspect
// accepts a verified regular-file reference. InspectBundle accepts an absolute,
// canonical bundle path because a bundle is a directory tree and cannot use a
// regular-file reference. VerifyAppleBundle and VerifyAppleFile run
// codesign --verify -R=anchor apple once.
type CodeSignHandle interface {
	Inspect(context.Context, FileReference) (CodeSignResult, error)
	InspectBundle(context.Context, string) (CodeSignResult, error)
	VerifyAppleBundle(context.Context, string) (AppleSignatureResult, error)
	VerifyAppleFile(context.Context, FileReference) (AppleSignatureResult, error)
}

type codeSignHandleOption struct {
	handle CodeSignHandle
}

func (o codeSignHandleOption) apply(run *Run) {
	run.codeSign = o.handle
}

// WithCodeSignHandle installs the collection-scoped code-signing handle in a
// Run.
func WithCodeSignHandle(handle CodeSignHandle) (RunOption, error) {
	if handle == nil || nilableValueIsNil(reflect.ValueOf(handle)) {
		return nil, fmt.Errorf("code-signing handle must not be nil")
	}
	return codeSignHandleOption{handle: handle}, nil
}

// CodeSign returns the shared code-signing handle only when moduleName belongs
// to this run and declared LazyServiceCodeSign in its normalized plan.
func (r *Run) CodeSign(moduleName string) (CodeSignHandle, error) {
	if err := r.authorizeLazyService(moduleName, LazyServiceCodeSign); err != nil {
		return nil, err
	}
	if r.codeSign == nil {
		return nil, fmt.Errorf("shared %s service is unavailable", LazyServiceCodeSign)
	}
	return r.codeSign, nil
}

// NotarizationAssessment identifies the macOS Gatekeeper assessment policy to
// use for a target.
type NotarizationAssessment uint8

const (
	// NotarizationAssessmentExecute requests an executable assessment.
	NotarizationAssessmentExecute NotarizationAssessment = iota + 1
	// NotarizationAssessmentKext requests a kernel-extension assessment. spctl
	// has no kext type, so the service runs spctl --type install.
	NotarizationAssessmentKext
)

// String returns the stable name used in diagnostics and command selection.
func (a NotarizationAssessment) String() string {
	switch a {
	case NotarizationAssessmentExecute:
		return "execute"
	case NotarizationAssessmentKext:
		return "kext"
	default:
		return fmt.Sprintf("notarization_assessment(%d)", a)
	}
}

// NotarizationResult contains the notarization assessment for one target.
// Error contains the surfaced assessment error, when present.
type NotarizationResult struct {
	Notarized        bool
	AssessmentStatus string
	AssessmentTarget string
	Source           string
	Error            string
	// Output is the raw spctl output of a kext assessment.
	Output string
}

// Clone returns an independent copy of the result.
func (r NotarizationResult) Clone() NotarizationResult {
	return r
}

// NotarizationHandle performs collection-scoped notarization assessments.
// Assess accepts a verified regular-file reference. AssessBundle accepts an
// absolute, canonical bundle path because a bundle is a directory tree and
// cannot use a regular-file reference.
type NotarizationHandle interface {
	Assess(context.Context, FileReference, NotarizationAssessment) (NotarizationResult, error)
	AssessBundle(context.Context, string, NotarizationAssessment) (NotarizationResult, error)
}

type notarizationHandleOption struct {
	handle NotarizationHandle
}

func (o notarizationHandleOption) apply(run *Run) {
	run.notarization = o.handle
}

// WithNotarizationHandle installs the collection-scoped notarization handle in
// a Run.
func WithNotarizationHandle(handle NotarizationHandle) (RunOption, error) {
	if handle == nil || nilableValueIsNil(reflect.ValueOf(handle)) {
		return nil, fmt.Errorf("notarization handle must not be nil")
	}
	return notarizationHandleOption{handle: handle}, nil
}

// Notarization returns the shared notarization handle only when moduleName
// belongs to this run and declared LazyServiceNotarization in its normalized
// plan.
func (r *Run) Notarization(moduleName string) (NotarizationHandle, error) {
	if err := r.authorizeLazyService(moduleName, LazyServiceNotarization); err != nil {
		return nil, err
	}
	if r.notarization == nil {
		return nil, fmt.Errorf("shared %s service is unavailable", LazyServiceNotarization)
	}
	return r.notarization, nil
}

// BundleMetadata identifies the executable of one Darwin bundle.
// ExecutableReference identifies the resolved regular executable, when one was
// observed. Error surfaces bundle-specific enrichment failures.
type BundleMetadata struct {
	ExecutableReference FileReference
	Error               string
}

// BundleHandle resolves the executable for an absolute, canonical Darwin
// bundle path.
type BundleHandle interface {
	Metadata(context.Context, string) (BundleMetadata, error)
}

type bundleHandleOption struct {
	handle BundleHandle
}

func (o bundleHandleOption) apply(run *Run) {
	run.bundle = o.handle
}

// WithBundleHandle installs the collection-scoped bundle metadata handle in a
// Run.
func WithBundleHandle(handle BundleHandle) (RunOption, error) {
	if handle == nil || nilableValueIsNil(reflect.ValueOf(handle)) {
		return nil, fmt.Errorf("bundle handle must not be nil")
	}
	return bundleHandleOption{handle: handle}, nil
}

// Bundle returns the shared bundle metadata handle only when moduleName belongs
// to this run and declared LazyServiceBundle in its normalized plan.
func (r *Run) Bundle(moduleName string) (BundleHandle, error) {
	if err := r.authorizeLazyService(moduleName, LazyServiceBundle); err != nil {
		return nil, err
	}
	if r.bundle == nil {
		return nil, fmt.Errorf("shared %s service is unavailable", LazyServiceBundle)
	}
	return r.bundle, nil
}

func (r *Run) authorizeLazyService(moduleName string, service LazyService) error {
	if r == nil {
		return fmt.Errorf("collection run is required")
	}
	plan, ok := r.modulePlans[moduleName]
	if !ok {
		return fmt.Errorf("module %q is not selected for this run", moduleName)
	}
	if !slices.Contains(plan.Lazy, service) {
		return fmt.Errorf("module %q did not declare lazy service %s", moduleName, service)
	}
	return nil
}

// AppleSignatureResult separates cryptographic verification from displayed
// signing metadata. Status is apple, non_apple, unsigned, invalid, or unknown.
// Non_apple requires successful signature verification followed by a specific
// Apple-anchor requirement mismatch. Unknown never means non-Apple.
type AppleSignatureResult struct {
	Diagnostic     string
	Status         string
	SignatureValid *bool
	AppleAnchor    *bool
	Source         string
	Error          string
}
