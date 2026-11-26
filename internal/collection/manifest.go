// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"maps"
	"slices"
	"time"

	"github.com/DataDog/kangal/internal/types"
)

// Manifest record fields — collection-level metadata emitted by kangal collect,
// not by forensic modules. These records have module=ManifestModule and
// category=ManifestCategory to distinguish them from module evidence.
const (
	ManifestModule   = "kangal"
	ManifestCategory = "collection_meta"

	// DebugLogModule is the module of the debug log records. They have
	// category ManifestCategory, and each record holds one log line, at any level.
	DebugLogModule = "kangal_debug"

	StatusStarted            = "started"
	StatusCompleted          = "completed"
	StatusCompletedPartially = "completed_partially"
	StatusInterrupted        = "interrupted"
	StatusFailed             = "failed"

	// FinalManifestTimeout bounds the detached context used to write the final
	// manifest so it is persisted even when the command context is cancelled.
	FinalManifestTimeout = 5 * time.Second
)

// NewStartedManifest creates the collection-started metadata record.
func NewStartedManifest(collectionID string, requestedModules, resolvedModules, errs []string) types.Record {
	data := map[string]any{
		"requested_modules": cloneStrings(requestedModules),
		"resolved_modules":  cloneStrings(resolvedModules),
		"status":            StatusStarted,
		"errors":            cloneStrings(errs),
	}
	return buildManifestRecord(collectionID, "collection started", data)
}

// NewFinalManifest creates the collection-completed metadata record. The
// per-module outcome lists (completed, failed, unresolved) are supplied by
// the caller; an unresolved module was requested but never matched the
// registry, so it never started and is not a failure. "completed" means
// the module's Stream returned nil, not that its records were delivered.
func NewFinalManifest(
	collectionID, status string,
	requestedModules, resolvedModules, errs []string,
	totalRecords int,
	completedModules, failedModules, unresolvedModules []string,
	moduleRecordCounts map[string]int,
) types.Record {
	data := map[string]any{
		"requested_modules":    cloneStrings(requestedModules),
		"resolved_modules":     cloneStrings(resolvedModules),
		"status":               status,
		"total_records":        totalRecords,
		"completed_modules":    cloneStrings(completedModules),
		"failed_modules":       cloneStrings(failedModules),
		"unresolved_modules":   cloneStrings(unresolvedModules),
		"module_record_counts": cloneStringIntMap(moduleRecordCounts),
		"errors":               cloneStrings(errs),
	}
	return buildManifestRecord(collectionID, "collection final", data)
}

// buildManifestRecord populates common fields using types.NewRecord then
// overrides module/category/collection_id and sets event time to the
// collection time.
func buildManifestRecord(collectionID, desc string, data map[string]any) types.Record {
	rec := types.NewRecord(ManifestModule, data)
	rec.Category = ManifestCategory
	rec.CollectionID = collectionID
	rec.EventTime = rec.Collected
	rec.EventTimeDesc = desc
	return rec
}

// FlattenErrors recursively unwraps joined errors into individual error
// strings, preserving order. A nil error returns nil.
func FlattenErrors(err error) []string {
	if err == nil {
		return nil
	}
	var result []string
	var walk func(e error)
	walk = func(e error) {
		if e == nil {
			return
		}
		if joined, ok := e.(interface{ Unwrap() []error }); ok {
			for _, child := range joined.Unwrap() {
				walk(child)
			}
			return
		}
		result = append(result, e.Error())
	}
	walk(err)
	return result
}

// cloneStrings returns a copy of s. A nil input yields a non-nil empty slice
// so the manifest JSON emits [] (not null) for absent module lists.
func cloneStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return slices.Clone(s)
}

// cloneStringIntMap returns a copy of m. A nil input yields a non-nil empty
// map so the manifest JSON emits {} (not null).
func cloneStringIntMap(m map[string]int) map[string]int {
	if m == nil {
		return map[string]int{}
	}
	out := make(map[string]int, len(m))
	maps.Copy(out, m)
	return out
}
