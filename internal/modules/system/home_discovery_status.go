// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

// addHomeDiscovery writes the home discovery outcome to the module status
// (ACQ-6, OUT-4). It adds accounts_excluded and homes_excluded, one issue
// for each other discovery issue, and each failed source (dscl, /Users)
// under source_errors. A shared_home or home_without_account issue loses no
// evidence, so it does not set partial.
func addHomeDiscovery(st *collection.Status, issues []dsclDiscoveryIssue) {
	accountsExcluded, homesExcluded := 0, 0
	for _, issue := range issues {
		switch issue.Reason {
		case "dscl_exec_failed", "dscl_deadline_exceeded", "dscl_decode_failed", "users_dir_unreadable":
			// A failed source goes to source_errors below.
		case "missing_home", "var_empty_home", "relative_home", "home_absent":
			accountsExcluded++
		case "users_shared", "users_entry_not_directory":
			homesExcluded++
		default:
			st.Issue(collection.Issue{Kind: issue.Reason, Path: issue.Home, Error: issue.ParseError, Account: issue.Account})
		}
	}
	st.Add("accounts_excluded", accountsExcluded)
	st.Add("homes_excluded", homesExcluded)
	failures := homeDiscoveryFailures(issues)
	for _, source := range slices.Sorted(maps.Keys(failures)) {
		st.SourceError(source, failures[source].ParseError)
	}
}

// emitHomeDiscoveryFailures emits one collection_error record through st for
// each failed discovery source (OUT-7). When ctx is done it emits nothing
// and returns context.Cause(ctx): a cancellation is never a source failure.
func emitHomeDiscoveryFailures(ctx context.Context, st *collection.Status, module, category string, at time.Time, issues []dsclDiscoveryIssue) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	failures := homeDiscoveryFailures(issues)
	for _, source := range slices.Sorted(maps.Keys(failures)) {
		if err := st.Emit(homeDiscoveryErrorRecord(module, category, at, source, failures[source])); err != nil {
			return err
		}
	}
	return nil
}

// dsclFailureKinds maps each failed-dscl reason to the kind of the
// collection_error record.
var dsclFailureKinds = map[string]string{
	"dscl_exec_failed":       "exec",
	"dscl_deadline_exceeded": "deadline",
	"dscl_decode_failed":     "decode",
}

// homeDiscoveryFailures returns each failed discovery source, keyed "dscl"
// or "/Users". Either one is a failed source (ACQ-6, OUT-7): every consumer
// emits a collection_error record for it and continues with the union homes.
func homeDiscoveryFailures(issues []dsclDiscoveryIssue) map[string]dsclDiscoveryIssue {
	failures := map[string]dsclDiscoveryIssue{}
	for _, issue := range issues {
		switch {
		case dsclFailureKinds[issue.Reason] != "":
			failures["dscl"] = issue
		case issue.Reason == "users_dir_unreadable":
			failures["/Users"] = issue
		}
	}
	return failures
}

// emitHomeDiscoveryFailuresLegacy emits one collection_error record per
// failed discovery source. When ctx is done it emits nothing and returns
// context.Cause(ctx): a cancellation is never a source failure.
//
// Deprecated: use emitHomeDiscoveryFailures with a collection.Status. Remove
// this shim when the last caller moves.
func emitHomeDiscoveryFailuresLegacy(ctx context.Context, fn func(types.Record) error, module, category string, at time.Time, issues []dsclDiscoveryIssue) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	failures := homeDiscoveryFailures(issues)
	for _, source := range slices.Sorted(maps.Keys(failures)) {
		if err := fn(homeDiscoveryErrorRecord(module, category, at, source, failures[source])); err != nil {
			return err
		}
	}
	return nil
}

// homeDiscoveryErrorRecord is the collection_error record for one failed
// discovery source (OUT-7): kind for dscl, path for the users directory.
func homeDiscoveryErrorRecord(module, category string, at time.Time, source string, issue dsclDiscoveryIssue) types.Record {
	data := issue.failureFields()
	data["record_kind"], data["source"], data["error"] = collection.ErrorRecordKind, source, issue.ParseError
	return newRecord(module, category, "kangal", at, at, "collection status at collection time", cmp.Or(issue.Home, source), cachedHostname(), "", data)
}

// failureFields are the fields that identify a failed source in its
// collection_error record: kind for dscl, path for the users directory.
func (issue dsclDiscoveryIssue) failureFields() map[string]any {
	if kind := dsclFailureKinds[issue.Reason]; kind != "" {
		return map[string]any{"kind": kind}
	}
	return map[string]any{"path": issue.Home}
}

// homeDiscoveryStatus is the status-record view of discovery issues (ACQ-6,
// OUT-4). It leaves out the failed sources (homeDiscoveryFailures). ran is
// false when discovery did not run, so no counter is written as 0.
const maxHomeDiscoveryIssues = 256 // BOUNDS

type homeDiscoveryStatus struct {
	ran                           bool
	accountsSkipped, homesSkipped int
	sourceIssues                  []map[string]any
	sourceIssuesTruncated         bool
	partial                       bool
}

func summarizeHomeDiscovery(issues []dsclDiscoveryIssue) homeDiscoveryStatus {
	s := homeDiscoveryStatus{ran: true}
	for _, issue := range issues {
		switch issue.Reason {
		case "dscl_exec_failed", "dscl_deadline_exceeded", "dscl_decode_failed", "users_dir_unreadable":
			continue
		case "missing_home", "var_empty_home", "relative_home", "home_absent":
			s.accountsSkipped++
			continue
		case "users_shared", "users_entry_not_directory":
			s.homesSkipped++
			continue
		case "shared_home", "home_without_account":
			// No evidence is lost (OUT-4): not partial.
		default:
			s.partial = true // that home's evidence is not collected
		}
		if len(s.sourceIssues) >= maxHomeDiscoveryIssues {
			s.sourceIssuesTruncated = true
			continue
		}
		entry := map[string]any{"kind": issue.Reason, "path": issue.Home, "error": issue.ParseError}
		if issue.Account != "" {
			entry["account"] = issue.Account
		}
		s.sourceIssues = append(s.sourceIssues, entry)
	}
	return s
}

// addTo writes the counters and the source_issues entries to status data,
// only when discovery ran.
func (s homeDiscoveryStatus) addTo(data map[string]any) {
	if !s.ran {
		return
	}
	data["accounts_skipped"] = s.accountsSkipped
	data["homes_skipped"] = s.homesSkipped
	if len(s.sourceIssues) > 0 {
		data["source_issues"] = s.sourceIssues
	}
	if s.sourceIssuesTruncated {
		data["source_issues_truncated"] = true
	}
}

// addHomeDiscoveryOutcome writes the discovery outcome to a status record
// that has no source_errors of its own: the counters, the source_issues
// entries and each failed source under source_errors. It returns whether
// discovery lost evidence, for the record's partial (OUT-4).
//
// Deprecated: use addHomeDiscovery with a collection.Status. Remove this
// shim when the last caller moves.
func addHomeDiscoveryOutcome(data map[string]any, issues []dsclDiscoveryIssue) bool {
	s := summarizeHomeDiscovery(issues)
	s.addTo(data)
	failures := homeDiscoveryFailures(issues)
	if len(failures) > 0 {
		sourceErrors := map[string]any{}
		for source, issue := range failures {
			sourceErrors[source] = issue.ParseError
		}
		data["source_errors"] = sourceErrors
	}
	return s.partial || len(failures) > 0
}
