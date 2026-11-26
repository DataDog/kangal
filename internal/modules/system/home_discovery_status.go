// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/DataDog/kangal/internal/collection"
)

// addHomeDiscovery writes the home discovery outcome to the module status
// (ACQ-6, OUT-4). It adds accounts_excluded, homes_excluded, the two
// counters of the homes that macOS protects (at 0, OUT-4) and one issue for
// each other discovery issue. A shared_home or home_without_account issue
// loses no evidence, so it does not set partial. A failed source (dscl,
// /Users) and a home that macOS protects are not written here:
// emitHomeDiscoveryFailures writes them.
func addHomeDiscovery(st *collection.Status, issues []dsclDiscoveryIssue) {
	accountsExcluded, homesExcluded := 0, 0
	for _, issue := range issues {
		if issue.Excluded != nil {
			// excludeProtectedHomes emits its excluded_entry record.
			continue
		}
		switch issue.Reason {
		case "dscl_exec_failed", "dscl_deadline_exceeded", "dscl_decode_failed", "users_dir_unreadable":
			// emitHomeDiscoveryFailures records a failed source.
		case "missing_home", "var_empty_home", "relative_home", "home_absent":
			accountsExcluded++
		case "users_shared", "users_entry_not_directory":
			homesExcluded++
		case "shared_home":
			st.Issue(sharedHomeIssue(issue))
		default:
			st.Issue(collection.Issue{Kind: issue.Reason, Path: issue.Home, Error: issue.ParseError, Account: issue.Account})
		}
	}
	st.Add("accounts_excluded", accountsExcluded)
	st.Add("homes_excluded", homesExcluded)
	st.Add(collection.DataVaultCounter, 0)
	st.Add(collection.ProtectedByMacOSCounter, 0)
}

// excludeProtectedHomes emits one excluded_entry record for each home that
// macOS protects (Excluded set, protectHomes). Such a home is not partial
// and has no source issue.
func excludeProtectedHomes(st *collection.Status, issues []dsclDiscoveryIssue) error {
	for _, issue := range issues {
		if issue.Excluded == nil {
			continue
		}
		if err := st.Exclude(*issue.Excluded); err != nil {
			return err
		}
	}
	return nil
}

// macOSProtection applies the macOS protected-path rule
// (collection.MacOSProtectionFor) to err, the error of a read of path. The
// denied path is the path of the *fs.PathError in err when it is absolute,
// for example an ancestor that a no-follow walk opened, otherwise path.
// entryFlags reads the flags of the denied entry in the listing of its
// parent. entryFlags and rootWithFullDiskAccess run only for EPERM. The
// result has the denied path.
func macOSProtection(ctx context.Context, err error, path string, entryFlags func(context.Context, string) (uint32, error), rootWithFullDiskAccess func() bool) (collection.MacOSProtection, string, bool) {
	denied := path
	// After a cancellation the flags lookup fails with the cause: do not
	// classify the path.
	if context.Cause(ctx) != nil {
		return collection.MacOSProtection{}, denied, false
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		// A listing that failed after the open loses entries that the
		// module had read: it stays a failure, as in the walker. On darwin
		// os.File.ReadDir names this step "readdir" (os/dir_darwin.go).
		if pathErr.Op == "readdir" {
			return collection.MacOSProtection{}, denied, false
		}
		if filepath.IsAbs(pathErr.Path) {
			denied = pathErr.Path
		}
	}
	protection, ok := collection.MacOSProtectionFor(err, func() (uint32, error) {
		return entryFlags(ctx, denied)
	}, rootWithFullDiskAccess)
	return protection, denied, ok
}

// macOSProtectionBelow is macOSProtection for a path below home. When
// Kangal cannot read the flags of the denied entry, for example because its
// parent directory is in a data vault, and home has the UF_DATAVAULT flag,
// the denied path is home: the EPERM comes from the home. An empty home is
// no home.
func macOSProtectionBelow(ctx context.Context, err error, path, home string, entryFlags func(context.Context, string) (uint32, error), rootWithFullDiskAccess func() bool) (collection.MacOSProtection, string, bool) {
	protection, denied, ok := macOSProtection(ctx, err, path, entryFlags, rootWithFullDiskAccess)
	if protection.FlagsError == "" || home == "" || denied == home {
		return protection, denied, ok
	}
	if homeProtection, homeOK := collection.MacOSProtectionFor(err, func() (uint32, error) {
		return entryFlags(ctx, home)
	}, func() bool { return false }); homeOK && homeProtection.DataVault() {
		return homeProtection, home, true
	}
	return protection, denied, ok
}

// emitHomeDiscoveryFailures records each failed discovery source with
// st.SourceFailure (R1, OUT-7): a source_errors entry and a collection_error
// record. The source is "dscl" or the users directory path, and the error
// text is "<stage>: <error>". The record has the status envelope. Then it
// emits the excluded_entry of each home that macOS protects
// (excludeProtectedHomes).
//
// When ctx is done, it emits no record and returns context.Cause(ctx). A
// failure that the cancellation caused (collection.CancelledFailure) is not
// a source failure (R12): it writes nothing, and Finish records the cancel
// cause. The text of another failure still goes to source_errors, so no
// failure text is lost.
func emitHomeDiscoveryFailures(ctx context.Context, st *collection.Status, issues []dsclDiscoveryIssue) error {
	failures := homeDiscoveryFailures(issues)
	sources := slices.Sorted(maps.Keys(failures))
	if ctx.Err() != nil {
		for _, source := range sources {
			issue := failures[source]
			if collection.CancelledFailure(ctx, errors.New(issue.failureError())) {
				continue
			}
			st.SourceError(source, issue.failureText())
		}
		return context.Cause(ctx)
	}
	for _, source := range sources {
		issue := failures[source]
		if err := st.SourceFailure(source, issue.failurePath(), issue.failureStage(), errors.New(issue.ParseError)); err != nil {
			return err
		}
	}
	return excludeProtectedHomes(st, issues)
}

// dsclFailureKinds maps each failed-dscl reason to its stage name. The
// stage is the first part of the error text of the failed source.
var dsclFailureKinds = map[string]string{
	"dscl_exec_failed":       "exec",
	"dscl_deadline_exceeded": "deadline",
	"dscl_decode_failed":     "decode",
}

// usersDirFailureStage is the stage name of a users directory that cannot
// be listed.
const usersDirFailureStage = "list"

// failureStage is the stage name of a failed discovery source.
func (issue dsclDiscoveryIssue) failureStage() string {
	if kind := dsclFailureKinds[issue.Reason]; kind != "" {
		return kind
	}
	return usersDirFailureStage
}

// failurePath is the path of a failed discovery source: the users
// directory, or "" for dscl.
func (issue dsclDiscoveryIssue) failurePath() string {
	if dsclFailureKinds[issue.Reason] != "" {
		return ""
	}
	return issue.Home
}

// failureText is the source_errors text of a failed discovery source:
// "<stage>: <error>", as st.SourceFailure writes it.
func (issue dsclDiscoveryIssue) failureText() string {
	return issue.failureStage() + ": " + issue.failureError()
}

// failureError is the error text of a failed discovery source, or the text
// that st.SourceFailure writes for an empty error.
func (issue dsclDiscoveryIssue) failureError() string {
	if issue.ParseError == "" {
		return "the source failed without error text"
	}
	return issue.ParseError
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

// sharedHomeIssue is the one form of a shared_home issue for every module
// (ACQ-6). Path is the home as home discovery reports it: the module does
// not change it to the /private form. Account is the name of the account
// that Kangal did not collect the home for, when it has one. The error text
// is never empty and names that account.
func sharedHomeIssue(issue dsclDiscoveryIssue) collection.Issue {
	return collection.Issue{
		Kind:    "shared_home",
		Path:    issue.Home,
		Account: issue.Account,
		Error:   "another account uses this home, so Kangal collects it once, for that account, and not again for " + sharedHomeAccount(issue),
	}
}

// sharedHomeAccount names the account that Kangal did not collect a shared
// home for: the label of the module (in ParseError), the account name, or
// the raw UID.
func sharedHomeAccount(issue dsclDiscoveryIssue) string {
	switch {
	case issue.ParseError != "":
		return issue.ParseError
	case issue.Account != "":
		return issue.Account
	case strings.TrimSpace(issue.UIDRaw) != "":
		return "uid " + issue.UIDRaw
	}
	return "an unidentified account"
}
