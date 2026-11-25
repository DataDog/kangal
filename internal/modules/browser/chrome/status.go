// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"context"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

// profilesExcludedCounter counts the profile paths that a Chrome module does
// not collect by design, for example a symlinked profile directory.
const profilesExcludedCounter = "profiles_excluded"

// newModuleStatus returns the status of one run of a Chrome module. The
// status record uses the hostname and the collection ID of the run. The
// status time is the time that Stream starts.
func newModuleStatus(module string, run *collection.Run, fn func(types.Record) error) *collection.Status {
	env := collection.StatusEnvelope{Module: module, Category: "browser"}
	if run != nil {
		snapshot := run.Snapshot()
		env.Hostname = snapshot.Hostname()
		env.CollectionID = snapshot.CollectionID()
	}
	return collection.NewStatus(env, fn)
}

// sourceFailure records one whole source that failed (R1). The
// source_errors key and the record path are the source path (R3). stage
// names the step that failed, for example "stage", "open" or "query". It
// returns only a sink error.
func sourceFailure(st *collection.Status, path, stage string, err error) error {
	return st.SourceFailure(path, path, stage, err)
}

// profileFailureReporter returns the report function of
// forEachProfileReport. An excluded profile path becomes an excluded_entry
// record. A directory or a Preferences file that profile discovery could not
// read becomes a collection_error record.
//
// A path that macOS protects (protectedRead) becomes an excluded_entry
// record with the user of the home. It is not partial. The reporter adds
// the two counters of the protected-path rule at 0.
func profileFailureReporter(st *collection.Status) func(profileInfo, profileFailure) error {
	addProtectedCounters(st)
	return func(info profileInfo, failure profileFailure) error {
		if failure.excludedReason != "" {
			return st.Excluded(profilesExcludedCounter, failure.path, failure.excludedReason)
		}
		if failure.protected != nil {
			exclusion := *failure.protected
			exclusion.Username = info.username
			return st.Exclude(exclusion)
		}
		return st.SourceFailureWith(failure.path, failure.path, "profile_discovery", failure.err, failure.fields)
	}
}

// Test seams of the macOS protected-path rule. chromeEntryFlags and
// chromeRootWithFullDiskAccess run only after an EPERM
// (collection.MacOSProtectionAt).
var (
	chromeEntryFlags             = collection.EntryFlags
	chromeRootWithFullDiskAccess = collection.RootWithFullDiskAccess
)

// addProtectedCounters adds data_vaults_excluded and
// protected_by_macos_excluded at 0, so that the keys are always there.
func addProtectedCounters(st *collection.Status) {
	st.Add(collection.DataVaultCounter, 0)
	st.Add(collection.ProtectedByMacOSCounter, 0)
}

// protectedRead tells if err, from the read of path below home at stage,
// is a read that macOS protects (collection.MacOSProtectionAt). It returns
// the excluded_entry then. The entry has file when file is not nil and
// the denied path is path. Otherwise it returns nil and the fields to add
// to the failure: uf_datavault_error, or nil. Never give it an error of
// Kangal's own staging.
func protectedRead(ctx context.Context, err error, path, home, username, stage string, file map[string]any) (*collection.Exclusion, map[string]any) {
	protection, denied, ok := collection.MacOSProtectionAt(ctx, err, path, home, chromeEntryFlags, chromeRootWithFullDiskAccess)
	if !ok {
		return nil, protection.FailureFields()
	}
	read := collection.ProtectedRead{Path: denied, Username: username, Stage: stage, Error: err.Error()}
	if denied == path {
		read.File = file
	}
	exclusion := protection.Exclusion(read)
	return &exclusion, nil
}

// chromeProfileFields returns the chrome_profile key of an excluded_entry
// record for an artifact of the profile of info.
func chromeProfileFields(info profileInfo) map[string]any {
	return map[string]any{"chrome_profile": map[string]any{"directory": info.profileName, "browser": info.browserName}}
}
