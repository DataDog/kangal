// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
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
func profileFailureReporter(st *collection.Status) func(profileInfo, profileFailure) error {
	return func(_ profileInfo, failure profileFailure) error {
		if failure.excludedReason != "" {
			return st.Excluded(profilesExcludedCounter, failure.path, failure.excludedReason)
		}
		return sourceFailure(st, failure.path, "profile_discovery", failure.err)
	}
}

// chromeProfileFields returns the chrome_profile key of an excluded_entry
// record for an artifact of the profile of info.
func chromeProfileFields(info profileInfo) map[string]any {
	return map[string]any{"chrome_profile": map[string]any{"directory": info.profileName, "browser": info.browserName}}
}
