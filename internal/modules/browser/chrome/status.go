// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

// sourceErrorEventTimeDesc is the event_time_desc of a collection_error record.
const sourceErrorEventTimeDesc = "collection_time (source error)"

// newModuleStatus returns the status of one run of a Chrome module. The
// status record uses the hostname and the collection ID of the run.
func newModuleStatus(module string, run *collection.Run, fn func(types.Record) error) *collection.Status {
	env := collection.StatusEnvelope{Module: module, Category: "browser", CollectedAt: time.Now().UTC()}
	if run != nil {
		snapshot := run.Snapshot()
		env.Hostname = snapshot.Hostname()
		env.CollectionID = snapshot.CollectionID()
	}
	return collection.NewStatus(env, fn)
}

// sourceFailure records one failed source (OUT-7). It adds the error to
// source_errors under the path and emits a collection_error record through
// the status. stage names the step that failed, for example "stage", "open"
// or "query". It returns only a sink error.
func sourceFailure(st *collection.Status, module string, info profileInfo, source, path, stage string, err error) error {
	st.SourceError(path, stage+": "+err.Error())
	data := map[string]any{
		"record_kind": collection.ErrorRecordKind,
		"source":      source,
		"stage":       stage,
		"path":        path,
		"error":       err.Error(),
	}
	rb := newRecordBuilder(module)
	var rec types.Record
	if info.profileName != "" {
		rec = rb.buildRecord(path, info.hostname, info.username, info, time.Now().UTC(), sourceErrorEventTimeDesc, data)
	} else {
		rec = rb.RecordBuilder.BuildRecord(path, info.hostname, info.username, time.Now().UTC(), sourceErrorEventTimeDesc, data)
	}
	return st.Emit(rec)
}
