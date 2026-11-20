// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

// safariRun holds the state of one Safari module run. All records go
// through st.Emit.
type safariRun struct {
	module       string
	hostname     string
	collectionID string
	st           *collection.Status
}

// newSafariRun starts the status of one Safari module run. The status
// record uses the time at which the run starts.
func newSafariRun(run *collection.Run, module, hostname string, fn func(types.Record) error) *safariRun {
	env := collection.StatusEnvelope{
		Module:      module,
		Category:    "browser",
		Hostname:    hostname,
		CollectedAt: time.Now().UTC(),
	}
	if run != nil {
		env.CollectionID = run.Snapshot().CollectionID()
	}
	return &safariRun{module: module, hostname: hostname, collectionID: env.CollectionID, st: collection.NewStatus(env, fn)}
}

// emitCounted sends one record and adds 1 to counter.
func (r *safariRun) emitCounted(counter string, rec types.Record) error {
	if err := r.st.Emit(rec); err != nil {
		return err
	}
	r.st.Add(counter, 1)
	return nil
}

// counted returns a record callback that counts each record in counter.
func (r *safariRun) counted(counter string) func(types.Record) error {
	r.st.Add(counter, 0)
	return func(rec types.Record) error { return r.emitCounted(counter, rec) }
}

// statArtifact reports whether path exists. An absent path adds 1 to
// artifacts_excluded. Any other stat error is a failed source.
func (r *safariRun) statArtifact(path, username string) (os.FileInfo, bool, error) {
	fi, err := os.Stat(path)
	if err == nil {
		return fi, true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		r.st.Add("artifacts_excluded", 1)
		return nil, false, nil
	}
	return nil, false, r.sourceFailed(path, username, "stat", err)
}

// sourceFailed records a failed source (OUT-7). It writes the error to
// source_errors under the source path and emits a collection_error record.
// It returns only a sink error.
func (r *safariRun) sourceFailed(path, username, stage string, err error) error {
	log.Debug().Err(err).Str("path", path).Str("stage", stage).Msg(r.module + ": source failed")
	r.st.SourceError(path, stage+": "+err.Error())
	now := time.Now().UTC()
	return r.st.Emit(types.Record{
		Module:        r.module,
		Category:      "browser",
		CollectionID:  r.collectionID,
		Hostname:      r.hostname,
		Username:      username,
		Collected:     now,
		EventTime:     now,
		EventTimeDesc: "collection time",
		SourcePath:    path,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data: map[string]any{
			"record_kind": collection.ErrorRecordKind,
			"source":      path,
			"path":        path,
			"stage":       stage,
			"error":       err.Error(),
		},
	})
}

// plistStage returns the stage of a decodePlist error: open for a file
// error, else decode.
func plistStage(err error) string {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return "open"
	}
	return "decode"
}

// unsupportedSchema adds an unsupported_schema issue for path.
func (r *safariRun) unsupportedSchema(path, text string) {
	r.st.Issue(collection.Issue{Kind: "unsupported_schema", Path: path, Error: text})
}

// stopErr returns the error that ends the run: a sink error or the context
// error. It returns nil for every other error.
func stopErr(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	var sinkErr *collection.SinkError
	if errors.As(err, &sinkErr) {
		return err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return nil
}
