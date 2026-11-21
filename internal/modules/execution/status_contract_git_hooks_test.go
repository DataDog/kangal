// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"errors"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

// The test omits t.Parallel(): isolateGitHooksConfigScopes sets package seams.
func TestGitHooksStatusContract(t *testing.T) {
	isolateGitHooksConfigScopes(t)
	statustest.Completed(t, "git_hooks", gitHooksModule{}, newGitHooksTestRunWithHandle(t, &fakeGitHooksFilesystemHandle{}))
	statustest.SinkFailure(t, gitHooksModule{}, newGitHooksTestRunWithHandle(t, &fakeGitHooksFilesystemHandle{}), 1)
}

// The test omits t.Parallel(): isolateGitHooksConfigScopes sets package seams.
func TestGitHooksConsumeFailureEmitsStatus(t *testing.T) {
	isolateGitHooksConfigScopes(t)
	wantErr := errors.New("filesystem stream stopped")
	run := newGitHooksTestRunWithHandle(t, &fakeGitHooksFilesystemHandle{err: wantErr})
	var records []types.Record
	err := (gitHooksModule{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("Stream() error = %v, want %v", err, wantErr)
	}
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	if len(records) != 2 || records[0].Data["record_kind"] != collection.ErrorRecordKind ||
		records[0].Data["error"] != "consume: "+wantErr.Error() {
		t.Fatalf("records = %#v, want one collection_error and the status", records)
	}
	status := records[1].Data
	sourceErrors, _ := status["source_errors"].(map[string]string)
	if sourceErrors["filesystem"] != "consume: "+wantErr.Error() || status["termination"] != collection.TerminationFailed {
		t.Fatalf("status = %#v, want a failed status with the consume error", status)
	}
}

// The test omits t.Parallel(): isolateGitHooksConfigScopes sets package seams.
func TestGitHooksWalkerErrorsEmitCollectionErrors(t *testing.T) {
	isolateGitHooksConfigScopes(t)
	run := newGitHooksTestRunWithHandle(t, &fakeGitHooksFilesystemHandle{
		summary: collection.FilesystemSummary{PrepareError: "roots unavailable", WalkError: "walk stopped"},
	})
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	}); err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	if len(records) != 3 ||
		records[0].Data["error"] != "prepare: roots unavailable" ||
		records[1].Data["error"] != "walk: walk stopped" ||
		records[0].EventTimeDesc != collection.ErrorEventTimeDesc {
		t.Fatalf("records = %#v, want two collection_error records and the status", records)
	}
	status := records[2].Data
	sourceErrors, _ := status["source_errors"].(map[string]string)
	if sourceErrors["filesystem"] != "prepare: roots unavailable; walk: walk stopped" || status["partial"] != true {
		t.Fatalf("status = %#v, want each walker error one time in source_errors", status)
	}
}
