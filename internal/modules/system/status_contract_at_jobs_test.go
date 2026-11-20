// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
)

// newEmptyAtJobsModule returns an at_jobs module with empty sources. It runs
// no host command.
func newEmptyAtJobsModule(t *testing.T) atJobsModule {
	t.Helper()
	dir := t.TempDir()
	m := newTestAtJobsModuleWithTargets(
		[]string{filepath.Join(dir, "jobs")},
		[]string{filepath.Join(dir, "spool")},
		[]string{filepath.Join(dir, "at.allow")},
	)
	m.atqDisabled = true
	m.atrunResolver = func(context.Context) *atDaemonStatus { return &atDaemonStatus{} }
	return m
}

func TestAtJobsStatusContract(t *testing.T) {
	m := newEmptyAtJobsModule(t)
	rec := statustest.Completed(t, "at_jobs", m, newTestCollectionRun(m))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false on an empty fixture", rec.Data["partial"])
	}
	statustest.SinkFailure(t, newEmptyAtJobsModule(t), newTestCollectionRun(m), 1)
}

func TestAtJobsStatusRecordsAtqFailure(t *testing.T) {
	m := newEmptyAtJobsModule(t)
	m.atqDisabled = false
	m.atqRunner = func(context.Context) (string, string, error) {
		return "", "atq -v", errors.New("exit status 1: permission denied")
	}
	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	status := recs[len(recs)-1]
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if !strings.Contains(sourceErrors["atq"], "permission denied") {
		t.Errorf("source_errors = %v, want an atq entry", status.Data["source_errors"])
	}
	if status.Data["partial"] != true {
		t.Errorf("partial = %v, want true", status.Data["partial"])
	}
	var errorRecs, daemonRecs int
	for _, r := range recs {
		switch r.Data["record_kind"] {
		case collection.ErrorRecordKind:
			errorRecs++
			if r.Data["source"] != "atq" {
				t.Errorf("collection_error source = %v, want atq", r.Data["source"])
			}
		case atKindAtrunDaemon:
			daemonRecs++
			if !strings.Contains(fmt.Sprint(r.Data["atq_command_error"]), "permission denied") {
				t.Errorf("atrun_daemon atq_command_error = %v", r.Data["atq_command_error"])
			}
		}
	}
	if errorRecs != 1 || daemonRecs != 1 {
		t.Errorf("collection_error records = %d, atrun_daemon records = %d, want 1 and 1", errorRecs, daemonRecs)
	}
}

func TestAtJobsStatusRecordsAtrunPlistFailure(t *testing.T) {
	m := newEmptyAtJobsModule(t)
	m.atrunResolver = func(context.Context) *atDaemonStatus {
		return &atDaemonStatus{PlistReadEvidence: map[string]any{"path": "/x/com.apple.atrun.plist", "parse_error": "open: permission denied"}}
	}
	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	status := recs[len(recs)-1]
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if sourceErrors["/x/com.apple.atrun.plist"] != "open: permission denied" {
		t.Errorf("source_errors = %v, want the atrun plist entry", status.Data["source_errors"])
	}
	if status.Data["partial"] != true {
		t.Errorf("partial = %v, want true", status.Data["partial"])
	}
	for _, r := range recs {
		if r.Data["record_kind"] == atKindAtrunDaemon {
			if _, ok := r.Data["evidence_partial"]; ok {
				t.Errorf("atrun_daemon record has evidence_partial; the status partial replaces it")
			}
		}
	}
}

func TestAtJobsStatusCountsAbsentSourcesAsExcluded(t *testing.T) {
	m := newEmptyAtJobsModule(t)
	rec := statustest.Completed(t, "at_jobs", m, newTestCollectionRun(m))
	if rec.Data["artifacts_excluded"] != 3 {
		t.Errorf("artifacts_excluded = %v, want 3 (jobs, spool and at.allow are absent)", rec.Data["artifacts_excluded"])
	}
	for _, key := range []string{"access_control_files_emitted", "spool_control_files_emitted", "jobs_emitted", "output_spool_files_emitted"} {
		if rec.Data[key] != 0 {
			t.Errorf("%s = %v, want 0", key, rec.Data[key])
		}
	}
}
