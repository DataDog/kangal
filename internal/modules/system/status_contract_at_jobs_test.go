// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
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
	if sourceErrors["/x/com.apple.atrun.plist"] != "read: open: permission denied" {
		t.Errorf("source_errors = %v, want the atrun plist entry", status.Data["source_errors"])
	}
	if status.Data["partial"] != true {
		t.Errorf("partial = %v, want true", status.Data["partial"])
	}
	var daemonRecs int
	for _, r := range recs {
		if r.Data["record_kind"] == atKindAtrunDaemon {
			daemonRecs++
			if r.Data["evidence_partial"] != true {
				t.Errorf("atrun_daemon evidence_partial = %v, want true: the atrun plist was not read", r.Data["evidence_partial"])
			}
		}
	}
	if daemonRecs != 1 {
		t.Errorf("atrun_daemon records = %d, want 1", daemonRecs)
	}
}

// An atrun plist that does not decode, but whose bytes the record keeps, is
// a neutral count (R4): no collection_error, no partial.
func TestAtJobsStatusAtrunPlistUnparsedKeepsEvidence(t *testing.T) {
	m := newEmptyAtJobsModule(t)
	m.atrunResolver = func(context.Context) *atDaemonStatus {
		return &atDaemonStatus{PlistReadEvidence: map[string]any{
			"path": "/x/com.apple.atrun.plist", "parse_error": "plist: invalid", "evidence_partial": true,
			"plist_raw_base64": "bm90IGEgcGxpc3Q=", "plist_raw_sha1": "x", "plist_raw_original_length": 11,
		}}
	}
	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	status := recs[len(recs)-1]
	if status.Data["partial"] != false {
		t.Errorf("partial = %v, want false", status.Data["partial"])
	}
	if status.Data["atrun_plist_unparsed_count"] != 1 {
		t.Errorf("atrun_plist_unparsed_count = %v, want 1", status.Data["atrun_plist_unparsed_count"])
	}
	for _, r := range recs {
		if r.Data["record_kind"] == collection.ErrorRecordKind {
			t.Errorf("collection_error record %v, want none", r.Data)
		}
		if r.Data["record_kind"] == atKindAtrunDaemon && r.Data["evidence_partial"] != nil {
			t.Errorf("atrun_daemon evidence_partial = %v, want no key", r.Data["evidence_partial"])
		}
	}
}

// A failed atq that printed job lines keeps its output (R2): source_errors
// only, no collection_error, and the job lines become records.
func TestAtJobsStatusAtqFailureWithOutput(t *testing.T) {
	m := newEmptyAtJobsModule(t)
	m.atqDisabled = false
	m.atqRunner = func(context.Context) (string, string, error) {
		return "Date                 Owner Queue Job#\nFri May 26 12:00:00 2026 jsmith b 99\n", "atq (test)", errors.New("exit status 1")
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
	if sourceErrors["atq"] != "run: exit status 1" {
		t.Errorf("source_errors = %v, want the atq entry", status.Data["source_errors"])
	}
	var jobs int
	for _, r := range recs {
		switch r.Data["record_kind"] {
		case collection.ErrorRecordKind:
			t.Errorf("collection_error record %v, want none", r.Data)
		case atKindJob:
			jobs++
		}
	}
	if jobs != 1 {
		t.Errorf("job records = %d, want 1 from the atq output", jobs)
	}
}

// R8: two job directories that resolve to the same path are read once.
func TestAtJobsStatusDedupesAliasedJobDirectories(t *testing.T) {
	dir := t.TempDir()
	realJobs := filepath.Join(dir, "private", "jobs")
	writeBytes(t, filepath.Join(realJobs, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))
	writeBytes(t, filepath.Join(realJobs, ".SEQ"), []byte("2\n"))
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(filepath.Join(dir, "private"), alias); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	m := newEmptyAtJobsModule(t)
	m.targetsResolver = func() atTargets {
		return atTargets{
			JobsDirs: []string{realJobs, filepath.Join(alias, "jobs"), filepath.Join(dir, "private", "absent"), filepath.Join(alias, "absent")},
		}
	}
	rec := statustest.Completed(t, "at_jobs", m, newTestCollectionRun(m))
	if rec.Data["spool_control_files_emitted"] != 1 {
		t.Errorf("spool_control_files_emitted = %v, want 1 (.SEQ once)", rec.Data["spool_control_files_emitted"])
	}
	if rec.Data["jobs_emitted"] != 1 {
		t.Errorf("jobs_emitted = %v, want 1", rec.Data["jobs_emitted"])
	}
	if rec.Data["artifacts_excluded"] != 1 {
		t.Errorf("artifacts_excluded = %v, want 1 (the absent directory once)", rec.Data["artifacts_excluded"])
	}
}

// R8: a failed at -c on a job whose spool file the module read is an
// enrichment issue. The record keeps the spool content and gets no
// evidence_partial. On a command-only job, the at -c output is the only job
// content: the record gets evidence_partial and at_c_command_errors counts it.
func TestAtJobsStatusAtCFailure(t *testing.T) {
	for _, tc := range []struct {
		name              string
		spoolFile         bool
		wantPartialRec    bool
		wantIssueKind     string
		wantAtCErrors     int
		wantStatusPartial bool
	}{
		{name: "spool file read", spoolFile: true, wantIssueKind: atCEnrichmentIssueKind},
		{name: "command only", wantPartialRec: true, wantIssueKind: "at_c", wantAtCErrors: 1, wantStatusPartial: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newEmptyAtJobsModule(t)
			m.atCDisabled = false
			m.atcRunner = func(_ context.Context, jobID string) (string, string, error) {
				return "", "at -c " + jobID, errors.New("permission denied")
			}
			if tc.spoolFile {
				jobsDir := filepath.Join(t.TempDir(), "jobs")
				writeBytes(t, filepath.Join(jobsDir, "a0001a019bdcd2"), readFixture(t, "a0001a019bdcd2"))
				m.targetsResolver = func() atTargets { return atTargets{JobsDirs: []string{jobsDir}} }
			} else {
				m.atqDisabled = false
				m.atqRunner = func(context.Context) (string, string, error) {
					return "Date                 Owner Queue Job#\nFri May 26 12:00:00 2026 jsmith b 99\n", "atq (test)", nil
				}
			}
			recs, err := collectSystemTestModule(t.Context(), m, nil)
			if err != nil {
				t.Fatalf("Stream: %v", err)
			}
			if verr := statustest.Validate(recs); verr != nil {
				t.Fatalf("Validate: %v", verr)
			}
			var job map[string]any
			for _, r := range recs {
				if r.Data["record_kind"] == atKindJob {
					job = r.Data
				}
			}
			if job == nil {
				t.Fatal("missing job record")
			}
			if got := job["evidence_partial"] == true; got != tc.wantPartialRec {
				t.Errorf("job evidence_partial = %v, want %v", job["evidence_partial"], tc.wantPartialRec)
			}
			status := recs[len(recs)-1].Data
			issues, _ := status["source_issues"].([]map[string]any)
			if len(issues) != 1 || issues[0]["kind"] != tc.wantIssueKind {
				t.Errorf("source_issues = %v, want one %s issue", issues, tc.wantIssueKind)
			}
			if status["at_c_command_errors"] != tc.wantAtCErrors {
				t.Errorf("at_c_command_errors = %v, want %d", status["at_c_command_errors"], tc.wantAtCErrors)
			}
			wantPartial := tc.wantStatusPartial || !collection.IssueKeepsEvidence(tc.wantIssueKind)
			if status["partial"] != wantPartial {
				t.Errorf("partial = %v, want %v", status["partial"], wantPartial)
			}
			if tc.spoolFile && !collection.IssueKeepsEvidence(atCEnrichmentIssueKind) {
				t.Logf("collection.IssueKeepsEvidence(%q) is false: the status helper must list this kind before the record is not partial", atCEnrichmentIssueKind)
			}
		})
	}
}

// R2: a job file whose content read fails keeps its record with read_error
// and evidence_partial, counts in read_errors and is an issue.
func TestAtJobsStatusReadErrorIsItemFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file without read permission")
	}
	jobsDir := filepath.Join(t.TempDir(), "jobs")
	path := filepath.Join(jobsDir, "a0001a019bdcd2")
	writeBytes(t, path, readFixture(t, "a0001a019bdcd2"))
	if err := os.Chmod(path, 0); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	m := newEmptyAtJobsModule(t)
	m.targetsResolver = func() atTargets { return atTargets{JobsDirs: []string{jobsDir}} }
	recs, err := collectSystemTestModule(t.Context(), m, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	status := recs[len(recs)-1].Data
	if status["read_errors"] != 1 || status["partial"] != true || status[collection.EvidencePartialCounter] != 1 {
		t.Errorf("read_errors = %v, partial = %v, %s = %v, want 1, true, 1", status["read_errors"], status["partial"], collection.EvidencePartialCounter, status[collection.EvidencePartialCounter])
	}
	for _, r := range recs {
		if r.Data["record_kind"] == collection.ErrorRecordKind {
			t.Errorf("collection_error record %v, want none for an item failure", r.Data)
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
