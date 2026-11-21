// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package statustest_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

var fixedTime = time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)

func testRun() *collection.Run {
	return collection.NewRun(collection.NewSnapshot("collection", fixedTime, "host"))
}

// goodModule emits n data records and the status through collection.Status.
type goodModule struct{ n int }

func (goodModule) Name() string     { return "good" }
func (goodModule) Category() string { return "system" }

func (m goodModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	snap := run.Snapshot()
	st := collection.NewStatus(collection.StatusEnvelope{
		Module: "good", Category: "system", Hostname: snap.Hostname(), CollectionID: snap.CollectionID(), CollectedAt: snap.StartedAt(),
	}, fn)
	st.Add("items_emitted", 0)
	if ctx.Err() == nil {
		for range m.n {
			if err := st.Emit(types.Record{Module: "good", Category: "system", Data: map[string]any{"record_kind": "item"}}); err != nil {
				return st.Finish(ctx, err)
			}
			st.Add("items_emitted", 1)
		}
	}
	return st.Finish(ctx, nil)
}

// funcModule runs a test function as Stream.
type funcModule struct {
	stream func(context.Context, func(types.Record) error) error
}

func (funcModule) Name() string     { return "func" }
func (funcModule) Category() string { return "system" }
func (m funcModule) Stream(ctx context.Context, _ *collection.Run, fn func(types.Record) error) error {
	return m.stream(ctx, fn)
}

func validStatus() types.Record {
	return types.Record{
		Module: "m", Category: "c", Tool: "kangal",
		Collected: fixedTime, EventTime: fixedTime, EventTimeDesc: collection.StatusEventTimeDesc,
		Data: map[string]any{
			"record_kind": collection.StatusRecordKind, "termination": collection.TerminationCompleted,
			"partial": false, "records_emitted": 1, "source_issue_count": 0,
		},
	}
}

func dataRecord() types.Record {
	return types.Record{Module: "m", Category: "c", Tool: "kangal", Data: map[string]any{"record_kind": "item"}}
}

// errorRecord is a collection_error record in the R1 shape. Its source is in
// the source_errors of validStatusWithError.
func errorRecord() types.Record {
	return types.Record{
		Module: "m", Category: "c", Tool: "kangal", Collected: fixedTime, EventTime: fixedTime,
		EventTimeDesc: collection.ErrorEventTimeDesc, SourcePath: "/p",
		Data: map[string]any{"record_kind": collection.ErrorRecordKind, "source": "/p", "error": "open: x", "path": "/p"},
	}
}

func validStatusWithError() types.Record {
	st := validStatus()
	st.Data["partial"] = true
	st.Data["source_errors"] = map[string]string{"/p": "open: x"}
	return st
}

func excludedRecord() types.Record {
	return types.Record{
		Module: "m", Category: "c", Tool: "kangal", Collected: fixedTime, EventTime: fixedTime,
		EventTimeDesc: collection.ExcludedEventTimeDesc, SourcePath: "/dev",
		Data: map[string]any{"record_kind": collection.ExcludedRecordKind, "path": "/dev", "reason": "device files"},
	}
}

func TestValidateAcceptsStandardRecordKinds(t *testing.T) {
	recs := []types.Record{errorRecord(), excludedRecord(), dataRecord(), validStatusWithError()}
	recs[2].Data["evidence_partial"] = true
	recs[3].Data["records_emitted"] = 3
	recs[3].Data["evidence_partial_emitted"] = 1
	recs[3].Data["dirs_excluded"] = 1
	if err := statustest.Validate(recs); err != nil {
		t.Fatalf("Validate = %v", err)
	}
}

// A collection_error or excluded_entry record can have other descriptive
// keys, for example the raw output of a failed command.
func TestValidateAcceptsDescriptiveKeys(t *testing.T) {
	recs := []types.Record{errorRecord(), excludedRecord(), validStatusWithError()}
	recs[0].Data["raw_output"] = "x"
	recs[0].Data["exit_code"] = 1
	recs[1].Data["resolved_path"] = "/private/dev"
	recs[2].Data["records_emitted"] = 2
	recs[2].Data["dirs_excluded"] = 1
	if err := statustest.Validate(recs); err != nil {
		t.Fatalf("Validate = %v", err)
	}
}

func TestValidateAcceptsStatusHelperRecordsWithFields(t *testing.T) {
	var recs []types.Record
	st := collection.NewStatus(collection.StatusEnvelope{Module: "m", Category: "c", CollectedAt: fixedTime}, func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if err := st.SourceFailureWith("profiles", "", "run", errors.New("exit status 1"), map[string]any{"raw_output": "x"}); err != nil {
		t.Fatal(err)
	}
	if err := st.ExcludedWith("dirs_excluded", "/var/at/jobs", "duplicate", map[string]any{"resolved_path": "/private/var/at/jobs"}); err != nil {
		t.Fatal(err)
	}
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if err := statustest.Validate(recs); err != nil {
		t.Fatalf("Validate = %v", err)
	}
}

func TestValidateAcceptsStatusHelperRecords(t *testing.T) {
	var recs []types.Record
	st := collection.NewStatus(collection.StatusEnvelope{Module: "m", Category: "c", CollectedAt: fixedTime}, func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if err := st.SourceFailure("lsof", "", "run", errors.New("exit status 1")); err != nil {
		t.Fatal(err)
	}
	if err := st.SourceFailure("/p", "/p", "open", errors.New("x")); err != nil {
		t.Fatal(err)
	}
	if err := st.Excluded("dirs_excluded", "/dev", "device files"); err != nil {
		t.Fatal(err)
	}
	if err := st.Emit(types.Record{Module: "m", Category: "c", Data: map[string]any{"record_kind": "item", "evidence_partial": true}}); err != nil {
		t.Fatal(err)
	}
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if err := statustest.Validate(recs); err != nil {
		t.Fatalf("Validate = %v", err)
	}
}

func TestValidateAcceptsValidRecords(t *testing.T) {
	if err := statustest.Validate([]types.Record{dataRecord(), validStatus()}); err != nil {
		t.Fatalf("Validate = %v", err)
	}
}

func TestValidateRejects(t *testing.T) {
	cases := []struct {
		name   string
		mutate func([]types.Record) []types.Record
		want   string
	}{
		{"no status", func(r []types.Record) []types.Record { return r[:1] }, "collection_status"},
		{"two statuses", func(r []types.Record) []types.Record {
			r[0] = validStatus()
			return r
		}, "collection_status"},
		{"status not last", func(r []types.Record) []types.Record { return []types.Record{r[1], r[0]} }, "last"},
		{"module mismatch", func(r []types.Record) []types.Record { r[0].Module = "other"; return r }, "module"},
		{"category mismatch", func(r []types.Record) []types.Record { r[0].Category = "other"; return r }, "category"},
		{"tool", func(r []types.Record) []types.Record { r[1].Tool = "x"; return r }, "tool"},
		{"zero event time", func(r []types.Record) []types.Record { r[1].EventTime = time.Time{}; return r }, "event_time"},
		{"event time differs", func(r []types.Record) []types.Record { r[1].EventTime = fixedTime.Add(time.Second); return r }, "event_time"},
		{"event time desc", func(r []types.Record) []types.Record { r[1].EventTimeDesc = "x"; return r }, "event_time_desc"},
		{"termination enum", func(r []types.Record) []types.Record { r[1].Data["termination"] = "complete"; return r }, "termination"},
		{"cancelled not partial", func(r []types.Record) []types.Record {
			r[1].Data["termination"] = collection.TerminationCancelled
			return r
		}, "partial"},
		{"partial not bool", func(r []types.Record) []types.Record { r[1].Data["partial"] = "false"; return r }, "partial"},
		{"records_emitted", func(r []types.Record) []types.Record { r[1].Data["records_emitted"] = 2; return r }, "records_emitted"},
		{"source_errors empty", func(r []types.Record) []types.Record {
			r[1].Data["source_errors"] = map[string]string{}
			return r
		}, "source_errors"},
		{"source_errors int", func(r []types.Record) []types.Record { r[1].Data["source_errors"] = 3; return r }, "source_errors"},
		{"source_errors any map", func(r []types.Record) []types.Record {
			r[1].Data["source_errors"] = map[string]any{"x": "y"}
			return r
		}, "source_errors"},
		{"source_issues too many", func(r []types.Record) []types.Record {
			issues := make([]map[string]any, collection.MaxStatusIssues+1)
			for i := range issues {
				issues[i] = map[string]any{"kind": "walk", "path": "", "error": ""}
			}
			r[1].Data["source_issues"] = issues
			r[1].Data["source_issue_count"] = len(issues)
			r[1].Data["partial"] = true
			return r
		}, "source_issues"},
		{"source_issues extra key", func(r []types.Record) []types.Record {
			r[1].Data["source_issues"] = []map[string]any{{"kind": "stderr", "path": "", "error": "", "x": 1}}
			r[1].Data["source_issue_count"] = 1
			return r
		}, "source_issues"},
		{"source_issues missing key", func(r []types.Record) []types.Record {
			r[1].Data["source_issues"] = []map[string]any{{"kind": "stderr", "path": ""}}
			r[1].Data["source_issue_count"] = 1
			return r
		}, "source_issues"},
		{"source_issue_count missing", func(r []types.Record) []types.Record {
			delete(r[1].Data, "source_issue_count")
			return r
		}, "source_issue_count"},
		{"source_issue_count below len", func(r []types.Record) []types.Record {
			r[1].Data["source_issues"] = []map[string]any{{"kind": "stderr", "path": "", "error": ""}}
			return r
		}, "source_issue_count"},
		{"truncated false", func(r []types.Record) []types.Record {
			r[1].Data["source_issues_truncated"] = false
			return r
		}, "source_issues_truncated"},
		{"truncated without more", func(r []types.Record) []types.Record {
			r[1].Data["source_issues_truncated"] = true
			return r
		}, "source_issues_truncated"},
		{"counter suffix", func(r []types.Record) []types.Record { r[1].Data["entries"] = 3; return r }, "suffix"},
		{"negative", func(r []types.Record) []types.Record { r[1].Data["items_count"] = -1; return r }, "negative"},
		{"banned key", func(r []types.Record) []types.Record { r[1].Data["warning"] = "x"; return r }, "banned"},
		{"banned source_type", func(r []types.Record) []types.Record {
			r[1].Data["source_type"] = collection.StatusRecordKind
			return r
		}, "banned"},
		{"partial without reasons", func(r []types.Record) []types.Record { r[1].Data["partial"] = true; return r }, "reason"},
		{"collection_error stage key", func(r []types.Record) []types.Record {
			r[0] = errorRecord()
			r[0].Data["stage"] = "open"
			return r
		}, "stage"},
		{"collection_error other key", func(r []types.Record) []types.Record {
			r[0] = errorRecord()
			r[0].Data["kind"] = "dscl"
			return r
		}, "kind"},
		{"collection_error event_time_desc", func(r []types.Record) []types.Record {
			r[0] = errorRecord()
			r[0].EventTimeDesc = "collection status at collection time"
			return r
		}, "event_time_desc"},
		{"collection_error no source", func(r []types.Record) []types.Record {
			r[0] = errorRecord()
			delete(r[0].Data, "source")
			return r
		}, "source"},
		{"collection_error no error", func(r []types.Record) []types.Record {
			r[0] = errorRecord()
			delete(r[0].Data, "error")
			return r
		}, "error"},
		{"collection_error path not string", func(r []types.Record) []types.Record {
			r[0] = errorRecord()
			r[0].Data["path"] = 1
			return r
		}, "path"},
		{"collection_error source not in source_errors", func(r []types.Record) []types.Record {
			r[0] = errorRecord()
			r[1].Data["source_errors"] = map[string]string{"other": "open: x"}
			return r
		}, "source_errors"},
		{"excluded_entry no reason", func(r []types.Record) []types.Record {
			r[0] = excludedRecord()
			delete(r[0].Data, "reason")
			return r
		}, "reason"},
		{"excluded_entry extra key", func(r []types.Record) []types.Record {
			r[0] = excludedRecord()
			r[0].Data["error"] = "x"
			return r
		}, "error"},
		{"collection_error reason key", func(r []types.Record) []types.Record {
			r[0] = errorRecord()
			r[0].Data["reason"] = "x"
			return r
		}, "reason"},
		{"collection_error evidence_partial key", func(r []types.Record) []types.Record {
			r[0] = errorRecord()
			r[0].Data["evidence_partial"] = false
			return r
		}, "evidence_partial"},
		{"excluded_entry no path", func(r []types.Record) []types.Record {
			r[0] = excludedRecord()
			delete(r[0].Data, "path")
			return r
		}, "path"},
		{"excluded_entry source key", func(r []types.Record) []types.Record {
			r[0] = excludedRecord()
			r[0].Data["source"] = "x"
			return r
		}, "source"},
		{"excluded_entry stage key", func(r []types.Record) []types.Record {
			r[0] = excludedRecord()
			r[0].Data["stage"] = "x"
			return r
		}, "stage"},
		{"excluded_entry kind key", func(r []types.Record) []types.Record {
			r[0] = excludedRecord()
			r[0].Data["kind"] = "x"
			return r
		}, "kind"},
		{"excluded_entry evidence_partial key", func(r []types.Record) []types.Record {
			r[0] = excludedRecord()
			r[0].Data["evidence_partial"] = false
			return r
		}, "evidence_partial"},
		{"evidence_partial not counted", func(r []types.Record) []types.Record {
			r[0].Data["evidence_partial"] = true
			r[1].Data["partial"] = true
			r[1].Data["read_errors"] = 1
			return r
		}, "evidence_partial_emitted"},
		{"evidence_partial counted too high", func(r []types.Record) []types.Record {
			r[1].Data["evidence_partial_emitted"] = 1
			r[1].Data["partial"] = true
			return r
		}, "evidence_partial_emitted"},
		{"evidence_partial counted, not partial", func(r []types.Record) []types.Record {
			r[0].Data["evidence_partial"] = true
			r[1].Data["evidence_partial_emitted"] = 1
			return r
		}, "partial"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recs := tc.mutate([]types.Record{dataRecord(), validStatus()})
			err := statustest.Validate(recs)
			if err == nil {
				t.Fatal("Validate = nil, want an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Validate = %v, want it to name %q", err, tc.want)
			}
		})
	}
}

func TestValidateAcceptsSharedKeySets(t *testing.T) {
	var recs []types.Record
	st := collection.NewStatus(collection.StatusEnvelope{Module: "m", Category: "c", CollectedAt: fixedTime}, func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	st.AddFilesystemSummary(collection.FilesystemSummary{Roots: []string{"/"}, SourceEntries: 1, SymlinksNotFollowed: 1, IssueCount: 1,
		Issues: []collection.FilesystemIssue{{Kind: collection.FilesystemIssueSymlinkNotFollowed, Path: "/l"}}})
	st.AddUnifiedLogSummary(collection.UnifiedLogQuery{Scope: collection.UnifiedLogInterestAll, End: fixedTime, Invocation: "log show"},
		collection.UnifiedLogSummary{SourceLines: 1, SourceCountSet: true, SourceReportedCount: 1, Stderr: "x"})
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if err := statustest.Validate(recs); err != nil {
		t.Fatalf("Validate = %v", err)
	}
}

func TestValidateAcceptsPartialWithReasons(t *testing.T) {
	recs := []types.Record{dataRecord(), validStatus()}
	recs[1].Data["partial"] = true
	recs[1].Data["read_errors"] = 1
	if err := statustest.Validate(recs); err != nil {
		t.Fatalf("Validate = %v", err)
	}
}

func TestCompletedReturnsStatus(t *testing.T) {
	rec := statustest.Completed(t, "good", goodModule{n: 2}, testRun())
	if rec.Data["records_emitted"] != 2 || rec.Data["items_emitted"] != 2 {
		t.Errorf("status = %#v", rec.Data)
	}
}

func TestGoodModulePassesEveryCheck(t *testing.T) {
	run := testRun()
	statustest.Cancelled(t, goodModule{n: 1}, run)
	statustest.RejectAfterCancel(t, goodModule{n: 1}, run)
	statustest.SinkFailure(t, goodModule{}, run, 1)
	statustest.SinkFailure(t, goodModule{n: 2}, run, 2)
}

func TestChecksReportFailures(t *testing.T) {
	run := testRun()
	cases := []struct {
		name  string
		check func(testing.TB)
		want  string
	}{
		{"completed wrong name", func(tb testing.TB) { statustest.Completed(tb, "other", goodModule{}, run) }, "name"},
		{"completed with error", func(tb testing.TB) {
			statustest.Completed(tb, "func", funcModule{stream: func(ctx context.Context, fn func(types.Record) error) error {
				return errors.New("boom")
			}}, run)
		}, "boom"},
		{"cancelled ignores cancel", func(tb testing.TB) {
			statustest.Cancelled(tb, funcModule{stream: func(ctx context.Context, fn func(types.Record) error) error {
				st := collection.NewStatus(collection.StatusEnvelope{Module: "func", Category: "system", CollectedAt: fixedTime}, fn)
				return st.Finish(context.Background(), nil)
			}}, run)
		}, "cancel"},
		{"cancelled returns ctx.Err not cause", func(tb testing.TB) {
			statustest.Cancelled(tb, funcModule{stream: func(ctx context.Context, fn func(types.Record) error) error {
				st := collection.NewStatus(collection.StatusEnvelope{Module: "func", Category: "system", CollectedAt: fixedTime}, fn)
				_ = st.Finish(ctx, nil)
				return ctx.Err()
			}}, run)
		}, "cause"},
		{"cancelled no status", func(tb testing.TB) {
			statustest.Cancelled(tb, funcModule{stream: func(ctx context.Context, fn func(types.Record) error) error {
				return context.Cause(ctx)
			}}, run)
		}, "collection_status"},
		{"reject calls fn again", func(tb testing.TB) {
			statustest.RejectAfterCancel(tb, funcModule{stream: func(ctx context.Context, fn func(types.Record) error) error {
				_ = fn(types.Record{})
				_ = fn(types.Record{})
				return context.Cause(ctx)
			}}, run)
		}, "after"},
		{"reject no attempt", func(tb testing.TB) {
			statustest.RejectAfterCancel(tb, funcModule{stream: func(ctx context.Context, fn func(types.Record) error) error {
				return context.Cause(ctx)
			}}, run)
		}, "status"},
		{"sink failure calls fn again", func(tb testing.TB) {
			statustest.SinkFailure(tb, funcModule{stream: func(ctx context.Context, fn func(types.Record) error) error {
				_ = fn(types.Record{})
				return fn(types.Record{})
			}}, run, 1)
		}, "after"},
		{"sink failure swallowed", func(tb testing.TB) {
			statustest.SinkFailure(tb, funcModule{stream: func(ctx context.Context, fn func(types.Record) error) error {
				_ = fn(types.Record{})
				return nil
			}}, run, 1)
		}, "sink"},
		{"sink failure too few records", func(tb testing.TB) {
			statustest.SinkFailure(tb, goodModule{}, run, 3)
		}, "at"},
		{"panic", func(tb testing.TB) {
			statustest.Completed(tb, "func", funcModule{stream: func(context.Context, func(types.Record) error) error {
				panic("bad")
			}}, run)
		}, "panic"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := failures(t, tc.check)
			if len(got) == 0 {
				t.Fatal("failures = none, want a failure")
			}
			if joined := strings.Join(got, "\n"); !strings.Contains(joined, tc.want) {
				t.Errorf("failures = %q, want one that names %q", joined, tc.want)
			}
		})
	}
}

func TestChecksPassForGoodModule(t *testing.T) {
	if got := failures(t, func(tb testing.TB) { statustest.Cancelled(tb, goodModule{}, testRun()) }); len(got) != 0 {
		t.Errorf("failures = %q, want none", got)
	}
}

// failures runs check with a testing.TB that records each failure and does
// not fail t. It returns the failures. A Fatal call or a panic stops check.
// The tests of the checks use it to see the failures that a check reports.
func failures(t testing.TB, check func(testing.TB)) []string {
	t.Helper()
	rec := &recorder{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if p := recover(); p != nil {
				rec.add(fmt.Sprintf("panic: %v\n%s", p, debug.Stack()))
			}
		}()
		check(rec)
	}()
	<-done
	return rec.failures()
}

// recorder is a testing.TB that records failures. FailNow and the Fatal and
// Skip calls stop the goroutine that runs the check.
type recorder struct {
	testing.TB
	mu   sync.Mutex
	msgs []string
}

func (r *recorder) add(msg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.msgs = append(r.msgs, msg)
}

func (r *recorder) failures() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.msgs)
}

func (r *recorder) Helper() {}
func (r *recorder) Fail()   { r.add("failed") }
func (r *recorder) Failed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.msgs) > 0
}
func (r *recorder) FailNow()                          { r.Fail(); runtime.Goexit() }
func (r *recorder) Error(args ...any)                 { r.add(strings.TrimSuffix(fmt.Sprintln(args...), "\n")) }
func (r *recorder) Errorf(format string, args ...any) { r.add(fmt.Sprintf(format, args...)) }
func (r *recorder) Fatal(args ...any)                 { r.Error(args...); runtime.Goexit() }
func (r *recorder) Fatalf(format string, args ...any) { r.Errorf(format, args...); runtime.Goexit() }
func (r *recorder) Skip(args ...any)                  { r.add("skipped: " + fmt.Sprint(args...)); runtime.Goexit() }
func (r *recorder) Skipf(format string, args ...any) {
	r.add("skipped: " + fmt.Sprintf(format, args...))
	runtime.Goexit()
}
func (r *recorder) SkipNow() { r.add("skipped"); runtime.Goexit() }

// A uint64 counter above math.MaxInt64 is not a negative value.
func TestValidateAcceptsLargeUnsignedCounter(t *testing.T) {
	recs := []types.Record{dataRecord(), validStatus()}
	recs[1].Data["items_count"] = uint64(math.MaxUint64)
	if err := statustest.Validate(recs); err != nil {
		t.Fatalf("Validate = %v", err)
	}
}
