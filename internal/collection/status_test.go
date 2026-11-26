// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

var statusTestTime = time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)

func statusTestEnvelope() collection.StatusEnvelope {
	return collection.StatusEnvelope{
		Module:       "example",
		Category:     "system",
		Hostname:     "host",
		CollectionID: "collection",
		CollectedAt:  statusTestTime,
		SourcePath:   "/source",
	}
}

type recordSink struct {
	mu      sync.Mutex
	records []types.Record
	failAt  int // 1-based call number that fails; 0 never fails
	calls   int
	err     error
}

func (s *recordSink) fn(rec types.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.failAt != 0 && s.calls >= s.failAt {
		if s.err == nil {
			s.err = errors.New("sink failed")
		}
		return s.err
	}
	s.records = append(s.records, rec)
	return nil
}

func (s *recordSink) status(t *testing.T) types.Record {
	t.Helper()
	if len(s.records) == 0 {
		t.Fatal("no records emitted")
	}
	rec := s.records[len(s.records)-1]
	if rec.Data["record_kind"] != collection.StatusRecordKind {
		t.Fatalf("last record_kind = %v, want %s", rec.Data["record_kind"], collection.StatusRecordKind)
	}
	return rec
}

func cancelledContext(cause error) context.Context {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(cause)
	return ctx
}

func TestStatusCompletedEnvelopeAndStandardKeys(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	if err := st.Emit(types.Record{Module: "example"}); err != nil {
		t.Fatal(err)
	}
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatalf("Finish = %v, want nil", err)
	}
	if len(sink.records) != 2 {
		t.Fatalf("records = %d, want 2", len(sink.records))
	}
	rec := sink.status(t)
	if rec.Module != "example" || rec.Category != "system" || rec.Hostname != "host" ||
		rec.CollectionID != "collection" || rec.SourcePath != "/source" || rec.Tool != "kangal" ||
		rec.ToolVersion != types.Version {
		t.Errorf("envelope = %+v", rec)
	}
	if !rec.Collected.Equal(statusTestTime) || !rec.EventTime.Equal(statusTestTime) {
		t.Errorf("Collected = %v, EventTime = %v, want %v", rec.Collected, rec.EventTime, statusTestTime)
	}
	if rec.EventTimeDesc != collection.StatusEventTimeDesc {
		t.Errorf("EventTimeDesc = %q", rec.EventTimeDesc)
	}
	want := map[string]any{
		"record_kind":              collection.StatusRecordKind,
		"termination":              collection.TerminationCompleted,
		"partial":                  false,
		"records_emitted":          1,
		"source_issue_count":       0,
		"evidence_partial_emitted": 0,
	}
	if !reflect.DeepEqual(rec.Data, want) {
		t.Errorf("data = %#v, want %#v", rec.Data, want)
	}
}

func TestStatusZeroCollectedAtUsesNow(t *testing.T) {
	sink := &recordSink{}
	env := statusTestEnvelope()
	env.CollectedAt = time.Time{}
	before := time.Now().UTC()
	st := collection.NewStatus(env, sink.fn)
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	rec := sink.status(t)
	if rec.Collected.Before(before) || !rec.Collected.Equal(rec.EventTime) {
		t.Errorf("Collected = %v, EventTime = %v, want now and equal", rec.Collected, rec.EventTime)
	}
}

func TestStatusAddCreatesZeroAndAccumulates(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	st.Add("items_emitted", 0)
	st.Add("homes_excluded", 2)
	st.Add("homes_excluded", 3)
	st.Add("elapsed_ms", 7)
	st.Add("payload_bytes", 9)
	st.Add("lines_count", 1)
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	data := sink.status(t).Data
	for key, want := range map[string]int{"items_emitted": 0, "homes_excluded": 5, "elapsed_ms": 7, "payload_bytes": 9, "lines_count": 1} {
		if data[key] != want {
			t.Errorf("%s = %v, want %d", key, data[key], want)
		}
	}
	if data["partial"] != false {
		t.Errorf("partial = %v, want false: _excluded, _count and _emitted never set partial", data["partial"])
	}
}

func TestStatusAddPanics(t *testing.T) {
	for _, name := range []string{"entries", "errors", "status", "records_emitted", "source_issue_count", "source_errors", ""} {
		t.Run(name, func(t *testing.T) {
			st := collection.NewStatus(statusTestEnvelope(), (&recordSink{}).fn)
			defer func() {
				if recover() == nil {
					t.Errorf("Add(%q) did not panic", name)
				}
			}()
			st.Add(name, 1)
		})
	}
}

func TestStatusSetPanics(t *testing.T) {
	type named int
	cases := []struct {
		key string
		v   any
	}{
		{"record_kind", "x"},
		{"termination", "x"},
		{"partial", true},
		{"records_emitted", "x"},
		{"source_errors", map[string]string{}},
		{"source_issues", nil},
		{"source_roots", []string{}},
		{"note", 1},
		{"note", int64(1)},
		{"note", uint8(1)},
		{"note", named(1)},
		{"", "x"},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s/%T", tc.key, tc.v), func(t *testing.T) {
			st := collection.NewStatus(statusTestEnvelope(), (&recordSink{}).fn)
			defer func() {
				if recover() == nil {
					t.Errorf("Set(%q, %T) did not panic", tc.key, tc.v)
				}
			}()
			st.Set(tc.key, tc.v)
		})
	}
}

func TestStatusSetDescriptiveKeys(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	st.Set("note", "A full sentence.")
	st.Set("retention", map[string]any{"days": "30"})
	st.Set("ratio", 0.5)
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	data := sink.status(t).Data
	if data["note"] != "A full sentence." || data["ratio"] != 0.5 {
		t.Errorf("data = %#v", data)
	}
}

func TestStatusKeyOrderCountersWinOverDescriptive(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	st.Set("items_count", "descriptive")
	st.Add("items_count", 4)
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if got := sink.status(t).Data["items_count"]; got != 4 {
		t.Errorf("items_count = %v, want the counter 4", got)
	}
}

func TestStatusKeyOrderHelperKeysWinOverCounters(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	st.Add("backpressure_duration_ms", 999)
	st.AddFilesystemSummary(collection.FilesystemSummary{BackpressureDuration: 3 * time.Millisecond})
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if got := sink.status(t).Data["backpressure_duration_ms"]; got != int64(3) {
		t.Errorf("backpressure_duration_ms = %#v, want the summary value 3", got)
	}
}

func TestStatusPartialDerivation(t *testing.T) {
	cases := []struct {
		name    string
		apply   func(*collection.Status)
		partial bool
	}{
		{"clean", func(*collection.Status) {}, false},
		{"errors counter", func(s *collection.Status) { s.Add("read_errors", 1) }, true},
		{"skipped counter", func(s *collection.Status) { s.Add("items_skipped", 1) }, true},
		{"zero errors counter", func(s *collection.Status) { s.Add("read_errors", 0) }, false},
		{"excluded counter", func(s *collection.Status) { s.Add("artifacts_excluded", 3) }, false},
		{"count counter", func(s *collection.Status) { s.Add("timestamp_unparsed_count", 3) }, false},
		{"emitted counter", func(s *collection.Status) { s.Add("items_emitted", 3) }, false},
		{"source error", func(s *collection.Status) { s.SourceError("profiles", "exit status 1") }, true},
		{"lossy issue", func(s *collection.Status) { s.Issue(collection.Issue{Kind: "walk", Path: "/x", Error: "e"}) }, true},
		{"kept issue", func(s *collection.Status) { s.Issue(collection.Issue{Kind: "stderr", Error: "warning"}) }, false},
		{"filesystem lossy count", func(s *collection.Status) {
			s.AddFilesystemSummary(collection.FilesystemSummary{IssueCount: 2, SymlinksExcluded: 1})
		}, true},
		{"filesystem symlinks only", func(s *collection.Status) {
			s.AddFilesystemSummary(collection.FilesystemSummary{SymlinksExcluded: 3})
		}, false},
		{"filesystem one issue", func(s *collection.Status) {
			// The issue detail is not in the sample. The count alone sets partial.
			s.AddFilesystemSummary(collection.FilesystemSummary{IssueCount: 1, SymlinksExcluded: 3, IssuesTruncated: true})
		}, true},
		{"filesystem issues without count", func(s *collection.Status) {
			s.AddFilesystemSummary(collection.FilesystemSummary{Issues: []collection.FilesystemIssue{{Kind: collection.FilesystemIssueWalk, Path: "/x", Error: "e"}}})
		}, true},
		{"unified log stderr truncated", func(s *collection.Status) {
			s.AddUnifiedLogSummary(collection.UnifiedLogQuery{}, collection.UnifiedLogSummary{Stderr: "x", StderrTruncated: true})
		}, true},
		{"unified log stderr only", func(s *collection.Status) {
			s.AddUnifiedLogSummary(collection.UnifiedLogQuery{}, collection.UnifiedLogSummary{Stderr: "x"})
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordSink{}
			st := collection.NewStatus(statusTestEnvelope(), sink.fn)
			tc.apply(st)
			if err := st.Finish(context.Background(), nil); err != nil {
				t.Fatal(err)
			}
			data := sink.status(t).Data
			if data["partial"] != tc.partial {
				t.Errorf("partial = %v, want %v (data %#v)", data["partial"], tc.partial, data)
			}
			if data["termination"] != collection.TerminationCompleted {
				t.Errorf("termination = %v, want completed", data["termination"])
			}
		})
	}
}

func TestStatusLossyIssueBeyondSampleStillSetsPartial(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	for range collection.MaxStatusIssues {
		st.Issue(collection.Issue{Kind: "stderr", Error: "kept"})
	}
	st.Issue(collection.Issue{Kind: "walk", Path: "/lost", Error: "lost"})
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	data := sink.status(t).Data
	if data["partial"] != true {
		t.Errorf("partial = %v, want true", data["partial"])
	}
}

func TestStatusFinishCancelled(t *testing.T) {
	cause := errors.New("operator stop")
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	err := st.Finish(cancelledContext(cause), nil)
	if !errors.Is(err, cause) {
		t.Fatalf("Finish = %v, want context.Cause %v", err, cause)
	}
	data := sink.status(t).Data
	if data["termination"] != collection.TerminationCancelled || data["partial"] != true {
		t.Errorf("termination = %v, partial = %v", data["termination"], data["partial"])
	}
	// R12: a custom cause is kept once under source_errors["context"].
	if got := data["source_errors"]; !reflect.DeepEqual(got, map[string]string{"context": "operator stop"}) {
		t.Errorf("source_errors = %#v, want the cause under context", got)
	}
}

// R12: a plain context.Canceled or DeadlineExceeded cause tells the analyst
// nothing more than termination, so Finish writes no source_errors entry. A
// cause that wraps one of them has more text, so Finish keeps it.
func TestStatusFinishCancelCause(t *testing.T) {
	interrupt := errors.New("signal: interrupt")
	deadline, stop := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer stop()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		err  error
		want any
	}{
		{name: "plain cancel", ctx: cancelledContext(nil)},
		{name: "plain canceled cause", ctx: cancelledContext(context.Canceled)},
		{name: "plain deadline", ctx: deadline},
		{name: "plain deadline cause", ctx: cancelledContext(context.DeadlineExceeded)},
		{name: "wrapped canceled", ctx: cancelledContext(fmt.Errorf("operator stop: %w", context.Canceled)),
			want: map[string]string{"context": "operator stop: context canceled"}},
		{name: "custom cause passed as err", ctx: cancelledContext(interrupt), err: fmt.Errorf("walk: %w", interrupt),
			want: map[string]string{"context": "signal: interrupt"}},
		{name: "custom cause and other error", ctx: cancelledContext(errors.New("stop")), err: errors.New("decode failed"),
			want: map[string]string{"example": "decode failed", "context": "stop"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordSink{}
			st := collection.NewStatus(statusTestEnvelope(), sink.fn)
			_ = st.Finish(tc.ctx, tc.err)
			got, present := sink.status(t).Data["source_errors"]
			if tc.want == nil {
				if present {
					t.Errorf("source_errors = %#v, want none", got)
				}
				return
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("source_errors = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestStatusFinishCancelledWithContextErrorRecordsNoSourceError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	err := st.Finish(ctx, fmt.Errorf("walk: %w", ctx.Err()))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Finish = %v, want context.Canceled", err)
	}
	if _, ok := sink.status(t).Data["source_errors"]; ok {
		t.Errorf("source_errors present for a context error")
	}
}

func TestStatusFinishCancelledKeepsOtherErrorText(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	if err := st.Finish(ctx, errors.New("decode failed")); !errors.Is(err, context.Canceled) {
		t.Fatalf("Finish = %v, want context.Canceled", err)
	}
	got := sink.status(t).Data["source_errors"]
	if !reflect.DeepEqual(got, map[string]string{"example": "decode failed"}) {
		t.Errorf("source_errors = %#v", got)
	}
}

func TestStatusFinishDeadlineExceeded(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer cancel()
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	err := st.Finish(ctx, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Finish = %v, want DeadlineExceeded", err)
	}
	if got := sink.status(t).Data["termination"]; got != collection.TerminationCancelled {
		t.Errorf("termination = %v, want cancelled", got)
	}
}

// A module's own command timeout while the run ctx is live is a source
// failure: Finish records it in source_errors (R12).
func TestStatusFinishLiveCtxOwnTimeoutRecordsSourceError(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "own deadline", err: fmt.Errorf("launchctl list: %w", context.DeadlineExceeded)},
		{name: "own cancel", err: fmt.Errorf("launchctl list: %w", context.Canceled)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordSink{}
			st := collection.NewStatus(statusTestEnvelope(), sink.fn)
			if err := st.Finish(context.Background(), tc.err); !errors.Is(err, tc.err) {
				t.Fatalf("Finish = %v, want %v", err, tc.err)
			}
			rec := sink.status(t)
			if got := rec.Data["termination"]; got != collection.TerminationFailed {
				t.Errorf("termination = %v, want failed", got)
			}
			want := map[string]string{"example": tc.err.Error()}
			if got := rec.Data["source_errors"]; !reflect.DeepEqual(got, want) {
				t.Errorf("source_errors = %#v, want %#v", got, want)
			}
			if got := rec.Data["partial"]; got != true {
				t.Errorf("partial = %v, want true", got)
			}
		})
	}
}

func TestStatusFinishFailedPutsTextUnderModuleName(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	failure := errors.New("acquire: no handle")
	if err := st.Finish(context.Background(), failure); !errors.Is(err, failure) {
		t.Fatalf("Finish = %v, want %v", err, failure)
	}
	data := sink.status(t).Data
	if data["termination"] != collection.TerminationFailed || data["partial"] != true {
		t.Errorf("termination = %v, partial = %v", data["termination"], data["partial"])
	}
	if got := data["source_errors"]; !reflect.DeepEqual(got, map[string]string{"example": "acquire: no handle"}) {
		t.Errorf("source_errors = %#v", got)
	}
}

func TestStatusFinishFailedPutsTextUnderLastStage(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	st.SourceError("unified_log", "start: exec failed")
	if err := st.Finish(context.Background(), errors.New("consume: stopped")); err == nil {
		t.Fatal("Finish = nil, want the module error")
	}
	got := sink.status(t).Data["source_errors"]
	if !reflect.DeepEqual(got, map[string]string{"unified_log": "start: exec failed; consume: stopped"}) {
		t.Errorf("source_errors = %#v", got)
	}
}

func TestStatusFinishFailedDoesNotRepeatRecordedText(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	st.SourceError("unified_log", "acquire: no handle")
	if err := st.Finish(context.Background(), errors.New("acquire: no handle")); err == nil {
		t.Fatal("Finish = nil, want the module error")
	}
	got := sink.status(t).Data["source_errors"]
	if !reflect.DeepEqual(got, map[string]string{"unified_log": "acquire: no handle"}) {
		t.Errorf("source_errors = %#v", got)
	}
}

func TestStatusSourceErrorJoinsTexts(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	st.SourceError("/a", "first")
	st.SourceError("/a", "second")
	st.SourceError("/b", "")
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	got := sink.status(t).Data["source_errors"].(map[string]string)
	if got["/a"] != "first; second" {
		t.Errorf("source_errors[/a] = %q", got["/a"])
	}
	if got["/b"] == "" {
		t.Errorf("source_errors[/b] is empty, want a placeholder text")
	}
}

func TestStatusSinkErrorBeforeFinish(t *testing.T) {
	sentinel := errors.New("disk full")
	sink := &recordSink{failAt: 2, err: sentinel}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	if err := st.Emit(types.Record{}); err != nil {
		t.Fatal(err)
	}
	err := st.Emit(types.Record{})
	var sinkErr *collection.SinkError
	if !errors.As(err, &sinkErr) || !errors.Is(err, sentinel) {
		t.Fatalf("Emit = %v, want *SinkError wrapping %v", err, sentinel)
	}
	if again := st.Emit(types.Record{}); !errors.As(again, &sinkErr) {
		t.Fatalf("Emit after sink error = %v, want *SinkError", again)
	}
	if sink.calls != 2 {
		t.Fatalf("fn calls = %d, want 2: no fn after a sink error", sink.calls)
	}
	if got := st.Finish(context.Background(), nil); !errors.Is(got, sentinel) {
		t.Fatalf("Finish = %v, want the sink error", got)
	}
	if sink.calls != 2 {
		t.Errorf("fn calls = %d after Finish, want 2: no status after a sink error", sink.calls)
	}
}

func TestStatusSinkErrorBeforeFinishReturnsCauseWhenDone(t *testing.T) {
	cause := errors.New("operator stop")
	sink := &recordSink{failAt: 1}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	_ = st.Emit(types.Record{})
	if got := st.Finish(cancelledContext(cause), nil); !errors.Is(got, cause) {
		t.Fatalf("Finish = %v, want context.Cause", got)
	}
	if sink.calls != 1 {
		t.Errorf("fn calls = %d, want 1", sink.calls)
	}
}

func TestStatusSinkErrorPassedToFinish(t *testing.T) {
	sentinel := errors.New("sink closed")
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	err := fmt.Errorf("module: %w", &collection.SinkError{Err: sentinel})
	if got := st.Finish(context.Background(), err); !errors.Is(got, sentinel) {
		t.Fatalf("Finish = %v, want the sink error", got)
	}
	if sink.calls != 0 {
		t.Errorf("fn calls = %d, want 0", sink.calls)
	}
}

func TestStatusSinkErrorInsideFinish(t *testing.T) {
	sentinel := errors.New("disk full")
	sink := &recordSink{failAt: 1, err: sentinel}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	got := st.Finish(context.Background(), nil)
	if !errors.Is(got, sentinel) || !strings.HasPrefix(got.Error(), "emit collection status: ") {
		t.Fatalf("Finish = %v, want emit collection status: %v", got, sentinel)
	}
}

func TestStatusSinkErrorInsideFinishReturnsCauseWhenDone(t *testing.T) {
	cause := errors.New("operator stop")
	ctx := cancelledContext(cause)
	sink := &recordSink{failAt: 1, err: context.Cause(ctx)}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	got := st.Finish(ctx, nil)
	if !errors.Is(got, cause) || strings.HasPrefix(got.Error(), "emit collection status") {
		t.Fatalf("Finish = %v, want context.Cause %v", got, cause)
	}
}

func TestStatusEmitAfterFinish(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if err := st.Emit(types.Record{}); err == nil {
		t.Error("Emit after Finish = nil, want an error")
	}
	if err := st.Finish(context.Background(), nil); err == nil {
		t.Error("second Finish = nil, want an error")
	}
	if sink.calls != 1 {
		t.Errorf("fn calls = %d, want 1", sink.calls)
	}
}

func TestStatusIssueSampleCountAndTruncated(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	total := collection.MaxStatusIssues + 10
	for i := range total {
		st.Issue(collection.Issue{Kind: "walk", Path: fmt.Sprintf("/p/%d", i), Error: "e"})
	}
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	data := sink.status(t).Data
	issues := data["source_issues"].([]map[string]any)
	if len(issues) != collection.MaxStatusIssues {
		t.Errorf("len(source_issues) = %d, want %d", len(issues), collection.MaxStatusIssues)
	}
	if issues[0]["path"] != "/p/0" || issues[len(issues)-1]["path"] != fmt.Sprintf("/p/%d", collection.MaxStatusIssues-1) {
		t.Errorf("sample is not the first issues")
	}
	if data["source_issue_count"] != total {
		t.Errorf("source_issue_count = %v, want %d", data["source_issue_count"], total)
	}
	if data["source_issues_truncated"] != true {
		t.Errorf("source_issues_truncated = %v, want true", data["source_issues_truncated"])
	}
}

func TestStatusIssueAccountAndNoTruncatedKey(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	st.Issue(collection.Issue{Kind: "shared_home", Path: "/Users/a", Account: "bob"})
	st.Issue(collection.Issue{Kind: "stderr", Error: "note"})
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	data := sink.status(t).Data
	want := []map[string]any{
		{"kind": "shared_home", "path": "/Users/a", "error": "", "account": "bob"},
		{"kind": "stderr", "path": "", "error": "note"},
	}
	if !reflect.DeepEqual(data["source_issues"], want) {
		t.Errorf("source_issues = %#v", data["source_issues"])
	}
	if _, ok := data["source_issues_truncated"]; ok {
		t.Errorf("source_issues_truncated present when not cut")
	}
	if data["source_issue_count"] != 2 {
		t.Errorf("source_issue_count = %v", data["source_issue_count"])
	}
}

func TestStatusSizeGuardDropsIssueTail(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	big := strings.Repeat("x", 8<<10)
	for i := range collection.MaxStatusIssues {
		st.Issue(collection.Issue{Kind: "walk", Path: fmt.Sprintf("/p/%d", i), Error: big})
	}
	st.Set("note", "kept")
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	rec := sink.status(t)
	line, err := rec.JSONLine()
	if err != nil {
		t.Fatal(err)
	}
	if len(line)+1 > 920<<10 {
		t.Errorf("status line = %d bytes, want at most %d", len(line)+1, 920<<10)
	}
	issues := rec.Data["source_issues"].([]map[string]any)
	if len(issues) == 0 || len(issues) >= collection.MaxStatusIssues {
		t.Fatalf("len(source_issues) = %d, want a cut sample", len(issues))
	}
	if issues[0]["path"] != "/p/0" {
		t.Errorf("first issue = %v, want the head kept", issues[0]["path"])
	}
	if rec.Data["source_issue_count"] != collection.MaxStatusIssues || rec.Data["source_issues_truncated"] != true {
		t.Errorf("count = %v, truncated = %v", rec.Data["source_issue_count"], rec.Data["source_issues_truncated"])
	}
	if rec.Data["note"] != "kept" {
		t.Errorf("note = %v, want the other fields kept", rec.Data["note"])
	}
	// The cut sample is the largest one that fits.
	more := rec
	more.Data = cloneData(rec.Data)
	more.Data["source_issues"] = append(issues, map[string]any{"kind": "walk", "path": fmt.Sprintf("/p/%d", len(issues)), "error": big})
	moreLine, err := more.JSONLine()
	if err != nil {
		t.Fatal(err)
	}
	if len(moreLine)+1 <= 920<<10 {
		t.Errorf("one more issue fits (%d bytes); the guard dropped too much", len(moreLine)+1)
	}
}

func TestStatusSizeGuardKeepsRecordWithoutIssues(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	st.SourceError("big", strings.Repeat("y", 1<<20))
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if got := sink.status(t).Data["source_errors"].(map[string]string)["big"]; len(got) != 1<<20 {
		t.Errorf("source error text length = %d, want the full text kept", len(got))
	}
}

// TestStatusSizeGuardKeepsIssuesWhenRecordIsChunked checks that the size
// guard keeps the full issue sample when the other fields alone are above
// the limit. The output writer then splits the record into chunks, so to cut
// the sample keeps the record no smaller than the limit and only loses data.
func TestStatusSizeGuardKeepsIssuesWhenRecordIsChunked(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	st.Set("tool_stderr", strings.Repeat("y", 1<<20))
	st.Issue(collection.Issue{Kind: "stderr", Path: "/usr/bin/tool", Error: "pointer"})
	st.Issue(collection.Issue{Kind: "enrichment", Path: "/usr/bin/other", Error: "run: failed"})
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	data := sink.status(t).Data
	issues, _ := data["source_issues"].([]map[string]any)
	if len(issues) != 2 {
		t.Errorf("len(source_issues) = %d, want 2: the record is chunked, so the guard must not cut the sample", len(issues))
	}
	if _, ok := data["source_issues_truncated"]; ok {
		t.Errorf("source_issues_truncated present, want absent")
	}
	if got, _ := data["tool_stderr"].(string); len(got) != 1<<20 {
		t.Errorf("tool_stderr length = %d, want %d", len(got), 1<<20)
	}
}

func cloneData(data map[string]any) map[string]any {
	out := make(map[string]any, len(data))
	for k, v := range data {
		out[k] = v
	}
	return out
}

func TestStatusEmitCountsRecords(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if err := st.Emit(types.Record{}); err != nil {
				t.Error(err)
			}
			st.Add("items_emitted", 1)
			st.Issue(collection.Issue{Kind: "stderr", Error: "e"})
		})
	}
	wg.Wait()
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	data := sink.status(t).Data
	if data["records_emitted"] != 50 || data["items_emitted"] != 50 || data["source_issue_count"] != 50 {
		t.Errorf("records_emitted = %v, items_emitted = %v, source_issue_count = %v",
			data["records_emitted"], data["items_emitted"], data["source_issue_count"])
	}
}

func TestStatusAddFilesystemSummary(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	st.Issue(collection.Issue{Kind: "read", Path: "/mine", Error: "permission denied"})
	st.AddFilesystemSummary(collection.FilesystemSummary{
		Roots:                          []string{"/", "/Volumes/x"},
		SourceEntries:                  10,
		SourceDirectories:              4,
		RoutedCandidates:               3,
		PrunedDirectories:              2,
		SymlinksExcluded:               1,
		MountBoundariesNotDescended:    5,
		FirmlinkDuplicatesNotDescended: 6,
		QueueCapacity:                  64,
		BackpressureEvents:             7,
		BackpressureDuration:           1500 * time.Millisecond,
		IssueCount:                     2,
		Excluded:                       map[string]int{collection.DataVaultCounter: 2},
		Issues: []collection.FilesystemIssue{
			{Kind: collection.FilesystemIssueWalk, Path: "/w", Error: "operation not permitted"},
		},
		IssuesTruncated: true,
		PrepareError:    "no subscription",
		WalkError:       "stopped",
	})
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	data := sink.status(t).Data
	want := map[string]any{
		"record_kind":                       collection.StatusRecordKind,
		"termination":                       collection.TerminationCompleted,
		"partial":                           true,
		"records_emitted":                   0,
		"source_roots":                      []string{"/", "/Volumes/x"},
		"source_entries":                    10,
		"source_directories":                4,
		"routed_candidates":                 3,
		"pruned_directories":                2,
		"symlinks_excluded":                 1,
		"mount_boundaries_not_descended":    5,
		"firmlink_duplicates_not_descended": 6,
		"data_vaults_excluded":              2,
		"protected_by_macos_excluded":       0,
		"queue_capacity":                    64,
		"backpressure_events":               7,
		"backpressure_duration_ms":          int64(1500),
		"source_issue_count":                3,
		"evidence_partial_emitted":          0,
		"source_issues": []map[string]any{
			{"kind": "read", "path": "/mine", "error": "permission denied"},
			{"kind": "walk", "path": "/w", "error": "operation not permitted"},
		},
		"source_issues_truncated": true,
		"source_errors":           map[string]string{"filesystem": "prepare: no subscription; walk: stopped"},
	}
	if !reflect.DeepEqual(data, want) {
		t.Errorf("data =\n%#v\nwant\n%#v", data, want)
	}
}

func TestStatusAddFilesystemSummaryEmptyRoots(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	st.AddFilesystemSummary(collection.FilesystemSummary{})
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	data := sink.status(t).Data
	if roots, ok := data["source_roots"].([]string); !ok || roots == nil {
		t.Errorf("source_roots = %#v, want an empty list", data["source_roots"])
	}
	if data["partial"] != false {
		t.Errorf("partial = %v, want false", data["partial"])
	}
}

func TestStatusAddUnifiedLogSummary(t *testing.T) {
	end := time.Date(2026, 11, 20, 9, 0, 0, 0, time.FixedZone("x", 3600))
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	st.AddUnifiedLogSummary(collection.UnifiedLogQuery{
		Scopes:     []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices, collection.UnifiedLogInterestSudoCommands},
		End:        end,
		Invocation: "log show",
	}, collection.UnifiedLogSummary{
		SourceLines: 1, SourceEntries: 2, SourceMalformed: 3, SourceTrailers: 4,
		SourceReportedCount: 5, SourceCountSet: true, SourceCountRaw: "x (string)",
		RoutedLines: 6, RoutedEntries: 7, RoutedMalformed: 8, RoutedTrailers: 9, UnroutableMalformed: 10,
		QueueCapacity: 11, BackpressureEvents: 12, BackpressureDuration: 13 * time.Millisecond,
		Stderr: "warn", StderrTruncated: true,
		PrepareError: "p", StartError: "s", ReadError: "r", WaitError: "w",
	})
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	data := sink.status(t).Data
	want := map[string]any{
		"record_kind":              collection.StatusRecordKind,
		"termination":              collection.TerminationCompleted,
		"partial":                  true,
		"records_emitted":          0,
		"query_scope":              "connected_devices,sudo_commands",
		"query_end":                "2026-11-20T08:00:00Z",
		"invocation":               "log show",
		"source_lines_read":        1,
		"source_entries":           2,
		"source_malformed":         3,
		"source_trailers":          4,
		"source_reported_count":    int64(5),
		"routed_lines":             6,
		"routed_entries":           7,
		"routed_malformed":         8,
		"routed_trailers":          9,
		"unroutable_malformed":     10,
		"queue_capacity":           11,
		"backpressure_events":      12,
		"backpressure_duration_ms": int64(13),
		"stderr":                   "warn",
		"stderr_truncated":         true,
		"source_issue_count":       1,
		"evidence_partial_emitted": 0,
		"source_issues": []map[string]any{
			{"kind": "reported_count_unparsed", "path": "", "error": "log reported a count that is not an integer: x (string)"},
		},
		"source_errors": map[string]string{"unified_log": "prepare: p; start: s; read: r; wait: w"},
	}
	if !reflect.DeepEqual(data, want) {
		t.Errorf("data =\n%#v\nwant\n%#v", data, want)
	}
}

func TestStatusAddUnifiedLogSummaryMinimal(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	st.AddUnifiedLogSummary(collection.UnifiedLogQuery{Scope: collection.UnifiedLogInterestAll, Invocation: "log show"}, collection.UnifiedLogSummary{})
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	data := sink.status(t).Data
	if data["query_scope"] != "all" {
		t.Errorf("query_scope = %v, want all", data["query_scope"])
	}
	for _, key := range []string{"query_end", "source_reported_count", "stderr", "stderr_truncated", "source_errors", "source_issues"} {
		if _, ok := data[key]; ok {
			t.Errorf("%s present, want it left out", key)
		}
	}
	if data["partial"] != false {
		t.Errorf("partial = %v, want false", data["partial"])
	}
}

func TestIssueKeepsEvidence(t *testing.T) {
	for _, kind := range []string{"shared_home", "home_without_account", "stderr", "reported_count_unparsed", "enrichment"} {
		if !collection.IssueKeepsEvidence(kind) {
			t.Errorf("IssueKeepsEvidence(%q) = false", kind)
		}
	}
	for _, kind := range []string{"walk", "count_mismatch", "file_truncated", "symlink_not_followed", ""} {
		if collection.IssueKeepsEvidence(kind) {
			t.Errorf("IssueKeepsEvidence(%q) = true", kind)
		}
	}
}

func TestPartialReasonsGroupsByCause(t *testing.T) {
	data := map[string]any{
		"termination": "completed",
		"partial":     true,
		"source_errors": map[string]string{
			"profiles": "exit status 1",
			"/Library": "open /Library/x: Operation not permitted",
		},
		"source_issues": []map[string]any{
			{"kind": "walk", "path": "/root", "error": "open /root: permission denied"},
			{"kind": "stderr", "path": "", "error": "operation not permitted"},
			{"kind": "stat", "path": "/s", "error": "no such file"},
		},
		"source_issue_count": 5,
		"read_errors":        2,
		"items_skipped":      float64(1),
		"homes_excluded":     4,
		"zero_errors":        0,
		"stderr_truncated":   true,
	}
	got := collection.PartialReasons(data)
	want := collection.Reasons{
		{Cause: collection.CausePrivacy, Source: "/Library", Path: "/Library", Text: "open /Library/x: Operation not permitted"},
		{Cause: collection.CauseRoot, Source: "walk", Path: "/root", Text: "open /root: permission denied"},
		{Cause: collection.CauseOther, Source: "profiles", Text: "exit status 1"},
		{Cause: collection.CauseOther, Source: "stat", Path: "/s", Text: "no such file"},
		{Cause: collection.CauseOther, Source: "source_issues", Text: "2 not listed"},
		{Cause: collection.CauseOther, Source: "items_skipped", Text: "1"},
		{Cause: collection.CauseOther, Source: "read_errors", Text: "2"},
		{Cause: collection.CauseOther, Source: "stderr_truncated", Text: "stderr truncated"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("PartialReasons =\n%#v\nwant\n%#v", got, want)
	}
}

func TestPartialReasonsAcceptsJSONShapes(t *testing.T) {
	raw := `{"termination":"cancelled","source_errors":{"dscl":"exec failed"},` +
		`"source_issues":[{"kind":"walk","path":"/p","error":"e"}],"source_issue_count":1}`
	var data map[string]any
	if err := json.Unmarshal([]byte(raw), &data); err != nil {
		t.Fatal(err)
	}
	got := collection.PartialReasons(data)
	want := collection.Reasons{
		{Cause: collection.CauseOther, Source: "termination", Text: "cancelled"},
		{Cause: collection.CauseOther, Source: "dscl", Text: "exec failed"},
		{Cause: collection.CauseOther, Source: "walk", Path: "/p", Text: "e"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("PartialReasons =\n%#v\nwant\n%#v", got, want)
	}
}

func TestPartialReasonsEmptyForCleanStatus(t *testing.T) {
	data := map[string]any{"termination": "completed", "partial": false, "source_issue_count": 0, "items_emitted": 3}
	if got := collection.PartialReasons(data); len(got) != 0 {
		t.Errorf("PartialReasons = %#v, want none", got)
	}
}

func TestPartialReasonsCoverEveryDerivedPartial(t *testing.T) {
	cases := map[string]func(*collection.Status){
		"errors counter": func(s *collection.Status) { s.Add("read_errors", 1) },
		"source error":   func(s *collection.Status) { s.SourceError("x", "y") },
		"lossy issue":    func(s *collection.Status) { s.Issue(collection.Issue{Kind: "walk"}) },
		"lossy issue beyond the sample": func(s *collection.Status) {
			for range collection.MaxStatusIssues {
				s.Issue(collection.Issue{Kind: "stderr"})
			}
			s.Issue(collection.Issue{Kind: "walk"})
		},
		"filesystem count": func(s *collection.Status) {
			s.AddFilesystemSummary(collection.FilesystemSummary{IssueCount: 1})
		},
		"stderr truncated": func(s *collection.Status) {
			s.AddUnifiedLogSummary(collection.UnifiedLogQuery{}, collection.UnifiedLogSummary{StderrTruncated: true})
		},
	}
	for name, apply := range cases {
		t.Run(name, func(t *testing.T) {
			sink := &recordSink{}
			st := collection.NewStatus(statusTestEnvelope(), sink.fn)
			apply(st)
			if err := st.Finish(context.Background(), nil); err != nil {
				t.Fatal(err)
			}
			data := sink.status(t).Data
			if data["partial"] != true || len(collection.PartialReasons(data)) == 0 {
				t.Errorf("partial = %v, reasons = %v", data["partial"], collection.PartialReasons(data))
			}
		})
	}
}

func TestSinkErrorUnwrap(t *testing.T) {
	sentinel := errors.New("x")
	err := &collection.SinkError{Err: sentinel}
	if err.Error() != "x" || !errors.Is(err, sentinel) {
		t.Errorf("SinkError = %q, Is = %v", err.Error(), errors.Is(err, sentinel))
	}
}

func TestStatusSourceFailureRecordsErrorAndEmitsRecord(t *testing.T) {
	sink := &recordSink{}
	env := statusTestEnvelope()
	env.CollectedAt = statusTestTime.Add(500 * time.Millisecond)
	st := collection.NewStatus(env, sink.fn)
	if err := st.SourceFailure("/Library/x", "/Library/x", "open", errors.New("permission denied")); err != nil {
		t.Fatalf("SourceFailure = %v", err)
	}
	if err := st.SourceFailure("/Library/x", "/Library/x", "read", errors.New("short read")); err != nil {
		t.Fatalf("SourceFailure = %v", err)
	}
	if err := st.SourceFailure("lsof", "", "run", errors.New("exit status 1")); err != nil {
		t.Fatalf("SourceFailure = %v", err)
	}
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if len(sink.records) != 4 {
		t.Fatalf("records = %d, want 4", len(sink.records))
	}
	wantData := []map[string]any{
		{"record_kind": collection.ErrorRecordKind, "source": "/Library/x", "error": "open: permission denied", "path": "/Library/x"},
		{"record_kind": collection.ErrorRecordKind, "source": "/Library/x", "error": "read: short read", "path": "/Library/x"},
		{"record_kind": collection.ErrorRecordKind, "source": "lsof", "error": "run: exit status 1"},
	}
	wantPaths := []string{"/Library/x", "/Library/x", ""}
	for i, want := range wantData {
		rec := sink.records[i]
		if !reflect.DeepEqual(rec.Data, want) {
			t.Errorf("record %d data = %#v, want %#v", i, rec.Data, want)
		}
		if rec.Module != "example" || rec.Category != "system" || rec.Hostname != "host" ||
			rec.CollectionID != "collection" || rec.Tool != "kangal" || rec.ToolVersion != types.Version {
			t.Errorf("record %d envelope = %+v", i, rec)
		}
		if !rec.Collected.Equal(env.CollectedAt) || !rec.EventTime.Equal(env.CollectedAt) {
			t.Errorf("record %d Collected = %v, EventTime = %v, want %v", i, rec.Collected, rec.EventTime, env.CollectedAt)
		}
		if rec.EventTimeDesc != collection.ErrorEventTimeDesc || collection.ErrorEventTimeDesc != "collection_time (source error)" {
			t.Errorf("record %d EventTimeDesc = %q", i, rec.EventTimeDesc)
		}
		if rec.SourcePath != wantPaths[i] {
			t.Errorf("record %d SourcePath = %q, want %q", i, rec.SourcePath, wantPaths[i])
		}
	}
	data := sink.status(t).Data
	wantErrors := map[string]string{
		"/Library/x": "open: permission denied; read: short read",
		"lsof":       "run: exit status 1",
	}
	if !reflect.DeepEqual(data["source_errors"], wantErrors) {
		t.Errorf("source_errors = %#v, want %#v", data["source_errors"], wantErrors)
	}
	if data["partial"] != true || data["records_emitted"] != 3 {
		t.Errorf("partial = %v, records_emitted = %v, want true and 3", data["partial"], data["records_emitted"])
	}
}

func TestStatusSourceFailureReturnsSinkError(t *testing.T) {
	sink := &recordSink{failAt: 1}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	err := st.SourceFailure("dscl", "", "run", errors.New("x"))
	var sinkErr *collection.SinkError
	if !errors.As(err, &sinkErr) || !errors.Is(err, sink.err) {
		t.Fatalf("SourceFailure = %v, want the *SinkError", err)
	}
}

func TestStatusExcludedCountsAndEmitsRecord(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	if err := st.Excluded("roots_excluded", "/System/Volumes/Data", "firmlink duplicate"); err != nil {
		t.Fatalf("Excluded = %v", err)
	}
	if err := st.Excluded("roots_excluded", "/dev", "device files"); err != nil {
		t.Fatalf("Excluded = %v", err)
	}
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if len(sink.records) != 3 {
		t.Fatalf("records = %d, want 3", len(sink.records))
	}
	rec := sink.records[0]
	want := map[string]any{"record_kind": collection.ExcludedRecordKind, "path": "/System/Volumes/Data", "reason": "firmlink duplicate"}
	if !reflect.DeepEqual(rec.Data, want) || collection.ExcludedRecordKind != "excluded_entry" {
		t.Errorf("data = %#v, want %#v", rec.Data, want)
	}
	if rec.EventTimeDesc != collection.ExcludedEventTimeDesc || collection.ExcludedEventTimeDesc != "collection_time (excluded entry)" {
		t.Errorf("EventTimeDesc = %q", rec.EventTimeDesc)
	}
	if rec.SourcePath != "/System/Volumes/Data" || rec.Module != "example" || rec.Category != "system" ||
		rec.Hostname != "host" || rec.CollectionID != "collection" || rec.Tool != "kangal" ||
		!rec.Collected.Equal(statusTestTime) || !rec.EventTime.Equal(statusTestTime) {
		t.Errorf("envelope = %+v", rec)
	}
	data := sink.status(t).Data
	if data["roots_excluded"] != 2 || data["partial"] != false {
		t.Errorf("roots_excluded = %v, partial = %v, want 2 and false", data["roots_excluded"], data["partial"])
	}
}

func TestStatusExcludedPanicsOnCounterWithoutExcludedSuffix(t *testing.T) {
	for _, name := range []string{"roots_count", "excluded", "roots_errors", ""} {
		t.Run(name, func(t *testing.T) {
			st := collection.NewStatus(statusTestEnvelope(), (&recordSink{}).fn)
			defer func() {
				if recover() == nil {
					t.Errorf("Excluded(%q) did not panic", name)
				}
			}()
			_ = st.Excluded(name, "/p", "r")
		})
	}
}

// statusExtraReservedKeys are the keys that SourceFailureWith and
// ExcludedWith must refuse in fields.
var statusExtraReservedKeys = []string{"record_kind", "source", "error", "path", "reason", "stage", "kind", "evidence_partial"}

func TestStatusSourceFailureWithAddsFields(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	fields := map[string]any{"raw_output": "line 1\nline 2", "exit_code": 3}
	if err := st.SourceFailureWith("profiles", "", "run", errors.New("exit status 3"), fields); err != nil {
		t.Fatalf("SourceFailureWith = %v", err)
	}
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"record_kind": collection.ErrorRecordKind, "source": "profiles", "error": "run: exit status 3",
		"raw_output": "line 1\nline 2", "exit_code": 3,
	}
	if got := sink.records[0].Data; !reflect.DeepEqual(got, want) {
		t.Errorf("data = %#v, want %#v", got, want)
	}
	if sink.records[0].EventTimeDesc != collection.ErrorEventTimeDesc {
		t.Errorf("EventTimeDesc = %q", sink.records[0].EventTimeDesc)
	}
	// The caller's map is not changed.
	if len(fields) != 2 {
		t.Errorf("fields = %#v, want the two caller keys only", fields)
	}
	if got := sink.status(t).Data["source_errors"]; !reflect.DeepEqual(got, map[string]string{"profiles": "run: exit status 3"}) {
		t.Errorf("source_errors = %#v", got)
	}
}

// R10: Fail is the one failure call. It sets the collection_error envelope
// Username and keeps Fields as descriptive keys.
func TestStatusFailSetsUsernameAndFields(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	fields := map[string]any{"uid": "501"}
	err := st.Fail(collection.Failure{
		Source: "/Users/alice/Library/x", Path: "/Users/alice/Library/x", Stage: "open",
		Err: errors.New("permission denied"), Username: "alice", Fields: fields,
	})
	if err != nil {
		t.Fatalf("Fail = %v", err)
	}
	if err := st.Fail(collection.Failure{Source: "dscl", Stage: "run", Err: errors.New("exit status 1")}); err != nil {
		t.Fatalf("Fail = %v", err)
	}
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"record_kind": collection.ErrorRecordKind, "source": "/Users/alice/Library/x", "path": "/Users/alice/Library/x",
		"error": "open: permission denied", "uid": "501",
	}
	if got := sink.records[0].Data; !reflect.DeepEqual(got, want) {
		t.Errorf("data = %#v, want %#v", got, want)
	}
	if sink.records[0].Username != "alice" || sink.records[0].SourcePath != "/Users/alice/Library/x" {
		t.Errorf("Username = %q, SourcePath = %q, want alice and the path", sink.records[0].Username, sink.records[0].SourcePath)
	}
	if sink.records[1].Username != "" {
		t.Errorf("Username = %q, want empty without Failure.Username", sink.records[1].Username)
	}
	if len(fields) != 1 {
		t.Errorf("fields = %#v, want the caller key only", fields)
	}
	wantErrors := map[string]string{"/Users/alice/Library/x": "open: permission denied", "dscl": "run: exit status 1"}
	if got := sink.status(t).Data["source_errors"]; !reflect.DeepEqual(got, wantErrors) {
		t.Errorf("source_errors = %#v, want %#v", got, wantErrors)
	}
}

func TestStatusFailEmptyErrorText(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	if err := st.Fail(collection.Failure{Source: "x"}); err != nil {
		t.Fatal(err)
	}
	if got := sink.records[0].Data["error"]; got != "the source failed without error text" {
		t.Errorf("error = %v, want the empty-error text", got)
	}
}

func TestStatusSourceFailureWithEqualsFail(t *testing.T) {
	a, b := &recordSink{}, &recordSink{}
	fields := map[string]any{"raw_output": "x"}
	if err := collection.NewStatus(statusTestEnvelope(), a.fn).SourceFailureWith("/p", "/p", "open", errors.New("x"), fields); err != nil {
		t.Fatal(err)
	}
	if err := collection.NewStatus(statusTestEnvelope(), b.fn).Fail(collection.Failure{Source: "/p", Path: "/p", Stage: "open", Err: errors.New("x"), Fields: fields}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.records, b.records) {
		t.Errorf("SourceFailureWith = %#v, Fail = %#v", a.records, b.records)
	}
}

func TestStatusFailPanicsOnReservedKey(t *testing.T) {
	for _, key := range statusExtraReservedKeys {
		t.Run(key, func(t *testing.T) {
			sink := &recordSink{}
			st := collection.NewStatus(statusTestEnvelope(), sink.fn)
			defer func() {
				if recover() == nil {
					t.Errorf("Fail with key %q did not panic", key)
				}
				if sink.calls != 0 {
					t.Errorf("callback calls = %d, want 0 after the panic", sink.calls)
				}
			}()
			_ = st.Fail(collection.Failure{Source: "/p", Err: errors.New("x"), Fields: map[string]any{key: "v"}})
		})
	}
}

func TestCancelledFailure(t *testing.T) {
	// A real exit error from a process that a signal stopped.
	signalled := exec.Command("/bin/sh", "-c", "kill -9 $$")
	signalErr := signalled.Run()
	var exitErr *exec.ExitError
	if !errors.As(signalErr, &exitErr) {
		t.Fatalf("signalled Run = %v, want *exec.ExitError", signalErr)
	}
	exitStatus := exec.Command("/bin/sh", "-c", "exit 3").Run()
	// Crash signals are real failures, also under a done ctx.
	segvErr := exec.Command("/bin/sh", "-c", "kill -SEGV $$").Run()
	abrtErr := exec.Command("/bin/sh", "-c", "kill -ABRT $$").Run()
	for _, crashErr := range []error{segvErr, abrtErr} {
		if !errors.As(crashErr, &exitErr) {
			t.Fatalf("crash Run = %v, want *exec.ExitError", crashErr)
		}
	}

	done := cancelledContext(errors.New("operator stop"))
	for _, tc := range []struct {
		name string
		ctx  context.Context
		err  error
		want bool
	}{
		{name: "live ctx, canceled", ctx: context.Background(), err: context.Canceled},
		{name: "live ctx, deadline (own timeout)", ctx: context.Background(), err: fmt.Errorf("run: %w", context.DeadlineExceeded)},
		{name: "live ctx, signal", ctx: context.Background(), err: signalErr},
		{name: "done ctx, no error", ctx: done},
		{name: "done ctx, canceled", ctx: done, err: fmt.Errorf("run: %w", context.Canceled), want: true},
		{name: "done ctx, deadline", ctx: done, err: context.DeadlineExceeded, want: true},
		{name: "done ctx, cause", ctx: done, err: fmt.Errorf("walk: %w", context.Cause(done)), want: true},
		{name: "done ctx, signal exit error", ctx: done, err: signalErr, want: true},
		{name: "done ctx, signal: killed text", ctx: done, err: errors.New("signal: killed"), want: true},
		{name: "done ctx, canceled text", ctx: done, err: errors.New("run: context canceled"), want: true},
		{name: "done ctx, cause text", ctx: done, err: errors.New("walk: operator stop"), want: true},
		{name: "done ctx, exit status", ctx: done, err: exitStatus},
		{name: "done ctx, SIGSEGV exit error", ctx: done, err: segvErr},
		{name: "done ctx, SIGABRT exit error", ctx: done, err: abrtErr},
		{name: "done ctx, wrapped SIGSEGV exit error", ctx: done, err: fmt.Errorf("lsof: %w", segvErr)},
		{name: "done ctx, wrapped signal exit error", ctx: done, err: fmt.Errorf("lsof: %w", signalErr), want: true},
		{name: "done ctx, permission denied", ctx: done, err: errors.New("open /Users: permission denied")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := collection.CancelledFailure(tc.ctx, tc.err); got != tc.want {
				t.Errorf("CancelledFailure = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestStatusSourceFailureWithNilFieldsEqualsSourceFailure(t *testing.T) {
	a, b := &recordSink{}, &recordSink{}
	if err := collection.NewStatus(statusTestEnvelope(), a.fn).SourceFailure("/p", "/p", "open", errors.New("x")); err != nil {
		t.Fatal(err)
	}
	if err := collection.NewStatus(statusTestEnvelope(), b.fn).SourceFailureWith("/p", "/p", "open", errors.New("x"), nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.records, b.records) {
		t.Errorf("SourceFailure = %#v, SourceFailureWith(nil) = %#v", a.records, b.records)
	}
}

func TestStatusSourceFailureWithPanicsOnReservedKey(t *testing.T) {
	for _, key := range statusExtraReservedKeys {
		t.Run(key, func(t *testing.T) {
			sink := &recordSink{}
			st := collection.NewStatus(statusTestEnvelope(), sink.fn)
			defer func() {
				if recover() == nil {
					t.Errorf("SourceFailureWith with key %q did not panic", key)
				}
				if sink.calls != 0 {
					t.Errorf("callback calls = %d, want 0 after the panic", sink.calls)
				}
			}()
			_ = st.SourceFailureWith("/p", "/p", "open", errors.New("x"), map[string]any{key: "v"})
		})
	}
}

func TestStatusExcludedWithAddsFields(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	fields := map[string]any{"resolved_path": "/private/var/at/jobs"}
	if err := st.ExcludedWith("job_dirs_excluded", "/var/at/jobs", "duplicate of a resolved path", fields); err != nil {
		t.Fatalf("ExcludedWith = %v", err)
	}
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"record_kind": collection.ExcludedRecordKind, "path": "/var/at/jobs", "reason": "duplicate of a resolved path",
		"resolved_path": "/private/var/at/jobs",
	}
	if got := sink.records[0].Data; !reflect.DeepEqual(got, want) {
		t.Errorf("data = %#v, want %#v", got, want)
	}
	if len(fields) != 1 {
		t.Errorf("fields = %#v, want the caller key only", fields)
	}
	data := sink.status(t).Data
	if data["job_dirs_excluded"] != 1 || data["partial"] != false {
		t.Errorf("job_dirs_excluded = %v, partial = %v, want 1 and false", data["job_dirs_excluded"], data["partial"])
	}
}

func TestStatusExcludedWithNilFieldsEqualsExcluded(t *testing.T) {
	a, b := &recordSink{}, &recordSink{}
	if err := collection.NewStatus(statusTestEnvelope(), a.fn).Excluded("roots_excluded", "/dev", "device files"); err != nil {
		t.Fatal(err)
	}
	if err := collection.NewStatus(statusTestEnvelope(), b.fn).ExcludedWith("roots_excluded", "/dev", "device files", nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.records, b.records) {
		t.Errorf("Excluded = %#v, ExcludedWith(nil) = %#v", a.records, b.records)
	}
}

func TestStatusExcludedWithPanicsOnReservedKey(t *testing.T) {
	for _, key := range statusExtraReservedKeys {
		t.Run(key, func(t *testing.T) {
			sink := &recordSink{}
			st := collection.NewStatus(statusTestEnvelope(), sink.fn)
			defer func() {
				if recover() == nil {
					t.Errorf("ExcludedWith with key %q did not panic", key)
				}
				if sink.calls != 0 {
					t.Errorf("callback calls = %d, want 0 after the panic", sink.calls)
				}
			}()
			_ = st.ExcludedWith("roots_excluded", "/p", "r", map[string]any{key: "v"})
		})
	}
}

// Exclude is the one excluded_entry call. It sets the envelope Username and
// keeps Fields as descriptive keys.
func TestStatusExcludeSetsUsernameAndFields(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	fields := map[string]any{"store": "login"}
	err := st.Exclude(collection.Exclusion{
		Counter: "stores_excluded", Path: "/Users/alice/Library/Keychains/x", Reason: "unsupported store",
		Username: "alice", Fields: fields,
	})
	if err != nil {
		t.Fatalf("Exclude = %v", err)
	}
	if err := st.Exclude(collection.Exclusion{Counter: "stores_excluded", Path: "/p", Reason: "r"}); err != nil {
		t.Fatalf("Exclude = %v", err)
	}
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"record_kind": collection.ExcludedRecordKind, "path": "/Users/alice/Library/Keychains/x",
		"reason": "unsupported store", "store": "login",
	}
	if got := sink.records[0].Data; !reflect.DeepEqual(got, want) {
		t.Errorf("data = %#v, want %#v", got, want)
	}
	if sink.records[0].Username != "alice" || sink.records[0].SourcePath != "/Users/alice/Library/Keychains/x" {
		t.Errorf("Username = %q, SourcePath = %q, want alice and the path", sink.records[0].Username, sink.records[0].SourcePath)
	}
	if sink.records[0].EventTimeDesc != collection.ExcludedEventTimeDesc {
		t.Errorf("EventTimeDesc = %q, want %q", sink.records[0].EventTimeDesc, collection.ExcludedEventTimeDesc)
	}
	if sink.records[1].Username != "" {
		t.Errorf("Username = %q, want empty without Exclusion.Username", sink.records[1].Username)
	}
	if len(fields) != 1 {
		t.Errorf("fields = %#v, want the caller key only", fields)
	}
	data := sink.status(t).Data
	if data["stores_excluded"] != 2 || data["partial"] != false {
		t.Errorf("stores_excluded = %v, partial = %v, want 2 and false", data["stores_excluded"], data["partial"])
	}
}

func TestStatusExcludedWithEqualsExclude(t *testing.T) {
	a, b := &recordSink{}, &recordSink{}
	fields := map[string]any{"resolved_path": "/private/var/at/jobs"}
	if err := collection.NewStatus(statusTestEnvelope(), a.fn).ExcludedWith("job_dirs_excluded", "/var/at/jobs", "dup", fields); err != nil {
		t.Fatal(err)
	}
	if err := collection.NewStatus(statusTestEnvelope(), b.fn).Exclude(collection.Exclusion{Counter: "job_dirs_excluded", Path: "/var/at/jobs", Reason: "dup", Fields: fields}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.records, b.records) {
		t.Errorf("ExcludedWith = %#v, Exclude = %#v", a.records, b.records)
	}
}

func TestStatusExcludePanics(t *testing.T) {
	cases := map[string]collection.Exclusion{
		"counter":  {Counter: "roots", Path: "/p", Reason: "r"},
		"reserved": {Counter: "roots_excluded", Path: "/p", Reason: "r", Fields: map[string]any{"record_kind": "x"}},
	}
	for name, e := range cases {
		t.Run(name, func(t *testing.T) {
			sink := &recordSink{}
			st := collection.NewStatus(statusTestEnvelope(), sink.fn)
			defer func() {
				if recover() == nil {
					t.Errorf("Exclude(%#v) did not panic", e)
				}
				if sink.calls != 0 {
					t.Errorf("callback calls = %d, want 0 after the panic", sink.calls)
				}
			}()
			_ = st.Exclude(e)
		})
	}
}

func TestStatusEmitCountsEvidencePartialRecords(t *testing.T) {
	sink := &recordSink{}
	st := collection.NewStatus(statusTestEnvelope(), sink.fn)
	for _, v := range []any{true, false, "true", nil, true} {
		data := map[string]any{"record_kind": "item"}
		if v != nil {
			data["evidence_partial"] = v
		}
		if err := st.Emit(types.Record{Module: "example", Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	data := sink.status(t).Data
	if data["evidence_partial_emitted"] != 2 || data["partial"] != true {
		t.Errorf("evidence_partial_emitted = %v, partial = %v, want 2 and true", data["evidence_partial_emitted"], data["partial"])
	}
	want := collection.Reasons{{Cause: collection.CauseOther, Source: "evidence_partial_emitted", Text: "2"}}
	if got := collection.PartialReasons(data); !reflect.DeepEqual(got, want) {
		t.Errorf("PartialReasons = %#v, want %#v", got, want)
	}
}

func TestStatusAddPanicsOnEvidencePartialEmitted(t *testing.T) {
	st := collection.NewStatus(statusTestEnvelope(), (&recordSink{}).fn)
	defer func() {
		if recover() == nil {
			t.Error(`Add("evidence_partial_emitted") did not panic`)
		}
	}()
	st.Add("evidence_partial_emitted", 1)
}

func TestPartialReasonsEvidencePartialEmitted(t *testing.T) {
	data := map[string]any{"termination": "completed", "partial": true, "source_issue_count": 0, "evidence_partial_emitted": float64(3)}
	want := collection.Reasons{{Cause: collection.CauseOther, Source: "evidence_partial_emitted", Text: "3"}}
	if got := collection.PartialReasons(data); !reflect.DeepEqual(got, want) {
		t.Errorf("PartialReasons = %#v, want %#v", got, want)
	}
	data["evidence_partial_emitted"] = 0
	if got := collection.PartialReasons(data); len(got) != 0 {
		t.Errorf("PartialReasons = %#v, want none for 0", got)
	}
}

func TestStatusAddPanicsOnNegative(t *testing.T) {
	st := collection.NewStatus(statusTestEnvelope(), (&recordSink{}).fn)
	defer func() {
		if recover() == nil {
			t.Errorf("Add(read_errors, -1) did not panic")
		}
	}()
	st.Add("read_errors", -1)
}

// A command that the cancellation stopped is not a source failure, also
// when the module wraps its exit error or keeps only its text (R12).
func TestStatusFinishCancelledWithKilledCommandRecordsNoSourceError(t *testing.T) {
	signalErr := exec.Command("/bin/sh", "-c", "kill -9 $$").Run()
	var exitErr *exec.ExitError
	if !errors.As(signalErr, &exitErr) {
		t.Fatalf("signalled Run = %v, want *exec.ExitError", signalErr)
	}
	for name, runErr := range map[string]error{
		"wrapped exit error": fmt.Errorf("lsof: %w", signalErr),
		"text":               errors.New("lsof: signal: killed"),
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			sink := &recordSink{}
			st := collection.NewStatus(statusTestEnvelope(), sink.fn)
			if err := st.Finish(ctx, runErr); !errors.Is(err, context.Canceled) {
				t.Fatalf("Finish = %v, want context.Canceled", err)
			}
			if got, ok := sink.status(t).Data["source_errors"]; ok {
				t.Errorf("source_errors = %#v, want none for a command that the cancellation stopped", got)
			}
		})
	}
}

// An empty or short cancel cause text does not match every error.
func TestCancelledFailureIgnoresEmptyOrShortCauseText(t *testing.T) {
	for _, cause := range []string{"", " ", "x", "error"} {
		ctx := cancelledContext(errors.New(cause))
		if collection.CancelledFailure(ctx, errors.New("open /Users/a: permission denied, error")) {
			t.Errorf("cause %q: CancelledFailure = true for an unrelated error", cause)
		}
	}
	// errors.Is still finds a short cause.
	cause := errors.New("x")
	ctx := cancelledContext(cause)
	if !collection.CancelledFailure(ctx, fmt.Errorf("walk: %w", cause)) {
		t.Errorf("CancelledFailure = false for a wrapped cause")
	}
}

// A uint64 counter above math.MaxInt64 stays a positive reason.
func TestPartialReasonsLargeUnsignedCounter(t *testing.T) {
	got := collection.PartialReasons(map[string]any{"termination": "completed", "read_errors": uint64(math.MaxUint64)})
	want := collection.Reasons{{Cause: collection.CauseOther, Source: "read_errors", Text: "18446744073709551615"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("PartialReasons = %#v, want %#v", got, want)
	}
}

// A source_errors key that is an absolute path is also the reason path, so
// the --progress summary groups it with the other paths.
func TestPartialReasonsSourceErrorPathKey(t *testing.T) {
	got := collection.PartialReasons(map[string]any{
		"termination": "completed",
		"source_errors": map[string]string{
			"/Library/Cron": "read: input/output error",
			"profiles":      "exit status 1",
		},
	})
	want := collection.Reasons{
		{Cause: collection.CauseOther, Source: "/Library/Cron", Path: "/Library/Cron", Text: "read: input/output error"},
		{Cause: collection.CauseOther, Source: "profiles", Text: "exit status 1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("PartialReasons =\n%#v\nwant\n%#v", got, want)
	}
}

func TestMaxStatusIssuesBound(t *testing.T) {
	// The BOUNDS table in the module conventions gives 1,024 issues listed.
	if collection.MaxStatusIssues != 1024 {
		t.Errorf("MaxStatusIssues = %d, want 1024", collection.MaxStatusIssues)
	}
}
