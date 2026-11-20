// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

// Package statustest checks the standard collection_status record of a
// module. Module tests and the registry test use it.
package statustest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

// Module is the part of a registry module that the checks use.
type Module interface {
	Name() string
	Category() string
	Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error
}

var (
	counterSuffixes = []string{"_emitted", "_errors", "_skipped", "_excluded", "_count", "_ms", "_bytes"}

	// sharedIntegerKeys are the integer keys of the OUT-4 walker and
	// Unified Log key sets. They are the only integer keys without a counter
	// suffix.
	sharedIntegerKeys = map[string]bool{
		// Walker key set.
		"source_entries":                    true,
		"source_directories":                true,
		"routed_candidates":                 true,
		"pruned_directories":                true,
		"symlinks_not_followed":             true,
		"mount_boundaries_not_descended":    true,
		"firmlink_duplicates_not_descended": true,
		"queue_capacity":                    true,
		"backpressure_events":               true,
		// Unified Log key set.
		"source_lines_read":    true,
		"source_malformed":     true,
		"source_trailers":      true,
		"routed_lines":         true,
		"routed_entries":       true,
		"routed_malformed":     true,
		"routed_trailers":      true,
		"unroutable_malformed": true,
	}

	bannedKeys = []string{
		"status", "record_type", "source_type", "canceled", "cancelled", "cancellation_reason",
		"callback_failed", "collection_interrupted", "evidence_partial", "warning", "error", "errors",
		"context_error", "count_mismatch", "source_count_raw", "trailer_count_parse_error",
		"api_visible_metadata_complete", "file_errors", "dir_errors", "partial_rows", "source_warnings",
		"prepare_error", "walk_error", "start_error", "read_error", "wait_error", "acquisition_error",
		"consume_error",
	}

	terminations = []string{collection.TerminationCompleted, collection.TerminationCancelled, collection.TerminationFailed}
)

// Validate checks the records of one module run against the standard status
// record. It returns every problem it finds, joined.
func Validate(recs []types.Record) error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	statusAt := -1
	statuses := 0
	for i, rec := range recs {
		if rec.Data["record_kind"] == collection.StatusRecordKind {
			statuses++
			statusAt = i
		}
	}
	if statuses != 1 {
		fail("want exactly one collection_status record, got %d", statuses)
		return errors.Join(errs...)
	}
	if statusAt != len(recs)-1 {
		fail("collection_status record is record %d of %d, want it last", statusAt+1, len(recs))
	}
	st := recs[statusAt]
	data := st.Data

	for i, rec := range recs {
		if rec.Module != st.Module {
			fail("record %d module %q differs from status module %q", i+1, rec.Module, st.Module)
		}
		if rec.Category != st.Category {
			fail("record %d category %q differs from status category %q", i+1, rec.Category, st.Category)
		}
	}
	if st.Module == "" {
		fail("status module is empty")
	}
	if st.Tool != "kangal" {
		fail("status tool = %q, want kangal", st.Tool)
	}
	if st.EventTime.IsZero() {
		fail("status event_time is zero")
	} else if !st.EventTime.Equal(st.Collected) {
		fail("status event_time %v differs from collected %v", st.EventTime, st.Collected)
	}
	if st.EventTimeDesc != collection.StatusEventTimeDesc {
		fail("status event_time_desc = %q, want %q", st.EventTimeDesc, collection.StatusEventTimeDesc)
	}

	termination, _ := data["termination"].(string)
	if !slices.Contains(terminations, termination) {
		fail("status termination = %#v, want one of %v", data["termination"], terminations)
	}
	partial, ok := data["partial"].(bool)
	if !ok {
		fail("status partial = %#v, want a bool", data["partial"])
	}
	if termination != collection.TerminationCompleted && !partial {
		fail("status termination %q needs partial true", termination)
	}
	if emitted, ok := integer(data["records_emitted"]); !ok || emitted != int64(len(recs)-1) {
		fail("status records_emitted = %#v, want %d", data["records_emitted"], len(recs)-1)
	}

	if v, present := data["source_errors"]; present {
		if m, ok := v.(map[string]string); !ok || len(m) == 0 {
			fail("status source_errors = %#v, want a non-empty map[string]string", v)
		}
	}

	issueLen := validateIssues(data["source_issues"], fail)
	count, ok := integer(data["source_issue_count"])
	if !ok {
		fail("status source_issue_count = %#v, want an integer", data["source_issue_count"])
	} else if count < int64(issueLen) {
		fail("status source_issue_count %d is below len(source_issues) %d", count, issueLen)
	}
	if v, present := data["source_issues_truncated"]; present {
		if v != true {
			fail("status source_issues_truncated = %#v, want it only when true", v)
		} else if count <= int64(issueLen) {
			fail("status source_issues_truncated is true, but source_issue_count %d is not above len(source_issues) %d", count, issueLen)
		}
	}

	for _, key := range slices.Sorted(maps.Keys(data)) {
		if slices.Contains(bannedKeys, key) {
			fail("status has banned key %q", key)
		}
		n, isInt := integer(data[key])
		if !isInt {
			continue
		}
		if n < 0 {
			fail("status key %q has negative value %d", key, n)
		}
		if !sharedIntegerKeys[key] && !hasCounterSuffix(key) {
			fail("status integer key %q has no counter suffix (%s)", key, strings.Join(counterSuffixes, ", "))
		}
	}

	if partial && termination == collection.TerminationCompleted && len(collection.PartialReasons(data)) == 0 {
		fail("status is completed and partial, but no partial reason comes from its standard fields")
	}

	sourceErrors, _ := data["source_errors"].(map[string]string)
	evidencePartial := 0
	for i, rec := range recs[:statusAt] {
		switch rec.Data["record_kind"] {
		case collection.ErrorRecordKind:
			validateErrorRecord(i+1, rec, sourceErrors, fail)
		case collection.ExcludedRecordKind:
			validateExcludedRecord(i+1, rec, fail)
		}
		if rec.Data["evidence_partial"] == true {
			evidencePartial++
		}
	}
	counted := int64(0)
	if v, present := data[collection.EvidencePartialCounter]; present {
		n, ok := integer(v)
		if !ok {
			fail("status %s = %#v, want an integer", collection.EvidencePartialCounter, v)
		}
		counted = n
	}
	if counted != int64(evidencePartial) {
		fail("status %s = %d, want %d: the number of records with evidence_partial true (collection.Status.Emit counts them; modules must not)",
			collection.EvidencePartialCounter, counted, evidencePartial)
	}
	if evidencePartial > 0 && !partial {
		fail("status partial is false, but %d records have evidence_partial true", evidencePartial)
	}
	return errors.Join(errs...)
}

// validateErrorRecord checks that a collection_error record has the R1
// shape: record_kind, source, error and an optional path, the event_time_desc
// collection.ErrorEventTimeDesc, and a source in source_errors. Build it with
// collection.Status.SourceFailure.
func validateErrorRecord(n int, rec types.Record, sourceErrors map[string]string, fail func(string, ...any)) {
	source := requireString(n, rec, "collection_error", "source", fail)
	requireString(n, rec, "collection_error", "error", fail)
	if v, present := rec.Data["path"]; present {
		if text, ok := v.(string); !ok || text == "" {
			fail("record %d collection_error path = %#v, want a non-empty string or no path key", n, v)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(rec.Data)) {
		switch key {
		case "record_kind", "source", "error", "path":
		default:
			fail("record %d collection_error has key %q, want only record_kind, source, error and path (the stage goes into the error text)", n, key)
		}
	}
	if rec.EventTimeDesc != collection.ErrorEventTimeDesc {
		fail("record %d collection_error event_time_desc = %q, want %q", n, rec.EventTimeDesc, collection.ErrorEventTimeDesc)
	}
	if source != "" {
		if _, ok := sourceErrors[source]; !ok {
			fail("record %d collection_error source %q is not a key of status source_errors", n, source)
		}
	}
}

// validateExcludedRecord checks that an excluded_entry record has exactly
// record_kind, path and reason (R6).
func validateExcludedRecord(n int, rec types.Record, fail func(string, ...any)) {
	requireString(n, rec, "excluded_entry", "path", fail)
	requireString(n, rec, "excluded_entry", "reason", fail)
	for _, key := range slices.Sorted(maps.Keys(rec.Data)) {
		switch key {
		case "record_kind", "path", "reason":
		default:
			fail("record %d excluded_entry has key %q, want only record_kind, path and reason", n, key)
		}
	}
}

// requireString checks that rec.Data[key] is a non-empty string and returns
// it.
func requireString(n int, rec types.Record, kind, key string, fail func(string, ...any)) string {
	text, ok := rec.Data[key].(string)
	if !ok || text == "" {
		fail("record %d %s %s = %#v, want a non-empty string", n, kind, key, rec.Data[key])
	}
	return text
}

// validateIssues checks source_issues and returns its length.
func validateIssues(v any, fail func(string, ...any)) int {
	if v == nil {
		return 0
	}
	var entries []map[string]any
	switch list := v.(type) {
	case []map[string]any:
		entries = list
	case []any:
		for _, item := range list {
			m, ok := item.(map[string]any)
			if !ok {
				fail("status source_issues entry %#v is not a map", item)
				continue
			}
			entries = append(entries, m)
		}
	default:
		fail("status source_issues = %T, want a list of maps", v)
		return 0
	}
	if len(entries) > collection.MaxStatusIssues {
		fail("status source_issues has %d entries, want at most %d", len(entries), collection.MaxStatusIssues)
	}
	for i, entry := range entries {
		for _, key := range []string{"kind", "path", "error"} {
			if _, ok := entry[key].(string); !ok {
				fail("status source_issues[%d] %q = %#v, want a string", i, key, entry[key])
			}
		}
		for key := range entry {
			switch key {
			case "kind", "path", "error":
			case "account":
				if _, ok := entry[key].(string); !ok {
					fail("status source_issues[%d] account = %#v, want a string", i, entry[key])
				}
			default:
				fail("status source_issues[%d] has key %q, want only kind, path, error and account", i, key)
			}
		}
	}
	return len(entries)
}

func hasCounterSuffix(name string) bool {
	for _, suffix := range counterSuffixes {
		if len(name) > len(suffix) && strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

// integer reads a Go integer or a json.Number integer. A float64 is not an
// integer here: modules write counters as Go integers.
func integer(v any) (int64, bool) {
	if n, ok := v.(json.Number); ok {
		i, err := n.Int64()
		return i, err == nil
	}
	if v == nil {
		return 0, false
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return rv.Int(), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return int64(rv.Uint()), true
	default:
		return 0, false
	}
}

func lastStatus(recs []types.Record) (types.Record, bool) {
	if len(recs) == 0 || recs[len(recs)-1].Data["record_kind"] != collection.StatusRecordKind {
		return types.Record{}, false
	}
	return recs[len(recs)-1], true
}

// Completed runs m with a live context and an accepting callback. It checks
// that m is the module called name, that Stream returns nil, that the records
// pass Validate and that termination is completed. It returns the status
// record. Every module has one Completed call; the registry coverage test
// looks for it.
func Completed(t testing.TB, name string, m Module, run *collection.Run) types.Record {
	t.Helper()
	if got := m.Name(); got != name {
		t.Errorf("module name = %q, want %q", got, name)
	}
	var recs []types.Record
	err := m.Stream(context.Background(), run, func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Errorf("%s: Stream = %v, want nil", name, err)
	}
	if verr := Validate(recs); verr != nil {
		t.Errorf("%s: status record: %v", name, verr)
	}
	rec, ok := lastStatus(recs)
	if !ok {
		t.Fatalf("%s: the last record is not a collection_status record", name)
	}
	if rec.Data["termination"] != collection.TerminationCompleted {
		t.Errorf("%s: termination = %v, want completed (status %#v)", name, rec.Data["termination"], rec.Data)
	}
	return rec
}

// Cancelled runs m twice with a context that is done before Stream starts:
// once cancelled with a cause, once past its deadline. The callback accepts
// every record. Each run must return context.Cause(ctx) and end with a valid
// status record whose termination is cancelled.
func Cancelled(t testing.TB, m Module, run *collection.Run) {
	t.Helper()
	cause := errors.New("statustest: cancelled")
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(cause)
	checkCancelled(t, m, run, ctx, cause, "cancel cause")

	deadline, stop := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer stop()
	checkCancelled(t, m, run, deadline, context.DeadlineExceeded, "deadline exceeded")
}

func checkCancelled(t testing.TB, m Module, run *collection.Run, ctx context.Context, want error, label string) {
	t.Helper()
	var recs []types.Record
	err := m.Stream(ctx, run, func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if !errors.Is(err, want) {
		t.Errorf("%s (%s): Stream = %v, want context.Cause %v", m.Name(), label, err, want)
	}
	if verr := Validate(recs); verr != nil {
		t.Errorf("%s (%s): status record: %v", m.Name(), label, verr)
		return
	}
	rec, _ := lastStatus(recs)
	if rec.Data["termination"] != collection.TerminationCancelled {
		t.Errorf("%s (%s): termination = %v, want cancelled", m.Name(), label, rec.Data["termination"])
	}
}

// RejectAfterCancel runs m with a cancelled context and a callback that
// rejects every record with context.Cause(ctx), as the production sink does.
// The module must try to emit at least its status record, must not call the
// callback after the first rejection, and must return context.Cause(ctx).
func RejectAfterCancel(t testing.TB, m Module, run *collection.Run) {
	t.Helper()
	cause := errors.New("statustest: cancelled")
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(cause)
	calls := 0
	err := m.Stream(ctx, run, func(types.Record) error {
		calls++
		return context.Cause(ctx)
	})
	if calls == 0 {
		t.Errorf("%s: no callback call; want at least the attempt to emit the status record", m.Name())
	}
	if calls > 1 {
		t.Errorf("%s: %d callback calls; want no call after the first rejection", m.Name(), calls)
	}
	if !errors.Is(err, cause) {
		t.Errorf("%s: Stream = %v, want context.Cause %v", m.Name(), err, cause)
	}
}

// SinkFailure runs m with a live context and a callback that fails on call
// number at (1 is the first call). The module must not call the callback
// after the failure and must return an error that wraps the callback error.
func SinkFailure(t testing.TB, m Module, run *collection.Run, at int) {
	t.Helper()
	sinkErr := errors.New("statustest: sink failure")
	calls := 0
	err := m.Stream(context.Background(), run, func(types.Record) error {
		calls++
		if calls >= at {
			return sinkErr
		}
		return nil
	})
	if calls < at {
		t.Errorf("%s: %d callback calls; the check fails call at=%d, so the module must emit at least %d records", m.Name(), calls, at, at)
	}
	if calls > at {
		t.Errorf("%s: %d callback calls; want no call after the sink failure at call %d", m.Name(), calls, at)
	}
	if !errors.Is(err, sinkErr) {
		t.Errorf("%s: Stream = %v, want an error that wraps the sink failure", m.Name(), err)
	}
}

// Failures runs check with a testing.TB that records each failure and does
// not fail t. It returns the failures. A Fatal call or a panic stops check.
// Use it to check a module that is not migrated yet.
func Failures(t testing.TB, check func(testing.TB)) []string {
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
