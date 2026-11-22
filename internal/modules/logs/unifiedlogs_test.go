// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package logs

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

const testInvocation = "/usr/bin/log show --style ndjson --info --debug"

type fakeUnifiedLogHandle struct {
	query      collection.UnifiedLogQuery
	items      []collection.UnifiedLogItem
	summary    collection.UnifiedLogSummary
	consumeErr error
	consumed   int
}

func (h *fakeUnifiedLogHandle) Query() collection.UnifiedLogQuery { return h.query }

func (h *fakeUnifiedLogHandle) Consume(ctx context.Context, fn func(collection.UnifiedLogItem) error) (collection.UnifiedLogSummary, error) {
	for _, item := range h.items {
		if err := ctx.Err(); err != nil {
			return h.summary, err
		}
		h.consumed++
		if err := fn(item); err != nil {
			return h.summary, err
		}
	}
	if err := ctx.Err(); err != nil {
		return h.summary, err
	}
	return h.summary, h.consumeErr
}

func fakeHandle(t *testing.T, stdout, stderr string, terminal collection.UnifiedLogSummary) *fakeUnifiedLogHandle {
	t.Helper()
	terminal.Stderr = stderr
	return &fakeUnifiedLogHandle{
		query:   collection.UnifiedLogQuery{Scope: collection.UnifiedLogInterestAll, Invocation: testInvocation},
		items:   unifiedLogItems(t, stdout),
		summary: terminal,
	}
}

func unifiedLogItems(t *testing.T, stdout string) []collection.UnifiedLogItem {
	t.Helper()
	if stdout == "" {
		return nil
	}
	lines := strings.Split(stdout, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	items := make([]collection.UnifiedLogItem, 0, len(lines))
	for _, line := range lines {
		raw := []byte(strings.TrimSuffix(line, "\r"))
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var fields map[string]any
		decodeErr := dec.Decode(&fields)
		if decodeErr == nil {
			var extra any
			if err := dec.Decode(&extra); err != io.EOF {
				if err == nil {
					decodeErr = errors.New("multiple JSON values on one NDJSON line")
				} else {
					decodeErr = err
				}
			}
		}

		kind := collection.UnifiedLogItemEntry
		parseError := ""
		if decodeErr != nil {
			kind = collection.UnifiedLogItemMalformed
			fields = nil
			parseError = decodeErr.Error()
		} else if isStreamTrailer(fields) {
			kind = collection.UnifiedLogItemTrailer
		}
		item, err := collection.NewUnifiedLogItem(kind, fields, raw, parseError, collection.UnifiedLogRawEvidence{})
		if err != nil {
			t.Fatalf("NewUnifiedLogItem(): %v", err)
		}
		items = append(items, item)
	}
	return items
}

// statusIssues returns the source_issues entries of kind from a status record.
func statusIssues(t *testing.T, status types.Record, kind string) []map[string]any {
	t.Helper()
	raw, _ := status.Data["source_issues"].([]map[string]any)
	var out []map[string]any
	for _, issue := range raw {
		if issue["kind"] == kind {
			out = append(out, issue)
		}
	}
	return out
}

// splitRecords separates the single status record from per-entry records.
func splitRecords(t *testing.T, recs []types.Record) (status types.Record, entries []types.Record) {
	t.Helper()
	var statusCount int
	for _, r := range recs {
		if r.Data["record_kind"] == collection.StatusRecordKind {
			status = r
			statusCount++
			continue
		}
		entries = append(entries, r)
	}
	if statusCount != 1 {
		t.Fatalf("expected exactly 1 status record, got %d (total %d)", statusCount, len(recs))
	}
	return status, entries
}

func collectWith(t *testing.T, handle *fakeUnifiedLogHandle) []types.Record {
	t.Helper()
	var recs []types.Record
	err := module{}.Stream(t.Context(), newUnifiedLogTestRun(t, handle), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	return recs
}

func newUnifiedLogTestRun(t *testing.T, handle collection.UnifiedLogHandle) *collection.Run {
	t.Helper()
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{moduleName: module{}.Plan()})
	if err != nil {
		t.Fatalf("WithModulePlans(): %v", err)
	}
	handles, err := collection.WithUnifiedLogHandles(map[string]collection.UnifiedLogHandle{moduleName: handle})
	if err != nil {
		t.Fatalf("WithUnifiedLogHandles(): %v", err)
	}
	return collection.NewRun(unifiedLogTestSnapshot(), plans, handles)
}

func unifiedLogTestSnapshot() collection.Snapshot {
	return collection.NewSnapshot("test-collection", time.Unix(0, 0).UTC(), "test-host")
}

func verifyRecordStructure(t *testing.T, rec types.Record) {
	t.Helper()
	if rec.Module != moduleName {
		t.Errorf("module = %q, want %q", rec.Module, moduleName)
	}
	if rec.Category != category {
		t.Errorf("category = %q, want %q", rec.Category, category)
	}
	if rec.Hostname == "" {
		t.Errorf("Hostname = %q, want non-empty", rec.Hostname)
	}
	if rec.Collected.IsZero() {
		t.Errorf("Collected = %v, want non-zero", rec.Collected)
	}
	if rec.EventTime.IsZero() {
		t.Errorf("EventTime = %v, want non-zero", rec.EventTime)
	}
	if rec.EventTime.Location() != time.UTC {
		t.Errorf("EventTime location = %v, want UTC", rec.EventTime.Location())
	}
	if rec.EventTimeDesc == "" {
		t.Error("EventTimeDesc = \"\", want non-empty description")
	}
	if rec.Tool != "kangal" {
		t.Errorf("tool = %q, want %q", rec.Tool, "kangal")
	}
	if rec.SourcePath != logStore {
		t.Errorf("source_path = %q, want %q", rec.SourcePath, logStore)
	}
	if rec.Data == nil {
		t.Error("Data = nil, want non-nil map")
	}
}

// Two realistic NDJSON entries with a large traceID/threadID to exercise
// integer-precision preservation.
const sampleNDJSON = `{"timestamp":"2024-06-11 14:23:01.123456-0700","eventMessage":"hello world","eventType":"logEvent","subsystem":"com.apple.test","category":"demo","processID":4321,"threadID":9007199254740993,"traceID":600123456789012345,"messageType":"Default","processImagePath":"/usr/bin/foo"}
{"timestamp":"2024-06-11 14:23:02.000000-0700","eventMessage":"second","eventType":"logEvent","processID":1,"messageType":"Info"}
`

func TestStreamHappyPath(t *testing.T) {
	handle := fakeHandle(t, sampleNDJSON, "", collection.UnifiedLogSummary{})
	recs := collectWith(t, handle)

	status, entries := splitRecords(t, recs)
	if len(entries) != 2 {
		t.Fatalf("Stream() entry record count = %d, want 2", len(entries))
	}
	for _, e := range entries {
		verifyRecordStructure(t, e)
		if e.Data["record_kind"] != recordKindEntry {
			t.Errorf("record_kind = %v, want %q", e.Data["record_kind"], recordKindEntry)
		}
	}

	// Status counters.
	if got := status.Data["entries_emitted"]; got != 2 {
		t.Errorf("status entries_emitted = %v, want 2", got)
	}
	if got := status.Data["lines_read_count"]; got != 2 {
		t.Errorf("status lines_read_count = %v, want 2", got)
	}
	if got := status.Data["malformed_emitted"]; got != 0 {
		t.Errorf("status malformed_emitted = %v, want 0", got)
	}

	// First entry: all fields preserved, event time parsed, big ints intact.
	first := entries[0]
	if got, want := first.Data["eventMessage"], "hello world"; got != want {
		t.Errorf("Stream() first entry eventMessage = %v, want %q", got, want)
	}
	if got, want := first.Data["subsystem"], "com.apple.test"; got != want {
		t.Errorf("Stream() first entry subsystem = %v, want %q", got, want)
	}
	wantEvent, _ := time.Parse(time.RFC3339Nano, "2024-06-11T14:23:01.123456-07:00")
	if !first.EventTime.Equal(wantEvent) {
		t.Errorf("Stream() first entry event_time = %v, want %v", first.EventTime, wantEvent)
	}
	if got, want := first.EventTimeDesc, "log entry timestamp"; got != want {
		t.Errorf("Stream() first entry EventTimeDesc = %q, want %q", got, want)
	}
	// json.Number preserves the exact digits of a value that float64 cannot hold.
	assertExactNumber(t, first.Data, "threadID", "9007199254740993")
	assertExactNumber(t, first.Data, "traceID", "600123456789012345")

	if got := status.Data["invocation"]; got != testInvocation {
		t.Errorf("status invocation = %q, want %q", got, testInvocation)
	}
	if handle.consumed != 2 {
		t.Errorf("shared items consumed = %d, want 2", handle.consumed)
	}
}

func TestStreamUnparseableLineNotDropped(t *testing.T) {
	// A valid entry, a garbage line, then another valid entry. The bad line must
	// produce a record carrying its raw bytes, not vanish.
	out := `{"timestamp":"2024-06-11 14:23:01-0700","eventMessage":"ok"}
this is not json
{"timestamp":"2024-06-11 14:23:03-0700","eventMessage":"ok2"}
`
	handle := fakeHandle(t, out, "", collection.UnifiedLogSummary{})
	recs := collectWith(t, handle)
	status, entries := splitRecords(t, recs)

	if len(entries) != 3 {
		t.Fatalf("expected 3 entry records (2 good + 1 raw), got %d", len(entries))
	}
	// The raw record keeps the full line, so no evidence is missing (R4).
	if got := status.Data["malformed_emitted"]; got != 1 {
		t.Errorf("status malformed_emitted = %v, want 1", got)
	}
	if got := status.Data["malformed_truncated_skipped"]; got != 0 {
		t.Errorf("status malformed_truncated_skipped = %v, want 0", got)
	}
	if got := status.Data["partial"]; got != false {
		t.Errorf("status partial = %v, want false: the raw line is kept", got)
	}

	var raw *types.Record
	for i := range entries {
		if entries[i].Data["raw_line"] != nil {
			raw = &entries[i]
		}
	}
	if raw == nil {
		t.Fatal("no record carried raw_line for the unparseable line")
	}
	if got, want := raw.Data["raw_line"], "this is not json"; got != want {
		t.Errorf("raw record raw_line = %q, want %q", got, want)
	}
	if raw.Data["parse_error"] == nil {
		t.Error("raw record parse_error = nil, want non-nil error string")
	}
	// The lossless base64 must round-trip to the exact original bytes.
	b64, ok := raw.Data["raw_line_b64"].(string)
	if !ok {
		t.Fatalf("raw record raw_line_b64 type = %T, want string", raw.Data["raw_line_b64"])
	}
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("raw_line_b64 not valid base64: %v", err)
	}
	if string(decoded) != "this is not json" {
		t.Errorf("decoded raw_line_b64 = %q, want %q", decoded, "this is not json")
	}
}

func TestStreamTruncatedMalformedLinePreservesBoundedEvidence(t *testing.T) {
	const (
		retained       = "bounded prefix"
		originalLength = 128
		originalSHA1   = "0123456789abcdef0123456789abcdef01234567"
	)
	item, err := collection.NewUnifiedLogItem(
		collection.UnifiedLogItemMalformed,
		nil,
		[]byte(retained),
		"line exceeds the shared parser limit",
		collection.UnifiedLogRawEvidence{
			Truncated:      true,
			OriginalLength: originalLength,
			OriginalSHA1:   originalSHA1,
		},
	)
	if err != nil {
		t.Fatalf("NewUnifiedLogItem() error = %v, want nil", err)
	}
	handle := &fakeUnifiedLogHandle{
		query: collection.UnifiedLogQuery{Scope: collection.UnifiedLogInterestAll, Invocation: testInvocation},
		items: []collection.UnifiedLogItem{item},
		summary: collection.UnifiedLogSummary{
			SourceLines:     1,
			SourceMalformed: 1,
			RoutedLines:     1,
			RoutedMalformed: 1,
		},
	}

	status, entries := splitRecords(t, collectWith(t, handle))
	if len(entries) != 1 {
		t.Fatalf("entry records = %d, want 1", len(entries))
	}
	data := entries[0].Data
	if got := data["raw_line"]; got != retained {
		t.Errorf("raw_line = %q, want %q", got, retained)
	}
	if got := data["raw_line_truncated"]; got != true {
		t.Errorf("raw_line_truncated = %v, want true", got)
	}
	if got := data["raw_line_cap"]; got != len(retained) {
		t.Errorf("raw_line_cap = %v, want %d", got, len(retained))
	}
	if got := data["raw_original_length"]; got != originalLength {
		t.Errorf("raw_original_length = %v, want %d", got, originalLength)
	}
	if got := data["raw_original_sha1"]; got != originalSHA1 {
		t.Errorf("raw_original_sha1 = %v, want %q", got, originalSHA1)
	}
	if got := data["evidence_partial"]; got != true {
		t.Errorf("evidence_partial = %v, want true: only a prefix is kept", got)
	}
	// Only a prefix of the line is kept, so evidence is missing (R4).
	if got := status.Data["malformed_truncated_skipped"]; got != 1 {
		t.Errorf("status malformed_truncated_skipped = %v, want 1", got)
	}
	if got := status.Data["malformed_emitted"]; got != 0 {
		t.Errorf("status malformed_emitted = %v, want 0", got)
	}
	if got := status.Data["evidence_partial_emitted"]; got != 1 {
		t.Errorf("status evidence_partial_emitted = %v, want 1", got)
	}
	if got := status.Data["partial"]; got != true {
		t.Errorf("status partial = %v, want true", got)
	}
}

func TestStreamRejectsPartialNDJSONLine(t *testing.T) {
	lines := []string{
		`{"timestamp":"2024-06-11 14:23:01-0700","eventMessage":"ok"} trailing`,
		`{"timestamp":"2024-06-11 14:23:02-0700","eventMessage":"ok2"}{"lost":true}`,
	}
	handle := fakeHandle(t, strings.Join(lines, "\n")+"\n", "", collection.UnifiedLogSummary{})
	recs := collectWith(t, handle)
	status, entries := splitRecords(t, recs)

	if got := status.Data["lines_read_count"]; got != 2 {
		t.Errorf("status lines_read_count = %v, want 2", got)
	}
	if got := status.Data["entries_emitted"]; got != 0 {
		t.Errorf("status entries_emitted = %v, want 0 parsed entries", got)
	}
	if got := status.Data["malformed_emitted"]; got != 2 {
		t.Errorf("status malformed_emitted = %v, want 2", got)
	}
	if len(entries) != 2 {
		t.Fatalf("entry records = %d, want 2 raw parse-error records", len(entries))
	}
	for i, entry := range entries {
		if entry.Data["raw_line"] != lines[i] {
			t.Errorf("entry %d raw_line = %q, want %q", i, entry.Data["raw_line"], lines[i])
		}
		if entry.Data["parse_error"] == nil {
			t.Errorf("entry %d parse_error = nil, want non-nil error string", i)
		}
		b64, ok := entry.Data["raw_line_b64"].(string)
		if !ok {
			t.Fatalf("entry %d raw_line_b64 type = %T, want string", i, entry.Data["raw_line_b64"])
		}
		decoded, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			t.Fatalf("entry %d raw_line_b64 not valid base64: %v", i, err)
		}
		if string(decoded) != lines[i] {
			t.Errorf("entry %d decoded raw_line_b64 = %q, want %q", i, decoded, lines[i])
		}
	}
}

func TestStreamRawFallbackPreservesWhitespace(t *testing.T) {
	const badLine = " \tthis is not json  "
	handle := fakeHandle(t, badLine+"\n", "", collection.UnifiedLogSummary{})
	recs := collectWith(t, handle)
	status, entries := splitRecords(t, recs)

	if got := status.Data["lines_read_count"]; got != 1 {
		t.Errorf("status lines_read_count = %v, want 1", got)
	}
	if got := status.Data["malformed_emitted"]; got != 1 {
		t.Errorf("status malformed_emitted = %v, want 1", got)
	}
	if len(entries) != 1 {
		t.Fatalf("entry records = %d, want 1 raw parse-error record", len(entries))
	}
	if got := entries[0].Data["raw_line"]; got != badLine {
		t.Errorf("raw_line = %q, want %q", got, badLine)
	}
	b64, ok := entries[0].Data["raw_line_b64"].(string)
	if !ok {
		t.Fatalf("raw_line_b64 type = %T, want string", entries[0].Data["raw_line_b64"])
	}
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("raw_line_b64 not valid base64: %v", err)
	}
	if string(decoded) != badLine {
		t.Errorf("decoded raw_line_b64 = %q, want %q", decoded, badLine)
	}
}

func TestStreamTrailerHandledAsCrossCheck(t *testing.T) {
	// sampleNDJSON's two entries, followed by log's end-of-stream trailer.
	out := sampleNDJSON + `{"finished":1,"count":2}` + "\n"
	handle := fakeHandle(t, out, "", collection.UnifiedLogSummary{SourceReportedCount: 2, SourceCountSet: true})
	recs := collectWith(t, handle)
	status, entries := splitRecords(t, recs)

	// The trailer is not a log entry.
	var logEntries, trailers int
	for _, e := range entries {
		switch e.Data["record_kind"] {
		case recordKindEntry:
			logEntries++
		case recordKindTrailer:
			trailers++
			if e.EventTimeDesc != "log show stream trailer (collection time)" {
				t.Errorf("trailer event_time_desc = %q", e.EventTimeDesc)
			}
			if e.Data["finished"] == nil {
				t.Error("trailer should preserve the finished field")
			}
		default:
			t.Errorf("unexpected record_kind %v", e.Data["record_kind"])
		}
	}
	if logEntries != 2 {
		t.Errorf("log entries = %d, want 2", logEntries)
	}
	if trailers != 1 {
		t.Errorf("trailers = %d, want 1", trailers)
	}

	// Status reflects the trailer and the matching cross-check (no mismatch).
	if got := status.Data["entries_emitted"]; got != 2 {
		t.Errorf("status entries_emitted = %v, want 2 (trailer excluded)", got)
	}
	if got := status.Data["trailers_emitted"]; got != 1 {
		t.Errorf("status trailers_emitted = %v, want 1", got)
	}
	if got := status.Data["source_reported_count"]; got != int64(2) {
		t.Errorf("status source_reported_count = %v, want 2", got)
	}
	if got := statusIssues(t, status, "count_mismatch"); len(got) != 0 {
		t.Errorf("unexpected count_mismatch issue: %v", got)
	}
	if status.Data["partial"] != false {
		t.Errorf("status partial = %v, want false", status.Data["partial"])
	}
}

func TestStreamTrailerCountMismatchFlagged(t *testing.T) {
	// Trailer claims 5 but only 2 entries were emitted — must be surfaced.
	out := sampleNDJSON + `{"finished":1,"count":5}` + "\n"
	handle := fakeHandle(t, out, "", collection.UnifiedLogSummary{SourceReportedCount: 5, SourceCountSet: true})
	recs := collectWith(t, handle)
	status, _ := splitRecords(t, recs)

	issues := statusIssues(t, status, "count_mismatch")
	if len(issues) != 1 {
		t.Fatalf("count_mismatch issues = %v, want 1 when log's reported count differs from parsed entries", status.Data["source_issues"])
	}
	if got, want := issues[0]["error"], "parsed 2 entries but log reported 5"; got != want {
		t.Errorf("count_mismatch error = %v, want %q", got, want)
	}
	if got := status.Data["source_reported_count"]; got != int64(5) {
		t.Errorf("source_reported_count = %v, want 5", got)
	}
	if status.Data["partial"] != true {
		t.Errorf("status partial = %v, want true", status.Data["partial"])
	}
}

func TestStreamTrailerCountUnparseablePreserved(t *testing.T) {
	// A future macOS could emit count as a non-integer. The cross-check must be
	// skipped, but the raw value preserved and surfaced — never silently dropped.
	out := sampleNDJSON + `{"finished":1,"count":"lots"}` + "\n"
	handle := fakeHandle(t, out, "", collection.UnifiedLogSummary{SourceCountRaw: "lots (string)"})
	recs := collectWith(t, handle)
	status, _ := splitRecords(t, recs)

	if status.Data["source_reported_count"] != nil {
		t.Errorf("source_reported_count should be absent when count is unparseable, got %v", status.Data["source_reported_count"])
	}
	if got := statusIssues(t, status, "count_mismatch"); len(got) != 0 {
		t.Errorf("count_mismatch should be absent when count is unparseable, got %v", got)
	}
	issues := statusIssues(t, status, "reported_count_unparsed")
	if len(issues) != 1 {
		t.Fatalf("reported_count_unparsed issues = %v, want 1", status.Data["source_issues"])
	}
	if raw, _ := issues[0]["error"].(string); !strings.Contains(raw, "lots") {
		t.Errorf("reported_count_unparsed error = %q, want a text with the raw value", raw)
	}
	if status.Data["partial"] != false {
		t.Errorf("status partial = %v, want false: the raw count is kept", status.Data["partial"])
	}
}

func TestStreamMissingTimestampUsesFallback(t *testing.T) {
	out := `{"eventMessage":"no timestamp here"}
{"timestamp":"","eventMessage":"empty timestamp"}
{"timestamp":"not-a-date","eventMessage":"bad timestamp"}
`
	handle := fakeHandle(t, out, "", collection.UnifiedLogSummary{})
	recs := collectWith(t, handle)
	status, entries := splitRecords(t, recs)

	if len(entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(entries))
	}
	if got := status.Data["timestamp_unparsed_count"]; got != 3 {
		t.Errorf("status timestamp_unparsed_count = %v, want 3", got)
	}
	if status.Data["partial"] != false {
		t.Errorf("status partial = %v, want false: the raw timestamps are kept", status.Data["partial"])
	}
	for _, e := range entries {
		if e.EventTime.IsZero() {
			t.Error("fallback event_time should be the (non-zero) collection time")
		}
		if !strings.HasPrefix(e.EventTimeDesc, "collection time") {
			t.Errorf("event_time_desc = %q, want a collection-time fallback", e.EventTimeDesc)
		}
		// The original (even if empty/garbage) is still preserved in Data when present.
		if _, hasMsg := e.Data["eventMessage"]; !hasMsg {
			t.Error("eventMessage should be preserved")
		}
	}
}

func TestStreamInaccessibleStoreEmitsNote(t *testing.T) {
	// Reproduces the no-permission case observed live: zero stdout, the failure
	// only on stderr, exit 0.
	stderr := "log: Could not open local log store: Operation not permitted"
	handle := fakeHandle(t, "", stderr, collection.UnifiedLogSummary{})
	recs := collectWith(t, handle)

	status, entries := splitRecords(t, recs)
	if len(entries) != 0 {
		t.Fatalf("expected 0 entries, got %d", len(entries))
	}
	if got := status.Data["entries_emitted"]; got != 0 {
		t.Errorf("status entries_emitted = %v, want 0", got)
	}
	if status.Data["stderr"] != stderr {
		t.Errorf("status stderr = %q, want %q", status.Data["stderr"], stderr)
	}
	if status.Data["note"] == nil {
		t.Error("expected a note when zero entries collected with stderr present")
	}
}

func TestStreamStatusUsesQueryAndTerminalSummary(t *testing.T) {
	end := time.Date(2026, 8, 27, 12, 34, 56, 789, time.FixedZone("test", -7*60*60))
	out := `{"timestamp":"2024-06-11 14:23:01-0700","eventMessage":"ok"}
this is not json
{"finished":1,"count":1}
`
	handle := fakeHandle(t, out, "  provider warning  ", collection.UnifiedLogSummary{
		SourceLines:          4,
		SourceEntries:        1,
		SourceMalformed:      2,
		SourceTrailers:       1,
		SourceReportedCount:  1,
		SourceCountSet:       true,
		RoutedLines:          3,
		RoutedEntries:        1,
		RoutedMalformed:      1,
		RoutedTrailers:       1,
		UnroutableMalformed:  1,
		QueueCapacity:        32,
		BackpressureEvents:   2,
		BackpressureDuration: 15*time.Millisecond + 900*time.Microsecond,
		StderrTruncated:      true,
	})
	handle.query.End = end

	status, entries := splitRecords(t, collectWith(t, handle))
	if len(entries) != 3 {
		t.Fatalf("non-status records = %d, want 3", len(entries))
	}
	want := map[string]any{
		"invocation":               testInvocation,
		"query_scope":              "all",
		"query_end":                end.UTC().Format(time.RFC3339Nano),
		"lines_read_count":         3,
		"entries_emitted":          1,
		"malformed_emitted":        1,
		"trailers_emitted":         1,
		"source_lines_read":        4,
		"source_entries":           1,
		"source_malformed":         2,
		"source_trailers":          1,
		"source_reported_count":    int64(1),
		"routed_lines":             3,
		"routed_entries":           1,
		"routed_malformed":         1,
		"routed_trailers":          1,
		"unroutable_malformed":     1,
		"queue_capacity":           32,
		"backpressure_events":      2,
		"backpressure_duration_ms": int64(15),
		"stderr":                   "provider warning",
		"stderr_truncated":         true,
	}
	for key, wantValue := range want {
		if got := status.Data[key]; got != wantValue {
			t.Errorf("status %s = %v (%T), want %v (%T)", key, got, got, wantValue, wantValue)
		}
	}
}

func TestStreamWaitErrorAfterCleanReadIsRecordedInStatus(t *testing.T) {
	waitError := "exit status 1"
	stderr := "log: failed after reading the requested stream"
	handle := fakeHandle(t, sampleNDJSON, stderr, collection.UnifiedLogSummary{WaitError: waitError})

	var recs []types.Record
	err := module{}.Stream(t.Context(), newUnifiedLogTestRun(t, handle), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("Stream() error = %v, want nil because the shared provider owns its terminal error", err)
	}

	status, entries := splitRecords(t, recs)
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries before wait failure, got %d", len(entries))
	}
	assertSourceError(t, status, "unified_log", "wait: "+waitError)
	if status.Data["termination"] != collection.TerminationCompleted || status.Data["partial"] != true {
		t.Errorf("termination, partial = %v, %v; want completed, true", status.Data["termination"], status.Data["partial"])
	}
	if got := status.Data["stderr"]; got != stderr {
		t.Errorf("status stderr = %q, want %q", got, stderr)
	}
}

func TestStreamStartErrorSurfacedAndStatusEmitted(t *testing.T) {
	const startError = "boom"
	handle := fakeHandle(t, "", "", collection.UnifiedLogSummary{StartError: startError})

	var recs []types.Record
	err := module{}.Stream(t.Context(), newUnifiedLogTestRun(t, handle), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("Stream() error = %v, want nil because the shared provider owns its terminal error", err)
	}
	status, entries := splitRecords(t, recs)
	if len(entries) != 0 {
		t.Fatalf("expected 0 entries on start failure, got %d", len(entries))
	}
	assertSourceError(t, status, "unified_log", "start: "+startError)
	if status.Data["note"] == nil {
		t.Error("expected a note recorded in status on start failure")
	}
}

func TestStreamPrepareAndReadErrorsAreDurableStatus(t *testing.T) {
	tests := []struct {
		name    string
		summary collection.UnifiedLogSummary
		want    string
	}{
		{
			name:    "prepare",
			summary: collection.UnifiedLogSummary{PrepareError: "subscription setup failed"},
			want:    "prepare: subscription setup failed",
		},
		{
			name:    "read",
			summary: collection.UnifiedLogSummary{ReadError: "stdout read failed"},
			want:    "read: stdout read failed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handle := fakeHandle(t, "", "", tt.summary)
			status, entries := splitRecords(t, collectWith(t, handle))
			if len(entries) != 0 {
				t.Fatalf("entry records = %d, want 0", len(entries))
			}
			assertSourceError(t, status, "unified_log", tt.want)
			if status.Data["note"] == nil {
				t.Error("status note = nil, want a note for zero-entry source failure")
			}
		})
	}
}

func TestStreamUnexpectedConsumeErrorPropagates(t *testing.T) {
	sentinel := errors.New("consumer infrastructure failed")
	handle := fakeHandle(t, "", "", collection.UnifiedLogSummary{})
	handle.consumeErr = sentinel

	var recs []types.Record
	err := module{}.Stream(t.Context(), newUnifiedLogTestRun(t, handle), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("Stream() error = %v, want sentinel", err)
	}
	status, entries := splitRecords(t, recs)
	if len(entries) != 0 {
		t.Fatalf("entry records = %d, want 0", len(entries))
	}
	if status.Data["termination"] != collection.TerminationFailed {
		t.Errorf("termination = %v, want failed", status.Data["termination"])
	}
	assertSourceError(t, status, "unified_log", "consume: "+sentinel.Error())
}

func TestStreamSharedHandleAccessErrorEmitsStatusAndReturnsError(t *testing.T) {
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{moduleName: module{}.Plan()})
	if err != nil {
		t.Fatalf("WithModulePlans() error = %v, want nil", err)
	}
	var recs []types.Record
	err = module{}.Stream(t.Context(), collection.NewRun(unifiedLogTestSnapshot(), plans), func(rec types.Record) error {
		recs = append(recs, rec)
		return nil
	})
	if err == nil {
		t.Fatal("Stream() error = nil, want shared-handle access error")
	}
	if got, want := err.Error(), `shared Unified Log stream for module "unifiedlogs" is unavailable`; got != want {
		t.Fatalf("Stream() error = %q, want %q", got, want)
	}
	status, entries := splitRecords(t, recs)
	if len(entries) != 1 {
		t.Fatalf("non-status records = %d, want 1 collection_error record", len(entries))
	}
	if got := entries[0].Data["record_kind"]; got != collection.ErrorRecordKind {
		t.Errorf("record_kind = %v, want %q", got, collection.ErrorRecordKind)
	}
	if got := entries[0].Data["error"]; got != "acquire: "+err.Error() {
		t.Errorf("collection_error error = %v, want %q", got, "acquire: "+err.Error())
	}
	if got := entries[0].Data["source"]; got != "unified_log" {
		t.Errorf("collection_error source = %v, want unified_log", got)
	}
	if got := entries[0].Data["path"]; got != logStore {
		t.Errorf("collection_error path = %v, want %s", got, logStore)
	}
	assertSourceError(t, status, "unified_log", "acquire: "+err.Error())
	if status.Data["termination"] != collection.TerminationFailed {
		t.Errorf("termination = %v, want failed", status.Data["termination"])
	}
	if status.Data["note"] == nil {
		t.Error("note = nil, want a note for failed handle acquisition")
	}
}

func TestStreamSharedHandleAccessErrorReturnsCallbackError(t *testing.T) {
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{moduleName: module{}.Plan()})
	if err != nil {
		t.Fatalf("WithModulePlans() error = %v, want nil", err)
	}
	callbackErr := errors.New("status output failed")
	var callbackCalls int
	err = module{}.Stream(t.Context(), collection.NewRun(unifiedLogTestSnapshot(), plans), func(rec types.Record) error {
		callbackCalls++
		if rec.Data["record_kind"] != collection.ErrorRecordKind {
			t.Fatalf("record_kind = %v, want %q", rec.Data["record_kind"], collection.ErrorRecordKind)
		}
		return callbackErr
	})
	if !errors.Is(err, callbackErr) {
		t.Fatalf("Stream() error = %v, want the callback error", err)
	}
	if callbackCalls != 1 {
		t.Fatalf("callback calls = %d, want 1: no status record after a callback failure", callbackCalls)
	}
}

func TestStreamCallbackErrorPropagatesAndStops(t *testing.T) {
	handle := fakeHandle(t, sampleNDJSON, "", collection.UnifiedLogSummary{})
	sentinel := errors.New("stop")
	// sampleNDJSON has two entries; the consumer fails on the first. Streaming
	// must stop after the first entry and never re-enter fn after that error.
	var entryCalls int
	var statusSeen bool
	err := module{}.Stream(t.Context(), newUnifiedLogTestRun(t, handle), func(r types.Record) error {
		switch r.Data["record_kind"] {
		case recordKindEntry:
			entryCalls++
			return sentinel // stop on the first entry
		case collection.StatusRecordKind:
			statusSeen = true // let the provenance record through
		}
		return nil
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
	if entryCalls != 1 {
		t.Errorf("entry callback called %d times, want 1 (should stop on first error)", entryCalls)
	}
	if statusSeen {
		t.Error("status callback called after the consumer already returned an error")
	}
	if handle.consumed != 1 {
		t.Errorf("shared items consumed = %d, want 1", handle.consumed)
	}
}

func TestStreamContextCancellation(t *testing.T) {
	handle := fakeHandle(t, sampleNDJSON, "", collection.UnifiedLogSummary{})
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // cancel before streaming begins

	var recs []types.Record
	err := module{}.Stream(ctx, newUnifiedLogTestRun(t, handle), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	// The status record must still be emitted on cancellation — it is the
	// provenance that collection was attempted but interrupted. splitRecords
	// fatals if it is absent.
	_, entries := splitRecords(t, recs)
	if len(entries) != 0 {
		t.Errorf("expected no entry records after cancellation, got %d", len(entries))
	}
}

func TestPlanDeclaresAllUnifiedLogs(t *testing.T) {
	plan, err := collection.NormalizeModulePlan(module{}.Plan())
	if err != nil {
		t.Fatalf("NormalizeModulePlan(): %v", err)
	}
	if len(plan.UnifiedLog) != 1 || plan.UnifiedLog[0] != collection.UnifiedLogInterestAll {
		t.Fatalf("Plan().UnifiedLog = %v, want [all]", plan.UnifiedLog)
	}
}

func TestEntryEventTimeLayouts(t *testing.T) {
	fallback := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		ts      string
		wantOK  bool
		wantRFC string
	}{
		{"microseconds with offset", "2024-06-11 14:23:01.123456-0700", true, "2024-06-11T14:23:01.123456-07:00"},
		{"nanoseconds with offset", "2024-06-11 14:23:01.123456789-0700", true, "2024-06-11T14:23:01.123456789-07:00"},
		{"utc offset", "2024-06-11 14:23:01.123456+0000", true, "2024-06-11T14:23:01.123456Z"},
		{"seconds with offset", "2024-06-11 14:23:01-0700", true, "2024-06-11T14:23:01-07:00"},
		{"rfc3339", "2024-06-11T14:23:01Z", true, "2024-06-11T14:23:01Z"},
		{"garbage", "nope", false, ""},
		{"missing", "", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry := map[string]any{}
			if tc.ts != "" {
				entry["timestamp"] = tc.ts
			}
			got, _, ok := entryEventTime(entry, fallback)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !tc.wantOK {
				if !got.Equal(fallback) {
					t.Errorf("expected fallback time, got %v", got)
				}
				return
			}
			want, _ := time.Parse(time.RFC3339Nano, tc.wantRFC)
			if !got.Equal(want) {
				t.Errorf("event_time = %v, want %v", got, want)
			}
		})
	}
}

// assertSourceError checks one source_errors entry of a status record.
func assertSourceError(t *testing.T, status types.Record, source, want string) {
	t.Helper()
	errs, _ := status.Data["source_errors"].(map[string]string)
	if got := errs[source]; got != want {
		t.Errorf("source_errors[%q] = %q, want %q (all: %v)", source, got, want, status.Data["source_errors"])
	}
}

// assertExactNumber checks that data[key] decoded as a json.Number with the
// exact digits want, distinguishing a wrong type from a wrong value.
func assertExactNumber(t *testing.T, data map[string]any, key, want string) {
	t.Helper()
	n, ok := data[key].(json.Number)
	if !ok {
		t.Errorf("%s type = %T, want json.Number (exact-integer preservation)", key, data[key])
		return
	}
	if got := n.String(); got != want {
		t.Errorf("%s = %q, want %q", key, got, want)
	}
}

func TestStatusContractUnifiedLogs(t *testing.T) {
	t.Run("completed", func(t *testing.T) {
		handle := fakeHandle(t, "", "", collection.UnifiedLogSummary{})
		statustest.Completed(t, "unifiedlogs", module{}, newUnifiedLogTestRun(t, handle))
	})
	t.Run("sink failure", func(t *testing.T) {
		handle := fakeHandle(t, "", "", collection.UnifiedLogSummary{})
		statustest.SinkFailure(t, module{}, newUnifiedLogTestRun(t, handle), 1)
	})
}
