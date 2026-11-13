// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package logs collects macOS log-subsystem artifacts.
//
// The unifiedlogs module consumes the collection-scoped macOS Unified Log
// stream. The shared provider runs Apple's parser, /usr/bin/log, with --style
// ndjson. Each decoded JSON entry is wrapped verbatim in a kangal Record, so
// every field Apple exposes is preserved without cherry-picking. Streaming
// item-by-item keeps module memory flat even when the unified log is large.
package logs

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	moduleName = "unifiedlogs"
	category   = "logs"

	// logStore is the on-disk location of the unified log, recorded as each
	// record's source_path for provenance.
	logStore = "/var/db/diagnostics"

	// recordKindEntry tags per-log-line records; recordKindStatus tags the single
	// collection-status record; recordKindTrailer tags the summary object that
	// `log show --style ndjson` emits as its final line. Consumers filter on
	// data.record_kind.
	recordKindEntry   = "log_entry"
	recordKindStatus  = "collection_status"
	recordKindTrailer = "stream_trailer"
)

// logTimestampLayouts are tried in order against an entry's "timestamp" field.
// /usr/bin/log emits e.g. "2024-06-11 14:23:01.123456-0700"; the remaining
// layouts cover sub-second-free and RFC3339 variants defensively.
var logTimestampLayouts = []string{
	"2006-01-02 15:04:05.999999-0700",
	"2006-01-02 15:04:05-0700",
	"2006-01-02 15:04:05.999999Z07:00",
	time.RFC3339Nano,
}

type module struct{}

func (module) Name() string { return moduleName }

func (module) Description() string {
	return "Stream the macOS Unified Logging System via /usr/bin/log show --style ndjson (all levels, including info and debug), emitting one record per log entry."
}

func (module) Category() string { return category }

func (module) Plan() collection.ModulePlan {
	return collection.ModulePlan{
		UnifiedLog: []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll},
	}
}

func init() { registry.Register(module{}) }

// Compile-time verification that module satisfies registry.Module.
var _ registry.Module = module{}

// streamStats accumulates counters surfaced in the status record so a run that
// returns zero entries (e.g. the log store was inaccessible) is still
// documented evidence.
type streamStats struct {
	linesRead         int
	entries           int
	parseErrors       int
	timestampUnparsed int
	trailers          int
	reportedCount     *int64 // count claimed by log's stream trailer, if present
	trailerCountRaw   string // raw "count" value when present but not parseable as int64
	prepareError      string
	acquisitionError  string
	startError        string
	readError         string
	waitError         string
	summary           collection.UnifiedLogSummary
}

type callbackError struct {
	err error
}

func (e callbackError) Error() string { return e.err.Error() }
func (e callbackError) Unwrap() error { return e.err }

func (module) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	collectedAt := time.Now().UTC()
	stats := &streamStats{}

	handle, err := run.UnifiedLog(moduleName)
	if err != nil {
		stats.acquisitionError = err.Error()
		if statusErr := emitStatus(fn, collectedAt, collection.UnifiedLogQuery{}, "", false, stats); statusErr != nil {
			return errors.Join(err, fmt.Errorf("emitting collection status record after shared Unified Log handle acquisition failed: %w", statusErr))
		}
		return err
	}
	query := handle.Query()
	log.Debug().Msg("unifiedlogs: starting collection")

	summary, consumeErr := handle.Consume(ctx, func(item collection.UnifiedLogItem) error {
		return handleItem(item, collectedAt, stats, fn)
	})
	applySummary(stats, summary)
	sourceFailed := summaryHasSourceFailure(summary)
	var sourceErr *collection.UnifiedLogSourceError
	providerOwnedFailure := sourceFailed && (consumeErr == nil || errors.As(consumeErr, &sourceErr))

	var cbErr callbackError
	callbackFailed := errors.As(consumeErr, &cbErr)

	if !callbackFailed {
		if statusErr := emitStatus(fn, collectedAt, query, strings.TrimSpace(summary.Stderr), summary.StderrTruncated, stats); statusErr != nil {
			if consumeErr != nil && !providerOwnedFailure {
				return errors.Join(consumeErr, fmt.Errorf("emitting collection status record: %w", statusErr))
			}
			return fmt.Errorf("emitting collection status record: %w", statusErr)
		}
	}

	log.Debug().Int("lines_read", stats.linesRead).Int("entries", stats.entries).Int("parse_errors", stats.parseErrors).Int("timestamp_unparsed", stats.timestampUnparsed).Int("stream_trailers", stats.trailers).Msg("unifiedlogs: finished collection")

	// Surface parse anomalies once, loudly, in aggregate — per-entry warnings
	// would flood the log, but a silent run would hide a systemic problem.
	if stats.parseErrors > 0 || stats.timestampUnparsed > 0 {
		log.Debug().Int("parse_errors", stats.parseErrors).Int("timestamp_unparsed", stats.timestampUnparsed).Int("entries", stats.entries).Msg("unifiedlogs: some log lines were not fully parseable; raw content and counts preserved in records and status")
	}

	if callbackFailed {
		return cbErr.err
	}
	if providerOwnedFailure {
		// The orchestration-owned source worker returns its terminal error once.
		// This module records the same failure as durable status evidence without
		// adding a duplicate module error to the collection result.
		return nil
	}
	return consumeErr
}

func applySummary(stats *streamStats, summary collection.UnifiedLogSummary) {
	stats.summary = summary
	stats.prepareError = summary.PrepareError
	stats.startError = summary.StartError
	stats.readError = summary.ReadError
	stats.waitError = summary.WaitError
	stats.linesRead = max(stats.linesRead, summary.RoutedLines)
	stats.entries = max(stats.entries, summary.RoutedEntries)
	stats.parseErrors = max(stats.parseErrors, summary.RoutedMalformed)
	stats.trailers = max(stats.trailers, summary.RoutedTrailers)
	if stats.reportedCount == nil && summary.SourceCountSet {
		count := summary.SourceReportedCount
		stats.reportedCount = &count
	}
	if stats.trailerCountRaw == "" {
		stats.trailerCountRaw = summary.SourceCountRaw
	}
}

func summaryHasSourceFailure(summary collection.UnifiedLogSummary) bool {
	return summary.PrepareError != "" || summary.StartError != "" || summary.ReadError != "" || summary.WaitError != ""
}

func handleItem(item collection.UnifiedLogItem, collectedAt time.Time, stats *streamStats, fn func(types.Record) error) error {
	stats.linesRead++
	switch item.Kind() {
	case collection.UnifiedLogItemMalformed:
		return emitRawLine(item.Raw(), collectedAt, stats, fn, item.ParseError(), item.RawEvidence())
	case collection.UnifiedLogItemTrailer:
		return handleTrailer(item.Fields(), collectedAt, stats, fn)
	case collection.UnifiedLogItemEntry:
		return handleEntry(item.Fields(), collectedAt, stats, fn)
	default:
		return fmt.Errorf("unsupported shared Unified Log item kind %s", item.Kind())
	}
}

func handleEntry(entry map[string]any, collectedAt time.Time, stats *streamStats, fn func(types.Record) error) error {
	eventTime, eventDesc, parsed := entryEventTime(entry, collectedAt)
	if !parsed {
		stats.timestampUnparsed++
	}
	stats.entries++

	// Fields returns a caller-owned top-level map. Add the kangal-only tag to it
	// directly so this module does not allocate a second map for every log row.
	// /usr/bin/log fields are camelCase and never collide with record_kind.
	entry["record_kind"] = recordKindEntry

	return emitRecord(fn, "emitting unified log entry record", types.Record{
		Module:        moduleName,
		Category:      category,
		Hostname:      cachedHostname(),
		Collected:     collectedAt,
		EventTime:     eventTime.UTC(),
		EventTimeDesc: eventDesc,
		SourcePath:    logStore,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          entry,
	})
}

func emitRawLine(line []byte, collectedAt time.Time, stats *streamStats, fn func(types.Record) error, parseError string, rawInfo collection.UnifiedLogRawEvidence) error {
	stats.parseErrors++
	log.Debug().Int("bytes", len(line)).Msg("unifiedlogs: NDJSON line parse failed; emitting raw record")
	// raw_line is best-effort printable text; raw_line_b64 is a lossless record
	// of the retained bytes, since JSON serialization replaces any invalid UTF-8
	// in raw_line with the replacement character. Truncation metadata below
	// identifies when those retained bytes are only a prefix of the source line.
	data := map[string]any{
		"record_kind":  recordKindEntry,
		"parse_error":  parseError,
		"raw_line":     string(line),
		"raw_line_b64": base64.StdEncoding.EncodeToString(line),
	}
	if rawInfo.Truncated {
		data["raw_line_truncated"] = true
		data["raw_line_cap"] = len(line)
		data["raw_original_length"] = rawInfo.OriginalLength
		data["raw_original_sha1"] = rawInfo.OriginalSHA1
	}
	return emitRecord(fn, "emitting raw unified log line record", types.Record{
		Module:        moduleName,
		Category:      category,
		Hostname:      cachedHostname(),
		Collected:     collectedAt,
		EventTime:     collectedAt,
		EventTimeDesc: "collection time (log entry unparseable)",
		SourcePath:    logStore,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	})
}

func emitRecord(fn func(types.Record) error, desc string, rec types.Record) error {
	if err := fn(rec); err != nil {
		return callbackError{err: fmt.Errorf("%s: %w", desc, err)}
	}
	return nil
}

// isStreamTrailer reports whether a decoded object is log's end-of-stream
// summary rather than a log event. Every real entry carries a "timestamp"; the
// trailer carries "finished" and no timestamp, so the test is conservative.
func isStreamTrailer(entry map[string]any) bool {
	if _, hasTS := entry["timestamp"]; hasTS {
		return false
	}
	_, hasFinished := entry["finished"]
	return hasFinished
}

// handleTrailer emits the stream-summary object as its own record (preserving
// every field) and records log's self-reported entry count for the
// completeness cross-check surfaced in the status record.
func handleTrailer(entry map[string]any, collectedAt time.Time, stats *streamStats, fn func(types.Record) error) error {
	stats.trailers++
	finished, finishedOK := trailerCount(entry["finished"])
	if raw, present := entry["count"]; present && finishedOK && finished == 1 {
		if c, ok := trailerCount(raw); ok {
			stats.reportedCount = &c
			log.Debug().Msg("unifiedlogs: stream trailer reported entry count")
		} else {
			// The trailer's count is present but not an int64 (e.g. a future macOS
			// emits it as a float or string). Preserve the raw value and warn rather
			// than silently suppressing the completeness cross-check.
			stats.trailerCountRaw = fmt.Sprintf("%v (%T)", raw, raw)
			log.Debug().Msg("unifiedlogs: stream trailer 'count' present but not parseable as int64; completeness cross-check unavailable")
		}
	}

	// Fields returns a caller-owned top-level map, so tagging it does not change
	// the provider-owned item shared with other consumers.
	entry["record_kind"] = recordKindTrailer

	return emitRecord(fn, "emitting unified log trailer record", types.Record{
		Module:        moduleName,
		Category:      category,
		Hostname:      cachedHostname(),
		Collected:     collectedAt,
		EventTime:     collectedAt,
		EventTimeDesc: "log show stream trailer (collection time)",
		SourcePath:    logStore,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          entry,
	})
}

// trailerCount extracts the trailer's "count" as an int64, tolerating the
// json.Number that UseNumber yields.
func trailerCount(v any) (int64, bool) {
	if n, ok := v.(json.Number); ok {
		if i, err := n.Int64(); err == nil {
			return i, true
		}
	}
	return 0, false
}

// entryEventTime extracts the event time from a log entry's "timestamp" field,
// preserving the original string in Data either way. The boolean reports
// whether parsing succeeded so the caller can count unparsed timestamps.
func entryEventTime(entry map[string]any, fallback time.Time) (time.Time, string, bool) {
	ts, ok := entry["timestamp"].(string)
	if !ok || ts == "" {
		return fallback, "collection time (log entry has no timestamp)", false
	}
	for _, layout := range logTimestampLayouts {
		if t, err := time.Parse(layout, ts); err == nil {
			return t, "log entry timestamp", true
		}
	}
	// Debug, not Warn: the record is still emitted in full with the original
	// timestamp preserved and event_time falling back to collection time, and the
	// occurrence is counted in stats.timestampUnparsed. A per-entry Warn would
	// flood the run log on a systemically-malformed store; the aggregate is
	// surfaced once at finish and in the status record instead.
	log.Debug().Msg("unifiedlogs: could not parse entry timestamp; original preserved, event_time set to collection time")
	return fallback, "collection time (unparseable log timestamp)", false
}

// emitStatus emits the single collection-status record. It is collection
// provenance, not an event, so it is always emitted regardless of the time
// window: reviewers must always learn what was run and what failed — especially
// the common no-permission case, where the local log store is inaccessible
// (run as root or grant Full Disk Access) and zero entries are returned.
func emitStatus(fn func(types.Record) error, collectedAt time.Time, query collection.UnifiedLogQuery, stderr string, stderrTruncated bool, stats *streamStats) error {
	summary := stats.summary
	data := map[string]any{
		"record_kind":              recordKindStatus,
		"invocation":               query.Invocation,
		"log_store":                logStore,
		"lines_read":               stats.linesRead,
		"entries":                  stats.entries,
		"parse_errors":             stats.parseErrors,
		"timestamp_unparsed":       stats.timestampUnparsed,
		"stream_trailers":          stats.trailers,
		"source_lines_read":        summary.SourceLines,
		"source_entries":           summary.SourceEntries,
		"source_malformed":         summary.SourceMalformed,
		"source_trailers":          summary.SourceTrailers,
		"routed_lines":             summary.RoutedLines,
		"routed_entries":           summary.RoutedEntries,
		"routed_malformed":         summary.RoutedMalformed,
		"routed_trailers":          summary.RoutedTrailers,
		"unroutable_malformed":     summary.UnroutableMalformed,
		"queue_capacity":           summary.QueueCapacity,
		"backpressure_events":      summary.BackpressureEvents,
		"backpressure_duration_ms": summary.BackpressureDuration.Milliseconds(),
	}
	if query.Scope != 0 {
		data["query_scope"] = query.Scope.String()
	}
	if !query.End.IsZero() {
		data["query_end"] = query.End.UTC().Format(time.RFC3339Nano)
	}
	if summary.SourceCountSet {
		data["source_reported_count"] = summary.SourceReportedCount
	}
	if summary.SourceCountRaw != "" {
		data["source_count_raw"] = summary.SourceCountRaw
	}
	// Cross-check our parsed entry count against the count log itself reported in
	// its stream trailer. A mismatch means entries were lost or double-counted —
	// a completeness signal reviewers must see.
	if stats.reportedCount != nil {
		data["log_reported_count"] = *stats.reportedCount
		if *stats.reportedCount != int64(stats.entries) {
			data["count_mismatch"] = fmt.Sprintf("parsed %d entries but log reported %d", stats.entries, *stats.reportedCount)
			log.Debug().Int("parsed_entries", stats.entries).Msg("unifiedlogs: parsed entry count differs from log's reported count")
		}
	}
	if stats.trailerCountRaw != "" {
		data["trailer_count_parse_error"] = stats.trailerCountRaw
	}
	if stats.prepareError != "" {
		data["prepare_error"] = stats.prepareError
	}
	if stats.acquisitionError != "" {
		data["acquisition_error"] = stats.acquisitionError
	}
	if stats.startError != "" {
		data["start_error"] = stats.startError
	}
	if stats.readError != "" {
		data["read_error"] = stats.readError
	}
	if stats.waitError != "" {
		data["wait_error"] = stats.waitError
	}
	if stderr != "" {
		data["stderr"] = stderr
		if stderrTruncated {
			data["stderr_truncated"] = true
		}
	}
	if stats.entries == 0 && stats.acquisitionError != "" {
		data["warning"] = "no log entries collected because the planned shared Unified Log handle was unavailable"
	} else if stats.entries == 0 && (stderr != "" || stats.prepareError != "" || stats.waitError != "" || stats.startError != "" || stats.readError != "") {
		data["warning"] = "no log entries collected; the local log store may be inaccessible — run as root or grant the binary Full Disk Access"
	}

	return fn(types.Record{
		Module:        moduleName,
		Category:      category,
		Hostname:      cachedHostname(),
		Collected:     collectedAt,
		EventTime:     collectedAt,
		EventTimeDesc: "unifiedlogs collection status at collection time",
		SourcePath:    logStore,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	})
}

var cachedHostname = sync.OnceValue(func() string {
	h, err := os.Hostname()
	if err != nil {
		log.Debug().Err(err).Msg("unifiedlogs: os.Hostname failed; all records will have an empty hostname field")
		return ""
	}
	return h
})
