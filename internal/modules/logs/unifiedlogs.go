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

	// recordKindEntry tags per-log-line records; recordKindTrailer tags the
	// summary object that `log show --style ndjson` emits as its final line.
	// Consumers filter on data.record_kind.
	recordKindEntry   = "log_entry"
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

// streamStats holds the module counters for the status record. A run that
// returns zero entries (for example, the log store was not accessible) is
// still documented evidence.
type streamStats struct {
	linesRead int
	entries   int
	// malformed counts the malformed lines that the raw record keeps in
	// full. malformedTruncated counts the malformed lines that the raw
	// record keeps only as a prefix.
	malformed          int
	malformedTruncated int
	timestampUnparsed  int
	trailers           int
}

func (module) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	collectedAt := time.Now().UTC()
	stats := &streamStats{}
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      moduleName,
		Category:    category,
		Hostname:    cachedHostname(),
		CollectedAt: collectedAt,
		SourcePath:  logStore,
	}, fn)
	st.Set("log_store", logStore)

	handle, err := run.UnifiedLog(moduleName)
	if err != nil {
		addStreamStats(st, stats)
		st.Set("note", "No log entries were collected because the shared Unified Log stream was not available. source_errors gives the cause.")
		if collection.CancelledFailure(ctx, err) {
			// A cancellation is not a source failure (R12). Finish records
			// the cancel cause.
			return st.Finish(ctx, err)
		}
		if ctx.Err() != nil {
			// The writer rejects new records after ctx stopped the run. Then
			// only source_errors keeps the failure.
			st.SourceError("unified_log", "acquire: "+err.Error())
			return st.Finish(ctx, err)
		}
		if emitErr := st.SourceFailure("unified_log", logStore, "acquire", err); emitErr != nil {
			return st.Finish(ctx, emitErr)
		}
		return st.Finish(ctx, err)
	}
	query := handle.Query()
	log.Debug().Msg("unifiedlogs: starting collection")

	summary, consumeErr := handle.Consume(ctx, func(item collection.UnifiedLogItem) error {
		return handleItem(item, collectedAt, stats, st)
	})
	summary.Stderr = strings.TrimSpace(summary.Stderr)
	st.AddUnifiedLogSummary(query, summary)
	addStreamStats(st, stats)
	addReportedCountCheck(st, summary, stats)
	sourceFailed := summaryHasSourceFailure(summary)
	if stats.entries == 0 && (summary.Stderr != "" || sourceFailed) {
		st.Set("note", "No log entries were collected. The local log store may not be accessible. Run as root or give the binary Full Disk Access.")
	}

	log.Debug().Int("lines_read", stats.linesRead).Int("entries", stats.entries).Int("malformed", stats.malformed).Int("malformed_truncated", stats.malformedTruncated).Int("timestamp_unparsed", stats.timestampUnparsed).Int("stream_trailers", stats.trailers).Msg("unifiedlogs: finished collection")

	var sourceErr *collection.UnifiedLogSourceError
	var sinkErr *collection.SinkError
	switch {
	case consumeErr == nil:
	case errors.As(consumeErr, &sinkErr), ctx.Err() != nil:
	case sourceFailed && errors.As(consumeErr, &sourceErr):
		// The shared source worker returns its terminal error once. The
		// status record keeps the same failure in source_errors. The module
		// does not return it a second time.
		consumeErr = nil
	default:
		st.SourceError("unified_log", "consume: "+consumeErr.Error())
	}
	return st.Finish(ctx, consumeErr)
}

// addStreamStats writes the module counters to the status record.
func addStreamStats(st *collection.Status, stats *streamStats) {
	st.Add("lines_read_count", stats.linesRead)
	st.Add("entries_emitted", stats.entries)
	st.Add("malformed_emitted", stats.malformed)
	st.Add("malformed_truncated_skipped", stats.malformedTruncated)
	st.Add("timestamp_unparsed_count", stats.timestampUnparsed)
	st.Add("trailers_emitted", stats.trailers)
}

// addReportedCountCheck compares the parsed entry count with the count that
// log reported in its stream trailer. A difference means that entries were
// lost or counted twice. The status record then has a count_mismatch issue.
func addReportedCountCheck(st *collection.Status, summary collection.UnifiedLogSummary, stats *streamStats) {
	if !summary.SourceCountSet || summary.SourceReportedCount == int64(stats.entries) {
		return
	}
	log.Debug().Int("parsed_entries", stats.entries).Int64("reported_count", summary.SourceReportedCount).Msg("unifiedlogs: parsed entry count differs from log's reported count")
	st.Issue(collection.Issue{
		Kind:  "count_mismatch",
		Path:  logStore,
		Error: fmt.Sprintf("parsed %d entries but log reported %d", stats.entries, summary.SourceReportedCount),
	})
}

func summaryHasSourceFailure(summary collection.UnifiedLogSummary) bool {
	return summary.PrepareError != "" || summary.StartError != "" || summary.ReadError != "" || summary.WaitError != ""
}

func handleItem(item collection.UnifiedLogItem, collectedAt time.Time, stats *streamStats, st *collection.Status) error {
	stats.linesRead++
	switch item.Kind() {
	case collection.UnifiedLogItemMalformed:
		return emitRawLine(item.Raw(), collectedAt, stats, st, item.ParseError(), item.RawEvidence())
	case collection.UnifiedLogItemTrailer:
		return handleTrailer(item.Fields(), collectedAt, stats, st)
	case collection.UnifiedLogItemEntry:
		return handleEntry(item.Fields(), collectedAt, stats, st)
	default:
		return fmt.Errorf("unsupported shared Unified Log item kind %s", item.Kind())
	}
}

func handleEntry(entry map[string]any, collectedAt time.Time, stats *streamStats, st *collection.Status) error {
	eventTime, eventDesc, parsed := entryEventTime(entry, collectedAt)
	if !parsed {
		stats.timestampUnparsed++
	}
	stats.entries++

	// Fields returns a caller-owned top-level map. Add the kangal-only tag to it
	// directly so this module does not allocate a second map for every log row.
	// /usr/bin/log fields are camelCase and never collide with record_kind.
	entry["record_kind"] = recordKindEntry

	return st.Emit(types.Record{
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

// emitRawLine writes one line that did not decode. When the record keeps
// all the bytes of the line, the line counts in malformed_emitted and no
// evidence is missing (R4). When the record keeps only a prefix, the line
// counts in malformed_truncated_skipped, and the record has
// evidence_partial true.
func emitRawLine(line []byte, collectedAt time.Time, stats *streamStats, st *collection.Status, parseError string, rawInfo collection.UnifiedLogRawEvidence) error {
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
		data["evidence_partial"] = true
	}
	err := st.Emit(types.Record{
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
	if err != nil {
		return err
	}
	if rawInfo.Truncated {
		stats.malformedTruncated++
	} else {
		stats.malformed++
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

// handleTrailer emits the stream summary object as its own record. The
// record keeps every field. The status record uses the provider copy of the
// trailer count (source_reported_count) for the completeness check.
func handleTrailer(entry map[string]any, collectedAt time.Time, stats *streamStats, st *collection.Status) error {
	stats.trailers++

	// Fields returns a caller-owned top-level map, so tagging it does not change
	// the provider-owned item shared with other consumers.
	entry["record_kind"] = recordKindTrailer

	return st.Emit(types.Record{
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

var cachedHostname = sync.OnceValue(func() string {
	h, err := os.Hostname()
	if err != nil {
		log.Debug().Err(err).Msg("unifiedlogs: os.Hostname failed; all records will have an empty hostname field")
		return ""
	}
	return h
})
