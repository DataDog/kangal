// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package filesystem

import (
	"context"
	"errors"
	"io/fs"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	filesystemTimelineModuleName = "filesystem_timeline"
	filesystemTimelineCategory   = "filesystem"

	filesystemTimelineEntryRecord    = "filesystem_entry"
	filesystemTimelineCoverageRecord = "coverage_error"
)

type module struct{}

var _ registry.Module = module{}

func (module) Name() string { return filesystemTimelineModuleName }

func (module) Description() string {
	return "Stream startup-disk filesystem metadata and all four timestamps."
}

func (module) Category() string { return filesystemTimelineCategory }

func (module) Plan() collection.ModulePlan {
	return collection.ModulePlan{
		Filesystem: []collection.FilesystemInterest{collection.FilesystemInterestTimeline},
	}
}

func init() { registry.Register(module{}) }

type timelineStats struct {
	entries                int
	coverageErrors         int
	observationErrors      int
	symlinks               int
	getattrlistbulkFstatat int
	objectTypeUnavailable  int
	eventTimeFallback      int
}

// Stream emits each observation and coverage failure as it arrives. It does
// not open paths, retain a catalog, or enrich the shared bulk metadata. The
// last record is always the collection_status record, except after a sink
// failure.
func (m module) Stream(
	ctx context.Context,
	run *collection.Run,
	emit func(types.Record) error,
) error {
	snapshot := collection.Snapshot{}
	if run != nil {
		snapshot = run.Snapshot()
	}
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:       filesystemTimelineModuleName,
		Category:     filesystemTimelineCategory,
		Hostname:     snapshot.Hostname(),
		CollectionID: snapshot.CollectionID(),
	}, emit)
	stats := &timelineStats{}
	if ctx.Err() != nil {
		return finishTimeline(ctx, st, stats, nil)
	}

	handle, err := run.Filesystem(m.Name())
	if err != nil {
		return timelineSourceFailure(ctx, st, snapshot, stats, "acquire", err)
	}

	log.Debug().Msg("filesystem_timeline: starting collection")
	summary, consumeErr := handle.Consume(ctx, collection.FilesystemCallbacks{
		Candidate: func(candidate collection.FilesystemCandidate) error {
			if err := context.Cause(ctx); err != nil {
				return err
			}
			record, eventTimeFallback := timelineEntryRecord(snapshot, candidate)
			if err := st.Emit(record); err != nil {
				return err
			}
			stats.entries++
			if candidate.ObservationError() != "" {
				stats.observationErrors++
			}
			if candidate.Type()&fs.ModeSymlink != 0 {
				stats.symlinks++
			}
			metadata := candidate.Metadata()
			if metadata.Source() == "getattrlistbulk+fstatat" {
				stats.getattrlistbulkFstatat++
			}
			if !metadata.Has(collection.FilesystemMetadataObjectType) {
				stats.objectTypeUnavailable++
			}
			if eventTimeFallback {
				stats.eventTimeFallback++
			}
			return nil
		},
		CoverageError: func(coverageError collection.FilesystemCoverageError) error {
			if err := context.Cause(ctx); err != nil {
				return err
			}
			if err := st.Emit(timelineCoverageRecord(snapshot, coverageError)); err != nil {
				return err
			}
			stats.coverageErrors++
			return nil
		},
	})
	st.AddFilesystemSummary(summary)

	var sinkErr *collection.SinkError
	if errors.As(consumeErr, &sinkErr) || ctx.Err() != nil {
		return finishTimeline(ctx, st, stats, consumeErr)
	}
	if consumeErr != nil {
		return timelineSourceFailure(ctx, st, snapshot, stats, "consume", consumeErr)
	}

	// Prepare and fatal walk failures are terminal summary fields, not
	// streamed issues. Keep each one as a coverage_error record before the
	// status record.
	if summary.PrepareError != "" {
		if err := st.Emit(timelineTerminalCoverageRecord(
			snapshot,
			collection.FilesystemIssueRootDiscovery,
			"",
			summary.PrepareError,
		)); err != nil {
			return finishTimeline(ctx, st, stats, err)
		}
		stats.coverageErrors++
	}
	if summary.WalkError != "" {
		if err := st.Emit(timelineTerminalCoverageRecord(
			snapshot,
			collection.FilesystemIssueWalk,
			"",
			summary.WalkError,
		)); err != nil {
			return finishTimeline(ctx, st, stats, err)
		}
		stats.coverageErrors++
	}

	log.Debug().
		Int("entries_emitted", stats.entries).
		Int("coverage_errors", stats.coverageErrors).
		Int("observation_errors", stats.observationErrors).
		Int("symlinks_emitted", stats.symlinks).
		Int("getattrlistbulk_fstatat_emitted", stats.getattrlistbulkFstatat).
		Int("object_type_unavailable_emitted", stats.objectTypeUnavailable).
		Int("event_time_fallback_emitted", stats.eventTimeFallback).
		Msg("filesystem_timeline: collection complete")
	return finishTimeline(ctx, st, stats, nil)
}

// timelineSourceFailure records a failed stage of the shared filesystem
// source. It writes the error to source_errors["filesystem"], emits one
// collection_error record and then the status record. The module result is
// the source error.
func timelineSourceFailure(
	ctx context.Context,
	st *collection.Status,
	snapshot collection.Snapshot,
	stats *timelineStats,
	stage string,
	sourceErr error,
) error {
	log.Debug().Err(sourceErr).Str("stage", stage).Msg("filesystem_timeline: filesystem source failed")
	text := stage + ": " + sourceErr.Error()
	st.SourceError("filesystem", text)
	if err := st.Emit(timelineCollectionErrorRecord(snapshot, text)); err != nil {
		return finishTimeline(ctx, st, stats, err)
	}
	return finishTimeline(ctx, st, stats, sourceErr)
}

// finishTimeline adds the module counters and writes the status record.
func finishTimeline(ctx context.Context, st *collection.Status, stats *timelineStats, err error) error {
	st.Add("entries_emitted", stats.entries)
	st.Add("coverage_errors", stats.coverageErrors)
	st.Add("observation_errors", stats.observationErrors)
	st.Add("symlinks_emitted", stats.symlinks)
	st.Add("getattrlistbulk_fstatat_emitted", stats.getattrlistbulkFstatat)
	st.Add("object_type_unavailable_emitted", stats.objectTypeUnavailable)
	st.Add("event_time_fallback_emitted", stats.eventTimeFallback)
	return st.Finish(ctx, err)
}

// timelineCollectionErrorRecord is the collection_error record of a failed
// filesystem source stage.
func timelineCollectionErrorRecord(snapshot collection.Snapshot, text string) types.Record {
	now := time.Now().UTC()
	return types.Record{
		Module:        filesystemTimelineModuleName,
		Category:      filesystemTimelineCategory,
		CollectionID:  snapshot.CollectionID(),
		Hostname:      snapshot.Hostname(),
		Collected:     now,
		EventTime:     now,
		EventTimeDesc: "collection_time (source error)",
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data: map[string]any{
			"record_kind": collection.ErrorRecordKind,
			"source":      "filesystem",
			"error":       text,
		},
	}
}

func timelineEntryRecord(
	snapshot collection.Snapshot,
	candidate collection.FilesystemCandidate,
) (types.Record, bool) {
	collected := time.Now().UTC()
	eventTime := collected
	eventTimeDescription := "collection time (filesystem modification time unavailable)"
	eventTimeFallback := true
	metadata := candidate.Metadata()
	if metadata.Has(collection.FilesystemMetadataModificationTime) {
		identity := metadata.Identity()
		eventTime = time.Unix(identity.MTimeSec, identity.MTimeNsec).UTC()
		eventTimeDescription = "filesystem modification time"
		eventTimeFallback = false
	}
	return types.Record{
		Module:        filesystemTimelineModuleName,
		Category:      filesystemTimelineCategory,
		CollectionID:  snapshot.CollectionID(),
		Hostname:      snapshot.Hostname(),
		Collected:     collected,
		EventTime:     eventTime,
		EventTimeDesc: eventTimeDescription,
		SourcePath:    candidate.Path(),
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data: map[string]any{
			"record_kind":            filesystemTimelineEntryRecord,
			"filesystem_observation": candidate.ObservationData(),
		},
	}, eventTimeFallback
}

func timelineCoverageRecord(
	snapshot collection.Snapshot,
	coverageError collection.FilesystemCoverageError,
) types.Record {
	issue := coverageError.Issue()
	now := time.Now().UTC()
	data := map[string]any{
		"record_kind": filesystemTimelineCoverageRecord,
		"coverage_issue": map[string]any{
			"kind":  issue.Kind,
			"path":  issue.Path,
			"error": issue.Error,
		},
	}
	if candidate, ok := coverageError.Candidate(); ok {
		data["filesystem_observation"] = candidate.ObservationData()
	}
	return types.Record{
		Module:        filesystemTimelineModuleName,
		Category:      filesystemTimelineCategory,
		CollectionID:  snapshot.CollectionID(),
		Hostname:      snapshot.Hostname(),
		Collected:     now,
		EventTime:     now,
		EventTimeDesc: "collection time (coverage error)",
		SourcePath:    issue.Path,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

func timelineTerminalCoverageRecord(
	snapshot collection.Snapshot,
	kind collection.FilesystemIssueKind,
	path string,
	errorText string,
) types.Record {
	coverageError := collection.NewFilesystemCoverageError(collection.FilesystemIssue{
		Kind:  kind,
		Path:  path,
		Error: errorText,
	}, nil)
	return timelineCoverageRecord(snapshot, coverageError)
}
