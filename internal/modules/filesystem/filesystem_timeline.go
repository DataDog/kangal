// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package filesystem

import (
	"context"
	"errors"
	"fmt"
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
	filesystemTimelineStatusRecord   = "collection_status"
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
	filesystemEntryRecords        int
	coverageErrorRecords          int
	observationErrorRecords       int
	symlinkRecords                int
	getattrlistbulkFstatatRecords int
	objectTypeUnavailableRecords  int
	eventTimeFallbackRecords      int
}

type timelineCallbackError struct{ err error }

func (e timelineCallbackError) Error() string { return e.err.Error() }
func (e timelineCallbackError) Unwrap() error { return e.err }

// Stream emits each observation and coverage failure as it arrives. It does
// not open paths, retain a catalog, or enrich the shared bulk metadata.
func (m module) Stream(
	ctx context.Context,
	run *collection.Run,
	emit func(types.Record) error,
) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	stats := &timelineStats{}
	snapshot := collection.Snapshot{}
	if run != nil {
		snapshot = run.Snapshot()
	}

	handle, err := run.Filesystem(m.Name())
	if err != nil {
		statusErr := emitTimelineStatus(
			emit,
			snapshot,
			collection.FilesystemSummary{},
			stats,
			err.Error(),
			"",
		)
		return errors.Join(err, statusErr)
	}

	log.Debug().Msg("filesystem_timeline: starting collection")
	summary, consumeErr := handle.Consume(ctx, collection.FilesystemCallbacks{
		Candidate: func(candidate collection.FilesystemCandidate) error {
			if err := context.Cause(ctx); err != nil {
				return err
			}
			record, eventTimeFallback := timelineEntryRecord(snapshot, candidate)
			if err := emit(record); err != nil {
				return timelineCallbackError{err: err}
			}
			stats.filesystemEntryRecords++
			if candidate.ObservationError() != "" {
				stats.observationErrorRecords++
			}
			if candidate.Type()&fs.ModeSymlink != 0 {
				stats.symlinkRecords++
			}
			metadata := candidate.Metadata()
			if metadata.Source() == "getattrlistbulk+fstatat" {
				stats.getattrlistbulkFstatatRecords++
			}
			if !metadata.Has(collection.FilesystemMetadataObjectType) {
				stats.objectTypeUnavailableRecords++
			}
			if eventTimeFallback {
				stats.eventTimeFallbackRecords++
			}
			return nil
		},
		CoverageError: func(coverageError collection.FilesystemCoverageError) error {
			if err := context.Cause(ctx); err != nil {
				return err
			}
			if err := emit(timelineCoverageRecord(snapshot, coverageError)); err != nil {
				return timelineCallbackError{err: err}
			}
			stats.coverageErrorRecords++
			return nil
		},
	})

	var callbackErr timelineCallbackError
	if errors.As(consumeErr, &callbackErr) ||
		errors.Is(consumeErr, context.Canceled) ||
		errors.Is(consumeErr, context.DeadlineExceeded) {
		return consumeErr
	}
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if consumeErr != nil {
		statusErr := emitTimelineStatus(emit, snapshot, summary, stats, "", consumeErr.Error())
		return errors.Join(consumeErr, statusErr)
	}

	// Prepare and fatal walk failures are terminal summary fields rather than
	// ordinary streamed issues. Preserve each one as durable coverage evidence
	// before the final status.
	if summary.PrepareError != "" {
		if err := emit(timelineTerminalCoverageRecord(
			snapshot,
			collection.FilesystemIssueRootDiscovery,
			"",
			summary.PrepareError,
		)); err != nil {
			return fmt.Errorf("emit filesystem prepare coverage error: %w", err)
		}
		stats.coverageErrorRecords++
	}
	if summary.WalkError != "" {
		if err := emit(timelineTerminalCoverageRecord(
			snapshot,
			collection.FilesystemIssueWalk,
			"",
			summary.WalkError,
		)); err != nil {
			return fmt.Errorf("emit filesystem walk coverage error: %w", err)
		}
		stats.coverageErrorRecords++
	}
	if err := emitTimelineStatus(emit, snapshot, summary, stats, "", ""); err != nil {
		return fmt.Errorf("emit collection status: %w", err)
	}

	log.Debug().
		Int("filesystem_entry_records", stats.filesystemEntryRecords).
		Int("coverage_error_records", stats.coverageErrorRecords).
		Int("observation_error_records", stats.observationErrorRecords).
		Int("symlink_records", stats.symlinkRecords).
		Int("getattrlistbulk_fstatat_records", stats.getattrlistbulkFstatatRecords).
		Int("object_type_unavailable_records", stats.objectTypeUnavailableRecords).
		Int("event_time_fallback_records", stats.eventTimeFallbackRecords).
		Msg("filesystem_timeline: collection complete")
	return nil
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

func emitTimelineStatus(
	emit func(types.Record) error,
	snapshot collection.Snapshot,
	summary collection.FilesystemSummary,
	stats *timelineStats,
	acquisitionError string,
	consumeError string,
) error {
	issues := make([]map[string]any, 0, len(summary.Issues))
	for _, issue := range summary.Issues {
		issues = append(issues, map[string]any{
			"kind":  issue.Kind,
			"path":  issue.Path,
			"error": issue.Error,
		})
	}
	now := time.Now().UTC()
	partial := acquisitionError != "" ||
		consumeError != "" ||
		summary.PrepareError != "" ||
		summary.WalkError != "" ||
		summary.IssueCount > summary.SymlinksNotFollowed ||
		stats.coverageErrorRecords > 0 ||
		stats.observationErrorRecords > 0
	return emit(types.Record{
		Module:        filesystemTimelineModuleName,
		Category:      filesystemTimelineCategory,
		CollectionID:  snapshot.CollectionID(),
		Hostname:      snapshot.Hostname(),
		Collected:     now,
		EventTime:     now,
		EventTimeDesc: "collection completion time",
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data: map[string]any{
			"record_kind":                       filesystemTimelineStatusRecord,
			"source_roots":                      summary.Roots,
			"source_entries":                    summary.SourceEntries,
			"source_directories":                summary.SourceDirectories,
			"routed_candidates":                 summary.RoutedCandidates,
			"pruned_directories":                summary.PrunedDirectories,
			"symlinks_not_followed":             summary.SymlinksNotFollowed,
			"mount_boundaries_not_descended":    summary.MountBoundariesNotDescended,
			"firmlink_duplicates_not_descended": summary.FirmlinkDuplicatesNotDescended,
			"source_issue_count":                summary.IssueCount,
			"source_issues":                     issues,
			"source_issues_truncated":           summary.IssuesTruncated,
			"queue_capacity":                    summary.QueueCapacity,
			"backpressure_events":               summary.BackpressureEvents,
			"backpressure_duration_ms":          summary.BackpressureDuration.Milliseconds(),
			"prepare_error":                     summary.PrepareError,
			"walk_error":                        summary.WalkError,
			"acquisition_error":                 acquisitionError,
			"consume_error":                     consumeError,
			"filesystem_entry_records":          stats.filesystemEntryRecords,
			"coverage_error_records":            stats.coverageErrorRecords,
			"observation_error_records":         stats.observationErrorRecords,
			"symlink_records":                   stats.symlinkRecords,
			"getattrlistbulk_fstatat_records":   stats.getattrlistbulkFstatatRecords,
			"object_type_unavailable_records":   stats.objectTypeUnavailableRecords,
			"event_time_fallback_records":       stats.eventTimeFallbackRecords,
			"partial":                           partial,
		},
	})
}
