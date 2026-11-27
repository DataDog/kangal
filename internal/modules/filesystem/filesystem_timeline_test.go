// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package filesystem

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

type timelineTestDelivery struct {
	candidate     *collection.FilesystemCandidate
	coverageError *collection.FilesystemCoverageError
	exclusion     *collection.Exclusion
}

type fakeTimelineFilesystemHandle struct {
	deliveries   []timelineTestDelivery
	summary      collection.FilesystemSummary
	err          error
	before       func(int)
	consumeCalls int
}

func (h *fakeTimelineFilesystemHandle) Consume(
	ctx context.Context,
	callbacks collection.FilesystemCallbacks,
) (collection.FilesystemSummary, error) {
	h.consumeCalls++
	if err := context.Cause(ctx); err != nil {
		return collection.FilesystemSummary{}, err
	}
	for index, delivery := range h.deliveries {
		if err := context.Cause(ctx); err != nil {
			return collection.FilesystemSummary{}, err
		}
		if h.before != nil {
			h.before(index)
		}
		switch {
		case delivery.candidate != nil:
			if callbacks.Candidate == nil {
				return collection.FilesystemSummary{}, errors.New("candidate callback is nil")
			}
			if err := callbacks.Candidate(*delivery.candidate); err != nil {
				return collection.FilesystemSummary{}, err
			}
		case delivery.coverageError != nil:
			if callbacks.CoverageError == nil {
				return collection.FilesystemSummary{}, errors.New("coverage-error callback is nil")
			}
			if err := callbacks.CoverageError(*delivery.coverageError); err != nil {
				return collection.FilesystemSummary{}, err
			}
		case delivery.exclusion != nil:
			if callbacks.Exclusion == nil {
				return collection.FilesystemSummary{}, errors.New("exclusion callback is nil")
			}
			if err := callbacks.Exclusion(*delivery.exclusion); err != nil {
				return collection.FilesystemSummary{}, err
			}
		default:
			return collection.FilesystemSummary{}, errors.New("empty timeline test delivery")
		}
	}
	if h.err != nil {
		return h.summary, h.err
	}
	return h.summary.Clone(), nil
}

func TestFilesystemTimelinePlan(t *testing.T) {
	plan := module{}.Plan()
	want := []collection.FilesystemInterest{collection.FilesystemInterestTimeline}
	if !slices.Equal(plan.Filesystem, want) {
		t.Fatalf("Plan().Filesystem = %v, want %v", plan.Filesystem, want)
	}
	if len(plan.UnifiedLog) != 0 || len(plan.Lazy) != 0 {
		t.Fatalf("Plan() has unrelated requirements: %+v", plan)
	}
}

func TestFilesystemTimelineStreamEmitsCompleteEntryAndStatus(t *testing.T) {
	identity := timelineTestIdentity()
	metadata := newTimelineTestMetadata(
		t,
		"getattrlistbulk",
		identity,
		1,
		7,
		timelineTestAllBulkFields(),
	)
	candidate := newTimelineTestCandidate(t, "/artifact", 0, metadata, "", "")
	summary := collection.FilesystemSummary{
		Roots:                          []string{"/", "/System/Volumes/Data"},
		SourceEntries:                  20,
		SourceDirectories:              8,
		RoutedCandidates:               1,
		PrunedDirectories:              3,
		MountBoundariesNotDescended:    2,
		FirmlinkDuplicatesNotDescended: 4,
		QueueCapacity:                  64,
		BackpressureEvents:             2,
		BackpressureDuration:           3 * time.Millisecond,
	}
	records, err := streamTimelineTest(t.Context(), newTimelineTestRun(t, &fakeTimelineFilesystemHandle{
		deliveries: []timelineTestDelivery{{candidate: &candidate}},
		summary:    summary,
	}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("records = %d, want entry and status", len(records))
	}

	entry := records[0]
	if entry.Module != filesystemTimelineModuleName || entry.Category != filesystemTimelineCategory {
		t.Errorf("entry identity = %q/%q", entry.Category, entry.Module)
	}
	if entry.CollectionID != "timeline-test" || entry.Hostname != "test-host" {
		t.Errorf("entry run metadata = collection %q host %q", entry.CollectionID, entry.Hostname)
	}
	if entry.SourcePath != candidate.Path() || entry.Data["record_kind"] != filesystemTimelineEntryRecord {
		t.Errorf("entry source/kind = %q/%#v", entry.SourcePath, entry.Data["record_kind"])
	}
	if got := entry.Data["filesystem_observation"]; !reflect.DeepEqual(got, candidate.ObservationData()) {
		t.Errorf("filesystem_observation = %#v, want %#v", got, candidate.ObservationData())
	}
	wantEventTime := time.Unix(identity.MTimeSec, identity.MTimeNsec).UTC()
	if !entry.EventTime.Equal(wantEventTime) || entry.EventTimeDesc != "filesystem modification time" {
		t.Errorf("entry event = %s %q, want %s modification time", entry.EventTime, entry.EventTimeDesc, wantEventTime)
	}
	if entry.Collected.IsZero() || entry.Tool != "kangal" || entry.ToolVersion != types.Version {
		t.Errorf("entry envelope is incomplete: %+v", entry)
	}

	status := records[1]
	if status.Data["record_kind"] != collection.StatusRecordKind {
		t.Fatalf("last record kind = %#v, want collection_status", status.Data["record_kind"])
	}
	wantStatus := map[string]any{
		"source_entries":                    20,
		"source_directories":                8,
		"routed_candidates":                 1,
		"pruned_directories":                3,
		"mount_boundaries_not_descended":    2,
		"firmlink_duplicates_not_descended": 4,
		"queue_capacity":                    64,
		"backpressure_events":               2,
		"backpressure_duration_ms":          int64(3),
		"entries_emitted":                   1,
		"coverage_errors":                   0,
		"event_time_fallback_emitted":       0,
		"partial":                           false,
	}
	for key, want := range wantStatus {
		if got := status.Data[key]; got != want {
			t.Errorf("status[%q] = %#v, want %#v", key, got, want)
		}
	}
	if got := status.Data["source_roots"]; !reflect.DeepEqual(got, summary.Roots) {
		t.Errorf("status source_roots = %#v, want %#v", got, summary.Roots)
	}
	if !status.EventTime.Equal(status.Collected) || status.EventTimeDesc != collection.StatusEventTimeDesc {
		t.Errorf("status event = %s %q, want %q", status.EventTime, status.EventTimeDesc, collection.StatusEventTimeDesc)
	}
	if err := statustest.Validate(records); err != nil {
		t.Errorf("status record: %v", err)
	}
}

func TestFilesystemTimelineEmptyStreamEmitsCompleteStatus(t *testing.T) {
	records, err := streamTimelineTest(t.Context(), newTimelineTestRun(t, &fakeTimelineFilesystemHandle{}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if len(records) != 1 || records[0].Data["record_kind"] != collection.StatusRecordKind {
		t.Fatalf("records = %#v, want one collection_status", records)
	}
	status := records[0]
	for key, want := range map[string]any{
		"source_entries":     0,
		"routed_candidates":  0,
		"source_issue_count": 0,
		"entries_emitted":    0,
		"coverage_errors":    0,
		"observation_errors": 0,
		"termination":        collection.TerminationCompleted,
		"partial":            false,
	} {
		if got := status.Data[key]; got != want {
			t.Errorf("status[%q] = %#v, want %#v", key, got, want)
		}
	}
}

func TestFilesystemTimelineEmitsEveryCandidateType(t *testing.T) {
	metadata := newTimelineTestMetadata(
		t,
		"getattrlistbulk",
		timelineTestIdentity(),
		1,
		7,
		timelineTestAllBulkFields(),
	)
	typesToTest := []fs.FileMode{
		0,
		fs.ModeDir,
		fs.ModeSymlink,
		fs.ModeNamedPipe,
		fs.ModeSocket,
		fs.ModeDevice,
		fs.ModeDevice | fs.ModeCharDevice,
		fs.ModeIrregular,
	}
	deliveries := make([]timelineTestDelivery, len(typesToTest))
	candidates := make([]collection.FilesystemCandidate, len(typesToTest))
	for index, entryType := range typesToTest {
		symlinkTarget := ""
		if entryType&fs.ModeSymlink != 0 {
			symlinkTarget = "target"
		}
		candidates[index] = newTimelineTestCandidate(
			t,
			fmt.Sprintf("/type-%d", index),
			entryType,
			metadata,
			symlinkTarget,
			"",
		)
		deliveries[index] = timelineTestDelivery{candidate: &candidates[index]}
	}

	records, err := streamTimelineTest(t.Context(), newTimelineTestRun(t, &fakeTimelineFilesystemHandle{
		deliveries: deliveries,
	}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if len(records) != len(candidates)+1 {
		t.Fatalf("records = %d, want %d entries and status", len(records), len(candidates))
	}
	for index, candidate := range candidates {
		if got := records[index].Data["filesystem_observation"]; !reflect.DeepEqual(got, candidate.ObservationData()) {
			t.Errorf("record %d observation = %#v, want %#v", index, got, candidate.ObservationData())
		}
	}
	status := records[len(records)-1]
	if status.Data["entries_emitted"] != len(candidates) || status.Data["symlinks_emitted"] != 1 {
		t.Errorf("candidate-type status = %#v", status.Data)
	}
}

func TestFilesystemTimelinePreservesAvailableZeroAndUnavailableValues(t *testing.T) {
	identity := collection.FileIdentity{MTimeSec: 0, MTimeNsec: 0}
	available := collection.FilesystemMetadataUID |
		collection.FilesystemMetadataGID |
		collection.FilesystemMetadataLogicalSize |
		collection.FilesystemMetadataObjectType |
		collection.FilesystemMetadataModificationTime
	metadata := newTimelineTestMetadata(t, "getattrlistbulk", identity, 0, 0, available)
	candidate := newTimelineTestCandidate(t, "/zero", 0, metadata, "", "")
	records, err := streamTimelineTest(t.Context(), newTimelineTestRun(t, &fakeTimelineFilesystemHandle{
		deliveries: []timelineTestDelivery{{candidate: &candidate}},
	}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	observation := records[0].Data["filesystem_observation"].(map[string]any)
	evidence := observation["metadata"].(map[string]any)
	for _, key := range []string{"uid", "gid", "logical_size", "object_type", "modified_time", "modified_time_raw"} {
		if evidence[key] == nil {
			t.Errorf("metadata[%q] = nil, want available zero", key)
		}
	}
	for _, key := range []string{"device", "inode", "stat_generation", "write_generation", "accessed_time_raw", "birth_time_raw"} {
		if evidence[key] != nil {
			t.Errorf("metadata[%q] = %#v, want nil", key, evidence[key])
		}
	}
	if want := time.Unix(0, 0).UTC(); !records[0].EventTime.Equal(want) {
		t.Errorf("EventTime = %s, want available Unix epoch %s", records[0].EventTime, want)
	}
	if records[1].Data["event_time_fallback_emitted"] != 0 {
		t.Errorf("event_time_fallback_emitted = %#v, want 0", records[1].Data["event_time_fallback_emitted"])
	}
}

func TestFilesystemTimelineCountersAndCollectionTimeFallback(t *testing.T) {
	fallbackIdentity := timelineTestIdentity()
	fallbackMetadata := newTimelineTestMetadata(
		t,
		"getattrlistbulk+fstatat",
		fallbackIdentity,
		1,
		7,
		timelineTestAllBulkFields(),
	)
	fallbackCandidate := newTimelineTestCandidate(t, "/classified", 0, fallbackMetadata, "", "")

	partialMetadata := newTimelineTestMetadata(
		t,
		"getattrlistbulk",
		collection.FileIdentity{},
		0,
		0,
		collection.FilesystemMetadataAccessMask,
	)
	partialCandidate := newTimelineTestCandidate(
		t,
		"/link",
		fs.ModeSymlink,
		partialMetadata,
		"target",
		"object type unavailable",
	)
	records, err := streamTimelineTest(t.Context(), newTimelineTestRun(t, &fakeTimelineFilesystemHandle{
		deliveries: []timelineTestDelivery{{candidate: &fallbackCandidate}, {candidate: &partialCandidate}},
	}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if !records[1].EventTime.Equal(records[1].Collected) {
		t.Errorf("fallback EventTime = %s, want Collected %s", records[1].EventTime, records[1].Collected)
	}
	if records[1].EventTimeDesc != "collection time (filesystem modification time unavailable)" {
		t.Errorf("fallback EventTimeDesc = %q", records[1].EventTimeDesc)
	}
	status := records[2]
	for key, want := range map[string]any{
		"entries_emitted":                 2,
		"observation_errors":              1,
		"symlinks_emitted":                1,
		"getattrlistbulk_fstatat_emitted": 1,
		"object_type_unavailable_emitted": 1,
		"event_time_fallback_emitted":     1,
		"partial":                         true,
	} {
		if got := status.Data[key]; got != want {
			t.Errorf("status[%q] = %#v, want %#v", key, got, want)
		}
	}
}

func TestFilesystemTimelineStreamsCoverageErrorsWithOptionalObservation(t *testing.T) {
	metadata := newTimelineTestMetadata(t, "getattrlistbulk", timelineTestIdentity(), 1, 7, timelineTestAllBulkFields())
	candidate := newTimelineTestCandidate(t, "/affected", 0, metadata, "", "metadata was partial")
	withObservation := collection.NewFilesystemCoverageError(collection.FilesystemIssue{
		Kind: collection.FilesystemIssueStat, Path: candidate.Path(), Error: "metadata was partial",
	}, &candidate)
	withoutObservation := collection.NewFilesystemCoverageError(collection.FilesystemIssue{
		Kind: collection.FilesystemIssueWalk, Path: "/unreadable", Error: "permission denied",
	}, nil)

	var emitted []types.Record
	handle := &fakeTimelineFilesystemHandle{
		deliveries: []timelineTestDelivery{
			{coverageError: &withObservation},
			{candidate: &candidate},
			{coverageError: &withoutObservation},
		},
		before: func(index int) {
			if len(emitted) != index {
				t.Fatalf("records before delivery %d = %d, want %d; stream buffered an earlier item", index, len(emitted), index)
			}
		},
		summary: collection.FilesystemSummary{Issues: []collection.FilesystemIssue{
			{Kind: collection.FilesystemIssueStat, Path: candidate.Path(), Error: "metadata was partial"},
			{Kind: collection.FilesystemIssueWalk, Path: "/unreadable", Error: "permission denied"},
		}},
	}
	run := newTimelineTestRun(t, handle)
	err := module{}.Stream(t.Context(), run, func(record types.Record) error {
		emitted = append(emitted, record)
		return nil
	})
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if len(emitted) != 4 {
		t.Fatalf("records = %d, want two coverage errors, entry, and status", len(emitted))
	}
	if got := emitted[0].Data["record_kind"]; got != filesystemTimelineCoverageRecord {
		t.Fatalf("first record kind = %#v, want coverage_error", got)
	}
	if got := emitted[0].Data["filesystem_observation"]; !reflect.DeepEqual(got, candidate.ObservationData()) {
		t.Errorf("coverage observation = %#v, want %#v", got, candidate.ObservationData())
	}
	issueData := emitted[0].Data["coverage_issue"].(map[string]any)
	if issueData["kind"] != collection.FilesystemIssueStat || issueData["path"] != candidate.Path() {
		t.Errorf("first coverage issue = %#v", issueData)
	}
	if _, ok := emitted[2].Data["filesystem_observation"]; ok {
		t.Errorf("coverage error without candidate has observation: %#v", emitted[2].Data)
	}
	if emitted[2].SourcePath != "/unreadable" {
		t.Errorf("coverage SourcePath = %q, want /unreadable", emitted[2].SourcePath)
	}
	for _, index := range []int{0, 2} {
		if !emitted[index].EventTime.Equal(emitted[index].Collected) ||
			emitted[index].EventTimeDesc != "collection time (coverage error)" {
			t.Errorf(
				"coverage record %d event = %s %q, want collection time",
				index,
				emitted[index].EventTime,
				emitted[index].EventTimeDesc,
			)
		}
	}
	status := emitted[3]
	if status.Data["coverage_errors"] != 2 || status.Data["partial"] != true {
		t.Errorf("coverage status = %#v", status.Data)
	}
}

func TestFilesystemTimelineExcludedSymlinkDoesNotMakeStatusPartial(t *testing.T) {
	metadata := newTimelineTestMetadata(t, "getattrlistbulk", timelineTestIdentity(), 5, 7, timelineTestAllBulkFields())
	candidate := newTimelineTestCandidate(t, "/link", fs.ModeSymlink, metadata, "target", "")
	summary := collection.FilesystemSummary{
		SymlinksExcluded: 1,
		RoutedCandidates: 1,
		QueueCapacity:    64,
	}
	records, err := streamTimelineTest(t.Context(), newTimelineTestRun(t, &fakeTimelineFilesystemHandle{
		deliveries: []timelineTestDelivery{{candidate: &candidate}}, summary: summary,
	}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	status := records[1]
	if status.Data["symlinks_emitted"] != 1 || status.Data["coverage_errors"] != 0 || status.Data["partial"] != false {
		t.Errorf("symlink-only status = %#v", status.Data)
	}
}

func TestFilesystemTimelineTerminalSourceFailuresBecomeCoverageRecords(t *testing.T) {
	summary := collection.FilesystemSummary{
		PrepareError: "prepare failed",
		WalkError:    "walk failed",
	}
	records, err := streamTimelineTest(t.Context(), newTimelineTestRun(t, &fakeTimelineFilesystemHandle{summary: summary}))
	if err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("records = %d, want prepare coverage, walk coverage, and status", len(records))
	}
	wantKinds := []collection.FilesystemIssueKind{collection.FilesystemIssueRootDiscovery, collection.FilesystemIssueWalk}
	for index, wantKind := range wantKinds {
		if records[index].Data["record_kind"] != filesystemTimelineCoverageRecord {
			t.Fatalf("record %d kind = %#v, want coverage_error", index, records[index].Data["record_kind"])
		}
		issue := records[index].Data["coverage_issue"].(map[string]any)
		if issue["kind"] != wantKind {
			t.Errorf("record %d coverage kind = %#v, want %q", index, issue["kind"], wantKind)
		}
	}
	status := records[2]
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if status.Data["coverage_errors"] != 2 || status.Data["partial"] != true ||
		sourceErrors["filesystem"] != "prepare: prepare failed; walk: walk failed" {
		t.Errorf("terminal failure status = %#v", status.Data)
	}
}

func TestFilesystemTimelineHandleFailureEmitsStatus(t *testing.T) {
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{
		filesystemTimelineModuleName: module{}.Plan(),
	})
	if err != nil {
		t.Fatalf("WithModulePlans() error = %v", err)
	}
	run := collection.NewRun(timelineTestSnapshot(), plans)
	var records []types.Record
	err = module{}.Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	if err == nil {
		t.Fatal("Stream() error = nil, want unavailable-handle error")
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	if len(records) != 2 || records[0].Data["record_kind"] != collection.ErrorRecordKind {
		t.Fatalf("records = %#v, want one collection_error and the status", records)
	}
	if records[0].Data["source"] != "filesystem" || !strings.HasPrefix(records[0].Data["error"].(string), "acquire: ") {
		t.Errorf("collection_error = %#v", records[0].Data)
	}
	status := records[1].Data
	sourceErrors, _ := status["source_errors"].(map[string]string)
	if !strings.HasPrefix(sourceErrors["filesystem"], "acquire: ") ||
		status["termination"] != collection.TerminationFailed || status["partial"] != true {
		t.Errorf("acquisition status = %#v", status)
	}
}

func TestFilesystemTimelineCallbackFailureStopsWithoutStatus(t *testing.T) {
	metadata := newTimelineTestMetadata(t, "getattrlistbulk", timelineTestIdentity(), 1, 7, timelineTestAllBulkFields())
	candidate := newTimelineTestCandidate(t, "/artifact", 0, metadata, "", "")
	wantErr := errors.New("writer stopped")
	calls := 0
	err := module{}.Stream(t.Context(), newTimelineTestRun(t, &fakeTimelineFilesystemHandle{
		deliveries: []timelineTestDelivery{{candidate: &candidate}},
	}), func(types.Record) error {
		calls++
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("Stream() error = %v, want %v", err, wantErr)
	}
	if calls != 1 {
		t.Errorf("emitter calls = %d, want one entry and no status", calls)
	}
}

func TestFilesystemTimelineCoverageCallbackFailureStopsWithoutStatus(t *testing.T) {
	coverageError := collection.NewFilesystemCoverageError(collection.FilesystemIssue{
		Kind: collection.FilesystemIssueWalk, Path: "/unreadable", Error: "permission denied",
	}, nil)
	wantErr := errors.New("writer stopped")
	calls := 0
	err := module{}.Stream(t.Context(), newTimelineTestRun(t, &fakeTimelineFilesystemHandle{
		deliveries: []timelineTestDelivery{{coverageError: &coverageError}},
	}), func(types.Record) error {
		calls++
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("Stream() error = %v, want %v", err, wantErr)
	}
	if calls != 1 {
		t.Errorf("emitter calls = %d, want one coverage error and no status", calls)
	}
}

func TestFilesystemTimelineConsumeFailureEmitsStatusAndReturnsError(t *testing.T) {
	wantErr := errors.New("filesystem stream stopped")
	summary := collection.FilesystemSummary{SourceEntries: 3, RoutedCandidates: 1}
	records, err := streamTimelineTest(t.Context(), newTimelineTestRun(t, &fakeTimelineFilesystemHandle{
		summary: summary,
		err:     wantErr,
	}))
	if !errors.Is(err, wantErr) {
		t.Fatalf("Stream() error = %v, want %v", err, wantErr)
	}
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	if len(records) != 2 || records[0].Data["record_kind"] != collection.ErrorRecordKind {
		t.Fatalf("records = %#v, want one collection_error and the status", records)
	}
	if records[0].Data["error"] != "consume: "+wantErr.Error() {
		t.Errorf("collection_error = %#v", records[0].Data)
	}
	status := records[1].Data
	sourceErrors, _ := status["source_errors"].(map[string]string)
	if sourceErrors["filesystem"] != "consume: "+wantErr.Error() ||
		status["termination"] != collection.TerminationFailed ||
		status["partial"] != true {
		t.Errorf("consume-failure status = %#v", status)
	}
	if status["source_entries"] != 3 || status["routed_candidates"] != 1 {
		t.Errorf("consume-failure summary was lost: %#v", status)
	}
}

func TestFilesystemTimelineCancellationEmitsOnlyStatus(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	handle := &fakeTimelineFilesystemHandle{}
	records, err := streamTimelineTest(ctx, newTimelineTestRun(t, handle))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stream() error = %v, want context.Canceled", err)
	}
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	if len(records) != 1 || records[0].Data["termination"] != collection.TerminationCancelled {
		t.Errorf("records = %#v, want one cancelled status", records)
	}
	if handle.consumeCalls != 0 {
		t.Errorf("filesystem Consume calls = %d, want 0 after pre-cancellation", handle.consumeCalls)
	}
}

func timelineTestSnapshot() collection.Snapshot {
	return collection.NewSnapshot(
		"timeline-test",
		time.Unix(1, 0).UTC(),
		"test-host",
	)
}

func newTimelineTestRun(t *testing.T, handle collection.FilesystemHandle) *collection.Run {
	t.Helper()
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{
		filesystemTimelineModuleName: module{}.Plan(),
	})
	if err != nil {
		t.Fatalf("WithModulePlans() error = %v", err)
	}
	handles, err := collection.WithFilesystemHandles(map[string]collection.FilesystemHandle{
		filesystemTimelineModuleName: handle,
	})
	if err != nil {
		t.Fatalf("WithFilesystemHandles() error = %v", err)
	}
	return collection.NewRun(timelineTestSnapshot(), plans, handles)
}

func streamTimelineTest(ctx context.Context, run *collection.Run) ([]types.Record, error) {
	var records []types.Record
	err := module{}.Stream(ctx, run, func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	return records, err
}

func newTimelineTestCandidate(
	t *testing.T,
	path string,
	entryType fs.FileMode,
	metadata collection.FilesystemMetadata,
	symlinkTarget string,
	observationError string,
) collection.FilesystemCandidate {
	t.Helper()
	candidate, err := collection.NewFilesystemCandidateWithMetadata(
		"/",
		path,
		entryType,
		metadata,
		symlinkTarget,
		observationError,
		[]collection.FilesystemInterest{collection.FilesystemInterestTimeline},
	)
	if err != nil {
		t.Fatalf("NewFilesystemCandidateWithMetadata() error = %v", err)
	}
	return candidate
}

func newTimelineTestMetadata(
	t *testing.T,
	source string,
	identity collection.FileIdentity,
	objectType uint32,
	writeGeneration uint32,
	available collection.FilesystemMetadataField,
) collection.FilesystemMetadata {
	t.Helper()
	metadata, err := collection.NewFilesystemMetadataWithAccessMask(
		source,
		identity,
		objectType,
		identity.Mode&0o7777,
		writeGeneration,
		available,
	)
	if err != nil {
		t.Fatalf("NewFilesystemMetadataWithAccessMask() error = %v", err)
	}
	return metadata
}

func timelineTestIdentity() collection.FileIdentity {
	return collection.FileIdentity{
		Device:    10,
		Inode:     20,
		Mode:      0o100640,
		LinkCount: 1,
		UID:       501,
		GID:       20,
		Size:      128,
		Flags:     4,
		ATimeSec:  1_700_000_001,
		ATimeNsec: 2,
		MTimeSec:  1_700_000_003,
		MTimeNsec: 4,
		CTimeSec:  1_700_000_005,
		CTimeNsec: 6,
		BTimeSec:  1_700_000_007,
		BTimeNsec: 8,
	}
}

func timelineTestAllBulkFields() collection.FilesystemMetadataField {
	return collection.FilesystemMetadataDevice |
		collection.FilesystemMetadataInode |
		collection.FilesystemMetadataWriteGeneration |
		collection.FilesystemMetadataObjectType |
		collection.FilesystemMetadataAccessMask |
		collection.FilesystemMetadataMode |
		collection.FilesystemMetadataLinkCount |
		collection.FilesystemMetadataUID |
		collection.FilesystemMetadataGID |
		collection.FilesystemMetadataLogicalSize |
		collection.FilesystemMetadataFlags |
		collection.FilesystemMetadataAccessTime |
		collection.FilesystemMetadataModificationTime |
		collection.FilesystemMetadataChangeTime |
		collection.FilesystemMetadataBirthTime
}

func TestFilesystemTimelineStatusContract(t *testing.T) {
	statustest.Completed(t, "filesystem_timeline", module{}, newTimelineTestRun(t, &fakeTimelineFilesystemHandle{}))
	statustest.SinkFailure(t, module{}, newTimelineTestRun(t, &fakeTimelineFilesystemHandle{}), 1)
}
