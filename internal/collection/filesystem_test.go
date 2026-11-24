// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"testing"
	"time"
)

type filesystemTestHandle struct{}

func (*filesystemTestHandle) Consume(context.Context, FilesystemCallbacks) (FilesystemSummary, error) {
	return FilesystemSummary{}, nil
}

func TestFilesystemCoverageErrorAccessors(t *testing.T) {
	candidate, err := NewFilesystemCandidate(
		"/",
		"/private",
		fs.ModeDir,
		FileIdentity{Device: 1, Inode: 2},
		"",
		"",
		[]FilesystemInterest{FilesystemInterestTimeline},
	)
	if err != nil {
		t.Fatalf("NewFilesystemCandidate() error = %v", err)
	}
	issue := FilesystemIssue{
		Kind:  FilesystemIssueWalk,
		Path:  candidate.Path(),
		Error: "permission denied",
	}

	withCandidate := NewFilesystemCoverageError(issue, &candidate)
	if got := withCandidate.Issue(); got != issue {
		t.Errorf("Issue() = %+v, want %+v", got, issue)
	}
	gotCandidate, ok := withCandidate.Candidate()
	if !ok {
		t.Fatal("Candidate() availability = false, want true")
	}
	if gotCandidate.Path() != candidate.Path() || !slices.Equal(gotCandidate.Interests(), candidate.Interests()) {
		t.Errorf("Candidate() = %#v, want candidate for %q", gotCandidate, candidate.Path())
	}

	withoutCandidate := NewFilesystemCoverageError(issue, nil)
	if got := withoutCandidate.Issue(); got != issue {
		t.Errorf("Issue() without candidate = %+v, want %+v", got, issue)
	}
	if got, ok := withoutCandidate.Candidate(); ok || got.Path() != "" {
		t.Errorf("Candidate() without candidate = (%#v, %t), want zero candidate and false", got, ok)
	}
}

func TestFilesystemHandleConsumesTypedCallbacks(t *testing.T) {
	candidate, err := NewFilesystemCandidate(
		"/",
		"/artifact",
		0,
		FileIdentity{Device: 1, Inode: 2},
		"",
		"",
		[]FilesystemInterest{FilesystemInterestTimeline},
	)
	if err != nil {
		t.Fatalf("NewFilesystemCandidate() error = %v", err)
	}
	issue := FilesystemIssue{Kind: FilesystemIssueWalk, Path: "/missing", Error: "not found"}
	handle := filesystemCallbacksTestHandle{
		candidate: candidate,
		coverage:  NewFilesystemCoverageError(issue, nil),
	}

	var candidatePaths []string
	var issues []FilesystemIssue
	_, err = handle.Consume(t.Context(), FilesystemCallbacks{
		Candidate: func(got FilesystemCandidate) error {
			candidatePaths = append(candidatePaths, got.Path())
			return nil
		},
		CoverageError: func(got FilesystemCoverageError) error {
			issues = append(issues, got.Issue())
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Consume() error = %v", err)
	}
	if !slices.Equal(candidatePaths, []string{candidate.Path()}) {
		t.Errorf("candidate paths = %v, want [%s]", candidatePaths, candidate.Path())
	}
	if !slices.Equal(issues, []FilesystemIssue{issue}) {
		t.Errorf("coverage issues = %+v, want %+v", issues, []FilesystemIssue{issue})
	}
}

type filesystemCallbacksTestHandle struct {
	candidate FilesystemCandidate
	coverage  FilesystemCoverageError
}

func (h filesystemCallbacksTestHandle) Consume(
	ctx context.Context,
	callbacks FilesystemCallbacks,
) (FilesystemSummary, error) {
	if err := context.Cause(ctx); err != nil {
		return FilesystemSummary{}, err
	}
	if err := callbacks.Candidate(h.candidate); err != nil {
		return FilesystemSummary{}, err
	}
	if err := callbacks.CoverageError(h.coverage); err != nil {
		return FilesystemSummary{}, err
	}
	return FilesystemSummary{}, nil
}

func TestFilesystemMetadataPreservesAvailableZeroValues(t *testing.T) {
	available := FilesystemMetadataUID |
		FilesystemMetadataLogicalSize |
		FilesystemMetadataObjectType |
		FilesystemMetadataAccessTime
	metadata, err := NewFilesystemMetadata("getattrlistbulk", FileIdentity{}, 0, 0, available)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v, want nil", err)
	}

	if !metadata.Has(available) {
		t.Errorf("Has(%v) = false, want true for available zero values", available)
	}
	if metadata.Has(FilesystemMetadataGID) {
		t.Error("Has(gid) = true, want false for an unavailable field")
	}
	if got, ok := metadata.ObjectType(); !ok || got != 0 {
		t.Errorf("ObjectType() = (%d, %t), want (0, true)", got, ok)
	}
	if got, ok := metadata.WriteGeneration(); ok || got != 0 {
		t.Errorf("WriteGeneration() = (%d, %t), want (0, false)", got, ok)
	}

	evidence := metadata.Evidence()
	for _, key := range []string{"uid", "logical_size", "object_type", "accessed_time", "accessed_time_raw"} {
		if evidence[key] == nil {
			t.Errorf("Evidence()[%q] = nil, want an available zero value", key)
		}
	}
	if evidence["write_generation"] != nil {
		t.Errorf("Evidence()[write_generation] = %#v, want nil for unavailable invalid zero", evidence["write_generation"])
	}
	if got, ok := evidence["uid"].(uint32); !ok || got != 0 {
		t.Errorf("Evidence()[uid] = %#v, want uint32(0)", evidence["uid"])
	}
	if got, ok := evidence["logical_size"].(int64); !ok || got != 0 {
		t.Errorf("Evidence()[logical_size] = %#v, want int64(0)", evidence["logical_size"])
	}
}

func TestFilesystemMetadataPreservesAccessMaskWithoutObjectType(t *testing.T) {
	const accessMask = uint32(0o6754)
	metadata, err := NewFilesystemMetadataWithAccessMask(
		"getattrlistbulk",
		FileIdentity{},
		0,
		accessMask,
		0,
		FilesystemMetadataAccessMask,
	)
	if err != nil {
		t.Fatalf("NewFilesystemMetadataWithAccessMask() error = %v, want nil", err)
	}

	if got, ok := metadata.AccessMask(); !ok || got != accessMask {
		t.Errorf("AccessMask() = (%#o, %t), want (%#o, true)", got, ok, accessMask)
	}
	if metadata.Has(FilesystemMetadataObjectType) || metadata.Has(FilesystemMetadataMode) {
		t.Errorf("available fields = %v, want only access_mask", metadata.AvailableFields())
	}
	if got := metadata.Evidence()["access_mask"]; got != accessMask {
		t.Errorf("Evidence()[access_mask] = %#v, want %#o", got, accessMask)
	}
}

func TestFilesystemMetadataRejectsAvailableZeroWriteGeneration(t *testing.T) {
	_, err := NewFilesystemMetadata(
		"getattrlistbulk",
		FileIdentity{},
		0,
		0,
		FilesystemMetadataWriteGeneration,
	)
	if err == nil || err.Error() != "filesystem metadata write generation must be nonzero when available" {
		t.Fatalf("NewFilesystemMetadata() error = %v, want invalid zero write generation", err)
	}
}

func TestFilesystemMetadataEvidenceIncludesEveryFieldAndMarksUnavailableValues(t *testing.T) {
	identity := FileIdentity{Device: 7, ATimeSec: 8, ATimeNsec: 9}
	metadata, err := NewFilesystemMetadata(
		"getattrlistbulk",
		identity,
		0,
		0,
		FilesystemMetadataDevice|FilesystemMetadataAccessTime,
	)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v, want nil", err)
	}

	evidence := metadata.Evidence()
	wantKeys := []string{
		"path", "source", "object_type", "mode", "access_mask", "uid", "gid",
		"owner_user", "owner_group", "device", "inode", "link_count", "logical_size",
		"flags", "stat_generation", "write_generation",
		"modified_time", "modified_time_raw", "changed_time", "changed_time_raw",
		"accessed_time", "accessed_time_raw", "birth_time", "birth_time_raw",
	}
	if got, want := len(evidence), len(wantKeys); got != want {
		t.Errorf("len(Evidence()) = %d, want %d; evidence = %#v", got, want, evidence)
	}
	for _, key := range wantKeys {
		if _, ok := evidence[key]; !ok {
			t.Errorf("Evidence() is missing key %q", key)
		}
	}
	for _, key := range []string{"available_fields", "unavailable_fields"} {
		if _, ok := evidence[key]; ok {
			t.Errorf("Evidence() contains redundant key %q", key)
		}
	}
	if got := evidence["device"]; got != uint64(7) {
		t.Errorf("Evidence()[device] = %#v, want uint64(7)", got)
	}
	if got := evidence["accessed_time_raw"]; got != "8.000000009" {
		t.Errorf("Evidence()[accessed_time_raw] = %#v, want \"8.000000009\"", got)
	}
	if got, want := evidence["accessed_time"], time.Unix(8, 9).UTC().Format(time.RFC3339Nano); got != want {
		t.Errorf("Evidence()[accessed_time] = %#v, want %q", got, want)
	}
	for _, key := range []string{
		"path", "inode", "stat_generation", "write_generation", "object_type", "access_mask", "mode",
		"link_count", "uid", "gid", "owner_user", "owner_group", "logical_size", "flags",
		"modified_time", "modified_time_raw", "changed_time", "changed_time_raw",
		"birth_time", "birth_time_raw",
	} {
		if evidence[key] != nil {
			t.Errorf("Evidence()[%q] = %#v, want nil for an unavailable value", key, evidence[key])
		}
	}
}

func TestFilesystemMetadataEvidenceFormatsAllAvailableTimes(t *testing.T) {
	identity := FileIdentity{
		ATimeSec:  1_700_000_001,
		ATimeNsec: 2,
		MTimeSec:  1_700_000_003,
		MTimeNsec: 4,
		CTimeSec:  1_700_000_005,
		CTimeNsec: 6,
		BTimeSec:  1_700_000_007,
		BTimeNsec: 8,
	}
	available := FilesystemMetadataAccessTime |
		FilesystemMetadataModificationTime |
		FilesystemMetadataChangeTime |
		FilesystemMetadataBirthTime
	metadata, err := NewFilesystemMetadata("getattrlistbulk", identity, 0, 0, available)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v, want nil", err)
	}

	evidence := metadata.Evidence()
	for _, timestamp := range []struct {
		prefix      string
		seconds     int64
		nanoseconds int64
	}{
		{prefix: "accessed", seconds: identity.ATimeSec, nanoseconds: identity.ATimeNsec},
		{prefix: "modified", seconds: identity.MTimeSec, nanoseconds: identity.MTimeNsec},
		{prefix: "changed", seconds: identity.CTimeSec, nanoseconds: identity.CTimeNsec},
		{prefix: "birth", seconds: identity.BTimeSec, nanoseconds: identity.BTimeNsec},
	} {
		wantRaw := fmt.Sprintf("%d.%09d", timestamp.seconds, timestamp.nanoseconds)
		if got := evidence[timestamp.prefix+"_time_raw"]; got != wantRaw {
			t.Errorf("Evidence()[%s_time_raw] = %#v, want %q", timestamp.prefix, got, wantRaw)
		}
		want := time.Unix(timestamp.seconds, timestamp.nanoseconds).UTC().Format(time.RFC3339Nano)
		if got := evidence[timestamp.prefix+"_time"]; got != want {
			t.Errorf("Evidence()[%s_time] = %#v, want %q", timestamp.prefix, got, want)
		}
	}
}

func TestFilesystemCandidateObservationDataIsIndependentAndComplete(t *testing.T) {
	metadata, err := NewFilesystemMetadata(
		"getattrlistbulk",
		FileIdentity{Device: 1, Inode: 2},
		1,
		3,
		FilesystemMetadataDevice|FilesystemMetadataInode|FilesystemMetadataObjectType|FilesystemMetadataWriteGeneration,
	)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v, want nil", err)
	}
	candidate, err := NewFilesystemCandidateWithMetadata(
		"/Users/alice",
		"/Users/alice/project/tasks.json",
		fs.ModeSymlink,
		metadata,
		"../shared/tasks.json",
		"readlink failed",
		[]FilesystemInterest{FilesystemInterestTimeline, FilesystemInterestIDEArtifacts},
	)
	if err != nil {
		t.Fatalf("NewFilesystemCandidateWithMetadata() error = %v, want nil", err)
	}

	first := candidate.ObservationData()
	wantKeys := []string{
		"root", "path", "name", "entry_type", "entry_type_raw", "interests",
		"symlink_target", "observation_error", "metadata_source", "metadata",
	}
	if got, want := len(first), len(wantKeys); got != want {
		t.Errorf("len(ObservationData()) = %d, want %d; data = %#v", got, want, first)
	}
	for _, key := range wantKeys {
		if _, ok := first[key]; !ok {
			t.Errorf("ObservationData() is missing key %q", key)
		}
	}
	if got, want := first["interests"].([]string), []string{"ide_artifacts", "timeline"}; !slices.Equal(got, want) {
		t.Errorf("ObservationData()[interests] = %v, want %v", got, want)
	}
	if got := first["symlink_target"]; got != "../shared/tasks.json" {
		t.Errorf("ObservationData()[symlink_target] = %#v, want link text", got)
	}
	if got := first["observation_error"]; got != "readlink failed" {
		t.Errorf("ObservationData()[observation_error] = %#v, want readlink failure", got)
	}
	if got := first["metadata_source"]; got != "getattrlistbulk" {
		t.Errorf("ObservationData()[metadata_source] = %#v, want getattrlistbulk", got)
	}
	observed := first["metadata"].(map[string]any)
	if observed["path"] != "/Users/alice/project/tasks.json" || observed["source"] != "walker" || observed["write_generation"] != uint32(3) || observed["modified_time"] != nil {
		t.Errorf("ObservationData()[metadata] path, source, write_generation, modified_time = %#v, %#v, %#v, %#v; want the candidate path, walker, 3, nil",
			observed["path"], observed["source"], observed["write_generation"], observed["modified_time"])
	}

	first["root"] = "/changed"
	first["interests"].([]string)[0] = "changed"
	firstMetadata := first["metadata"].(map[string]any)
	firstMetadata["device"] = uint64(99)

	second := candidate.ObservationData()
	if got := second["root"]; got != "/Users/alice" {
		t.Errorf("ObservationData() root after prior-map mutation = %#v, want original root", got)
	}
	if got := second["interests"].([]string)[0]; got != "ide_artifacts" {
		t.Errorf("ObservationData() interest after prior-slice mutation = %q, want ide_artifacts", got)
	}
	secondMetadata := second["metadata"].(map[string]any)
	if got := secondMetadata["device"]; got != uint64(1) {
		t.Errorf("ObservationData() device after prior-map mutation = %#v, want uint64(1)", got)
	}
}

func TestNewFilesystemCandidateOwnsCanonicalEvidence(t *testing.T) {
	identity := FileIdentity{
		Device:     3,
		Inode:      42,
		Mode:       0o100644,
		UID:        501,
		GID:        20,
		Size:       128,
		MTimeSec:   10,
		CTimeSec:   11,
		BTimeSec:   12,
		ATimeSec:   13,
		Generation: 7,
	}
	interests := []FilesystemInterest{
		FilesystemInterestTimeline,
		FilesystemInterestIDEArtifacts,
		FilesystemInterestTimeline,
	}
	candidate, err := NewFilesystemCandidate(
		"/Users/alice",
		"/Users/alice/project/.vscode/tasks.json",
		0,
		identity,
		"",
		"entry changed after enumeration",
		interests,
	)
	if err != nil {
		t.Fatalf("NewFilesystemCandidate() error = %v, want nil", err)
	}
	interests[0] = FilesystemInterestGitHooks

	if got, want := candidate.Root(), "/Users/alice"; got != want {
		t.Errorf("Root() = %q, want %q", got, want)
	}
	if got, want := candidate.Path(), "/Users/alice/project/.vscode/tasks.json"; got != want {
		t.Errorf("Path() = %q, want %q", got, want)
	}
	if got, want := candidate.Name(), "tasks.json"; got != want {
		t.Errorf("Name() = %q, want %q", got, want)
	}
	if got := candidate.Type(); got != 0 {
		t.Errorf("Type() = %v, want 0", got)
	}
	if got := candidate.Identity(); got != identity {
		t.Errorf("Identity() = %+v, want %+v", got, identity)
	}
	if got := candidate.SymlinkTarget(); got != "" {
		t.Errorf("SymlinkTarget() = %q, want empty", got)
	}
	if got, want := candidate.ObservationError(), "entry changed after enumeration"; got != want {
		t.Errorf("ObservationError() = %q, want %q", got, want)
	}
	wantInterests := []FilesystemInterest{
		FilesystemInterestIDEArtifacts,
		FilesystemInterestTimeline,
	}
	gotInterests := candidate.Interests()
	if !slices.Equal(gotInterests, wantInterests) {
		t.Fatalf("Interests() = %v, want %v", gotInterests, wantInterests)
	}
	gotInterests[0] = FilesystemInterestGitHooks
	if got := candidate.Interests(); !slices.Equal(got, wantInterests) {
		t.Errorf("Interests() after returned-slice mutation = %v, want %v", got, wantInterests)
	}
}

func TestNewFilesystemCandidateRetainsSymlinkEvidence(t *testing.T) {
	candidate, err := NewFilesystemCandidate(
		"/Users/alice",
		"/Users/alice/tasks.json",
		fs.ModeSymlink,
		FileIdentity{Device: 1, Inode: 2, Mode: 0o120777},
		"../shared/tasks.json",
		"",
		[]FilesystemInterest{FilesystemInterestIDEArtifacts},
	)
	if err != nil {
		t.Fatalf("NewFilesystemCandidate() error = %v, want nil", err)
	}
	if got := candidate.Type(); got != fs.ModeSymlink {
		t.Errorf("Type() = %v, want %v", got, fs.ModeSymlink)
	}
	if got, want := candidate.SymlinkTarget(), "../shared/tasks.json"; got != want {
		t.Errorf("SymlinkTarget() = %q, want %q", got, want)
	}
}

func TestNewFilesystemCandidateRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name          string
		root          string
		path          string
		entryType     fs.FileMode
		symlinkTarget string
		interests     []FilesystemInterest
		wantErr       string
	}{
		{
			name:      "empty root",
			path:      "/Users/alice/tasks.json",
			interests: []FilesystemInterest{FilesystemInterestIDEArtifacts},
			wantErr:   "filesystem candidate root must not be empty",
		},
		{
			name:      "relative root",
			root:      "Users/alice",
			path:      "/Users/alice/tasks.json",
			interests: []FilesystemInterest{FilesystemInterestIDEArtifacts},
			wantErr:   `filesystem candidate root "Users/alice" must be absolute`,
		},
		{
			name:      "unclean root",
			root:      "/Users/alice/../alice",
			path:      "/Users/alice/tasks.json",
			interests: []FilesystemInterest{FilesystemInterestIDEArtifacts},
			wantErr:   `filesystem candidate root "/Users/alice/../alice" must be canonical`,
		},
		{
			name:      "empty path",
			root:      "/Users/alice",
			interests: []FilesystemInterest{FilesystemInterestIDEArtifacts},
			wantErr:   "filesystem candidate path must not be empty",
		},
		{
			name:      "relative path",
			root:      "/Users/alice",
			path:      "tasks.json",
			interests: []FilesystemInterest{FilesystemInterestIDEArtifacts},
			wantErr:   `filesystem candidate path "tasks.json" must be absolute`,
		},
		{
			name:      "unclean path",
			root:      "/Users/alice",
			path:      "/Users/alice/project/../tasks.json",
			interests: []FilesystemInterest{FilesystemInterestIDEArtifacts},
			wantErr:   `filesystem candidate path "/Users/alice/project/../tasks.json" must be canonical`,
		},
		{
			name:      "outside root",
			root:      "/Users/alice",
			path:      "/Users/alice-other/tasks.json",
			interests: []FilesystemInterest{FilesystemInterestIDEArtifacts},
			wantErr:   `filesystem candidate path "/Users/alice-other/tasks.json" is outside root "/Users/alice"`,
		},
		{
			name:    "no interests",
			root:    "/Users/alice",
			path:    "/Users/alice/tasks.json",
			wantErr: "filesystem candidate requires at least one interest",
		},
		{
			name:      "invalid interest",
			root:      "/Users/alice",
			path:      "/Users/alice/tasks.json",
			interests: []FilesystemInterest{255},
			wantErr:   "filesystem candidate interests: invalid filesystem interest filesystem_interest(255)",
		},
		{
			name:          "target on regular entry",
			root:          "/Users/alice",
			path:          "/Users/alice/tasks.json",
			symlinkTarget: "elsewhere",
			interests:     []FilesystemInterest{FilesystemInterestIDEArtifacts},
			wantErr:       "filesystem candidate symlink target requires a symlink entry type",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			candidate, err := NewFilesystemCandidate(
				tt.root,
				tt.path,
				tt.entryType,
				FileIdentity{},
				tt.symlinkTarget,
				"",
				tt.interests,
			)
			if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("NewFilesystemCandidate() error = %q, want %q", err, tt.wantErr)
			}
			if candidate.Root() != "" || candidate.Path() != "" || len(candidate.Interests()) != 0 {
				t.Errorf("NewFilesystemCandidate() candidate = %+v, want zero candidate after error", candidate)
			}
		})
	}
}

func TestNewFilesystemCandidateAllowsRootItself(t *testing.T) {
	candidate, err := NewFilesystemCandidate(
		"/",
		"/",
		fs.ModeDir,
		FileIdentity{Device: 1, Inode: 2},
		"",
		"",
		[]FilesystemInterest{FilesystemInterestTimeline},
	)
	if err != nil {
		t.Fatalf("NewFilesystemCandidate() error = %v, want nil", err)
	}
	if got := candidate.Name(); got != "/" {
		t.Errorf("Name() = %q, want %q", got, "/")
	}
}

func TestFilesystemSummaryCloneOwnsSlices(t *testing.T) {
	summary := FilesystemSummary{
		Roots: []string{"/Users/alice", "/var/root"},
		Issues: []FilesystemIssue{
			{Kind: FilesystemIssueWalk, Path: "/Users/alice/Library", Error: "permission denied"},
		},
		SourceEntries:                  10,
		SourceDirectories:              4,
		RoutedCandidates:               2,
		PrunedDirectories:              3,
		SymlinksExcluded:               1,
		MountBoundariesNotDescended:    6,
		FirmlinkDuplicatesNotDescended: 7,
		QueueCapacity:                  64,
		BackpressureEvents:             5,
		BackpressureDuration:           2 * time.Second,
		IssueCount:                     1,
		IssuesTruncated:                true,
		PrepareError:                   "prepare",
		WalkError:                      "walk",
	}
	clone := summary.Clone()
	clone.Roots[0] = "/changed"
	clone.Issues[0].Path = "/changed"

	if got, want := summary.Roots[0], "/Users/alice"; got != want {
		t.Errorf("source Roots changed to %q, want %q", got, want)
	}
	if got, want := summary.Issues[0].Path, "/Users/alice/Library"; got != want {
		t.Errorf("source Issues changed to %q, want %q", got, want)
	}
	clone.Roots = nil
	clone.Issues = nil
	if clone.SourceEntries != summary.SourceEntries ||
		clone.MountBoundariesNotDescended != summary.MountBoundariesNotDescended ||
		clone.FirmlinkDuplicatesNotDescended != summary.FirmlinkDuplicatesNotDescended ||
		clone.BackpressureDuration != summary.BackpressureDuration {
		t.Errorf("Clone() scalar fields differ: got %+v, want %+v", clone, summary)
	}
}

func TestFilesystemIssueAndErrorStableValues(t *testing.T) {
	issues := []struct {
		got  FilesystemIssueKind
		want string
	}{
		{FilesystemIssueRootDiscovery, "root_discovery"},
		{FilesystemIssueWalk, "walk"},
		{FilesystemIssueStat, "stat"},
		{FilesystemIssueReadlink, "readlink"},
	}
	for _, issue := range issues {
		if got := string(issue.got); got != issue.want {
			t.Errorf("issue kind = %q, want %q", got, issue.want)
		}
	}
	if got := string(FilesystemErrorPrepare); got != "prepare" {
		t.Errorf("FilesystemErrorPrepare = %q, want prepare", got)
	}
	if got := string(FilesystemErrorWalk); got != "walk" {
		t.Errorf("FilesystemErrorWalk = %q, want walk", got)
	}
}

func TestFilesystemSourceError(t *testing.T) {
	sentinel := errors.New("sentinel")
	err := &FilesystemSourceError{Phase: FilesystemErrorWalk, Path: "/Users/alice", Err: sentinel}
	if got, want := err.Error(), `filesystem source walk failed for "/Users/alice": sentinel`; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("errors.Is(%v, sentinel) = false, want true", err)
	}

	err = &FilesystemSourceError{Phase: FilesystemErrorPrepare, Err: sentinel}
	if got, want := err.Error(), "filesystem source prepare failed: sentinel"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}

	var nilErr *FilesystemSourceError
	if got, want := nilErr.Error(), "filesystem source failed"; got != want {
		t.Errorf("nil Error() = %q, want %q", got, want)
	}
	if nilErr.Unwrap() != nil {
		t.Errorf("nil Unwrap() = %v, want nil", nilErr.Unwrap())
	}
}

func TestWithFilesystemHandlesValidation(t *testing.T) {
	var typedNil *filesystemTestHandle
	tests := []struct {
		name    string
		handles map[string]FilesystemHandle
		wantErr string
	}{
		{
			name:    "empty",
			wantErr: "filesystem handles must not be empty",
		},
		{
			name:    "empty module name",
			handles: map[string]FilesystemHandle{"": &filesystemTestHandle{}},
			wantErr: "filesystem handle module name must not be empty",
		},
		{
			name:    "nil handle",
			handles: map[string]FilesystemHandle{"ide_automation": nil},
			wantErr: `filesystem handle for module "ide_automation" must not be nil`,
		},
		{
			name:    "typed nil handle",
			handles: map[string]FilesystemHandle{"ide_automation": typedNil},
			wantErr: `filesystem handle for module "ide_automation" must not be nil`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			option, err := WithFilesystemHandles(tt.handles)
			if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("WithFilesystemHandles() error = %q, want %q", err, tt.wantErr)
			}
			if option != nil {
				t.Errorf("WithFilesystemHandles() option = %#v, want nil after error", option)
			}
		})
	}
}

func TestWithFilesystemHandlesOwnsInputAndRunMap(t *testing.T) {
	first := &filesystemTestHandle{}
	second := &filesystemTestHandle{}
	handles := map[string]FilesystemHandle{"ide_automation": first}
	option, err := WithFilesystemHandles(handles)
	if err != nil {
		t.Fatalf("WithFilesystemHandles() error = %v, want nil", err)
	}
	handles["ide_automation"] = second

	plansOption, err := WithModulePlans(map[string]ModulePlan{
		"ide_automation": {Filesystem: []FilesystemInterest{FilesystemInterestIDEArtifacts}},
	})
	if err != nil {
		t.Fatalf("WithModulePlans() error = %v, want nil", err)
	}
	run := NewRun(Snapshot{}, plansOption, option)
	got, err := run.Filesystem("ide_automation")
	if err != nil {
		t.Fatalf("Filesystem() error = %v, want nil", err)
	}
	if got != first {
		t.Fatalf("Filesystem() handle = %p, want original %p", got, first)
	}

	// Applying the same option to another run creates an independent map.
	run.filesystem["ide_automation"] = second
	otherRun := NewRun(Snapshot{}, plansOption, option)
	got, err = otherRun.Filesystem("ide_automation")
	if err != nil {
		t.Fatalf("second Filesystem() error = %v, want nil", err)
	}
	if got != first {
		t.Fatalf("second Filesystem() handle = %p, want original %p", got, first)
	}
}

func TestRunFilesystemAccess(t *testing.T) {
	handle := &filesystemTestHandle{}
	handlesOption, err := WithFilesystemHandles(map[string]FilesystemHandle{
		"ide_automation": handle,
	})
	if err != nil {
		t.Fatalf("WithFilesystemHandles() error = %v, want nil", err)
	}
	plansOption, err := WithModulePlans(map[string]ModulePlan{
		"ide_automation": {Filesystem: []FilesystemInterest{FilesystemInterestIDEArtifacts}},
		"without_walk":   {},
		"missing_handle": {Filesystem: []FilesystemInterest{FilesystemInterestTimeline}},
	})
	if err != nil {
		t.Fatalf("WithModulePlans() error = %v, want nil", err)
	}
	run := NewRun(Snapshot{}, plansOption, handlesOption)

	tests := []struct {
		name       string
		run        *Run
		moduleName string
		wantErr    string
	}{
		{
			name:       "nil run",
			moduleName: "ide_automation",
			wantErr:    "collection run is required",
		},
		{
			name:       "unknown module",
			run:        run,
			moduleName: "unknown",
			wantErr:    `module "unknown" is not selected for this run`,
		},
		{
			name:       "undeclared interest",
			run:        run,
			moduleName: "without_walk",
			wantErr:    `module "without_walk" did not declare a filesystem interest`,
		},
		{
			name:       "missing handle",
			run:        run,
			moduleName: "missing_handle",
			wantErr:    `shared filesystem stream for module "missing_handle" is unavailable`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.run.Filesystem(tt.moduleName)
			if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("Filesystem() error = %q, want %q", err, tt.wantErr)
			}
			if got != nil {
				t.Errorf("Filesystem() handle = %#v, want nil after error", got)
			}
		})
	}

	got, err := run.Filesystem("ide_automation")
	if err != nil {
		t.Fatalf("Filesystem(ide_automation) error = %v, want nil", err)
	}
	if got != handle {
		t.Errorf("Filesystem(ide_automation) = %#v, want %#v", got, handle)
	}
}

// A walker symlink object with no link text has symlink_target_error: the
// readlink error that the walker recorded, or "not read".
func TestFilesystemCandidateSymlinkTargetError(t *testing.T) {
	metadata, err := NewFilesystemMetadata("getattrlistbulk", FileIdentity{Device: 1, Inode: 2}, 5, 0,
		FilesystemMetadataDevice|FilesystemMetadataInode|FilesystemMetadataObjectType)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := NewFilesystemCandidateWithMetadata("/Users/alice", "/Users/alice/link", fs.ModeSymlink, metadata, "",
		"readlink: permission denied", []FilesystemInterest{FilesystemInterestTimeline})
	if err != nil {
		t.Fatal(err)
	}
	object := candidate.ObservationData()["metadata"].(map[string]any)
	if object["object_type"] != "symlink" || object["symlink_target"] != nil || object["symlink_target_error"] != SymlinkTargetNotRead {
		t.Errorf("without a readlink error: object_type, symlink_target, symlink_target_error = %#v, %#v, %#v; want symlink, nil, not read",
			object["object_type"], object["symlink_target"], object["symlink_target_error"])
	}
	object = candidate.WithSymlinkTargetError("permission denied").ObservationData()["metadata"].(map[string]any)
	if object["symlink_target_error"] != "permission denied" {
		t.Errorf("symlink_target_error = %#v, want the readlink error", object["symlink_target_error"])
	}
	linked, err := NewFilesystemCandidateWithMetadata("/Users/alice", "/Users/alice/link", fs.ModeSymlink, metadata, "target", "",
		[]FilesystemInterest{FilesystemInterestTimeline})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := linked.ObservationData()["metadata"].(map[string]any)["symlink_target_error"]; ok {
		t.Errorf("a link with link text has symlink_target_error")
	}
}
