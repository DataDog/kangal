// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
)

// protectedTestEntry returns the observed entry of dir with the extra file
// flags flags.
func protectedTestEntry(t *testing.T, dir string, flags uint32) filesystemBulkDirEntry {
	t.Helper()
	metadata, mode, err := lstatFilesystemCandidate(dir)
	if err != nil {
		t.Fatal(err)
	}
	identity := metadata.Identity()
	identity.Flags |= flags
	objectType, _ := metadata.ObjectType()
	accessMask, _ := metadata.AccessMask()
	var available collection.FilesystemMetadataField
	for _, field := range metadata.AvailableFields() {
		available |= field
	}
	metadata, err = collection.NewFilesystemMetadataWithAccessMask("getattrlistbulk", identity, objectType, accessMask, 0, available)
	if err != nil {
		t.Fatal(err)
	}
	return filesystemBulkDirEntry{name: filepath.Base(dir), entryType: mode, metadata: metadata}
}

func TestFilesystemProtectedDirectoryIsNotACoverageLoss(t *testing.T) {
	for _, tc := range []struct {
		name          string
		flags         uint32
		rootFDA       bool
		walkErr       error
		wantKind      collection.FilesystemIssueKind
		wantRootCheck bool
	}{
		{"data vault without root or Full Disk Access", collection.UFDataVault, false, &filesystemDirectoryOpenError{err: unix.EPERM}, collection.FilesystemIssueDataVault, false},
		{"no flag as root with Full Disk Access", 0, true, &filesystemDirectoryOpenError{err: unix.EPERM}, collection.FilesystemIssueProtectedByMacOS, true},
		{"no flag without root or Full Disk Access", 0, false, &filesystemDirectoryOpenError{err: unix.EPERM}, collection.FilesystemIssueWalk, true},
		{"EACCES", collection.UFDataVault, true, &filesystemDirectoryOpenError{err: unix.EACCES}, collection.FilesystemIssueWalk, false},
		// EPERM in the middle of a listing loses entries: it stays a walk issue.
		{"listing EPERM", collection.UFDataVault, true, unix.EPERM, collection.FilesystemIssueWalk, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			entry := protectedTestEntry(t, dir, tc.flags)
			request := filesystemRequest{
				interests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline, collection.FilesystemInterestGitHooks},
				consumers: []sourceConsumer{
					{moduleName: "filesystem_timeline", filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline}},
					{moduleName: "git_hooks", filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestGitHooks}},
				},
			}
			source, handles, err := newFilesystemSource(
				t.Context(),
				request,
				func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{"/"}, nil },
				func(_ context.Context, root string, fn fs.WalkDirFunc) error {
					if err := fn(root, filesystemTestDirEntry{name: root, typeMode: fs.ModeDir}, nil); err != nil {
						return err
					}
					if err := fn(dir, entry, nil); err != nil {
						return err
					}
					return fn(dir, entry, tc.walkErr)
				},
				4,
				filesystemIssueLimit,
			)
			if err != nil {
				t.Fatal(err)
			}
			rootChecks := 0
			source.rootWithFullDiskAccess = func() bool { rootChecks++; return tc.rootFDA }
			source.discoverTimelineScope = func(context.Context) (filesystemTimelineScope, []collection.FilesystemIssue) {
				return filesystemTimelineScope{}, nil
			}
			t.Cleanup(func() { _ = source.Close() })
			if err := source.Prepare(t.Context()); err != nil {
				t.Fatal(err)
			}
			// The timeline takes the exclusions; git_hooks gets them counted
			// in its summary.
			timeline := consumeFilesystemWithExclusions(t, handles["filesystem_timeline"], true)
			git := consumeFilesystemWithExclusions(t, handles["git_hooks"], false)
			if err := source.Run(t.Context()); err != nil {
				t.Fatal(err)
			}
			if (rootChecks > 0) != tc.wantRootCheck {
				t.Errorf("root and Full Disk Access checks = %d, want checked %v", rootChecks, tc.wantRootCheck)
			}
			timelineResult := receiveFilesystemResult(t, timeline)
			gitResult := receiveFilesystemResult(t, git)
			for name, result := range map[string]filesystemConsumeResult{"filesystem_timeline": timelineResult, "git_hooks": gitResult} {
				if result.err != nil {
					t.Fatalf("%s: Consume() error = %v", name, result.err)
				}
				summary := result.summary
				if len(summary.Issues) != 1 || summary.Issues[0].Kind != tc.wantKind || summary.Issues[0].Path != dir || summary.Issues[0].Error != tc.walkErr.Error() {
					t.Fatalf("%s: issues = %+v, want one %s issue for %q", name, summary.Issues, tc.wantKind, dir)
				}
				kept := 0
				if tc.wantKind != collection.FilesystemIssueWalk {
					kept = 1
				}
				if summary.IssueCount != 1 || summary.KeptEvidenceIssueCount != kept {
					t.Errorf("%s: summary = %+v, want 1 issue, %d kept", name, summary, kept)
				}
			}
			counter := ""
			switch tc.wantKind {
			case collection.FilesystemIssueDataVault:
				counter = collection.DataVaultCounter
			case collection.FilesystemIssueProtectedByMacOS:
				counter = collection.ProtectedByMacOSCounter
			}
			// Each protected path counts one time: as an exclusion that the
			// timeline takes, or in the git_hooks summary.
			if counter == "" {
				if len(timelineResult.exclusions) != 0 || len(gitResult.summary.Excluded) != 0 || len(timelineResult.summary.Excluded) != 0 {
					t.Errorf("exclusions = %+v, git_hooks excluded = %v; want none", timelineResult.exclusions, gitResult.summary.Excluded)
				}
			} else {
				if len(timelineResult.exclusions) != 1 || timelineResult.exclusions[0].Counter != counter || timelineResult.exclusions[0].Path != dir ||
					timelineResult.exclusions[0].Fields["filesystem_observation"] == nil {
					t.Errorf("timeline exclusions = %+v, want one %s for %q with the observation", timelineResult.exclusions, counter, dir)
				}
				if len(timelineResult.summary.Excluded) != 0 {
					t.Errorf("timeline summary excluded = %v, want none: the module took the exclusion", timelineResult.summary.Excluded)
				}
				if got := gitResult.summary.Excluded; len(got) != 1 || got[counter] != 1 {
					t.Errorf("git_hooks summary excluded = %v, want %s 1", got, counter)
				}
			}
			// The timeline keeps the entry record and gets the observed entry
			// with the issue.
			if got := filesystemCandidatePaths(timelineResult.candidates); !slices.Contains(got, dir) {
				t.Errorf("timeline candidates = %v, want %q", got, dir)
			}
			// Only an issue that loses evidence is a coverage error.
			if counter == "" {
				if len(timelineResult.coverageErrors) != 1 || timelineResult.coverageErrors[0].Issue().Kind != tc.wantKind {
					t.Fatalf("timeline coverage deliveries = %+v, want one %s", timelineResult.coverageErrors, tc.wantKind)
				}
				if candidate, ok := timelineResult.coverageErrors[0].Candidate(); !ok || candidate.Path() != dir {
					t.Errorf("timeline coverage candidate = %v, %v; want the observed entry", candidate.Path(), ok)
				}
			} else if len(timelineResult.coverageErrors) != 0 {
				t.Fatalf("timeline coverage deliveries = %+v, want none", timelineResult.coverageErrors)
			}
		})
	}
}

// A consumer without the timeline interest gets the same exclusion as the
// timeline: the observed entry, so uf_datavault is the observed flag and not
// null.
func TestFilesystemProtectedExclusionKeepsObservedFlagsForEveryConsumer(t *testing.T) {
	dir := t.TempDir()
	entry := protectedTestEntry(t, dir, 0)
	request := filesystemRequest{
		interests: []collection.FilesystemInterest{collection.FilesystemInterestGitHooks},
		consumers: []sourceConsumer{{moduleName: "git_hooks", filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestGitHooks}}},
	}
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{"/"}, nil },
		func(_ context.Context, root string, fn fs.WalkDirFunc) error {
			if err := fn(root, filesystemTestDirEntry{name: root, typeMode: fs.ModeDir}, nil); err != nil {
				return err
			}
			if err := fn(dir, entry, nil); err != nil {
				return err
			}
			return fn(dir, entry, &filesystemDirectoryOpenError{err: unix.EPERM})
		},
		4,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatal(err)
	}
	source.rootWithFullDiskAccess = func() bool { return true }
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	git := consumeFilesystemWithExclusions(t, handles["git_hooks"], true)
	if err := source.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	result := receiveFilesystemResult(t, git)
	if result.err != nil {
		t.Fatalf("Consume() error = %v", result.err)
	}
	if len(result.exclusions) != 1 {
		t.Fatalf("exclusions = %+v, want one", result.exclusions)
	}
	fields := result.exclusions[0].Fields
	if fields["uf_datavault"] != false || fields["uf_datavault_error"] != nil || fields["filesystem_observation"] == nil {
		t.Errorf("exclusion fields = %v, want uf_datavault false, no uf_datavault_error, and the observation", fields)
	}
}

// protectedWalkSource returns a prepared source that walks a fixture with
// the real walker. The open of the "protected" directory gives EPERM, and
// the process runs as root with Full Disk Access.
func protectedWalkSource(t *testing.T) (*filesystemSource, collection.FilesystemHandle, string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	protected := filepath.Join(root, "protected")
	if err := os.MkdirAll(filepath.Join(protected, "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	options := filesystemWalkOptions{descriptors: filesystemDescriptorHooks{openat: func(dirfd int, name string) (int, error) {
		if name == filepath.Base(protected) || name == protected {
			return -1, unix.EPERM
		}
		return unix.Openat(dirfd, name, filesystemDirectoryOpenFlags, 0)
	}}}
	request := filesystemRequest{
		interests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline},
		consumers: []sourceConsumer{{moduleName: "filesystem_timeline", filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline}}},
	}
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
		// The timeline walks "/"; the test walks only its fixture.
		func(ctx context.Context, _ string, fn fs.WalkDirFunc) error {
			return parallelFilesystemWalkDirWithOptions(ctx, root, fn, options)
		},
		4,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatal(err)
	}
	source.rootWithFullDiskAccess = func() bool { return true }
	source.discoverTimelineScope = func(context.Context) (filesystemTimelineScope, []collection.FilesystemIssue) {
		return filesystemTimelineScope{}, nil
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	return source, handles["filesystem_timeline"], protected
}

// The real walker wraps an EPERM from the open of a directory in
// filesystemDirectoryOpenError, so the source classifies it as a path that
// macOS protects and not as a walk issue.
func TestFilesystemWalkerOpenEPERMIsProtected(t *testing.T) {
	source, handle, protected := protectedWalkSource(t)
	timeline := consumeFilesystemWithExclusions(t, handle, true)
	if err := source.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	result := receiveFilesystemResult(t, timeline)
	if result.err != nil {
		t.Fatalf("Consume() error = %v", result.err)
	}
	if issues := result.summary.Issues; len(issues) != 1 || issues[0].Kind != collection.FilesystemIssueProtectedByMacOS || issues[0].Path != protected {
		t.Fatalf("issues = %+v, want one protected_by_macos issue for %q", issues, protected)
	}
	if len(result.exclusions) != 1 || result.exclusions[0].Path != protected || len(result.coverageErrors) != 0 {
		t.Errorf("exclusions = %+v, coverage errors = %+v; want one exclusion and no coverage error", result.exclusions, result.coverageErrors)
	}
	if got := filesystemCandidatePaths(result.candidates); !slices.Contains(got, protected) || slices.Contains(got, filepath.Join(protected, "inside")) {
		t.Errorf("candidates = %v, want %q and not its content", got, protected)
	}
}

// An error from the Exclusion callback stops Consume, which returns it.
func TestFilesystemConsumeReturnsExclusionCallbackError(t *testing.T) {
	source, handle, protected := protectedWalkSource(t)
	stopErr := errors.New("exclusion rejected")
	result := make(chan error, 1)
	var exclusions []string
	go func() {
		_, err := handle.Consume(t.Context(), collection.FilesystemCallbacks{
			Candidate: func(collection.FilesystemCandidate) error { return nil },
			Exclusion: func(exclusion collection.Exclusion) error {
				exclusions = append(exclusions, exclusion.Path)
				return stopErr
			},
		})
		result <- err
	}()
	if err := source.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, stopErr) {
			t.Fatalf("Consume() error = %v, want the callback error", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Consume")
	}
	if len(exclusions) != 1 || exclusions[0] != protected {
		t.Errorf("exclusion calls = %v, want one for %q", exclusions, protected)
	}
}

func TestDiscoverFilesystemTimelineScopeFirmlinkNotPresent(t *testing.T) {
	present := map[string]bool{
		"/Users":                     true,
		"/System/Volumes/Data/Users": true,
		"/System/Volumes/Data/pkg":   true, // Data side only, as on macOS 26
		"/denied":                    true,
		"/datamissing":               true, // logical side only
		"/notdir":                    true, // logical side is not a directory
	}
	scope, issues := discoverFilesystemTimelineScope(t.Context(), filesystemTimelineScopeOperations{
		mounts: func() ([]filesystemMountInfo, error) {
			return []filesystemMountInfo{{path: "/", source: "/dev/disk3s1s1", filesystem: "apfs", flags: unix.MNT_LOCAL}}, nil
		},
		readFile: func(string) ([]byte, error) {
			return []byte("/AppleInternal\tAppleInternal\n/pkg\tpkg\n/Users\tUsers\n/denied\tdenied\n/datamissing\tdatamissing\n/mixed\tmixed\n/notdir\tnotdir\n"), nil
		},
		lstat: func(path string) (collection.FilesystemMetadata, os.FileMode, error) {
			// /mixed: the logical side is missing and the Data side gives EPERM.
			if path == "/System/Volumes/Data/denied" || path == "/System/Volumes/Data/mixed" {
				return collection.FilesystemMetadata{}, 0, unix.EPERM
			}
			if path == "/notdir" {
				return collection.FilesystemMetadata{}, 0, nil
			}
			if !present[path] {
				return collection.FilesystemMetadata{}, 0, unix.ENOENT
			}
			metadata, err := collection.NewFilesystemMetadata("lstat", collection.FileIdentity{Device: 7, Inode: uint64(len(filepath.Base(path)))},
				filesystemVnodeDirectory, 0, collection.FilesystemMetadataDevice|collection.FilesystemMetadataInode|collection.FilesystemMetadataObjectType)
			return metadata, os.ModeDir, err
		},
	})
	kinds := map[string]collection.FilesystemIssueKind{}
	for _, issue := range issues {
		kinds[issue.Path] = issue.Kind
	}
	want := map[string]collection.FilesystemIssueKind{
		"/System/Volumes/Data/AppleInternal": collection.FilesystemIssueFirmlinkNotPresent,
		"/System/Volumes/Data/pkg":           collection.FilesystemIssueFirmlinkNotPresent,
		"/System/Volumes/Data/denied":        collection.FilesystemIssueStat,
		"/System/Volumes/Data/datamissing":   collection.FilesystemIssueFirmlinkNotPresent,
		// A missing side with another error, or with a side that is not a
		// directory, stays a coverage error.
		"/System/Volumes/Data/mixed":  collection.FilesystemIssueStat,
		"/System/Volumes/Data/notdir": collection.FilesystemIssueStat,
	}
	if fmt.Sprint(kinds) != fmt.Sprint(want) {
		t.Fatalf("issue kinds = %v, want %v", kinds, want)
	}
	for _, issue := range issues {
		if issue.Kind == collection.FilesystemIssueFirmlinkNotPresent && !strings.HasPrefix(issue.Error, "firmlink not present on this Mac: ") {
			t.Errorf("issue error = %q, want the firmlink not present prefix and both errors", issue.Error)
		}
	}
	// The Data side that exists is still walked: no boundary for it.
	if observe, descend, _ := scope.disposition("/System/Volumes/Data/pkg/file"); !observe || !descend {
		t.Errorf("Data-only firmlink side disposition = (%t, %t), want walked", observe, descend)
	}
	if !collection.IssueKeepsEvidence(string(collection.FilesystemIssueFirmlinkNotPresent)) {
		t.Error("firmlink_not_present must keep evidence (no partial)")
	}
}
