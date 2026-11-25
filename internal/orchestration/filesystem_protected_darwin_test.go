// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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
			timeline := consumeFilesystem(t, handles["filesystem_timeline"])
			git := consumeFilesystem(t, handles["git_hooks"])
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
				vaults, protected := 0, 0
				switch tc.wantKind {
				case collection.FilesystemIssueDataVault:
					vaults = 1
				case collection.FilesystemIssueProtectedByMacOS:
					protected = 1
				}
				if summary.IssueCount != 1 || summary.KeptEvidenceIssueCount != kept ||
					summary.DataVaultsNotDescended != vaults || summary.ProtectedByMacOSNotDescended != protected {
					t.Errorf("%s: summary = %+v, want 1 issue, %d kept, %d data vaults, %d protected", name, summary, kept, vaults, protected)
				}
			}
			// The timeline keeps the entry record and gets the observed entry
			// with the issue.
			if got := filesystemCandidatePaths(timelineResult.candidates); !slices.Contains(got, dir) {
				t.Errorf("timeline candidates = %v, want %q", got, dir)
			}
			if len(timelineResult.coverageErrors) != 1 || timelineResult.coverageErrors[0].Issue().Kind != tc.wantKind {
				t.Fatalf("timeline coverage deliveries = %+v, want one %s", timelineResult.coverageErrors, tc.wantKind)
			}
			if candidate, ok := timelineResult.coverageErrors[0].Candidate(); !ok || candidate.Path() != dir {
				t.Errorf("timeline coverage candidate = %v, %v; want the observed entry", candidate.Path(), ok)
			}
		})
	}
}

func TestDiscoverFilesystemTimelineScopeFirmlinkNotPresent(t *testing.T) {
	present := map[string]bool{
		"/Users":                     true,
		"/System/Volumes/Data/Users": true,
		"/System/Volumes/Data/pkg":   true, // Data side only, as on macOS 26
		"/denied":                    true,
		"/datamissing":               true, // logical side only
	}
	scope, issues := discoverFilesystemTimelineScope(t.Context(), filesystemTimelineScopeOperations{
		mounts: func() ([]filesystemMountInfo, error) {
			return []filesystemMountInfo{{path: "/", source: "/dev/disk3s1s1", filesystem: "apfs", flags: unix.MNT_LOCAL}}, nil
		},
		readFile: func(string) ([]byte, error) {
			return []byte("/AppleInternal\tAppleInternal\n/pkg\tpkg\n/Users\tUsers\n/denied\tdenied\n/datamissing\tdatamissing\n"), nil
		},
		lstat: func(path string) (collection.FilesystemMetadata, os.FileMode, error) {
			if path == "/System/Volumes/Data/denied" {
				return collection.FilesystemMetadata{}, 0, unix.EPERM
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
