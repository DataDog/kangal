// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
)

func TestDecodeFilesystemRootPath(t *testing.T) {
	// Independent wire fixture: total length 18, reference offset 8 from byte
	// 4, six path bytes including NUL. No production encoder builds this value.
	valid := []byte{18, 0, 0, 0, 8, 0, 0, 0, 6, 0, 0, 0, '/', 'T', 'e', 's', 't', 0}
	got, err := decodeFilesystemRootPath(valid)
	if err != nil || got != "/Test" {
		t.Fatalf("valid attribute = %q, %v; want /Test", got, err)
	}
	for _, test := range []struct {
		name string
		edit func([]byte) []byte
	}{
		{name: "short header", edit: func(b []byte) []byte { return b[:11] }},
		{name: "short returned length", edit: func(b []byte) []byte { b[0] = 11; return b }},
		{name: "oversized returned length", edit: func(b []byte) []byte { b[0] = 19; return b }},
		{name: "negative offset", edit: func(b []byte) []byte { binary.LittleEndian.PutUint32(b[4:8], 0xffffffff); return b }},
		{name: "offset past buffer", edit: func(b []byte) []byte { b[4] = 30; return b }},
		{name: "oversized path", edit: func(b []byte) []byte { b[8] = 7; return b }},
		{name: "empty path", edit: func(b []byte) []byte { b[8] = 1; return b }},
		{name: "missing NUL", edit: func(b []byte) []byte { b[17] = 'x'; return b }},
		{name: "embedded NUL", edit: func(b []byte) []byte { b[14] = 0; return b }},
		{name: "relative path", edit: func(b []byte) []byte { b[12] = 'x'; return b }},
		{name: "unclean path", edit: func(b []byte) []byte { copy(b[12:], "/a/.."); return b }},
	} {
		t.Run(test.name, func(t *testing.T) {
			if path, err := decodeFilesystemRootPath(test.edit(slices.Clone(valid))); err == nil {
				t.Errorf("malformed attribute accepted as %q", path)
			}
		})
	}
}

func TestFilesystemTimelineCaseAliasRespectsMountBoundary(t *testing.T) {
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(parent, "MixedCaseRoot")
	boundary := filepath.Join(root, "Excluded")
	writeFilesystemTestFile(t, filepath.Join(boundary, "tasks.json"))
	writeFilesystemTestFile(t, filepath.Join(root, "tasks.json"))
	alias := strings.ToUpper(root)
	actualMetadata, _, err := lstatFilesystemCandidate(root)
	if err != nil {
		t.Fatal(err)
	}
	aliasMetadata, _, err := lstatFilesystemCandidate(alias)
	if err != nil {
		t.Skipf("requires case-insensitive filesystem: %v", err)
	}
	actualID, actualOK := filesystemDirectoryIDFromMetadata(actualMetadata)
	aliasID, aliasOK := filesystemDirectoryIDFromMetadata(aliasMetadata)
	if !actualOK || !aliasOK || actualID != aliasID {
		t.Skip("path aliases do not identify the same directory")
	}
	request := filesystemRequest{
		interests: []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts, collection.FilesystemInterestTimeline},
		consumers: []sourceConsumer{
			{moduleName: "ide", filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts}},
			{moduleName: "timeline", filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline}},
		},
	}
	source, handles, err := newFilesystemSource(t.Context(), request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{alias}, nil },
		func(_ context.Context, path string, fn fs.WalkDirFunc) error {
			if path != "/" {
				return getattrlistbulkWalkDir(path, fn)
			}
			if err := fn("/", filesystemTestDirEntry{name: "/", typeMode: fs.ModeDir}, nil); err != nil {
				return err
			}
			err := fn(root, filesystemBulkDirEntry{name: filepath.Base(root), entryType: fs.ModeDir, metadata: actualMetadata}, nil)
			if !errors.Is(err, filepath.SkipDir) {
				t.Fatalf("partition alias was not recognized: %v", err)
			}
			return nil
		}, 8, filesystemIssueLimit)
	if err != nil {
		t.Fatal(err)
	}
	rootLookups := 0
	source.canonicalRoot = func(path string) (string, error) {
		rootLookups++
		return canonicalFilesystemRoot(path)
	}
	source.discoverTimelineScope = func(context.Context) (filesystemTimelineScope, []collection.FilesystemIssue) {
		return filesystemTimelineScope{boundaries: map[string]filesystemTimelineBoundaryKind{boundary: filesystemTimelineBoundaryMount}}, nil
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	timelineResult := consumeFilesystem(t, handles["timeline"])
	ideResult := consumeFilesystem(t, handles["ide"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	timeline := receiveFilesystemResult(t, timelineResult)
	ide := receiveFilesystemResult(t, ideResult)
	if timeline.err != nil || ide.err != nil {
		t.Fatalf("Consume errors: timeline=%v ide=%v", timeline.err, ide.err)
	}
	paths := filesystemCandidatePaths(timeline.candidates)
	for _, path := range paths {
		if strings.EqualFold(path, filepath.Join(boundary, "tasks.json")) {
			t.Fatalf("timeline crossed excluded boundary: %q", path)
		}
	}
	if !slices.ContainsFunc(paths, func(path string) bool { return strings.EqualFold(path, boundary) }) {
		t.Errorf("timeline omitted boundary evidence: %v", paths)
	}
	if !slices.ContainsFunc(paths, func(path string) bool { return strings.EqualFold(path, filepath.Join(root, "tasks.json")) }) {
		t.Errorf("timeline omitted in-scope file: %v", paths)
	}
	if len(ide.candidates) != 2 {
		t.Errorf("IDE candidates = %d, want both task files", len(ide.candidates))
	}
	if timeline.summary.MountBoundariesNotDescended != 1 {
		t.Errorf("mount boundaries = %d, want 1", timeline.summary.MountBoundariesNotDescended)
	}
	if rootLookups != 1 {
		t.Errorf("root spelling lookups = %d, want one, not one per entry", rootLookups)
	}
}

func TestCanonicalFilesystemRoot(t *testing.T) {
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(parent, "MixedCaseRoot")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "RootLink")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(parent, "BrokenLink")
	if err := os.Symlink(filepath.Join(parent, "absent"), broken); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(root, "Child")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, path, want string
	}{
		{name: "directory", path: root, want: root},
		{name: "ancestor symlink", path: filepath.Join(link, "Child"), want: child},
		{name: "final symlink is not followed", path: link, want: link},
		{name: "broken final symlink is not followed", path: broken, want: broken},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := canonicalFilesystemRoot(test.path)
			if err != nil || got != test.want {
				t.Fatalf("canonicalFilesystemRoot(%q) = %q, %v; want %q", test.path, got, err, test.want)
			}
		})
	}
	if _, err := canonicalFilesystemRoot(filepath.Join(parent, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing root error = %v, want not-exist", err)
	}
	if _, err := canonicalFilesystemRoot("bad\x00path"); err == nil {
		t.Error("embedded NUL accepted")
	}
	t.Run("distinct case-sensitive directories", func(t *testing.T) {
		other := filepath.Join(parent, "mixedcaseroot")
		if err := os.Mkdir(other, 0o700); errors.Is(err, fs.ErrExist) {
			t.Skip("requires case-sensitive filesystem")
		} else if err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{root, other} {
			got, err := canonicalFilesystemRoot(path)
			if err != nil || got != path {
				t.Errorf("distinct path %q resolved as %q: %v", path, got, err)
			}
		}
	})
}

func TestFilesystemTimelineRootNormalizationFailurePreservesOtherConsumers(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "tasks.json")
	writeFilesystemTestFile(t, file)
	request := filesystemRequest{
		interests: []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts, collection.FilesystemInterestTimeline},
		consumers: []sourceConsumer{
			{moduleName: "ide", filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts}},
			{moduleName: "timeline", filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline}},
		},
	}
	source, handles, err := newFilesystemSource(t.Context(), request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
		func(_ context.Context, path string, fn fs.WalkDirFunc) error {
			if path == "/" {
				return fn(path, filesystemTestDirEntry{name: path, typeMode: fs.ModeDir}, nil)
			}
			return getattrlistbulkWalkDir(path, fn)
		}, 8, filesystemIssueLimit)
	if err != nil {
		t.Fatal(err)
	}
	source.canonicalRoot = func(string) (string, error) { return "", fs.ErrPermission }
	source.discoverTimelineScope = func(context.Context) (filesystemTimelineScope, []collection.FilesystemIssue) {
		return filesystemTimelineScope{boundaries: map[string]filesystemTimelineBoundaryKind{root: filesystemTimelineBoundaryMount}}, nil
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	timelineResult := consumeFilesystem(t, handles["timeline"])
	ideResult := consumeFilesystem(t, handles["ide"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	timeline := receiveFilesystemResult(t, timelineResult)
	ide := receiveFilesystemResult(t, ideResult)
	if timeline.err != nil || ide.err != nil {
		t.Fatalf("Consume errors: timeline=%v ide=%v", timeline.err, ide.err)
	}
	if paths := filesystemCandidatePaths(timeline.candidates); !slices.Equal(paths, []string{"/"}) {
		t.Errorf("timeline paths = %v, want only /", paths)
	}
	if len(timeline.coverageErrors) != 1 || timeline.coverageErrors[0].Issue().Kind != collection.FilesystemIssueRootDiscovery {
		t.Errorf("timeline coverage errors = %+v, want root-discovery failure", timeline.coverageErrors)
	}
	if timeline.summary.MountBoundariesNotDescended != 0 {
		t.Errorf("timeline counted a boundary in an unrouted partition: %+v", timeline.summary)
	}
	if timeline.summary.PrunedDirectories != 0 {
		t.Errorf("timeline counted pruning in an unrouted partition: %+v", timeline.summary)
	}
	if paths := filesystemCandidatePaths(ide.candidates); !slices.Equal(paths, []string{file}) {
		t.Errorf("IDE paths = %v, want %s", paths, file)
	}
	if ide.summary.IssueCount != 0 {
		t.Errorf("IDE inherited timeline failure: %+v", ide.summary)
	}
}
