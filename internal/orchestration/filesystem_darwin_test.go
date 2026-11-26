// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/npmlayouttest"
)

type filesystemConsumeResult struct {
	candidates     []collection.FilesystemCandidate
	coverageErrors []collection.FilesystemCoverageError
	exclusions     []collection.Exclusion
	summary        collection.FilesystemSummary
	err            error
}

func filesystemTestWalkDir(_ context.Context, root string, fn fs.WalkDirFunc) error {
	return filepath.WalkDir(root, fn)
}

type filesystemTestDirEntry struct {
	name     string
	typeMode fs.FileMode
}

func (e filesystemTestDirEntry) Name() string               { return e.name }
func (e filesystemTestDirEntry) IsDir() bool                { return e.typeMode.IsDir() }
func (e filesystemTestDirEntry) Type() fs.FileMode          { return e.typeMode.Type() }
func (e filesystemTestDirEntry) Info() (fs.FileInfo, error) { return nil, errors.ErrUnsupported }

func TestFilesystemSourceWalksOnceAndRoutesIDEConsumers(t *testing.T) {
	root := t.TempDir()
	writeFilesystemTestFile(t, filepath.Join(root, ".cursor", "hooks.json"))
	writeFilesystemTestFile(t, filepath.Join(root, ".ssh", "hooks.json"))
	writeFilesystemTestFile(t, filepath.Join(root, ".vscode", "tasks.json"))
	writeFilesystemTestFile(t, filepath.Join(root, "Library", "tasks.json"))
	writeFilesystemTestFile(t, filepath.Join(root, "node_modules", "hooks.json"))
	writeFilesystemTestFile(t, filepath.Join(root, "target.txt"))
	writeFilesystemTestFile(t, filepath.Join(root, "TASKS.JSON"))
	if err := os.MkdirAll(filepath.Join(root, "visible", "tasks.json"), 0o755); err != nil {
		t.Fatalf("MkdirAll(tasks.json) error = %v", err)
	}
	if err := os.Symlink("../target.txt", filepath.Join(root, "visible", "hooks.json")); err != nil {
		t.Fatalf("Symlink(hooks.json) error = %v", err)
	}
	if err := os.Symlink("../.vscode", filepath.Join(root, "visible", "linked_config")); err != nil {
		t.Fatalf("Symlink(linked_config) error = %v", err)
	}

	request := filesystemTestRequest("ide_one", "ide_two")
	var walkCalls atomic.Int32
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
		func(ctx context.Context, path string, fn fs.WalkDirFunc) error {
			walkCalls.Add(1)
			return parallelFilesystemWalkDir(ctx, path, fn)
		},
		8,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	oneResult := consumeFilesystem(t, handles["ide_one"])
	twoResult := consumeFilesystem(t, handles["ide_two"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	one := receiveFilesystemResult(t, oneResult)
	two := receiveFilesystemResult(t, twoResult)
	// Enumeration order is unspecified. Canonicalize only the captured test
	// results; production still routes each candidate as soon as it arrives.
	for _, result := range []filesystemConsumeResult{one, two} {
		slices.SortFunc(result.candidates, func(a, b collection.FilesystemCandidate) int {
			return strings.Compare(a.Path(), b.Path())
		})
	}
	if walkCalls.Load() != 1 {
		t.Fatalf("walk calls = %d, want 1", walkCalls.Load())
	}

	wantPaths := []string{
		filepath.Join(root, ".cursor", "hooks.json"),
		filepath.Join(root, ".vscode", "tasks.json"),
		filepath.Join(root, "visible", "hooks.json"),
		filepath.Join(root, "visible", "tasks.json"),
	}
	for name, result := range map[string]filesystemConsumeResult{"ide_one": one, "ide_two": two} {
		if result.err != nil {
			t.Fatalf("%s Consume() error = %v", name, result.err)
		}
		if got := filesystemCandidatePaths(result.candidates); !slices.Equal(got, wantPaths) {
			t.Errorf("%s candidate paths = %v, want %v", name, got, wantPaths)
		}
		if result.summary.RoutedCandidates != len(wantPaths) {
			t.Errorf("%s routed candidates = %d, want %d", name, result.summary.RoutedCandidates, len(wantPaths))
		}
		if result.summary.SourceEntries != 14 || result.summary.SourceDirectories != 8 {
			t.Errorf(
				"%s source counts = %d entries and %d directories, want 14 and 8",
				name,
				result.summary.SourceEntries,
				result.summary.SourceDirectories,
			)
		}
		if result.summary.PrunedDirectories != 3 {
			t.Errorf("%s pruned directories = %d, want 3", name, result.summary.PrunedDirectories)
		}
		if result.summary.SymlinksExcluded != 2 {
			t.Errorf("%s symlinks not followed = %d, want 2", name, result.summary.SymlinksExcluded)
		}
		// An excluded symlink is a counter, not an issue.
		if result.summary.IssueCount != 0 || len(result.summary.Issues) != 0 || result.summary.IssuesTruncated {
			t.Errorf("%s issue summary = %+v, want no issues", name, result.summary)
		}
		if !slices.Equal(result.summary.Roots, []string{root}) {
			t.Errorf("%s roots = %v, want %v", name, result.summary.Roots, []string{root})
		}
	}

	linked := one.candidates[2]
	if linked.Type()&fs.ModeSymlink == 0 {
		t.Errorf("linked candidate type = %v, want symlink", linked.Type())
	}
	if linked.SymlinkTarget() != "../target.txt" {
		t.Errorf("linked candidate target = %q, want ../target.txt", linked.SymlinkTarget())
	}
	if linked.Identity().IsZero() {
		t.Error("linked candidate identity is zero")
	}
	if !slices.Equal(linked.Interests(), []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts}) {
		t.Errorf("linked candidate interests = %v", linked.Interests())
	}
	if one.candidates[3].Type()&fs.ModeDir == 0 {
		t.Errorf("tasks.json directory type = %v, want directory", one.candidates[3].Type())
	}
}

func TestFilesystemSourceWalksOnceAndRoutesIDEAndNPMInterests(t *testing.T) {
	root := t.TempDir()
	writeFilesystemTestFile(t, filepath.Join(root, ".vscode", "tasks.json"))
	writeFilesystemTestFile(t, filepath.Join(root, "project", "tasks.json"))
	writeFilesystemTestFile(t, filepath.Join(root, "project", "node_modules", "plain", "package.json"))
	writeFilesystemTestFile(t, filepath.Join(root, "project", "node_modules", "plain", "lib", "ignored.js"))
	writeFilesystemTestFile(t, filepath.Join(root, "project", "node_modules", "plain", "node_modules", "nested", "package.json"))
	writeFilesystemTestFile(t, filepath.Join(root, "project", "node_modules", "@scope", "scoped", "package.json"))
	writeFilesystemTestFile(t, filepath.Join(root, "project", "node_modules", ".pnpm", "lock.yaml"))
	writeFilesystemTestFile(t, filepath.Join(root, "project", "node_modules", ".pnpm", "store-pkg@1.0.0", "node_modules", "store-pkg", "package.json"))
	writeFilesystemTestFile(t, filepath.Join(root, "project", "node_modules", ".pnpm", "store-pkg@1.0.0", "node_modules", "store-pkg", "lib", "ignored.js"))
	writeFilesystemTestFile(t, filepath.Join(root, "project", "node_modules", ".pnpm", ".hidden", "node_modules", "ignored", "package.json"))
	writeFilesystemTestFile(t, filepath.Join(root, "project", "node_modules", "bad-slot"))
	if err := os.Symlink("plain", filepath.Join(root, "project", "node_modules", "linked-slot")); err != nil {
		t.Fatalf("Symlink(linked-slot) error = %v", err)
	}

	request := filesystemRequest{
		interests: []collection.FilesystemInterest{
			collection.FilesystemInterestNPMManifests,
			collection.FilesystemInterestIDEArtifacts,
		},
		consumers: []sourceConsumer{
			{
				moduleName:          "npm_packages",
				filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests},
			},
			{
				moduleName:          "ide_automation",
				filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts},
			},
		},
	}
	var walkCalls atomic.Int32
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
		func(_ context.Context, path string, fn fs.WalkDirFunc) error {
			walkCalls.Add(1)
			return filepath.WalkDir(path, fn)
		},
		16,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	npmResult := consumeFilesystem(t, handles["npm_packages"])
	ideResult := consumeFilesystem(t, handles["ide_automation"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	npm := receiveFilesystemResult(t, npmResult)
	ide := receiveFilesystemResult(t, ideResult)
	if npm.err != nil || ide.err != nil {
		t.Fatalf("Consume() errors: npm=%v ide=%v", npm.err, ide.err)
	}
	if walkCalls.Load() != 1 {
		t.Fatalf("walk calls = %d, want 1", walkCalls.Load())
	}

	wantNPM := []string{
		filepath.Join(root, "project", "node_modules"),
		filepath.Join(root, "project", "node_modules", ".pnpm", "store-pkg@1.0.0", "node_modules", "store-pkg"),
		filepath.Join(root, "project", "node_modules", "@scope", "scoped"),
		filepath.Join(root, "project", "node_modules", "bad-slot"),
		filepath.Join(root, "project", "node_modules", "linked-slot"),
		filepath.Join(root, "project", "node_modules", "plain"),
		filepath.Join(root, "project", "node_modules", "plain", "node_modules", "nested"),
	}
	gotNPM := filesystemCandidatePaths(npm.candidates)
	slices.Sort(gotNPM)
	if !slices.Equal(gotNPM, wantNPM) {
		t.Errorf("npm candidate paths = %v, want %v", gotNPM, wantNPM)
	}
	wantIDE := []string{
		filepath.Join(root, ".vscode", "tasks.json"),
		filepath.Join(root, "project", "tasks.json"),
	}
	gotIDE := filesystemCandidatePaths(ide.candidates)
	slices.Sort(gotIDE)
	if !slices.Equal(gotIDE, wantIDE) {
		t.Errorf("IDE candidate paths = %v, want %v", gotIDE, wantIDE)
	}
	for _, candidate := range npm.candidates {
		if got := candidate.Interests(); !slices.Equal(got, []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests}) {
			t.Errorf("npm candidate %q interests = %v", candidate.Path(), got)
		}
	}
	for _, candidate := range ide.candidates {
		if got := candidate.Interests(); !slices.Equal(got, []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts}) {
			t.Errorf("IDE candidate %q interests = %v", candidate.Path(), got)
		}
	}
	if npm.summary.SymlinksExcluded != 1 {
		t.Errorf("npm symlinks not followed = %d, want 1", npm.summary.SymlinksExcluded)
	}
	if ide.summary.SymlinksExcluded != 0 {
		t.Errorf("IDE symlinks not followed = %d, want 0 below its pruned node_modules", ide.summary.SymlinksExcluded)
	}
}

func TestFilesystemSourceScopesGitHooksBroadRootAndNestedPartitions(t *testing.T) {
	baseRoot := t.TempDir()
	npmRoot := filepath.Join(baseRoot, "project", "node_modules")
	outsideRoot := t.TempDir()

	baseIDEPath := filepath.Join(baseRoot, "tasks.json")
	baseGitPath := filepath.Join(baseRoot, "repo", ".git")
	npmPackagePath := filepath.Join(npmRoot, "pkg")
	npmGitPath := filepath.Join(npmPackagePath, ".git")
	prunedNPMPackagePath := filepath.Join(baseRoot, "Library", "node_modules", "hidden")
	prunedNPMGitPath := filepath.Join(prunedNPMPackagePath, ".git")
	outsideGitPath := filepath.Join(outsideRoot, ".GIT")
	dependencyGitPath := filepath.Join(outsideRoot, "node_modules", "dependency", ".git")
	writeFilesystemTestFile(t, baseIDEPath)
	writeFilesystemTestFile(t, filepath.Join(baseGitPath, "HEAD"))
	writeFilesystemTestFile(t, filepath.Join(npmPackagePath, "tasks.json"))
	writeFilesystemTestFile(t, filepath.Join(npmGitPath, "HEAD"))
	writeFilesystemTestFile(t, filepath.Join(prunedNPMPackagePath, "package.json"))
	writeFilesystemTestFile(t, filepath.Join(prunedNPMGitPath, "HEAD"))
	writeFilesystemTestFile(t, filepath.Join(outsideRoot, "tasks.json"))
	writeFilesystemTestFile(t, filepath.Join(outsideGitPath, "HEAD"))
	writeFilesystemTestFile(t, filepath.Join(dependencyGitPath, "HEAD"))

	request := filesystemRequest{
		interests: []collection.FilesystemInterest{
			collection.FilesystemInterestGitHooks,
			collection.FilesystemInterestNPMManifests,
			collection.FilesystemInterestIDEArtifacts,
		},
		consumers: []sourceConsumer{
			{
				moduleName:          "git_hooks",
				filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestGitHooks},
			},
			{
				moduleName:          "npm_packages",
				filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests},
			},
			{
				moduleName:          "ide_automation",
				filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts},
			},
		},
	}
	var walkRoots []string
	var visited []string
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{baseRoot}, nil },
		func(_ context.Context, root string, fn fs.WalkDirFunc) error {
			walkRoots = append(walkRoots, root)
			walk := func(path string) error {
				return filepath.WalkDir(path, func(visitedPath string, entry fs.DirEntry, walkErr error) error {
					visited = append(visited, visitedPath)
					return fn(visitedPath, entry, walkErr)
				})
			}
			if root != string(filepath.Separator) {
				return walk(root)
			}
			if err := fn(root, filesystemTestDirEntry{name: root, typeMode: fs.ModeDir}, nil); err != nil {
				return err
			}
			return walk(outsideRoot)
		},
		16,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	source.discoverNPMRoots = func(_ context.Context, baseRoots []string) ([]string, []collection.FilesystemIssue) {
		if !slices.Equal(baseRoots, []string{baseRoot}) {
			t.Errorf("npm base roots = %v, want %v", baseRoots, []string{baseRoot})
		}
		return []string{npmRoot}, nil
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	gitResult := consumeFilesystem(t, handles["git_hooks"])
	npmResult := consumeFilesystem(t, handles["npm_packages"])
	ideResult := consumeFilesystem(t, handles["ide_automation"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	git := receiveFilesystemResult(t, gitResult)
	npm := receiveFilesystemResult(t, npmResult)
	ide := receiveFilesystemResult(t, ideResult)
	if git.err != nil || npm.err != nil || ide.err != nil {
		t.Fatalf("Consume() errors: git=%v npm=%v IDE=%v", git.err, npm.err, ide.err)
	}

	wantRoots := []string{string(filepath.Separator), baseRoot, npmRoot}
	slices.Sort(wantRoots)
	if !slices.Equal(walkRoots, wantRoots) {
		t.Errorf("walk roots = %v, want %v", walkRoots, wantRoots)
	}
	gitMask := filesystemInterestBit(collection.FilesystemInterestGitHooks)
	npmMask := filesystemInterestBit(collection.FilesystemInterestNPMManifests)
	ideMask := filesystemInterestBit(collection.FilesystemInterestIDEArtifacts)
	wantRootMasks := map[string]uint8{
		string(filepath.Separator): gitMask,
		baseRoot:                   gitMask | npmMask | ideMask,
		npmRoot:                    gitMask | npmMask,
	}
	for root, wantMask := range wantRootMasks {
		if got := source.rootInterestMasks[root]; got != wantMask {
			t.Errorf("root %q interest mask = %08b, want %08b", root, got, wantMask)
		}
	}

	wantGitPaths := []string{baseGitPath, npmGitPath, prunedNPMGitPath, outsideGitPath, dependencyGitPath}
	slices.Sort(wantGitPaths)
	gotGitPaths := filesystemCandidatePaths(git.candidates)
	slices.Sort(gotGitPaths)
	if !slices.Equal(gotGitPaths, wantGitPaths) {
		t.Errorf("Git hook candidate paths = %v, want %v", gotGitPaths, wantGitPaths)
	}
	wantGitRoots := map[string]string{
		baseGitPath:       baseRoot,
		npmGitPath:        npmRoot,
		prunedNPMGitPath:  baseRoot,
		outsideGitPath:    string(filepath.Separator),
		dependencyGitPath: string(filepath.Separator),
	}
	for _, candidate := range git.candidates {
		if got, want := candidate.Root(), wantGitRoots[candidate.Path()]; got != want {
			t.Errorf("Git candidate %q root = %q, want %q", candidate.Path(), got, want)
		}
		wantInterests := []collection.FilesystemInterest{collection.FilesystemInterestGitHooks}
		if got := candidate.Interests(); !slices.Equal(got, wantInterests) {
			t.Errorf("Git candidate %q interests = %v, want %v", candidate.Path(), got, wantInterests)
		}
	}
	if got := filesystemCandidatePaths(npm.candidates); !slices.Equal(got, []string{npmPackagePath}) {
		t.Errorf("npm candidate paths = %v, want %v", got, []string{npmPackagePath})
	}
	if got := filesystemCandidatePaths(ide.candidates); !slices.Equal(got, []string{baseIDEPath}) {
		t.Errorf("IDE candidate paths = %v, want %v", got, []string{baseIDEPath})
	}
	for _, gitPath := range wantGitPaths {
		if slices.Contains(visited, filepath.Join(gitPath, "HEAD")) {
			t.Errorf("walker entered routed Git metadata directory %q", gitPath)
		}
	}
}

func TestFilesystemSourceSkipsResolvedPartitionAliasFromBroadRoot(t *testing.T) {
	testRoot, err := os.MkdirTemp("/private/tmp", "kangal-filesystem-partition-")
	if err != nil {
		t.Fatalf("MkdirTemp() error = %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(testRoot); err != nil {
			t.Errorf("RemoveAll(%q) error = %v", testRoot, err)
		}
	})

	physicalParent := filepath.Join(testRoot, "physical")
	aliasParent := filepath.Join(testRoot, "alias")
	if err := os.MkdirAll(physicalParent, 0o755); err != nil {
		t.Fatalf("MkdirAll(%q) error = %v", physicalParent, err)
	}
	if err := os.Symlink(physicalParent, aliasParent); err != nil {
		t.Fatalf("Symlink(%q, %q) error = %v", physicalParent, aliasParent, err)
	}
	selectedRoot := filepath.Join(aliasParent, "home")
	gitPath := filepath.Join(selectedRoot, "repo", ".git")
	writeFilesystemTestFile(t, filepath.Join(gitPath, "HEAD"))
	resolvedRoot, err := filepath.EvalSymlinks(selectedRoot)
	if err != nil {
		t.Fatalf("EvalSymlinks(%q) error = %v", selectedRoot, err)
	}
	if filesystemGitHooksPrunesDirectory(resolvedRoot) {
		t.Fatalf("resolved test partition %q is inside a fixed Git prune boundary", resolvedRoot)
	}

	request := filesystemRequest{
		interests: []collection.FilesystemInterest{collection.FilesystemInterestGitHooks},
		consumers: []sourceConsumer{{
			moduleName:          "git_hooks",
			filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestGitHooks},
		}},
	}
	var walkRoots []string
	broadAliasSkipped := false
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{selectedRoot}, nil },
		func(_ context.Context, root string, fn fs.WalkDirFunc) error {
			walkRoots = append(walkRoots, root)
			if root != string(filepath.Separator) {
				return filepath.WalkDir(root, fn)
			}
			if err := fn(root, filesystemTestDirEntry{name: root, typeMode: fs.ModeDir}, nil); err != nil {
				return err
			}
			callbackErr := fn(
				resolvedRoot,
				filesystemTestDirEntry{name: filepath.Base(resolvedRoot), typeMode: fs.ModeDir},
				nil,
			)
			broadAliasSkipped = errors.Is(callbackErr, filepath.SkipDir)
			if callbackErr != nil && !broadAliasSkipped {
				return callbackErr
			}
			return nil
		},
		4,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	result := consumeFilesystem(t, handles["git_hooks"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	got := receiveFilesystemResult(t, result)
	if got.err != nil {
		t.Fatalf("Consume() error = %v", got.err)
	}
	if !broadAliasSkipped {
		t.Errorf("broad root did not skip resolved partition alias %q", resolvedRoot)
	}
	wantWalkRoots := []string{string(filepath.Separator), selectedRoot}
	if !slices.Equal(walkRoots, wantWalkRoots) {
		t.Errorf("walk roots = %v, want %v", walkRoots, wantWalkRoots)
	}
	if gotPaths := filesystemCandidatePaths(got.candidates); !slices.Equal(gotPaths, []string{gitPath}) {
		t.Errorf("Git candidate paths = %v, want %v", gotPaths, []string{gitPath})
	}
}

func TestFilesystemSourceSkipsPartitionCaseAliasByDirectoryIdentity(t *testing.T) {
	selectedRoot := t.TempDir()
	gitPath := filepath.Join(selectedRoot, "repo", ".git")
	writeFilesystemTestFile(t, filepath.Join(gitPath, "HEAD"))
	logicalMetadata, mode, err := lstatFilesystemCandidate(selectedRoot)
	if err != nil {
		t.Fatalf("lstatFilesystemCandidate(%q) error = %v", selectedRoot, err)
	}
	if !mode.IsDir() {
		t.Fatalf("selected root mode = %v, want directory", mode)
	}
	logicalIdentity := logicalMetadata.Identity()
	bulkMetadata, err := collection.NewFilesystemMetadata(
		"getattrlistbulk",
		collection.FileIdentity{Device: logicalIdentity.Device + 3, Inode: logicalIdentity.Inode},
		filesystemVnodeDirectory,
		0,
		collection.FilesystemMetadataDevice|
			collection.FilesystemMetadataInode|
			collection.FilesystemMetadataObjectType,
	)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v", err)
	}
	caseAlias := strings.ToUpper(selectedRoot)
	if caseAlias == selectedRoot {
		t.Fatalf("case alias %q unexpectedly equals selected root", caseAlias)
	}

	request := filesystemRequest{
		interests: []collection.FilesystemInterest{collection.FilesystemInterestGitHooks},
		consumers: []sourceConsumer{{
			moduleName:          "git_hooks",
			filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestGitHooks},
		}},
	}
	caseAliasSkipped := false
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{selectedRoot}, nil },
		func(_ context.Context, root string, fn fs.WalkDirFunc) error {
			if root != string(filepath.Separator) {
				return filepath.WalkDir(root, fn)
			}
			if err := fn(root, filesystemTestDirEntry{name: root, typeMode: fs.ModeDir}, nil); err != nil {
				return err
			}
			callbackErr := fn(caseAlias, filesystemBulkDirEntry{
				name:      filepath.Base(caseAlias),
				entryType: fs.ModeDir,
				metadata:  bulkMetadata,
			}, nil)
			caseAliasSkipped = errors.Is(callbackErr, filepath.SkipDir)
			if callbackErr != nil && !caseAliasSkipped {
				return callbackErr
			}
			return nil
		},
		4,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	aliasObservations := 0
	source.observePartition = func(path string) (collection.FilesystemMetadata, fs.FileMode, error) {
		if path == caseAlias {
			aliasObservations++
			return logicalMetadata, fs.ModeDir, nil
		}
		return lstatFilesystemCandidate(path)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	result := consumeFilesystem(t, handles["git_hooks"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	got := receiveFilesystemResult(t, result)
	if got.err != nil {
		t.Fatalf("Consume() error = %v", got.err)
	}
	if !caseAliasSkipped {
		t.Errorf("broad root did not skip case alias %q by directory identity", caseAlias)
	}
	if aliasObservations != 1 {
		t.Errorf("case-alias partition observations = %d, want 1", aliasObservations)
	}
	if gotPaths := filesystemCandidatePaths(got.candidates); !slices.Equal(gotPaths, []string{gitPath}) {
		t.Errorf("Git candidate paths = %v, want %v", gotPaths, []string{gitPath})
	}
}

func TestFilesystemPartitionIdentityDoesNotMergeDistinctDirectories(t *testing.T) {
	partitionRoot := t.TempDir()
	distinctRoot := t.TempDir()
	partitionMetadata, _, err := lstatFilesystemCandidate(partitionRoot)
	if err != nil {
		t.Fatalf("lstatFilesystemCandidate(%q) error = %v", partitionRoot, err)
	}
	partitionID, ok := filesystemDirectoryIDFromMetadata(partitionMetadata)
	if !ok {
		t.Fatal("partition metadata does not contain a directory identity")
	}
	distinctMetadata, err := collection.NewFilesystemMetadata(
		"lstat",
		collection.FileIdentity{Device: partitionID.device + 1, Inode: partitionID.inode},
		filesystemVnodeDirectory,
		0,
		collection.FilesystemMetadataDevice|
			collection.FilesystemMetadataInode|
			collection.FilesystemMetadataObjectType,
	)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata(distinct logical identity) error = %v", err)
	}
	bulkMetadata, err := collection.NewFilesystemMetadata(
		"getattrlistbulk",
		collection.FileIdentity{Device: partitionID.device + 3, Inode: partitionID.inode},
		filesystemVnodeDirectory,
		0,
		collection.FilesystemMetadataDevice|
			collection.FilesystemMetadataInode|
			collection.FilesystemMetadataObjectType,
	)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v", err)
	}
	source := &filesystemSource{
		partitionAliases: map[string]struct{}{partitionRoot: {}},
		partitionIDsByInode: map[uint64][]filesystemDirectoryID{
			partitionID.inode: {partitionID},
		},
		observePartition: func(path string) (collection.FilesystemMetadata, fs.FileMode, error) {
			if path != strings.ToUpper(distinctRoot) {
				t.Fatalf("partition observation path = %q, want %q", path, strings.ToUpper(distinctRoot))
			}
			return distinctMetadata, fs.ModeDir, nil
		},
	}
	caseAlias := strings.ToUpper(distinctRoot)
	entry := filesystemBulkDirEntry{
		name:      filepath.Base(caseAlias),
		entryType: fs.ModeDir,
		metadata:  bulkMetadata,
	}
	if source.isNestedPartition(string(filepath.Separator), caseAlias, entry) {
		t.Errorf("distinct directory %q was merged with partition %q", caseAlias, partitionRoot)
	}
}

func TestFilesystemPartitionIdentityDoesNotObserveNonmatchingInode(t *testing.T) {
	partitionID := filesystemDirectoryID{device: 11, inode: 22}
	observations := 0
	source := &filesystemSource{
		partitionAliases: map[string]struct{}{filepath.Join(string(filepath.Separator), "partition"): {}},
		partitionIDsByInode: map[uint64][]filesystemDirectoryID{
			partitionID.inode: {partitionID},
		},
		observePartition: func(string) (collection.FilesystemMetadata, fs.FileMode, error) {
			observations++
			return collection.FilesystemMetadata{}, 0, errors.New("unexpected partition observation")
		},
	}
	bulkMetadata, err := collection.NewFilesystemMetadata(
		"getattrlistbulk",
		collection.FileIdentity{Device: 44, Inode: partitionID.inode + 1},
		filesystemVnodeDirectory,
		0,
		collection.FilesystemMetadataDevice|
			collection.FilesystemMetadataInode|
			collection.FilesystemMetadataObjectType,
	)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v", err)
	}
	path := filepath.Join(string(filepath.Separator), "possible-alias")
	entry := filesystemBulkDirEntry{name: filepath.Base(path), entryType: fs.ModeDir, metadata: bulkMetadata}
	if source.isNestedPartition(string(filepath.Separator), path, entry) {
		t.Errorf("nonmatching inode path %q was treated as a partition", path)
	}
	if observations != 0 {
		t.Errorf("partition observations = %d, want 0 for a nonmatching inode", observations)
	}
}

func TestFilesystemPartitionIdentityObservationFailureKeepsSubtree(t *testing.T) {
	partitionID := filesystemDirectoryID{device: 11, inode: 22}
	observations := 0
	source := &filesystemSource{
		partitionAliases: map[string]struct{}{filepath.Join(string(filepath.Separator), "partition"): {}},
		partitionIDsByInode: map[uint64][]filesystemDirectoryID{
			partitionID.inode: {partitionID},
		},
		observePartition: func(string) (collection.FilesystemMetadata, fs.FileMode, error) {
			observations++
			return collection.FilesystemMetadata{}, 0, fs.ErrPermission
		},
	}
	bulkMetadata, err := collection.NewFilesystemMetadata(
		"getattrlistbulk",
		collection.FileIdentity{Device: 44, Inode: partitionID.inode},
		filesystemVnodeDirectory,
		0,
		collection.FilesystemMetadataDevice|
			collection.FilesystemMetadataInode|
			collection.FilesystemMetadataObjectType,
	)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v", err)
	}
	path := filepath.Join(string(filepath.Separator), "possible-alias")
	entry := filesystemBulkDirEntry{name: filepath.Base(path), entryType: fs.ModeDir, metadata: bulkMetadata}
	if source.isNestedPartition(string(filepath.Separator), path, entry) {
		t.Errorf("path %q was treated as a partition after observation failure", path)
	}
	if observations != 1 {
		t.Errorf("partition observations = %d, want 1", observations)
	}
}

func TestFilesystemGitHooksMatchesCaseInsensitiveEntriesOfEveryType(t *testing.T) {
	root := filepath.Join(string(filepath.Separator), "Users", "analyst")
	gitMask := filesystemInterestBit(collection.FilesystemInterestGitHooks)
	tests := []struct {
		name      string
		entryName string
		entryType fs.FileMode
		want      bool
	}{
		{name: "directory", entryName: ".git", entryType: fs.ModeDir, want: true},
		{name: "regular file", entryName: ".GIT", want: true},
		{name: "symlink", entryName: ".Git", entryType: fs.ModeSymlink, want: true},
		{name: "named pipe", entryName: ".gIt", entryType: fs.ModeNamedPipe, want: true},
		{name: "lookalike", entryName: ".github", entryType: fs.ModeDir},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			entry := filesystemTestDirEntry{name: test.entryName, typeMode: test.entryType}
			path := filepath.Join(root, "project", test.entryName)
			if got := filesystemMatchedInterestMask(
				root,
				path,
				entry,
				[]collection.FilesystemInterest{collection.FilesystemInterestGitHooks},
				gitMask,
			); (got != 0) != test.want {
				t.Errorf("filesystemMatchedInterestMask() = %08b, want match %v", got, test.want)
			}
		})
	}

	nestedPath := filepath.Join(root, "project", ".git", "objects", ".git")
	nestedEntry := filesystemTestDirEntry{name: ".git", typeMode: fs.ModeDir}
	if got := filesystemMatchedInterestMask(
		root,
		nestedPath,
		nestedEntry,
		[]collection.FilesystemInterest{collection.FilesystemInterestGitHooks},
		gitMask,
	); got != 0 {
		t.Errorf("nested .git match mask = %08b, want zero", got)
	}
}

func TestFilesystemGitHooksPrunesSystemTreesButKeepsDependencies(t *testing.T) {
	root := string(filepath.Separator)
	tests := []struct {
		name    string
		path    string
		descend bool
	}{
		{name: "root", path: root, descend: true},
		{name: "system", path: "/System"},
		{name: "system descendant", path: "/System/Library"},
		{name: "device pseudo filesystem", path: "/dev"},
		{name: "private database", path: "/private/var/db"},
		{name: "boundary lookalike", path: "/device", descend: true},
		{name: "database lookalike", path: "/private/var/database", descend: true},
		{name: "node modules", path: "/Users/analyst/project/node_modules", descend: true},
		{name: "vendor", path: "/Users/analyst/project/vendor", descend: true},
		{name: "terraform", path: "/Users/analyst/project/.terraform", descend: true},
		{name: "Git metadata subtree", path: "/Users/analyst/project/.git"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := filesystemGitHooksPathReachable(root, test.path, true); got != test.descend {
				t.Errorf("filesystemGitHooksPathReachable() = %v, want %v", got, test.descend)
			}
		})
	}
}

func TestFilesystemSourceRoutesNonDirectoryNPMScopeWithoutFollowingTarget(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project")
	nodeModules := filepath.Join(project, "node_modules")
	realScope := filepath.Join(nodeModules, "@real")
	writeFilesystemTestFile(t, filepath.Join(realScope, "visible", "package.json"))

	targetScope := filepath.Join(t.TempDir(), "scope-target")
	writeFilesystemTestFile(t, filepath.Join(targetScope, "hidden", "package.json"))
	linkedScope := filepath.Join(nodeModules, "@linked")
	if err := os.Symlink(targetScope, linkedScope); err != nil {
		t.Fatalf("Symlink(scope target) error = %v", err)
	}
	brokenScope := filepath.Join(nodeModules, "@broken")
	writeFilesystemTestFile(t, brokenScope)

	request := filesystemRequest{
		interests: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests},
		consumers: []sourceConsumer{{
			moduleName:          "npm_packages",
			filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests},
		}},
	}
	var walkCalls atomic.Int32
	var visited []string
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
		func(_ context.Context, path string, fn fs.WalkDirFunc) error {
			walkCalls.Add(1)
			return filepath.WalkDir(path, func(visitedPath string, entry fs.DirEntry, walkErr error) error {
				visited = append(visited, visitedPath)
				return fn(visitedPath, entry, walkErr)
			})
		},
		8,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	result := consumeFilesystem(t, handles["npm_packages"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	got := receiveFilesystemResult(t, result)
	if got.err != nil {
		t.Fatalf("Consume() error = %v", got.err)
	}
	if walkCalls.Load() != 1 {
		t.Fatalf("walk calls = %d, want one", walkCalls.Load())
	}

	wantPaths := []string{
		nodeModules,
		brokenScope,
		linkedScope,
		filepath.Join(realScope, "visible"),
	}
	gotPaths := filesystemCandidatePaths(got.candidates)
	slices.Sort(gotPaths)
	slices.Sort(wantPaths)
	if !slices.Equal(gotPaths, wantPaths) {
		t.Errorf("npm candidate paths = %v, want %v", gotPaths, wantPaths)
	}
	if slices.Contains(gotPaths, realScope) {
		t.Errorf("real scope directory %q was routed instead of remaining traversal-only", realScope)
	}

	var linkedCandidate, brokenCandidate collection.FilesystemCandidate
	for _, candidate := range got.candidates {
		switch candidate.Path() {
		case linkedScope:
			linkedCandidate = candidate
		case brokenScope:
			brokenCandidate = candidate
		}
	}
	if linkedCandidate.Path() == "" || linkedCandidate.Type()&fs.ModeSymlink == 0 || linkedCandidate.SymlinkTarget() != targetScope {
		t.Errorf("linked scope candidate = %+v, want unresolved symlink evidence for %q", linkedCandidate, targetScope)
	}
	if brokenCandidate.Path() == "" || brokenCandidate.Type().IsDir() || brokenCandidate.Type()&fs.ModeSymlink != 0 {
		t.Errorf("non-directory scope candidate = %+v", brokenCandidate)
	}
	if got.summary.SymlinksExcluded != 1 {
		t.Errorf("symlinks not followed = %d, want one", got.summary.SymlinksExcluded)
	}
	for _, path := range visited {
		if path == targetScope || strings.HasPrefix(path, targetScope+string(filepath.Separator)) ||
			strings.HasPrefix(path, linkedScope+string(filepath.Separator)) {
			t.Errorf("scope symlink target was walked through %q", path)
		}
	}
}

func TestFilesystemNPMRootDiscoveryIsInstalledOnlyForNPMInterest(t *testing.T) {
	requests := []struct {
		name     string
		interest collection.FilesystemInterest
		wantNPM  bool
	}{
		{name: "IDE only", interest: collection.FilesystemInterestIDEArtifacts},
		{name: "npm", interest: collection.FilesystemInterestNPMManifests, wantNPM: true},
	}
	for _, test := range requests {
		t.Run(test.name, func(t *testing.T) {
			request := filesystemRequest{
				interests: []collection.FilesystemInterest{test.interest},
				consumers: []sourceConsumer{{
					moduleName:          "consumer",
					filesystemInterests: []collection.FilesystemInterest{test.interest},
				}},
			}
			live, _, err := newFilesystemResource(t.Context(), request)
			if err != nil {
				t.Fatalf("newFilesystemResource() error = %v", err)
			}
			source, ok := live.(*filesystemSource)
			if !ok {
				t.Fatalf("filesystem resource type = %T", live)
			}
			t.Cleanup(func() { _ = source.Close() })
			if got := source.discoverNPMRoots != nil; got != test.wantNPM {
				t.Errorf("npm root discovery installed = %v, want %v", got, test.wantNPM)
			}
		})
	}
}

func TestFilesystemNPMRootIssuesDoNotMarkIDEConsumerPartial(t *testing.T) {
	discoveryErr := errors.New("npm root lookup failed")
	request := filesystemRequest{
		interests: []collection.FilesystemInterest{
			collection.FilesystemInterestNPMManifests,
			collection.FilesystemInterestIDEArtifacts,
		},
		consumers: []sourceConsumer{
			{
				moduleName:          "npm_packages",
				filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests},
			},
			{
				moduleName:          "ide_automation",
				filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts},
			},
		},
	}
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return nil, nil },
		filesystemTestWalkDir,
		2,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	source.discoverNPMRoots = func(context.Context, []string) ([]string, []collection.FilesystemIssue) {
		return nil, []collection.FilesystemIssue{{
			Kind:  collection.FilesystemIssueRootDiscovery,
			Path:  "npm",
			Error: discoveryErr.Error(),
		}}
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	npmResult := consumeFilesystem(t, handles["npm_packages"])
	ideResult := consumeFilesystem(t, handles["ide_automation"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	npm := receiveFilesystemResult(t, npmResult)
	ide := receiveFilesystemResult(t, ideResult)
	if npm.summary.IssueCount != 1 || len(npm.summary.Issues) != 1 {
		t.Errorf("npm issue summary = %+v, want one npm discovery issue", npm.summary)
	}
	if ide.summary.IssueCount != 0 || len(ide.summary.Issues) != 0 {
		t.Errorf("IDE issue summary = %+v, want no npm-specific issue", ide.summary)
	}
}

const filesystemNPMGOPATHChildEnv = "KANGAL_TEST_NPM_GOPATH_CHILD"

// The analyst's GOPATH (passed by sudo -E) must not prune the npm walk (pitfall C1).
// The test runs in a child process so that package initialization sees GOPATH.
func TestFilesystemNPMIgnoresGOPATH(t *testing.T) {
	root := filepath.Join(string(filepath.Separator), "Users", "alice")
	gopath := filepath.Join(root, "src", "monorepo")
	if os.Getenv(filesystemNPMGOPATHChildEnv) == "1" {
		path := filepath.Join(os.Getenv("GOPATH"), "pkg", "web", "node_modules")
		if !filesystemNPMPathReachable(root, path, true) {
			t.Errorf("GOPATH=%s: %s is pruned; the environment must not change the npm walk", os.Getenv("GOPATH"), path)
		}
		return
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), executable, "-test.run=^TestFilesystemNPMIgnoresGOPATH$", "-test.v")
	cmd.Env = append(os.Environ(), "GOPATH="+gopath, filesystemNPMGOPATHChildEnv+"=1")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child process with GOPATH=%s: %v\n%s", gopath, err, output)
	}
}

func TestFilesystemNPMMatchingAndPruning(t *testing.T) {
	root := filepath.Join(string(filepath.Separator), "Users", "analyst")
	tests := []struct {
		name      string
		path      string
		entryType fs.FileMode
		match     bool
		descend   bool
	}{
		{name: "project", path: filepath.Join(root, "project"), entryType: fs.ModeDir, descend: true},
		{name: "node_modules lookalike", path: filepath.Join(root, "project", "node_modules-old", "plain"), entryType: fs.ModeDir, descend: true},
		{name: "local anchor", path: filepath.Join(root, "project", "node_modules"), entryType: fs.ModeDir, match: true, descend: true},
		{name: "unscoped package", path: filepath.Join(root, "project", "node_modules", "plain"), entryType: fs.ModeDir, match: true, descend: true},
		{name: "package symlink", path: filepath.Join(root, "project", "node_modules", "linked"), entryType: fs.ModeSymlink, match: true, descend: true},
		{name: "package nonregular", path: filepath.Join(root, "project", "node_modules", "fifo"), entryType: fs.ModeNamedPipe, match: true, descend: true},
		{name: "scope directory is traversal only", path: filepath.Join(root, "project", "node_modules", "@scope"), entryType: fs.ModeDir, descend: true},
		{name: "scope symlink is evidence", path: filepath.Join(root, "project", "node_modules", "@linked"), entryType: fs.ModeSymlink, match: true, descend: true},
		{name: "scope non-directory is evidence", path: filepath.Join(root, "project", "node_modules", "@broken"), entryType: fs.ModeNamedPipe, match: true, descend: true},
		{name: "scoped package", path: filepath.Join(root, "project", "node_modules", "@scope", "tool"), entryType: fs.ModeDir, match: true, descend: true},
		{name: "nested anchor is not routed", path: filepath.Join(root, "project", "node_modules", "plain", "node_modules"), entryType: fs.ModeDir, descend: true},
		{name: "nested package", path: filepath.Join(root, "project", "node_modules", "plain", "node_modules", "child"), entryType: fs.ModeDir, match: true, descend: true},
		{name: "package content pruned", path: filepath.Join(root, "project", "node_modules", "plain", "lib"), entryType: fs.ModeDir},
		{name: "bin store pruned", path: filepath.Join(root, "project", "node_modules", ".bin"), entryType: fs.ModeDir},
		{name: "pnpm store is traversal only", path: filepath.Join(root, "project", "node_modules", ".pnpm"), entryType: fs.ModeDir, descend: true},
		{name: "pnpm store entry is traversal only", path: filepath.Join(root, "project", "node_modules", ".pnpm", "left-pad@1.3.0"), entryType: fs.ModeDir, descend: true},
		{name: "pnpm scoped store entry is traversal only", path: filepath.Join(root, "project", "node_modules", ".pnpm", "@scope+tool@2.0.0"), entryType: fs.ModeDir, descend: true},
		{name: "pnpm store entry node_modules is not routed", path: filepath.Join(root, "project", "node_modules", ".pnpm", "left-pad@1.3.0", "node_modules"), entryType: fs.ModeDir, descend: true},
		{name: "pnpm store package", path: filepath.Join(root, "project", "node_modules", ".pnpm", "left-pad@1.3.0", "node_modules", "left-pad"), entryType: fs.ModeDir, match: true, descend: true},
		{name: "pnpm store dependency link", path: filepath.Join(root, "project", "node_modules", ".pnpm", "left-pad@1.3.0", "node_modules", "dep"), entryType: fs.ModeSymlink, match: true, descend: true},
		{name: "pnpm store scoped package", path: filepath.Join(root, "project", "node_modules", ".pnpm", "@scope+tool@2.0.0", "node_modules", "@scope", "tool"), entryType: fs.ModeDir, match: true, descend: true},
		{name: "pnpm hoisted link", path: filepath.Join(root, "project", "node_modules", ".pnpm", "node_modules", "dep"), entryType: fs.ModeSymlink, match: true, descend: true},
		{name: "pnpm store package content pruned", path: filepath.Join(root, "project", "node_modules", ".pnpm", "left-pad@1.3.0", "node_modules", "left-pad", "lib"), entryType: fs.ModeDir},
		{name: "pnpm store entry content pruned", path: filepath.Join(root, "project", "node_modules", ".pnpm", "left-pad@1.3.0", "other"), entryType: fs.ModeDir},
		{name: "pnpm store hidden entry pruned", path: filepath.Join(root, "project", "node_modules", ".pnpm", ".cache"), entryType: fs.ModeDir},
		{name: "pnpm store lock file is not routed", path: filepath.Join(root, "project", "node_modules", ".pnpm", "lock.yaml"), entryType: 0, descend: true},
		{name: "pnpm store outside node_modules pruned", path: filepath.Join(root, ".pnpm"), entryType: fs.ModeDir},
		{name: "pnpm hoisted node_modules is traversal only", path: filepath.Join(root, "project", "node_modules", ".pnpm", "node_modules"), entryType: fs.ModeDir, descend: true},
		{name: "pnpm hoisted scoped package", path: filepath.Join(root, "project", "node_modules", ".pnpm", "node_modules", "@scope", "tool"), entryType: fs.ModeDir, match: true, descend: true},
		{name: "pnpm store entry bin pruned", path: filepath.Join(root, "project", "node_modules", ".pnpm", "left-pad@1.3.0", "node_modules", ".bin"), entryType: fs.ModeDir},
		{name: "hidden local directory pruned", path: filepath.Join(root, ".cache"), entryType: fs.ModeDir},
		{name: "config local directory retained", path: filepath.Join(root, ".config"), entryType: fs.ModeDir, descend: true},
		{name: "library pruned", path: filepath.Join(root, "Library"), entryType: fs.ModeDir},
		{name: "Go package cache pruned", path: filepath.Join(root, "go", "pkg"), entryType: fs.ModeDir},
		{name: "project pkg directory descends", path: filepath.Join(root, "src", "monorepo", "pkg"), entryType: fs.ModeDir, descend: true},
		{name: "node_modules below a project pkg directory", path: filepath.Join(root, "src", "monorepo", "pkg", "web", "node_modules"), entryType: fs.ModeDir, match: true, descend: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			entry := filesystemTestDirEntry{name: filepath.Base(test.path), typeMode: test.entryType}
			if got := filesystemNPMMatchesEntry(root, test.path, entry); got != test.match {
				t.Errorf("filesystemNPMMatchesEntry() = %v, want %v", got, test.match)
			}
			if got := filesystemNPMPathReachable(root, test.path, test.entryType.IsDir()); got != test.descend {
				t.Errorf("filesystemNPMPathReachable() = %v, want %v", got, test.descend)
			}
		})
	}

	globalRoot := filepath.Join(string(filepath.Separator), "opt", "homebrew", "lib", "node_modules")
	packagePath := filepath.Join(globalRoot, "typescript")
	entry := filesystemTestDirEntry{name: "typescript", typeMode: fs.ModeDir}
	if !filesystemNPMMatchesEntry(globalRoot, packagePath, entry) || !filesystemNPMPathReachable(globalRoot, packagePath, true) {
		t.Fatal("explicit global node_modules root did not expose its direct package slot")
	}
	rootEntry := filesystemTestDirEntry{name: "node_modules", typeMode: fs.ModeDir}
	if filesystemNPMMatchesEntry(globalRoot, globalRoot, rootEntry) {
		t.Fatal("explicit global node_modules root was routed as a local-project anchor")
	}
	storePackage := filepath.Join(globalRoot, collection.PNPMStoreDirName, "left-pad@1.3.0", "node_modules", "left-pad")
	storeEntry := filesystemTestDirEntry{name: "left-pad", typeMode: fs.ModeDir}
	if !filesystemNPMMatchesEntry(globalRoot, storePackage, storeEntry) || !filesystemNPMPathReachable(globalRoot, storePackage, true) {
		t.Fatal("pnpm store directly below an explicit global node_modules root did not expose its package slot")
	}
}

// TestFilesystemSourceRoutesCaseVariantNPMLayout walks a tree whose
// node_modules and .pnpm directories have a different letter case. The
// default macOS volume ignores letter case, so npm and Node use them as the
// usual layout. The candidates keep the names on the disk.
func TestFilesystemSourceRoutesCaseVariantNPMLayout(t *testing.T) {
	root := t.TempDir()
	anchor := filepath.Join(root, "variant", "Node_Modules")
	writeFilesystemTestFile(t, filepath.Join(anchor, "pkg", "package.json"))
	writeFilesystemTestFile(t, filepath.Join(anchor, ".PNPM", "a@1.0.0", "NODE_MODULES", "a", "package.json"))
	writeFilesystemTestFile(t, filepath.Join(anchor, ".PNPM", "lock.yaml"))
	request := filesystemRequest{
		interests: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests},
		consumers: []sourceConsumer{{
			moduleName:          "npm_packages",
			filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests},
		}},
	}
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
		func(_ context.Context, path string, fn fs.WalkDirFunc) error { return filepath.WalkDir(path, fn) },
		16,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	npmResult := consumeFilesystem(t, handles["npm_packages"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	npm := receiveFilesystemResult(t, npmResult)
	if npm.err != nil {
		t.Fatalf("Consume() error = %v", npm.err)
	}
	want := []string{
		anchor,
		filepath.Join(anchor, ".PNPM", "a@1.0.0", "NODE_MODULES", "a"),
		filepath.Join(anchor, "pkg"),
	}
	got := filesystemCandidatePaths(npm.candidates)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("npm candidate paths = %v, want %v", got, want)
	}
}

// TestFilesystemNPMSharedLayoutCases runs the table that the npm_packages
// tests also run, so the walker routes each path that the module puts in a
// pnpm store.
func TestFilesystemNPMSharedLayoutCases(t *testing.T) {
	root := filepath.Join(string(filepath.Separator), "Users", "analyst")
	for _, test := range npmlayouttest.Cases {
		t.Run(test.Name, func(t *testing.T) {
			path := filepath.Join(append([]string{root}, test.Path...)...)
			entry := filesystemTestDirEntry{name: filepath.Base(path), typeMode: fs.ModeDir}
			routed := filesystemNPMMatchesEntry(root, path, entry) && filesystemNPMPathReachable(root, filepath.Dir(path), true)
			if routed != test.Routed {
				t.Errorf("routed(%q) = %t, want %t", path, routed, test.Routed)
			}
		})
	}
}

func TestFilesystemPrepareDoesNotDiscoverOrWalk(t *testing.T) {
	var discoveryCalls atomic.Int32
	var npmDiscoveryCalls atomic.Int32
	var walkCalls atomic.Int32
	source, _, err := newFilesystemSource(
		t.Context(),
		filesystemTestRequest("ide_automation"),
		func(context.Context) ([]string, []collection.FilesystemIssue) {
			discoveryCalls.Add(1)
			return nil, nil
		},
		func(context.Context, string, fs.WalkDirFunc) error {
			walkCalls.Add(1)
			return nil
		},
		1,
		1,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	source.discoverNPMRoots = func(context.Context, []string) ([]string, []collection.FilesystemIssue) {
		npmDiscoveryCalls.Add(1)
		return nil, nil
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	if discoveryCalls.Load() != 0 || npmDiscoveryCalls.Load() != 0 || walkCalls.Load() != 0 {
		t.Errorf(
			"Prepare performed source I/O: home discovery=%d npm root/process discovery=%d walk=%d",
			discoveryCalls.Load(),
			npmDiscoveryCalls.Load(),
			walkCalls.Load(),
		)
	}
	if err := source.Close(); err != nil {
		t.Fatalf("Close() before Run error = %v", err)
	}
}

// TestFilesystemPrepareCancellationIsNotSourceFailure covers R12: a Prepare
// that fails only because the caller or collection context is cancelled
// returns the cancellation. It is not a prepare-phase source error and it
// sends no terminal summary with a PrepareError.
func TestFilesystemPrepareCancellationIsNotSourceFailure(t *testing.T) {
	newSource := func(t *testing.T, ctx context.Context) *filesystemSource {
		t.Helper()
		source, _, err := newFilesystemSource(
			ctx,
			filesystemTestRequest("ide_automation"),
			func(context.Context) ([]string, []collection.FilesystemIssue) { return nil, nil },
			filesystemTestWalkDir,
			2,
			2,
		)
		if err != nil {
			t.Fatalf("newFilesystemSource() error = %v", err)
		}
		t.Cleanup(func() { _ = source.Close() })
		return source
	}
	prepareCause := errors.New("prepare canceled")

	t.Run("caller context cancelled", func(t *testing.T) {
		source := newSource(t, t.Context())
		prepareCtx, cancel := context.WithCancelCause(t.Context())
		cancel(prepareCause)
		err := source.Prepare(prepareCtx)
		assertFilesystemPrepareCancelled(t, source, err, prepareCause)
	})

	t.Run("collection context cancelled", func(t *testing.T) {
		collectionCtx, cancel := context.WithCancelCause(t.Context())
		source := newSource(t, collectionCtx)
		cancel(prepareCause)
		err := source.Prepare(t.Context())
		assertFilesystemPrepareCancelled(t, source, err, prepareCause)
	})
}

// TestFilesystemPrepareOnReleasedSourceIsSourceFailure is the regression guard
// for a real prepare failure: the collection is live, but every consumer was
// released before Prepare.
func TestFilesystemPrepareOnReleasedSourceIsSourceFailure(t *testing.T) {
	source, _, err := newFilesystemSource(
		t.Context(),
		filesystemTestRequest("ide_automation"),
		func(context.Context) ([]string, []collection.FilesystemIssue) { return nil, nil },
		filesystemTestWalkDir,
		2,
		2,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	source.Release("ide_automation")
	err = source.Prepare(t.Context())
	var sourceErr *collection.FilesystemSourceError
	if !errors.As(err, &sourceErr) || sourceErr.Phase != collection.FilesystemErrorPrepare || !errors.Is(err, errFilesystemLastRelease) {
		t.Fatalf("Prepare() error = %T %v, want typed prepare error wrapping the last-release cause", err, err)
	}
}

func assertFilesystemPrepareCancelled(t *testing.T, source *filesystemSource, err, cause error) {
	t.Helper()
	var sourceErr *collection.FilesystemSourceError
	if errors.As(err, &sourceErr) {
		t.Fatalf("Prepare() error = %v, want the cancellation, not a source error", err)
	}
	if !errors.Is(err, cause) {
		t.Fatalf("Prepare() error = %v, want cause %v", err, cause)
	}
	for _, consumer := range source.consumers {
		select {
		case delivery := <-consumer.queue:
			if delivery.terminal && delivery.summary.PrepareError != "" {
				t.Fatalf("consumer %s terminal summary PrepareError = %q after cancellation, want none",
					consumer.moduleName, delivery.summary.PrepareError)
			}
		default:
		}
	}
}

func TestFilesystemWalkEntryErrorsArePartialCoverage(t *testing.T) {
	root := t.TempDir()
	walkIssue := fs.ErrPermission
	source, handles, err := newFilesystemSource(
		t.Context(),
		filesystemTestRequest("ide_automation"),
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
		func(_ context.Context, path string, fn fs.WalkDirFunc) error { return fn(path, nil, walkIssue) },
		2,
		2,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	result := consumeFilesystem(t, handles["ide_automation"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v, want partial coverage only", err)
	}
	got := receiveFilesystemResult(t, result)
	if got.err != nil {
		t.Fatalf("Consume() error = %v", got.err)
	}
	if got.summary.IssueCount != 1 || len(got.summary.Issues) != 1 {
		t.Fatalf("issue summary = %+v, want one retained issue", got.summary)
	}
	if got.summary.Issues[0].Kind != collection.FilesystemIssueWalk || got.summary.Issues[0].Error != walkIssue.Error() {
		t.Errorf("walk issue = %+v", got.summary.Issues[0])
	}
	if got.summary.WalkError != "" {
		t.Errorf("WalkError = %q, want empty for entry error", got.summary.WalkError)
	}
}

func TestFilesystemClassificationFailureMarksUnmatchedDescendingConsumerPartial(t *testing.T) {
	root := t.TempDir()
	unknownPath := filepath.Join(root, "unknown")
	classificationErr := &filesystemClassificationError{err: fs.ErrPermission}
	metadata, err := collection.NewFilesystemMetadata(
		"getattrlistbulk",
		collection.FileIdentity{},
		99,
		0,
		collection.FilesystemMetadataObjectType,
	)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v", err)
	}

	source, handles, err := newFilesystemSource(
		t.Context(),
		filesystemTestRequest("ide_automation"),
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
		func(_ context.Context, _ string, fn fs.WalkDirFunc) error {
			if err := fn(root, filesystemTestDirEntry{name: filepath.Base(root), typeMode: fs.ModeDir}, nil); err != nil {
				return err
			}
			return fn(unknownPath, filesystemBulkDirEntry{
				name:             filepath.Base(unknownPath),
				entryType:        fs.ModeIrregular,
				metadata:         metadata,
				observationError: "fstatat entry classification: permission denied",
			}, classificationErr)
		},
		2,
		2,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	result := consumeFilesystem(t, handles["ide_automation"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v, want partial coverage only", err)
	}
	got := receiveFilesystemResult(t, result)
	if got.err != nil {
		t.Fatalf("Consume() error = %v", got.err)
	}
	if len(got.candidates) != 0 {
		t.Errorf("candidates = %d, want no IDE artifact match", len(got.candidates))
	}
	if got.summary.IssueCount != 1 || len(got.summary.Issues) != 1 {
		t.Fatalf("issue summary = %+v, want one retained classification issue", got.summary)
	}
	issue := got.summary.Issues[0]
	if issue.Kind != collection.FilesystemIssueStat || issue.Path != unknownPath || issue.Error != fs.ErrPermission.Error() {
		t.Errorf("classification issue = %+v, want stat issue for %q", issue, unknownPath)
	}
}

func TestFilesystemClassificationFailureCountsMatchingCandidateOnce(t *testing.T) {
	root := t.TempDir()
	matchPath := filepath.Join(root, ".vscode", "tasks.json")
	classificationErr := &filesystemClassificationError{err: fs.ErrPermission}
	metadata, err := collection.NewFilesystemMetadata(
		"getattrlistbulk",
		collection.FileIdentity{},
		99,
		0,
		collection.FilesystemMetadataObjectType,
	)
	if err != nil {
		t.Fatalf("NewFilesystemMetadata() error = %v", err)
	}

	source, handles, err := newFilesystemSource(
		t.Context(),
		filesystemTestRequest("ide_automation"),
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
		func(_ context.Context, _ string, fn fs.WalkDirFunc) error {
			if err := fn(root, filesystemTestDirEntry{name: filepath.Base(root), typeMode: fs.ModeDir}, nil); err != nil {
				return err
			}
			return fn(matchPath, filesystemBulkDirEntry{
				name:             filepath.Base(matchPath),
				entryType:        fs.ModeIrregular,
				metadata:         metadata,
				observationError: "fstatat entry classification: permission denied",
			}, classificationErr)
		},
		2,
		2,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	result := consumeFilesystem(t, handles["ide_automation"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v, want partial coverage only", err)
	}
	got := receiveFilesystemResult(t, result)
	if got.err != nil {
		t.Fatalf("Consume() error = %v", got.err)
	}
	if gotPaths := filesystemCandidatePaths(got.candidates); !slices.Equal(gotPaths, []string{matchPath}) {
		t.Fatalf("candidate paths = %v, want one partial match %q", gotPaths, matchPath)
	}
	if got.summary.IssueCount != 1 || len(got.summary.Issues) != 1 {
		t.Fatalf("issue summary = %+v, want one retained classification issue", got.summary)
	}
	issue := got.summary.Issues[0]
	if issue.Kind != collection.FilesystemIssueStat || issue.Path != matchPath {
		t.Errorf("classification issue = %+v, want one stat issue for %q", issue, matchPath)
	}
}

func TestFilesystemWalkIssuesRespectConsumerPruning(t *testing.T) {
	root := t.TempDir()
	source, _, err := newFilesystemSource(
		t.Context(),
		filesystemTestRequest("ide_automation"),
		func(context.Context) ([]string, []collection.FilesystemIssue) { return nil, nil },
		filesystemTestWalkDir,
		1,
		2,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })

	issue := collection.FilesystemIssue{Kind: collection.FilesystemIssueWalk, Error: fs.ErrPermission.Error()}
	interestMask := filesystemInterestBit(collection.FilesystemInterestIDEArtifacts)
	source.addWalkIssue(root, filepath.Join(root, "Library"), nil, interestMask, issue)
	consumer := source.byModule["ide_automation"]
	if consumer.stats.issueCount != 0 {
		t.Fatalf("issues below a pruned directory = %d, want 0", consumer.stats.issueCount)
	}

	source.addWalkIssue(root, filepath.Join(root, "projects"), nil, interestMask, issue)
	if consumer.stats.issueCount != 1 {
		t.Errorf("issues below a searched directory = %d, want 1", consumer.stats.issueCount)
	}
}

func TestFilesystemIssueRetentionKeepsHead(t *testing.T) {
	consumer := &filesystemConsumer{}
	source := &filesystemSource{issueLimit: 2}
	for _, issue := range []collection.FilesystemIssue{
		{Kind: collection.FilesystemIssueWalk, Path: "/unreadable", Error: fs.ErrPermission.Error()},
		{Kind: collection.FilesystemIssueStat, Path: "/missing", Error: fs.ErrNotExist.Error()},
		{Kind: collection.FilesystemIssueReadlink, Path: "/later", Error: fs.ErrNotExist.Error()},
	} {
		source.addIssue(consumer, issue, nil, false)
	}

	if consumer.stats.issueCount != 3 {
		t.Errorf("issue count = %d, want 3", consumer.stats.issueCount)
	}
	if len(consumer.stats.issues) != 2 {
		t.Fatalf("retained issue count = %d, want 2", len(consumer.stats.issues))
	}
	wantKinds := []collection.FilesystemIssueKind{
		collection.FilesystemIssueWalk,
		collection.FilesystemIssueStat,
	}
	gotKinds := []collection.FilesystemIssueKind{
		consumer.stats.issues[0].Kind,
		consumer.stats.issues[1].Kind,
	}
	if !slices.Equal(gotKinds, wantKinds) {
		t.Errorf("retained issue kinds = %v, want %v", gotKinds, wantKinds)
	}
}

func TestFilesystemCandidateLabelsOnlyMatchedInterests(t *testing.T) {
	root := t.TempDir()
	entry := filesystemTestDirEntry{name: "tasks.json"}
	mask := filesystemMatchedInterestMask(
		root,
		filepath.Join(root, entry.Name()),
		entry,
		[]collection.FilesystemInterest{
			collection.FilesystemInterestGitHooks,
			collection.FilesystemInterestIDEArtifacts,
		},
		filesystemInterestBit(collection.FilesystemInterestGitHooks)|
			filesystemInterestBit(collection.FilesystemInterestIDEArtifacts),
	)
	var buffer [collection.FilesystemInterestTimeline]collection.FilesystemInterest
	got := filesystemInterestsFromMask(mask, buffer[:0])
	want := []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts}
	if !slices.Equal(got, want) {
		t.Errorf("matched interests = %v, want %v", got, want)
	}
}

func TestFilesystemCandidateObservationFailuresAreRoutedAndCapped(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "tasks.json")
	source, handles, err := newFilesystemSource(
		t.Context(),
		filesystemTestRequest("ide_automation"),
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
		func(_ context.Context, path string, fn fs.WalkDirFunc) error {
			if err := fn(path, filesystemTestDirEntry{name: filepath.Base(path), typeMode: fs.ModeDir}, nil); err != nil {
				return err
			}
			return fn(missing, filesystemTestDirEntry{name: "tasks.json", typeMode: fs.ModeSymlink}, nil)
		},
		2,
		1,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	result := consumeFilesystem(t, handles["ide_automation"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	got := receiveFilesystemResult(t, result)
	if got.err != nil {
		t.Fatalf("Consume() error = %v", got.err)
	}
	if len(got.candidates) != 1 {
		t.Fatalf("candidates = %d, want 1", len(got.candidates))
	}
	candidate := got.candidates[0]
	if candidate.ObservationError() == "" || candidate.Type()&fs.ModeSymlink == 0 {
		t.Errorf("candidate = type %v observation error %q", candidate.Type(), candidate.ObservationError())
	}
	for _, issue := range got.summary.Issues {
		if issue.Kind == "symlink_not_followed" {
			t.Errorf("issue = %+v, want no issue for an excluded symlink", issue)
		}
	}
	if got.summary.IssueCount != 2 || len(got.summary.Issues) != 1 || !got.summary.IssuesTruncated {
		t.Errorf("issue summary = %+v, want 2 exact and 1 retained", got.summary)
	}
	if got.summary.SymlinksExcluded != 1 {
		t.Errorf("symlinks not followed = %d, want 1", got.summary.SymlinksExcluded)
	}
}

func TestFilesystemFatalWalkFailureReturnsTypedErrorAndSummary(t *testing.T) {
	root := t.TempDir()
	walkFailure := errors.New("walker invariant failed")
	source, handles, err := newFilesystemSource(
		t.Context(),
		filesystemTestRequest("ide_automation"),
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
		func(context.Context, string, fs.WalkDirFunc) error { return walkFailure },
		2,
		2,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	result := consumeFilesystem(t, handles["ide_automation"])
	err = source.Run(t.Context())
	var sourceErr *collection.FilesystemSourceError
	if !errors.As(err, &sourceErr) || sourceErr.Phase != collection.FilesystemErrorWalk || sourceErr.Path != root || !errors.Is(err, walkFailure) {
		t.Fatalf("Run() error = %T %v, want typed walk error", err, err)
	}
	got := receiveFilesystemResult(t, result)
	if got.err != nil {
		t.Fatalf("Consume() error = %v", got.err)
	}
	if got.summary.WalkError == "" {
		t.Errorf("walk summary = %+v, want WalkError", got.summary)
	}
}

func TestFilesystemBackpressureStopsAfterIdempotentLastRelease(t *testing.T) {
	root := t.TempDir()
	writeFilesystemTestFile(t, filepath.Join(root, "first", "tasks.json"))
	writeFilesystemTestFile(t, filepath.Join(root, "second", "tasks.json"))
	source, _, err := newFilesystemSource(
		t.Context(),
		filesystemTestRequest("ide_automation"),
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
		filesystemTestWalkDir,
		1,
		2,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	blocked := make(chan struct{})
	var once sync.Once
	source.onBackpressure = func(moduleName string) {
		if moduleName != "ide_automation" {
			t.Errorf("backpressure module = %q, want ide_automation", moduleName)
		}
		once.Do(func() { close(blocked) })
	}
	runResult := make(chan error, 1)
	go func() { runResult <- source.Run(t.Context()) }()
	select {
	case <-blocked:
	case <-time.After(3 * time.Second):
		t.Fatal("source did not reach bounded backpressure")
	}
	source.Release("unknown")
	source.Release("ide_automation")
	source.Release("ide_automation")
	select {
	case err := <-runResult:
		if err != nil {
			t.Fatalf("Run() after last release error = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run() did not stop after last release")
	}
	consumer := source.byModule["ide_automation"]
	if consumer.stats.backpressureEvents == 0 || consumer.stats.backpressureDuration <= 0 {
		t.Errorf("backpressure stats = %+v", consumer.stats)
	}
	if err := source.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func TestFilesystemRunCancellationUnblocksBoundedBackpressure(t *testing.T) {
	root := t.TempDir()
	writeFilesystemTestFile(t, filepath.Join(root, "first", "tasks.json"))
	writeFilesystemTestFile(t, filepath.Join(root, "second", "tasks.json"))
	source, handles, err := newFilesystemSource(
		t.Context(),
		filesystemTestRequest("ide_automation"),
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
		filesystemTestWalkDir,
		1,
		2,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	backpressure := make(chan struct{}, 1)
	source.onBackpressure = func(string) { backpressure <- struct{}{} }
	runCtx, cancelRun := context.WithCancelCause(t.Context())
	runResult := make(chan error, 1)
	go func() { runResult <- source.Run(runCtx) }()
	waitForFilesystemBackpressure(t, backpressure)

	runCause := errors.New("collection canceled")
	cancelRun(runCause)
	select {
	case err := <-runResult:
		if !errors.Is(err, runCause) {
			t.Fatalf("Run() error = %v, want %v", err, runCause)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run() remained blocked after collection cancellation")
	}

	consumeCtx, cancelConsume := context.WithCancelCause(t.Context())
	consumeCause := errors.New("consumer canceled")
	cancelConsume(consumeCause)
	if _, err := handles["ide_automation"].Consume(consumeCtx, collection.FilesystemCallbacks{Candidate: func(collection.FilesystemCandidate) error { return nil }}); !errors.Is(err, consumeCause) {
		t.Errorf("Consume() error = %v, want %v", err, consumeCause)
	}
	if err := source.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func TestFilesystemCallbackErrorThenReleaseUnblocksBackpressure(t *testing.T) {
	root := t.TempDir()
	writeFilesystemTestFile(t, filepath.Join(root, "first", "tasks.json"))
	writeFilesystemTestFile(t, filepath.Join(root, "second", "tasks.json"))
	writeFilesystemTestFile(t, filepath.Join(root, "third", "tasks.json"))
	source, handles, err := newFilesystemSource(
		t.Context(),
		filesystemTestRequest("ide_automation"),
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
		filesystemTestWalkDir,
		1,
		2,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	backpressure := make(chan struct{}, 3)
	source.onBackpressure = func(string) { backpressure <- struct{}{} }
	runResult := make(chan error, 1)
	go func() { runResult <- source.Run(t.Context()) }()
	waitForFilesystemBackpressure(t, backpressure)

	callbackErr := errors.New("consumer stopped")
	consumeResult := make(chan error, 1)
	go func() {
		_, err := handles["ide_automation"].Consume(t.Context(), collection.FilesystemCallbacks{Candidate: func(collection.FilesystemCandidate) error {
			return callbackErr
		}})
		consumeResult <- err
	}()
	select {
	case err := <-consumeResult:
		if !errors.Is(err, callbackErr) {
			t.Fatalf("Consume() error = %v, want %v", err, callbackErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("callback error did not stop Consume")
	}

	// The second queued candidate lets the source advance to the third. With no
	// active receiver, the third candidate must apply bounded backpressure until
	// the scheduler releases this failed module.
	waitForFilesystemBackpressure(t, backpressure)
	source.Release("ide_automation")
	select {
	case err := <-runResult:
		if err != nil {
			t.Fatalf("Run() after callback-error release = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run() remained blocked after callback-error release")
	}
	if err := source.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func TestFilesystemHandleRejectsNilAndRepeatedConsume(t *testing.T) {
	source, handles, err := newFilesystemSource(
		t.Context(),
		filesystemTestRequest("ide_automation"),
		func(context.Context) ([]string, []collection.FilesystemIssue) { return nil, nil },
		filesystemTestWalkDir,
		1,
		1,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	handle := handles["ide_automation"]
	if _, err := handle.Consume(t.Context(), collection.FilesystemCallbacks{}); err == nil {
		t.Fatal("Consume(nil) error = nil")
	}

	result := consumeFilesystem(t, handle)
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if got := receiveFilesystemResult(t, result); got.err != nil {
		t.Fatalf("first valid Consume() error = %v", got.err)
	}
	if _, err := handle.Consume(t.Context(), collection.FilesystemCallbacks{Candidate: func(collection.FilesystemCandidate) error { return nil }}); !errors.Is(err, errFilesystemConsumeRepeat) {
		t.Fatalf("repeated Consume() error = %v, want %v", err, errFilesystemConsumeRepeat)
	}
}

func TestFilesystemReleaseOneConsumerKeepsOtherConsumerActive(t *testing.T) {
	root := t.TempDir()
	wantPath := filepath.Join(root, ".vscode", "tasks.json")
	writeFilesystemTestFile(t, wantPath)
	source, handles, err := newFilesystemSource(
		t.Context(),
		filesystemTestRequest("released", "active"),
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
		filesystemTestWalkDir,
		1,
		2,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	source.Release("released")
	activeResult := consumeFilesystem(t, handles["active"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() after one release error = %v", err)
	}
	active := receiveFilesystemResult(t, activeResult)
	if active.err != nil {
		t.Fatalf("active Consume() error = %v", active.err)
	}
	if got := filesystemCandidatePaths(active.candidates); !slices.Equal(got, []string{wantPath}) {
		t.Errorf("active candidate paths = %v, want %v", got, []string{wantPath})
	}
	if _, err := handles["released"].Consume(t.Context(), collection.FilesystemCallbacks{Candidate: func(collection.FilesystemCandidate) error { return nil }}); !errors.Is(err, errFilesystemReleased) {
		t.Errorf("released Consume() error = %v, want %v", err, errFilesystemReleased)
	}
}

func TestFilesystemReleasedConsumersDoNotKeepSearchScopeActive(t *testing.T) {
	root := t.TempDir()
	source, _, err := newFilesystemSource(
		t.Context(),
		filesystemTestRequest("first", "second"),
		func(context.Context) ([]string, []collection.FilesystemIssue) { return nil, nil },
		filesystemTestWalkDir,
		1,
		1,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })

	visible := filepath.Join(root, "projects")
	if !source.anyActiveInterestDescends(root, visible) {
		t.Fatal("active consumers do not keep a visible path active")
	}
	source.Release("first")
	if !source.anyActiveInterestDescends(root, visible) {
		t.Fatal("one released consumer stopped the remaining active consumer")
	}
	source.Release("second")
	if source.anyActiveInterestDescends(root, visible) {
		t.Fatal("released consumers kept the search scope active")
	}
}

func TestDiscoverFilesystemRootsPreservesDarwinHomeRules(t *testing.T) {
	entriesRoot := t.TempDir()
	for _, name := range []string{"zeta", "alpha", "Shared", "Guest"} {
		if err := os.Mkdir(filepath.Join(entriesRoot, name), 0o755); err != nil {
			t.Fatalf("Mkdir(%s) error = %v", name, err)
		}
	}
	writeFilesystemTestFile(t, filepath.Join(entriesRoot, "ordinary_file"))
	if err := os.Symlink("alpha", filepath.Join(entriesRoot, "linked_home")); err != nil {
		t.Fatalf("Symlink(linked_home) error = %v", err)
	}
	entries, err := os.ReadDir(entriesRoot)
	if err != nil {
		t.Fatalf("ReadDir() error = %v", err)
	}
	rootInfo, err := os.Stat(filepath.Join(entriesRoot, "alpha"))
	if err != nil {
		t.Fatalf("Stat(root home fixture) error = %v", err)
	}

	roots, issues := discoverFilesystemRoots(t.Context(), filesystemRootOperations{
		geteuid: func() int { return 0 },
		readDir: func(path string) ([]os.DirEntry, error) {
			if path != "/Users" {
				t.Errorf("ReadDir path = %q, want /Users", path)
			}
			return entries, nil
		},
		lstat: func(path string) (os.FileInfo, error) {
			if path != "/var/root" {
				t.Errorf("Lstat path = %q, want /var/root", path)
			}
			return rootInfo, nil
		},
		userHomeDir: func() (string, error) { return "", errors.ErrUnsupported },
	})
	want := []string{"/Users/alpha", "/Users/zeta", "/var/root"}
	if !slices.Equal(roots, want) || len(issues) != 0 {
		t.Errorf("discover roots = %v, issues = %+v, want %v and no issues", roots, issues, want)
	}

	roots, issues = discoverFilesystemRoots(t.Context(), filesystemRootOperations{
		geteuid:     func() int { return 501 },
		readDir:     func(string) ([]os.DirEntry, error) { return nil, errors.ErrUnsupported },
		lstat:       func(string) (os.FileInfo, error) { return rootInfo, nil },
		userHomeDir: func() (string, error) { return "/Users/current", nil },
	})
	if !slices.Equal(roots, []string{"/Users/current"}) || len(issues) != 0 {
		t.Errorf("non-root discovery = %v, issues = %+v", roots, issues)
	}
}

func TestFilesystemNestedRootsAreExactPartitions(t *testing.T) {
	parentRoot := t.TempDir()
	childRoot := filepath.Join(parentRoot, "projects", "node_modules")
	writeFilesystemTestFile(t, filepath.Join(childRoot, "package", "package.json"))

	request := filesystemRequest{
		interests: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests},
		consumers: []sourceConsumer{{
			moduleName:          "npm_packages",
			filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests},
		}},
	}
	var walkCalls atomic.Int32
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) {
			return []string{childRoot, parentRoot, childRoot}, nil
		},
		func(_ context.Context, path string, fn fs.WalkDirFunc) error {
			walkCalls.Add(1)
			return filepath.WalkDir(path, fn)
		},
		4,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	result := consumeFilesystem(t, handles["npm_packages"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	got := receiveFilesystemResult(t, result)
	if got.err != nil {
		t.Fatalf("Consume() error = %v", got.err)
	}
	if walkCalls.Load() != 2 {
		t.Fatalf("walk calls = %d, want 2 exact roots", walkCalls.Load())
	}
	if !slices.Equal(got.summary.Roots, []string{parentRoot, childRoot}) {
		t.Errorf("summary roots = %v, want exact parent and child roots", got.summary.Roots)
	}
	if len(got.candidates) != 1 {
		t.Fatalf("candidates = %d, want one package candidate", len(got.candidates))
	}
	candidate := got.candidates[0]
	if candidate.Path() != filepath.Join(childRoot, "package") {
		t.Errorf("candidate path = %q", candidate.Path())
	}
	if candidate.Root() != childRoot {
		t.Errorf("candidate root = %q, want explicit child root %q", candidate.Root(), childRoot)
	}
}

func TestDiscoverNPMFilesystemRootsIsOptionalDeduplicatedAndOrdered(t *testing.T) {
	fixture := t.TempDir()
	versionsFixture := filepath.Join(fixture, "versions")
	if err := os.MkdirAll(filepath.Join(versionsFixture, "v20.0.0"), 0o755); err != nil {
		t.Fatalf("MkdirAll(NVM version) error = %v", err)
	}
	entries, err := os.ReadDir(versionsFixture)
	if err != nil {
		t.Fatalf("ReadDir(NVM fixture) error = %v", err)
	}
	directoryInfo, err := os.Stat(versionsFixture)
	if err != nil {
		t.Fatalf("Stat(directory fixture) error = %v", err)
	}

	home := filepath.Join(string(filepath.Separator), "Users", "analyst")
	versionsPath := filepath.Join(home, ".nvm", "versions", "node")
	nvmRoot := filepath.Join(home, ".nvm", "versions", "node", "v20.0.0", "lib", "node_modules")
	commonRoot := filepath.Join(string(filepath.Separator), "opt", "homebrew", "lib", "node_modules")
	roots, issues := discoverNPMFilesystemRoots(t.Context(), []string{home}, filesystemNPMRootOperations{
		lookPath: func(name string) (string, error) {
			if name != "npm" {
				t.Errorf("LookPath name = %q", name)
			}
			return "/usr/local/bin/npm", nil
		},
		commandOutput: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name != "/usr/local/bin/npm" || !slices.Equal(args, []string{"root", "-g"}) {
				t.Errorf("command = %q %v", name, args)
			}
			return []byte(commonRoot + "\n"), nil
		},
		readDir: func(path string) ([]os.DirEntry, error) {
			if path == versionsPath {
				return entries, nil
			}
			return nil, fs.ErrNotExist
		},
		lstat: func(path string) (os.FileInfo, error) {
			switch path {
			case commonRoot, nvmRoot, versionsPath:
				return directoryInfo, nil
			default:
				return nil, fs.ErrNotExist
			}
		},
	})
	want := []string{commonRoot, nvmRoot}
	slices.Sort(want)
	if !slices.Equal(roots, want) {
		t.Errorf("npm roots = %v, want %v", roots, want)
	}
	if len(issues) != 0 {
		t.Errorf("npm discovery issues = %+v, want none for absent optional roots", issues)
	}
}

func TestDiscoverNPMFilesystemRootsReportsNVMVersionSymlinkWithoutFollowingIt(t *testing.T) {
	fixture := t.TempDir()
	versionsFixture := filepath.Join(fixture, "versions")
	target := filepath.Join(fixture, "target")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatalf("MkdirAll(target) error = %v", err)
	}
	if err := os.MkdirAll(versionsFixture, 0o755); err != nil {
		t.Fatalf("MkdirAll(versions) error = %v", err)
	}
	if err := os.Symlink(target, filepath.Join(versionsFixture, "v20.0.0")); err != nil {
		t.Fatalf("Symlink(NVM version) error = %v", err)
	}
	entries, err := os.ReadDir(versionsFixture)
	if err != nil {
		t.Fatalf("ReadDir(NVM fixture) error = %v", err)
	}
	directoryInfo, err := os.Stat(versionsFixture)
	if err != nil {
		t.Fatalf("Stat(directory fixture) error = %v", err)
	}

	home := "/Users/analyst"
	versionsPath := filepath.Join(home, ".nvm", "versions", "node")
	symlinkPath := filepath.Join(versionsPath, "v20.0.0")
	var unexpectedTargetReads atomic.Int32
	roots, issues := discoverNPMFilesystemRoots(t.Context(), []string{home}, filesystemNPMRootOperations{
		lookPath:      func(string) (string, error) { return "", exec.ErrNotFound },
		commandOutput: func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("unexpected command") },
		readDir: func(path string) ([]os.DirEntry, error) {
			if path != versionsPath {
				t.Errorf("ReadDir path = %q, want %q", path, versionsPath)
			}
			return entries, nil
		},
		lstat: func(path string) (os.FileInfo, error) {
			switch path {
			case versionsPath:
				return directoryInfo, nil
			case "/usr/local/lib/node_modules", "/opt/homebrew/lib/node_modules", "/usr/lib/node_modules":
				return nil, fs.ErrNotExist
			default:
				unexpectedTargetReads.Add(1)
				return nil, errors.New("unexpected NVM symlink target inspection")
			}
		},
	})
	if len(roots) != 0 {
		t.Fatalf("npm roots = %v, want none", roots)
	}
	if len(issues) != 1 {
		t.Fatalf("npm issues = %+v, want one NVM version symlink issue", issues)
	}
	if issues[0].Kind != collection.FilesystemIssueRootDiscovery ||
		issues[0].Path != symlinkPath ||
		issues[0].Error != "NVM version directory is a symlink; target was not followed" {
		t.Errorf("npm issue = %+v", issues[0])
	}
	if unexpectedTargetReads.Load() != 0 {
		t.Errorf("NVM symlink target inspections = %d, want zero", unexpectedTargetReads.Load())
	}
}

func TestDiscoverNPMFilesystemRootsSurfacesRealFailures(t *testing.T) {
	home := filepath.Join(string(filepath.Separator), "Users", "analyst")
	directoryInfo, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatalf("Stat(directory fixture) error = %v", err)
	}
	versionsPath := filepath.Join(home, ".nvm", "versions", "node")
	commandErr := errors.New("npm command failed")
	readErr := errors.New("NVM versions denied")
	roots, issues := discoverNPMFilesystemRoots(t.Context(), []string{home}, filesystemNPMRootOperations{
		lookPath: func(string) (string, error) { return "/usr/local/bin/npm", nil },
		commandOutput: func(context.Context, string, ...string) ([]byte, error) {
			return nil, commandErr
		},
		readDir: func(string) ([]os.DirEntry, error) { return nil, readErr },
		lstat: func(path string) (os.FileInfo, error) {
			if path == versionsPath {
				return directoryInfo, nil
			}
			return nil, fs.ErrNotExist
		},
	})
	if len(roots) != 0 {
		t.Fatalf("npm roots = %v, want none", roots)
	}
	if len(issues) != 2 {
		t.Fatalf("npm issues = %+v, want command and NVM failures", issues)
	}
	if !strings.Contains(issues[0].Error, commandErr.Error()) || !strings.Contains(issues[1].Error, readErr.Error()) {
		t.Errorf("npm issues = %+v", issues)
	}
}

func TestDiscoverNPMFilesystemRootsStopsAfterCommandCancellation(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("npm root command canceled")
	var lstatCalls atomic.Int32
	var readDirCalls atomic.Int32

	roots, issues := discoverNPMFilesystemRoots(ctx, []string{"/Users/analyst"}, filesystemNPMRootOperations{
		lookPath: func(string) (string, error) { return "/usr/local/bin/npm", nil },
		commandOutput: func(commandCtx context.Context, _ string, _ ...string) ([]byte, error) {
			cancel(cause)
			<-commandCtx.Done()
			return nil, context.Cause(commandCtx)
		},
		readDir: func(string) ([]os.DirEntry, error) {
			readDirCalls.Add(1)
			return nil, fs.ErrNotExist
		},
		lstat: func(string) (os.FileInfo, error) {
			lstatCalls.Add(1)
			return nil, fs.ErrNotExist
		},
	})
	if context.Cause(ctx) != cause {
		t.Fatalf("context cause = %v, want exact cause %v", context.Cause(ctx), cause)
	}
	if len(roots) != 0 || len(issues) != 0 {
		t.Errorf("canceled discovery returned roots=%v issues=%+v", roots, issues)
	}
	if lstatCalls.Load() != 0 || readDirCalls.Load() != 0 {
		t.Errorf("host I/O continued after command cancellation: lstat=%d readDir=%d", lstatCalls.Load(), readDirCalls.Load())
	}
}

func TestDiscoverNPMFilesystemRootsStopsDuringCommonRootDiscovery(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("common root discovery canceled")
	var lstatCalls atomic.Int32
	var readDirCalls atomic.Int32

	roots, issues := discoverNPMFilesystemRoots(ctx, []string{"/Users/analyst"}, filesystemNPMRootOperations{
		lookPath:      func(string) (string, error) { return "", exec.ErrNotFound },
		commandOutput: func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("unexpected command") },
		readDir: func(string) ([]os.DirEntry, error) {
			readDirCalls.Add(1)
			return nil, fs.ErrNotExist
		},
		lstat: func(string) (os.FileInfo, error) {
			lstatCalls.Add(1)
			cancel(cause)
			return nil, fs.ErrNotExist
		},
	})
	if context.Cause(ctx) != cause {
		t.Fatalf("context cause = %v, want exact cause %v", context.Cause(ctx), cause)
	}
	if len(roots) != 0 || len(issues) != 0 {
		t.Errorf("canceled discovery returned roots=%v issues=%+v", roots, issues)
	}
	if lstatCalls.Load() != 1 || readDirCalls.Load() != 0 {
		t.Errorf("host I/O continued after common-root cancellation: lstat=%d readDir=%d", lstatCalls.Load(), readDirCalls.Load())
	}
}

func TestDiscoverNPMFilesystemRootsStopsDuringNVMDiscovery(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("NVM discovery canceled")
	home := "/Users/analyst"
	versionsPath := filepath.Join(home, ".nvm", "versions", "node")
	directoryInfo, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatalf("Stat(directory fixture) error = %v", err)
	}
	var lstatCalls atomic.Int32
	var readDirCalls atomic.Int32

	roots, issues := discoverNPMFilesystemRoots(ctx, []string{home}, filesystemNPMRootOperations{
		lookPath:      func(string) (string, error) { return "", exec.ErrNotFound },
		commandOutput: func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("unexpected command") },
		readDir: func(path string) ([]os.DirEntry, error) {
			readDirCalls.Add(1)
			if path != versionsPath {
				t.Errorf("ReadDir path = %q, want %q", path, versionsPath)
			}
			cancel(cause)
			return nil, errors.New("read interrupted")
		},
		lstat: func(path string) (os.FileInfo, error) {
			lstatCalls.Add(1)
			if path == versionsPath {
				return directoryInfo, nil
			}
			return nil, fs.ErrNotExist
		},
	})
	if context.Cause(ctx) != cause {
		t.Fatalf("context cause = %v, want exact cause %v", context.Cause(ctx), cause)
	}
	if len(roots) != 0 || len(issues) != 0 {
		t.Errorf("canceled discovery returned roots=%v issues=%+v", roots, issues)
	}
	if lstatCalls.Load() != 4 || readDirCalls.Load() != 1 {
		t.Errorf("host I/O continued after NVM cancellation: lstat=%d readDir=%d", lstatCalls.Load(), readDirCalls.Load())
	}
}

func TestDiscoverFilesystemRootsStopsAfterHostCancellation(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("home discovery canceled")
	var lstatCalls atomic.Int32

	roots, issues := discoverFilesystemRoots(ctx, filesystemRootOperations{
		geteuid: func() int { return 0 },
		readDir: func(path string) ([]os.DirEntry, error) {
			if path != "/Users" {
				t.Errorf("ReadDir path = %q, want /Users", path)
			}
			cancel(cause)
			return nil, errors.New("read interrupted")
		},
		lstat: func(string) (os.FileInfo, error) {
			lstatCalls.Add(1)
			return nil, fs.ErrNotExist
		},
		userHomeDir: func() (string, error) { return "", errors.New("unexpected user home lookup") },
	})
	if context.Cause(ctx) != cause {
		t.Fatalf("context cause = %v, want exact cause %v", context.Cause(ctx), cause)
	}
	if len(roots) != 0 || len(issues) != 0 {
		t.Errorf("canceled discovery returned roots=%v issues=%+v", roots, issues)
	}
	if lstatCalls.Load() != 0 {
		t.Errorf("host I/O continued after home cancellation: lstat=%d", lstatCalls.Load())
	}
}

func TestFilesystemBaseRootDiscoveryStopsAfterCancellation(t *testing.T) {
	tests := []struct {
		name      string
		stop      func(context.CancelCauseFunc, *filesystemSource)
		wantError bool
	}{
		{
			name: "run context",
			stop: func(cancel context.CancelCauseFunc, _ *filesystemSource) {
				cancel(errors.New("run canceled during base root discovery"))
			},
			wantError: true,
		},
		{
			name: "last release",
			stop: func(_ context.CancelCauseFunc, source *filesystemSource) {
				source.Release("ide_automation")
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			request := filesystemRequest{
				interests: []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts},
				consumers: []sourceConsumer{{
					moduleName:          "ide_automation",
					filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts},
				}},
			}
			started := make(chan struct{})
			discoveryCause := make(chan error, 1)
			var walkCalls atomic.Int32
			source, _, err := newFilesystemSource(
				t.Context(),
				request,
				func(ctx context.Context) ([]string, []collection.FilesystemIssue) {
					close(started)
					<-ctx.Done()
					discoveryCause <- context.Cause(ctx)
					return nil, nil
				},
				func(context.Context, string, fs.WalkDirFunc) error {
					walkCalls.Add(1)
					return nil
				},
				1,
				filesystemIssueLimit,
			)
			if err != nil {
				t.Fatalf("newFilesystemSource() error = %v", err)
			}
			t.Cleanup(func() { _ = source.Close() })
			if err := source.Prepare(t.Context()); err != nil {
				t.Fatalf("Prepare() error = %v", err)
			}

			runCtx, cancel := context.WithCancelCause(t.Context())
			runResult := make(chan error, 1)
			go func() { runResult <- source.Run(runCtx) }()
			select {
			case <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("base root discovery did not start")
			}
			tt.stop(cancel, source)

			var cause error
			select {
			case cause = <-discoveryCause:
			case <-time.After(3 * time.Second):
				t.Fatal("base root discovery did not stop")
			}
			select {
			case runErr := <-runResult:
				if tt.wantError {
					if runErr != cause {
						t.Fatalf("Run() error = %v, want exact discovery cause %v", runErr, cause)
					}
				} else if runErr != nil {
					t.Fatalf("Run() error after last release = %v, want nil", runErr)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("Run() did not stop after base root discovery cancellation")
			}
			if walkCalls.Load() != 0 {
				t.Errorf("walk calls = %d, want zero", walkCalls.Load())
			}
		})
	}
}

func TestFilesystemRunChecksCancellationAfterEachRootDiscovery(t *testing.T) {
	newSource := func(
		t *testing.T,
		discover filesystemRootDiscovery,
	) (*filesystemSource, *atomic.Int32) {
		t.Helper()
		request := filesystemRequest{
			interests: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests},
			consumers: []sourceConsumer{{
				moduleName:          "npm_packages",
				filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests},
			}},
		}
		walkCalls := &atomic.Int32{}
		source, _, err := newFilesystemSource(
			t.Context(),
			request,
			discover,
			func(context.Context, string, fs.WalkDirFunc) error {
				walkCalls.Add(1)
				return nil
			},
			1,
			filesystemIssueLimit,
		)
		if err != nil {
			t.Fatalf("newFilesystemSource() error = %v", err)
		}
		t.Cleanup(func() { _ = source.Close() })
		if err := source.Prepare(t.Context()); err != nil {
			t.Fatalf("Prepare() error = %v", err)
		}
		return source, walkCalls
	}

	t.Run("base roots", func(t *testing.T) {
		runCtx, cancel := context.WithCancelCause(t.Context())
		cause := errors.New("base root discovery canceled")
		var npmDiscoveryCalls atomic.Int32
		source, walkCalls := newSource(t, func(context.Context) ([]string, []collection.FilesystemIssue) {
			cancel(cause)
			return []string{"/Users/analyst"}, []collection.FilesystemIssue{{Kind: collection.FilesystemIssueRootDiscovery}}
		})
		source.discoverNPMRoots = func(context.Context, []string) ([]string, []collection.FilesystemIssue) {
			npmDiscoveryCalls.Add(1)
			return []string{"/opt/homebrew/lib/node_modules"}, nil
		}

		if err := source.Run(runCtx); err != cause {
			t.Fatalf("Run() error = %v, want exact cause %v", err, cause)
		}
		if npmDiscoveryCalls.Load() != 0 || walkCalls.Load() != 0 || len(source.roots) != 0 {
			t.Errorf("Run used canceled base discovery: npm=%d walk=%d roots=%v", npmDiscoveryCalls.Load(), walkCalls.Load(), source.roots)
		}
		if got := source.byModule["npm_packages"].stats.issueCount; got != 0 {
			t.Errorf("Run retained %d issue(s) from canceled base discovery", got)
		}
	})

	t.Run("npm roots", func(t *testing.T) {
		runCtx, cancel := context.WithCancelCause(t.Context())
		cause := errors.New("npm root discovery canceled")
		source, walkCalls := newSource(t, func(context.Context) ([]string, []collection.FilesystemIssue) {
			return []string{"/Users/analyst"}, nil
		})
		source.discoverNPMRoots = func(context.Context, []string) ([]string, []collection.FilesystemIssue) {
			cancel(cause)
			return []string{"/opt/homebrew/lib/node_modules"}, []collection.FilesystemIssue{{Kind: collection.FilesystemIssueRootDiscovery}}
		}

		if err := source.Run(runCtx); err != cause {
			t.Fatalf("Run() error = %v, want exact cause %v", err, cause)
		}
		if walkCalls.Load() != 0 || len(source.roots) != 0 {
			t.Errorf("Run used canceled npm discovery: walk=%d roots=%v", walkCalls.Load(), source.roots)
		}
		if got := source.byModule["npm_packages"].stats.issueCount; got != 0 {
			t.Errorf("Run retained %d issue(s) from canceled npm discovery", got)
		}
	})
}

func TestFilesystemNPMRootDiscoveryStopsAfterLastRelease(t *testing.T) {
	request := filesystemRequest{
		interests: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests},
		consumers: []sourceConsumer{{
			moduleName:          "npm_packages",
			filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests},
		}},
	}
	var walkCalls atomic.Int32
	source, _, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{"/Users/analyst"}, nil },
		func(context.Context, string, fs.WalkDirFunc) error {
			walkCalls.Add(1)
			return nil
		},
		1,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	started := make(chan struct{})
	discoveryCause := make(chan error, 1)
	source.discoverNPMRoots = func(ctx context.Context, _ []string) ([]string, []collection.FilesystemIssue) {
		close(started)
		<-ctx.Done()
		discoveryCause <- context.Cause(ctx)
		return nil, nil
	}
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	runResult := make(chan error, 1)
	go func() { runResult <- source.Run(t.Context()) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("npm root discovery did not start")
	}
	source.Release("npm_packages")
	select {
	case cause := <-discoveryCause:
		if !errors.Is(cause, errFilesystemLastRelease) {
			t.Errorf("npm discovery cause = %v, want %v", cause, errFilesystemLastRelease)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("npm root discovery did not stop after the last release")
	}
	select {
	case err := <-runResult:
		if err != nil {
			t.Fatalf("Run() error after last release = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run() did not stop after npm root discovery cancellation")
	}
	if walkCalls.Load() != 0 {
		t.Errorf("walk calls = %d, want zero", walkCalls.Load())
	}
}

func TestDiscoverFilesystemRootsRejectsUnsafeNonRootHome(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular")
	writeFilesystemTestFile(t, regular)
	symlink := filepath.Join(dir, "symlink")
	if err := os.Symlink(dir, symlink); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}

	tests := []struct {
		name      string
		home      string
		wantError string
	}{
		{name: "final entry symlink", home: symlink, wantError: "user home is a symlink; target was not followed"},
		{name: "regular file", home: regular, wantError: "user home is not a directory"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			roots, issues := discoverFilesystemRoots(t.Context(), filesystemRootOperations{
				geteuid:     func() int { return 501 },
				readDir:     func(string) ([]os.DirEntry, error) { return nil, errors.ErrUnsupported },
				lstat:       os.Lstat,
				userHomeDir: func() (string, error) { return tt.home, nil },
			})
			if len(roots) != 0 || len(issues) != 1 {
				t.Fatalf("roots = %v, issues = %+v, want no roots and one issue", roots, issues)
			}
			if issues[0].Kind != collection.FilesystemIssueRootDiscovery || issues[0].Path != tt.home || issues[0].Error != tt.wantError {
				t.Errorf("root discovery issue = %+v, want path %q and error %q", issues[0], tt.home, tt.wantError)
			}
		})
	}
}

func TestDiscoverFilesystemRootsRejectsRootHomeSymlink(t *testing.T) {
	dir := t.TempDir()
	symlink := filepath.Join(dir, "root_home")
	if err := os.Symlink(dir, symlink); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}

	roots, issues := discoverFilesystemRoots(t.Context(), filesystemRootOperations{
		geteuid: func() int { return 0 },
		readDir: func(string) ([]os.DirEntry, error) {
			return []os.DirEntry{}, nil
		},
		lstat: func(path string) (os.FileInfo, error) {
			if path != "/var/root" {
				t.Errorf("Lstat path = %q, want /var/root", path)
			}
			return os.Lstat(symlink)
		},
		userHomeDir: func() (string, error) { return "", errors.ErrUnsupported },
	})
	if len(roots) != 0 || len(issues) != 1 {
		t.Fatalf("roots = %v, issues = %+v, want no roots and one issue", roots, issues)
	}
	if issues[0].Error != "root home is a symlink; target was not followed" {
		t.Errorf("root discovery issue = %+v", issues[0])
	}
}

func TestDiscoverFilesystemRootsReportsIncompleteRootDiscovery(t *testing.T) {
	file := filepath.Join(t.TempDir(), "not_a_directory")
	writeFilesystemTestFile(t, file)
	fileInfo, err := os.Stat(file)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	readErr := errors.New("users unavailable")
	roots, issues := discoverFilesystemRoots(t.Context(), filesystemRootOperations{
		geteuid: func() int { return 0 },
		readDir: func(string) ([]os.DirEntry, error) {
			return nil, readErr
		},
		lstat:       func(string) (os.FileInfo, error) { return fileInfo, nil },
		userHomeDir: func() (string, error) { return "", errors.ErrUnsupported },
	})
	if len(roots) != 0 || len(issues) != 2 {
		t.Fatalf("roots = %v, issues = %+v, want no roots and two issues", roots, issues)
	}
	if issues[0].Kind != collection.FilesystemIssueRootDiscovery || issues[1].Error != "root home is not a directory" {
		t.Errorf("root discovery issues = %+v", issues)
	}
}

func TestNewFilesystemSourceRejectsUnsupportedInterest(t *testing.T) {
	request := filesystemTestRequest("invalid_interest")
	request.interests = []collection.FilesystemInterest{collection.FilesystemInterest(255)}
	request.consumers[0].filesystemInterests = slices.Clone(request.interests)
	_, _, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return nil, nil },
		filesystemTestWalkDir,
		1,
		1,
	)
	if err == nil {
		t.Fatal("newFilesystemSource() error = nil, want unsupported-interest error")
	}
}

func TestFilesystemTimelineRoutesEveryInScopeEntryAndKeepsBoundaries(t *testing.T) {
	root := t.TempDir()
	keptDirectory := filepath.Join(root, "kept")
	keptFile := filepath.Join(keptDirectory, "file")
	excludedDirectory := filepath.Join(root, "excluded")
	excludedFile := filepath.Join(excludedDirectory, "hidden")
	writeFilesystemTestFile(t, keptFile)
	writeFilesystemTestFile(t, excludedFile)

	request := filesystemRequest{
		interests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline},
		consumers: []sourceConsumer{{
			moduleName:          "filesystem_timeline",
			filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline},
		}},
	}
	var rootDiscoveryCalls atomic.Int32
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) {
			rootDiscoveryCalls.Add(1)
			t.Error("timeline-only run unexpectedly discovered user roots")
			return nil, nil
		},
		func(_ context.Context, path string, fn fs.WalkDirFunc) error {
			if path != string(filepath.Separator) {
				t.Fatalf("walk root = %q, want /", path)
			}
			return filepath.WalkDir(root, func(visited string, entry fs.DirEntry, walkErr error) error {
				mapped := visited
				if visited == root {
					mapped = string(filepath.Separator)
				}
				return fn(mapped, entry, walkErr)
			})
		},
		8,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	source.discoverTimelineScope = func(context.Context) (filesystemTimelineScope, []collection.FilesystemIssue) {
		return filesystemTimelineScope{boundaries: map[string]filesystemTimelineBoundaryKind{
			excludedDirectory: filesystemTimelineBoundaryMount,
		}}, nil
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	resultChannel := consumeFilesystem(t, handles["filesystem_timeline"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	result := receiveFilesystemResult(t, resultChannel)
	if result.err != nil {
		t.Fatalf("Consume() error = %v", result.err)
	}
	if rootDiscoveryCalls.Load() != 0 {
		t.Errorf("user-root discovery calls = %d, want 0", rootDiscoveryCalls.Load())
	}
	gotPaths := filesystemCandidatePaths(result.candidates)
	wantPaths := []string{string(filepath.Separator), excludedDirectory, keptDirectory, keptFile}
	slices.Sort(gotPaths)
	slices.Sort(wantPaths)
	if !slices.Equal(gotPaths, wantPaths) {
		t.Errorf("timeline paths = %v, want %v", gotPaths, wantPaths)
	}
	if slices.Contains(gotPaths, excludedFile) {
		t.Errorf("timeline unexpectedly routed excluded descendant %q", excludedFile)
	}
	if result.summary.MountBoundariesNotDescended != 1 || result.summary.FirmlinkDuplicatesNotDescended != 0 {
		t.Errorf("boundary counters = %+v, want one mount boundary", result.summary)
	}
	if len(result.coverageErrors) != 0 {
		t.Errorf("coverage errors = %+v, want none for expected scope boundaries", result.coverageErrors)
	}
	for _, candidate := range result.candidates {
		if got := candidate.Interests(); !slices.Equal(got, []collection.FilesystemInterest{collection.FilesystemInterestTimeline}) {
			t.Errorf("candidate %q interests = %v, want timeline", candidate.Path(), got)
		}
	}
}

func TestFilesystemTimelineInterestStaysOnEveryPartition(t *testing.T) {
	baseRoot, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Both configured partitions use a symlinked ancestor, as /var/root does
	// on Darwin. Timeline paths must use the non-symlink spelling exactly once.
	aliasParent := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(filepath.Dir(baseRoot), aliasParent); err != nil {
		t.Fatal(err)
	}
	aliasRoot := filepath.Join(aliasParent, filepath.Base(baseRoot))
	npmRoot := filepath.Join(baseRoot, "project", "node_modules")
	packagePath := filepath.Join(npmRoot, "package")
	taskPath := filepath.Join(baseRoot, "tasks.json")
	writeFilesystemTestFile(t, filepath.Join(packagePath, "package.json"))
	writeFilesystemTestFile(t, taskPath)

	request := filesystemRequest{
		interests: []collection.FilesystemInterest{
			collection.FilesystemInterestNPMManifests,
			collection.FilesystemInterestIDEArtifacts,
			collection.FilesystemInterestTimeline,
		},
		consumers: []sourceConsumer{
			{moduleName: "npm_packages", filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests}},
			{moduleName: "ide_automation", filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts}},
			{moduleName: "filesystem_timeline", filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline}},
		},
	}
	visits := make(map[string]int)
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) {
			return []string{aliasRoot, baseRoot}, nil
		},
		func(_ context.Context, root string, fn fs.WalkDirFunc) error {
			if root == string(filepath.Separator) {
				if err := fn(root, filesystemTestDirEntry{name: root, typeMode: fs.ModeDir}, nil); err != nil {
					return err
				}
				result := fn(baseRoot, filesystemTestDirEntry{name: filepath.Base(baseRoot), typeMode: fs.ModeDir}, nil)
				if !errors.Is(result, filepath.SkipDir) {
					t.Errorf("parent partition callback = %v, want SkipDir", result)
				}
				return nil
			}
			return filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
				visits[path]++
				return fn(path, entry, walkErr)
			})
		},
		16,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	source.discoverNPMRoots = func(context.Context, []string) ([]string, []collection.FilesystemIssue) {
		return []string{filepath.Join(aliasRoot, "project", "node_modules"), npmRoot}, nil
	}
	source.discoverTimelineScope = func(context.Context) (filesystemTimelineScope, []collection.FilesystemIssue) {
		return filesystemTimelineScope{}, nil
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	timelineResult := consumeFilesystem(t, handles["filesystem_timeline"])
	npmResult := consumeFilesystem(t, handles["npm_packages"])
	ideResult := consumeFilesystem(t, handles["ide_automation"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	timeline := receiveFilesystemResult(t, timelineResult)
	npm := receiveFilesystemResult(t, npmResult)
	ide := receiveFilesystemResult(t, ideResult)
	if timeline.err != nil || npm.err != nil || ide.err != nil {
		t.Fatalf("Consume() errors: timeline=%v npm=%v IDE=%v", timeline.err, npm.err, ide.err)
	}

	timelineMask := filesystemInterestBit(collection.FilesystemInterestTimeline)
	npmMask := filesystemInterestBit(collection.FilesystemInterestNPMManifests)
	ideMask := filesystemInterestBit(collection.FilesystemInterestIDEArtifacts)
	wantMasks := map[string]uint8{
		string(filepath.Separator): timelineMask,
		baseRoot:                   timelineMask | npmMask | ideMask,
		npmRoot:                    timelineMask | npmMask,
	}
	if len(source.rootInterestMasks) != len(wantMasks) {
		t.Errorf("partition masks = %v, want only canonical roots %v", source.rootInterestMasks, wantMasks)
	}
	for root, want := range wantMasks {
		if got := source.rootInterestMasks[root]; got != want {
			t.Errorf("root %q mask = %08b, want %08b", root, got, want)
		}
	}
	paths := filesystemCandidatePaths(timeline.candidates)
	if !slices.Contains(paths, baseRoot) || !slices.Contains(paths, npmRoot) || !slices.Contains(paths, packagePath) {
		t.Errorf("timeline paths = %v, want base, npm root, and package paths", paths)
	}
	if got := filesystemCandidatePaths(npm.candidates); !slices.Equal(got, []string{packagePath}) {
		t.Errorf("npm paths = %v, want package path only", got)
	}
	if got := filesystemCandidatePaths(ide.candidates); !slices.Equal(got, []string{taskPath}) {
		t.Errorf("IDE paths = %v, want %v", got, []string{taskPath})
	}
	if visits[taskPath] != 1 || visits[packagePath] != 1 {
		t.Errorf("content visit counts = task:%d package:%d, want one each", visits[taskPath], visits[packagePath])
	}
}

func TestFilesystemTimelineStreamsEveryCoverageErrorPastSummaryLimit(t *testing.T) {
	request := filesystemRequest{
		interests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline},
		consumers: []sourceConsumer{{
			moduleName:          "filesystem_timeline",
			filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline},
		}},
	}
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return nil, nil },
		func(_ context.Context, root string, fn fs.WalkDirFunc) error {
			if err := fn(root, filesystemTestDirEntry{name: root, typeMode: fs.ModeDir}, nil); err != nil {
				return err
			}
			for index := 0; index < 3; index++ {
				path := filepath.Join(root, "failed", string(rune('a'+index)))
				if err := fn(path, nil, errors.New("read failure")); err != nil {
					return err
				}
			}
			return nil
		},
		2,
		1,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	source.discoverTimelineScope = func(context.Context) (filesystemTimelineScope, []collection.FilesystemIssue) {
		return filesystemTimelineScope{}, nil
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	resultChannel := consumeFilesystem(t, handles["filesystem_timeline"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	result := receiveFilesystemResult(t, resultChannel)
	if result.err != nil {
		t.Fatalf("Consume() error = %v", result.err)
	}
	if len(result.coverageErrors) != 3 {
		t.Errorf("streamed coverage errors = %d, want 3", len(result.coverageErrors))
	}
	if result.summary.IssueCount != 3 || len(result.summary.Issues) != 1 || !result.summary.IssuesTruncated {
		t.Errorf("summary = %+v, want exact count 3 and one retained issue", result.summary)
	}
}

func TestFilesystemTimelineWalkCoverageKeepsObservedDirectory(t *testing.T) {
	failedDirectory := t.TempDir()
	metadata, mode, err := lstatFilesystemCandidate(failedDirectory)
	if err != nil {
		t.Fatalf("lstatFilesystemCandidate() error = %v", err)
	}
	entry := filesystemBulkDirEntry{
		name:      filepath.Base(failedDirectory),
		entryType: mode,
		metadata:  metadata,
	}
	request := filesystemRequest{
		interests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline},
		consumers: []sourceConsumer{{
			moduleName:          "filesystem_timeline",
			filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline},
		}},
	}
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return nil, nil },
		func(_ context.Context, root string, fn fs.WalkDirFunc) error {
			if err := fn(root, filesystemTestDirEntry{name: root, typeMode: fs.ModeDir}, nil); err != nil {
				return err
			}
			if err := fn(failedDirectory, entry, nil); err != nil {
				return err
			}
			return fn(failedDirectory, entry, fs.ErrPermission)
		},
		4,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	source.discoverTimelineScope = func(context.Context) (filesystemTimelineScope, []collection.FilesystemIssue) {
		return filesystemTimelineScope{}, nil
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	resultChannel := consumeFilesystem(t, handles["filesystem_timeline"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	result := receiveFilesystemResult(t, resultChannel)
	if result.err != nil {
		t.Fatalf("Consume() error = %v", result.err)
	}
	if len(result.coverageErrors) != 1 {
		t.Fatalf("coverage errors = %d, want 1", len(result.coverageErrors))
	}
	candidate, ok := result.coverageErrors[0].Candidate()
	if !ok || candidate.Path() != failedDirectory || candidate.Metadata().Source() != "lstat" {
		t.Errorf("coverage candidate = (%+v, %v), want observed directory %q", candidate, ok, failedDirectory)
	}
	if got := filesystemCandidatePaths(result.candidates); !slices.Equal(got, []string{string(filepath.Separator), failedDirectory}) {
		t.Errorf("candidate paths = %v, want the directory emitted once", got)
	}
}

func TestFilesystemTimelineStreamsWalkFailureAtObservedBoundary(t *testing.T) {
	request := filesystemRequest{
		interests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline},
		consumers: []sourceConsumer{{
			moduleName:          "filesystem_timeline",
			filesystemInterests: []collection.FilesystemInterest{collection.FilesystemInterestTimeline},
		}},
	}
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) { return nil, nil },
		func(_ context.Context, root string, fn fs.WalkDirFunc) error {
			return fn(root, nil, fs.ErrPermission)
		},
		2,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	source.discoverTimelineScope = func(context.Context) (filesystemTimelineScope, []collection.FilesystemIssue) {
		return filesystemTimelineScope{boundaries: map[string]filesystemTimelineBoundaryKind{
			string(filepath.Separator): filesystemTimelineBoundaryMount,
		}}, nil
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	resultChannel := consumeFilesystem(t, handles["filesystem_timeline"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v, want partial coverage only", err)
	}
	result := receiveFilesystemResult(t, resultChannel)
	if result.err != nil {
		t.Fatalf("Consume() error = %v", result.err)
	}
	if len(result.coverageErrors) != 1 {
		t.Fatalf("coverage errors = %d, want one boundary walk failure", len(result.coverageErrors))
	}
	issue := result.coverageErrors[0].Issue()
	if issue.Kind != collection.FilesystemIssueWalk || issue.Path != string(filepath.Separator) || issue.Error != fs.ErrPermission.Error() {
		t.Errorf("coverage issue = %+v, want walk failure for /", issue)
	}
	if _, ok := result.coverageErrors[0].Candidate(); ok {
		t.Error("boundary open failure unexpectedly has a candidate")
	}
	if result.summary.IssueCount != 1 || result.summary.MountBoundariesNotDescended != 0 {
		t.Errorf("summary = %+v, want one issue and no observed boundary count", result.summary)
	}
}

func TestFilesystemTimelineDoesNotStreamNarrowInterestDiscoveryFailure(t *testing.T) {
	discoveryIssue := collection.FilesystemIssue{
		Kind:  collection.FilesystemIssueRootDiscovery,
		Path:  "/Users",
		Error: "user-root discovery failed",
	}
	request := filesystemRequest{
		interests: []collection.FilesystemInterest{
			collection.FilesystemInterestIDEArtifacts,
			collection.FilesystemInterestTimeline,
		},
		consumers: []sourceConsumer{{
			moduleName: "combined",
			filesystemInterests: []collection.FilesystemInterest{
				collection.FilesystemInterestIDEArtifacts,
				collection.FilesystemInterestTimeline,
			},
		}},
	}
	source, handles, err := newFilesystemSource(
		t.Context(),
		request,
		func(context.Context) ([]string, []collection.FilesystemIssue) {
			return nil, []collection.FilesystemIssue{discoveryIssue}
		},
		func(_ context.Context, root string, fn fs.WalkDirFunc) error {
			return fn(root, filesystemTestDirEntry{name: root, typeMode: fs.ModeDir}, nil)
		},
		4,
		filesystemIssueLimit,
	)
	if err != nil {
		t.Fatalf("newFilesystemSource() error = %v", err)
	}
	source.discoverTimelineScope = func(context.Context) (filesystemTimelineScope, []collection.FilesystemIssue) {
		return filesystemTimelineScope{}, nil
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	resultChannel := consumeFilesystem(t, handles["combined"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	result := receiveFilesystemResult(t, resultChannel)
	if result.err != nil {
		t.Fatalf("Consume() error = %v", result.err)
	}
	if len(result.coverageErrors) != 0 {
		t.Errorf("coverage errors = %+v, want none for an IDE-only discovery failure", result.coverageErrors)
	}
	if result.summary.IssueCount != 1 || len(result.summary.Issues) != 1 || result.summary.Issues[0] != discoveryIssue {
		t.Errorf("summary issues = %+v, want retained IDE discovery issue", result.summary)
	}
}

func filesystemTestRequest(moduleNames ...string) filesystemRequest {
	interest := collection.FilesystemInterestIDEArtifacts
	request := filesystemRequest{interests: []collection.FilesystemInterest{interest}}
	for _, moduleName := range moduleNames {
		request.consumers = append(request.consumers, sourceConsumer{
			moduleName:          moduleName,
			filesystemInterests: []collection.FilesystemInterest{interest},
		})
	}
	return request
}

func writeFilesystemTestFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll(%q) error = %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", path, err)
	}
}

func consumeFilesystem(t *testing.T, handle collection.FilesystemHandle) <-chan filesystemConsumeResult {
	t.Helper()
	return consumeFilesystemWithExclusions(t, handle, false)
}

// consumeFilesystemWithExclusions consumes handle. With takeExclusions, it
// sets the Exclusion callback; without it, the summary counts them.
func consumeFilesystemWithExclusions(t *testing.T, handle collection.FilesystemHandle, takeExclusions bool) <-chan filesystemConsumeResult {
	t.Helper()
	result := make(chan filesystemConsumeResult, 1)
	go func() {
		var candidates []collection.FilesystemCandidate
		var coverageErrors []collection.FilesystemCoverageError
		var exclusions []collection.Exclusion
		callbacks := collection.FilesystemCallbacks{
			Candidate: func(candidate collection.FilesystemCandidate) error {
				candidates = append(candidates, candidate)
				return nil
			},
			CoverageError: func(coverageError collection.FilesystemCoverageError) error {
				coverageErrors = append(coverageErrors, coverageError)
				return nil
			},
		}
		if takeExclusions {
			callbacks.Exclusion = func(exclusion collection.Exclusion) error {
				exclusions = append(exclusions, exclusion)
				return nil
			}
		}
		summary, err := handle.Consume(t.Context(), callbacks)
		result <- filesystemConsumeResult{
			candidates:     candidates,
			coverageErrors: coverageErrors,
			exclusions:     exclusions,
			summary:        summary,
			err:            err,
		}
	}()
	return result
}

func receiveFilesystemResult(t *testing.T, result <-chan filesystemConsumeResult) filesystemConsumeResult {
	t.Helper()
	select {
	case got := <-result:
		return got
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for filesystem consumer")
		return filesystemConsumeResult{}
	}
}

func waitForFilesystemBackpressure(t *testing.T, backpressure <-chan struct{}) {
	t.Helper()
	select {
	case <-backpressure:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for filesystem backpressure")
	}
}

func filesystemCandidatePaths(candidates []collection.FilesystemCandidate) []string {
	paths := make([]string, len(candidates))
	for index, candidate := range candidates {
		paths[index] = candidate.Path()
	}
	return paths
}
