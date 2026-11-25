// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
	"golang.org/x/sys/unix"
)

// parseLastCoreHooksPathFromBytes is test-only scaffolding: production parses config via the streaming
// parseLastCoreHooksPathFromFile. It reimplements only the line-reading loop, reusing the shared
// production helpers (splitConfigContinuation, coreHooksPathParseState, st.consume, maxConfigLineBytes)
// so the [core] hooksPath state machine under test is exactly the one production uses.
func parseLastCoreHooksPathFromBytes(data []byte) (raw string, defined bool, configError bool) {
	var st coreHooksPathParseState
	var logical []byte
	var inContinuation bool
	for len(data) > 0 {
		var line []byte
		var hasNewline bool
		line, data, hasNewline = bytes.Cut(data, []byte{'\n'})
		line = bytes.TrimSuffix(line, []byte{'\r'})
		part, continued := splitConfigContinuation(line, hasNewline, inContinuation)
		if len(logical)+len(part) > maxConfigLineBytes {
			st.markConfigError()
			logical = logical[:0]
			inContinuation = false
			continue
		}
		if inContinuation || continued {
			logical = append(logical, part...)
			if continued {
				inContinuation = true
				continue
			}
			st.consume(logical, "")
			logical = logical[:0]
			inContinuation = false
			continue
		}
		st.consume(part, "")
	}
	if inContinuation {
		st.consume(logical, "")
	}
	return st.raw, st.defined, st.configError
}

func TestCommonGitDir(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	base := filepath.Join(root, "repo", ".git")
	wt := filepath.Join(base, "worktrees", "mywt")
	got := commonGitDir(wt)
	if got != filepath.Clean(base) {
		t.Fatalf("commonGitDir(%q) = %q, want %q", wt, got, filepath.Clean(base))
	}
	plain := filepath.Join(root, "other", ".git")
	if commonGitDir(plain) != filepath.Clean(plain) {
		t.Fatalf("commonGitDir should leave non-worktree paths unchanged")
	}
	// Path contains ".git/worktrees" as substring but is not .../.git/worktrees/<id>
	decoy := filepath.Join(root, "fake", ".git", "worktrees-backup")
	if got := commonGitDir(decoy); got != filepath.Clean(decoy) {
		t.Fatalf("commonGitDir(%q) = %q, should not rewrite non-admin paths", decoy, got)
	}
	// ".git/worktrees" without an <id> level: Base(parent)=".git" ≠ "worktrees", no rewrite.
	noID := filepath.Join(root, "repo2", ".git", "worktrees")
	if got := commonGitDir(noID); got != filepath.Clean(noID) {
		t.Fatalf("commonGitDir(%q) = %q, should not rewrite worktrees dir itself", noID, got)
	}
}

func TestGitHooksPlan(t *testing.T) {
	plan := (gitHooksModule{}).Plan()
	want := []collection.FilesystemInterest{collection.FilesystemInterestGitHooks}
	if !slices.Equal(plan.Filesystem, want) {
		t.Fatalf("Plan().Filesystem = %v, want %v", plan.Filesystem, want)
	}
	if len(plan.UnifiedLog) != 0 || len(plan.Lazy) != 0 {
		t.Fatalf("Plan() has unrelated requirements: %+v", plan)
	}
}

func TestGitHooksStreamRequiresSharedFilesystemHandle(t *testing.T) {
	// The status record reads the system config: keep the host files out of the test.
	isolateGitHooksConfigScopes(t)
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{
		gitHooksModuleName: (gitHooksModule{}).Plan(),
	})
	if err != nil {
		t.Fatal(err)
	}
	run := collection.NewRun(
		collection.NewSnapshot("test-collection", time.Unix(1, 0).UTC(), "test-host"),
		plans,
	)
	var records []types.Record
	err = (gitHooksModule{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	if err == nil {
		t.Fatal("Stream() error = nil, want unavailable shared-filesystem error")
	}
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	if len(records) != 2 || records[0].Data["record_kind"] != collection.ErrorRecordKind {
		t.Fatalf("Stream() records = %#v, want one collection_error and the status", records)
	}
	status := records[1]
	if status.Data["termination"] != collection.TerminationFailed || status.Data["partial"] != true {
		t.Fatalf("status = %v, want a failed partial collection_status", status.Data)
	}
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if !strings.HasPrefix(sourceErrors["filesystem"], "acquire: ") {
		t.Fatalf("source_errors = %v, want the acquire error", status.Data["source_errors"])
	}
	if got := status.Data["default_git_install"]; got != gitHooksInstallAppleCLT {
		t.Fatalf("default_git_install = %v, want %q on the failure status record", got, gitHooksInstallAppleCLT)
	}
}

func TestGitHooksStatusReportsParserFailures(t *testing.T) {
	t.Parallel()
	stats := &gitHooksStats{}
	stats.observeEmittedRecord(types.Record{Data: map[string]any{
		"record_kind":                      "repository",
		"hooks_read_error_count":           2,
		"hooks_dir_read_error_count":       3,
		"modules_walk_error_count":         4,
		"core_hooks_path_config_truncated": true,
		"core_hooks_path_config_error":     true,
		"commondir_error":                  "cannot read commondir",
	}})
	stats.observeEmittedRecord(types.Record{Data: map[string]any{
		"record_kind":   "hook",
		"read_error":    "cannot read shared hook",
		"not_directory": true,
	}})
	stats.observeEmittedRecord(types.Record{Data: map[string]any{
		"record_kind":   "hook",
		"not_directory": true,
	}})
	stats.observeEmittedRecord(types.Record{Data: map[string]any{
		"record_kind":     "hook",
		"repository_path": "/repo",
		"entry_file": map[string]any{
			"symlink_target_error": "cannot read link text",
		},
	}})

	var status types.Record
	st := collection.NewStatus(collection.StatusEnvelope{Module: gitHooksModuleName, Category: gitHooksCategory}, func(record types.Record) error {
		status = record
		return nil
	})
	addGitHooksStatus(st, stats)
	if err := st.Finish(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]any{
		"evidence_emitted":         4,
		"repositories_emitted":     1,
		"hooks_emitted":            3,
		"parser_errors":            15,
		"hook_read_errors":         2,
		"hook_directory_errors":    3,
		"modules_walk_errors":      4,
		"config_truncated_skipped": 1,
		"config_errors":            1,
		"commondir_errors":         1,
		"shared_hook_read_errors":  2,
		"hook_symlink_read_errors": 1,
		"partial":                  true,
	} {
		if got := status.Data[key]; got != want {
			t.Errorf("status[%q] = %v, want %v", key, got, want)
		}
	}
}

func TestGitHooksStreamPreservesRepositoryObservationAndSourceStatus(t *testing.T) {
	root := filepath.Join(t.TempDir(), "scan")
	gitDir := filepath.Join(root, "repo", ".git")
	if err := os.MkdirAll(filepath.Join(gitDir, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "hooks", "pre-commit"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	isolateGitHooksConfigScopes(t)
	candidate := newGitHooksTestCandidate(t, root, gitDir, "bulk observation warning")
	summary := collection.FilesystemSummary{
		Roots: []string{root}, SourceEntries: 9, SourceDirectories: 4, RoutedCandidates: 1,
		PrunedDirectories: 2, QueueCapacity: 64, BackpressureEvents: 1, BackpressureDuration: 2 * time.Millisecond,
		IssueCount: 1, Issues: []collection.FilesystemIssue{{Kind: collection.FilesystemIssueStat, Path: gitDir, Error: "bulk observation warning"}},
	}
	run := newGitHooksTestRunWithHandle(t, &fakeGitHooksFilesystemHandle{
		candidates: []collection.FilesystemCandidate{candidate}, summary: summary,
	})
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	repository := theRepoRecord(t, records)
	observation, ok := repository.Data["filesystem_observation"].(map[string]any)
	if !ok {
		t.Fatalf("filesystem_observation = %T, want map", repository.Data["filesystem_observation"])
	}
	if observation["path"] != gitDir || observation["observation_error"] != "bulk observation warning" {
		t.Fatalf("filesystem_observation = %v", observation)
	}
	if repository.Hostname != "test-host" {
		t.Fatalf("repository hostname = %q, want snapshot hostname", repository.Hostname)
	}
	for _, record := range records {
		if record.Data["record_kind"] == "hook" {
			if _, exists := record.Data["filesystem_observation"]; exists {
				t.Fatalf("hook detail repeats repository-seed observation: %v", record.Data)
			}
		}
	}
	status := findRecordByType(t, records, "collection_status")
	for key, want := range map[string]any{
		"source_entries": 9, "source_directories": 4, "routed_candidates": 1,
		"candidates_count": 1, "repositories_emitted": 1, "hooks_emitted": 1,
		"observation_errors": 1, "source_issue_count": 1, "partial": true,
	} {
		if got := status.Data[key]; got != want {
			t.Errorf("status[%q] = %v, want %v", key, got, want)
		}
	}
}

func TestGitHooksStreamPreservesResolveErrorObservationAndCounts(t *testing.T) {
	// The status record reads the system config: keep the host files out of the test.
	isolateGitHooksConfigScopes(t)
	root := filepath.Join(t.TempDir(), "scan")
	workTree := filepath.Join(root, "repo")
	if err := os.MkdirAll(workTree, 0o755); err != nil {
		t.Fatal(err)
	}
	gitEntry := filepath.Join(workTree, ".git")
	if err := os.WriteFile(gitEntry, []byte("gitdir: ../missing.git\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	candidate := newGitHooksTestCandidate(t, root, gitEntry, "bulk metadata incomplete")
	run := newGitHooksTestRunWithHandle(t, &fakeGitHooksFilesystemHandle{
		candidates: []collection.FilesystemCandidate{candidate},
		summary: collection.FilesystemSummary{
			Roots: []string{root}, RoutedCandidates: 1, QueueCapacity: 64,
		},
	})
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if got := len(recordsByType(records, "repository")); got != 0 {
		t.Fatalf("repository records = %d, want 0", got)
	}
	if got := len(recordsByType(records, "hook")); got != 0 {
		t.Fatalf("hook records = %d, want 0", got)
	}
	resolveRecords := recordsByType(records, "repo_resolve_error")
	if len(resolveRecords) != 1 {
		t.Fatalf("resolve-error records = %d, want 1", len(resolveRecords))
	}
	observation, ok := resolveRecords[0].Data["filesystem_observation"].(map[string]any)
	if !ok {
		t.Fatalf("filesystem_observation = %T, want map", resolveRecords[0].Data["filesystem_observation"])
	}
	if want := candidate.ObservationData(); !reflect.DeepEqual(observation, want) {
		t.Fatalf("filesystem_observation = %#v, want %#v", observation, want)
	}

	statusRecords := recordsByType(records, "collection_status")
	if len(statusRecords) != 1 {
		t.Fatalf("collection-status records = %d, want 1", len(statusRecords))
	}
	for key, want := range map[string]any{
		"candidates_count":                1,
		"evidence_emitted":                1,
		"repositories_emitted":            0,
		"hooks_emitted":                   0,
		"resolve_errors":                  1,
		"observation_errors":              1,
		"duplicate_repositories_excluded": 0,
		"partial":                         true,
	} {
		if got := statusRecords[0].Data[key]; got != want {
			t.Errorf("status[%q] = %v, want %v", key, got, want)
		}
	}
}

func TestGitHooksStreamDeduplicatesRepeatedCandidate(t *testing.T) {
	root := filepath.Join(t.TempDir(), "scan")
	gitDir := filepath.Join(root, "repo", ".git")
	if err := os.MkdirAll(filepath.Join(gitDir, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "hooks", "pre-commit"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	isolateGitHooksConfigScopes(t)
	candidate := newGitHooksTestCandidate(t, root, gitDir, "")
	run := newGitHooksTestRunWithHandle(t, &fakeGitHooksFilesystemHandle{
		candidates: []collection.FilesystemCandidate{candidate, candidate},
		summary: collection.FilesystemSummary{
			Roots: []string{root}, RoutedCandidates: 2, QueueCapacity: 64,
		},
	})
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if got := len(recordsByType(records, "repository")); got != 1 {
		t.Fatalf("repository records = %d, want 1", got)
	}
	if got := len(recordsByType(records, "hook")); got != 1 {
		t.Fatalf("hook records = %d, want 1", got)
	}
	excluded := recordsByType(records, collection.ExcludedRecordKind)
	if len(excluded) != 1 || excluded[0].Data["path"] != gitDir || excluded[0].SourcePath != gitDir ||
		excluded[0].Data["reason"] == "" {
		t.Fatalf("excluded_entry records = %#v, want one for the duplicate .git entry", excluded)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	statusRecords := recordsByType(records, "collection_status")
	if len(statusRecords) != 1 {
		t.Fatalf("collection-status records = %d, want 1", len(statusRecords))
	}
	for key, want := range map[string]any{
		"routed_candidates":               2,
		"candidates_count":                2,
		"evidence_emitted":                2,
		"repositories_emitted":            1,
		"hooks_emitted":                   1,
		"resolve_errors":                  0,
		"duplicate_repositories_excluded": 1,
		"partial":                         false,
	} {
		if got := statusRecords[0].Data[key]; got != want {
			t.Errorf("status[%q] = %v, want %v", key, got, want)
		}
	}
}

func TestGitHooksStreamResolvesRoutedGitDirectorySymlink(t *testing.T) {
	root := filepath.Join(t.TempDir(), "scan")
	workTree := filepath.Join(root, "repo")
	if err := os.MkdirAll(workTree, 0o755); err != nil {
		t.Fatal(err)
	}
	targetGitDir := filepath.Join(t.TempDir(), "repository-metadata")
	if err := os.MkdirAll(filepath.Join(targetGitDir, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetGitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hookBody := []byte("#!/bin/sh\necho linked\n")
	if err := os.WriteFile(filepath.Join(targetGitDir, "hooks", "pre-commit"), hookBody, 0o755); err != nil {
		t.Fatal(err)
	}
	gitEntry := filepath.Join(workTree, ".git")
	if err := os.Symlink(targetGitDir, gitEntry); err != nil {
		t.Fatal(err)
	}
	isolateGitHooksConfigScopes(t)
	candidate := newGitHooksTestCandidate(t, root, gitEntry, "")
	run := newGitHooksTestRunWithHandle(t, &fakeGitHooksFilesystemHandle{
		candidates: []collection.FilesystemCandidate{candidate},
		summary: collection.FilesystemSummary{
			Roots:            []string{root},
			SourceEntries:    2,
			RoutedCandidates: 1,
			SymlinksExcluded: 1,
			QueueCapacity:    64,
		},
	})
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	repository := theRepoRecord(t, records)
	if got, _ := repository.Data["git_dir"].(string); got != canonicalRealPath(targetGitDir) {
		t.Fatalf("git_dir = %q, want resolved target %q", got, canonicalRealPath(targetGitDir))
	}
	observation, ok := repository.Data["filesystem_observation"].(map[string]any)
	if !ok {
		t.Fatalf("filesystem_observation = %T, want map", repository.Data["filesystem_observation"])
	}
	if want := candidate.ObservationData(); !reflect.DeepEqual(observation, want) {
		t.Fatalf("filesystem_observation = %#v, want %#v", observation, want)
	}
	assertHookSHA(t, records, repository, "pre-commit", sha1Hex(hookBody))
	statusRecords := recordsByType(records, "collection_status")
	if len(statusRecords) != 1 {
		t.Fatalf("collection-status records = %d, want 1", len(statusRecords))
	}
	if got := statusRecords[0].Data["symlinks_excluded"]; got != 1 {
		t.Errorf("symlinks_excluded = %v, want 1", got)
	}
	if got := statusRecords[0].Data["partial"]; got != false {
		t.Errorf("partial = %v, want false for an intentional symlink boundary", got)
	}
}

func TestGitHooksStreamRejectsReplacedQueuedGitEntry(t *testing.T) {
	root := filepath.Join(t.TempDir(), "scan")
	gitDir := filepath.Join(root, "repo", ".git")
	if err := os.MkdirAll(filepath.Join(gitDir, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/observed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	candidate := newGitHooksTestCandidate(t, root, gitDir, "")

	observedGitDir := gitDir + ".observed"
	if err := os.Rename(gitDir, observedGitDir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(gitDir, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/replacement\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "hooks", "pre-commit"), []byte("#!/bin/sh\necho replacement\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	isolateGitHooksConfigScopes(t)
	run := newGitHooksTestRunWithHandle(t, &fakeGitHooksFilesystemHandle{
		candidates: []collection.FilesystemCandidate{candidate},
		summary: collection.FilesystemSummary{
			Roots: []string{root}, RoutedCandidates: 1, QueueCapacity: 64,
		},
	})
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if got := len(recordsByType(records, "repository")); got != 0 {
		t.Fatalf("repository records = %d, want 0 for a replacement seed", got)
	}
	if got := len(recordsByType(records, "hook")); got != 0 {
		t.Fatalf("hook records = %d, want 0 for a replacement seed", got)
	}
	resolve := findRecordByType(t, records, "repo_resolve_error")
	if got := resolve.Data["resolve_stage"]; got != "git_entry_integrity" {
		t.Fatalf("resolve_stage = %v, want git_entry_integrity", got)
	}
	if got := resolve.Data["integrity_error"]; got != true {
		t.Fatalf("integrity_error = %v, want true", got)
	}
	issues, ok := resolve.Data["integrity_issues"].([]string)
	if !ok || !slices.Contains(issues, "inode_changed") {
		t.Fatalf("integrity_issues = %#v, want inode_changed", resolve.Data["integrity_issues"])
	}
	if got, ok := resolve.Data["filesystem_observation"].(map[string]any); !ok || !reflect.DeepEqual(got, candidate.ObservationData()) {
		t.Fatalf("filesystem_observation = %#v, want original queued observation", resolve.Data["filesystem_observation"])
	}
	// The replacement .git directory is the descriptor that Kangal opened.
	observed := assertFileObject(t, "observed_file", resolve.Data["observed_file"], collection.FileSourceFstat)
	var replacement unix.Stat_t
	if err := unix.Stat(gitDir, &replacement); err != nil {
		t.Fatal(err)
	}
	if observed["path"] != gitDir || observed["inode"] != replacement.Ino || observed["object_type"] != "directory" {
		t.Errorf("observed_file path/inode/object_type = %v/%v/%v, want %s/%d/directory",
			observed["path"], observed["inode"], observed["object_type"], gitDir, replacement.Ino)
	}
	if _, exists := resolve.Data["observed_identity"]; exists {
		t.Errorf("observed_identity = %v, want only observed_file", resolve.Data["observed_identity"])
	}
	status := findRecordByType(t, records, "collection_status")
	if status.Data["resolve_errors"] != 1 || status.Data["partial"] != true {
		t.Fatalf("status = %v, want one partial resolve error", status.Data)
	}
}

func TestGitHooksStreamDoesNotParseCandidateWithoutStableIdentity(t *testing.T) {
	// The status record reads the system config: keep the host files out of the test.
	isolateGitHooksConfigScopes(t)
	root := filepath.Join(t.TempDir(), "scan")
	gitDir := filepath.Join(root, "repo", ".git")
	if err := os.MkdirAll(filepath.Join(gitDir, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	candidate, err := collection.NewFilesystemCandidate(
		root,
		gitDir,
		os.ModeDir,
		collection.FileIdentity{},
		"",
		"bulk metadata unavailable",
		[]collection.FilesystemInterest{collection.FilesystemInterestGitHooks},
	)
	if err != nil {
		t.Fatal(err)
	}
	run := newGitHooksTestRunWithHandle(t, &fakeGitHooksFilesystemHandle{
		candidates: []collection.FilesystemCandidate{candidate},
		summary: collection.FilesystemSummary{
			Roots: []string{root}, RoutedCandidates: 1, QueueCapacity: 64,
		},
	})
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := len(recordsByType(records, "repository")); got != 0 {
		t.Fatalf("repository records = %d, want 0 without stable identity", got)
	}
	resolve := findRecordByType(t, records, "repo_resolve_error")
	issues, ok := resolve.Data["integrity_issues"].([]string)
	if !ok || !slices.Equal(issues, []string{"missing_device", "missing_inode"}) {
		t.Fatalf("integrity_issues = %#v, want missing device and inode", resolve.Data["integrity_issues"])
	}
	if got := resolve.Data["filesystem_observation"]; !reflect.DeepEqual(got, candidate.ObservationData()) {
		t.Fatalf("filesystem_observation = %#v, want original incomplete observation", got)
	}
}

func TestParseGitDirPointer_crlf(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "real", "git")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	proj := filepath.Join(dir, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	gitf := filepath.Join(proj, ".git")
	rel, err := filepath.Rel(proj, target)
	if err != nil {
		t.Fatal(err)
	}
	// CRLF line ending (Windows-style .git file)
	if err := os.WriteFile(gitf, []byte("gitdir: "+rel+"\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := parseGitDirPointer(t.Context(), gitf)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Clean(target)
	if got != want {
		t.Fatalf("parseGitDirPointer = %q, want %q", got, want)
	}
}

func TestParseGitDirPointer_absolute(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "real", "git")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	proj := filepath.Join(dir, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	gitf := filepath.Join(proj, ".git")
	absTarget := filepath.Clean(target)
	if err := os.WriteFile(gitf, []byte("gitdir: "+absTarget+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := parseGitDirPointer(t.Context(), gitf)
	if err != nil {
		t.Fatal(err)
	}
	if got != absTarget {
		t.Fatalf("parseGitDirPointer = %q, want %q (must not join with proj base)", got, absTarget)
	}
}

func TestParseGitDirPointerReportsScannerError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	gitf := filepath.Join(dir, ".git")
	// 70 KiB (no newline) is a single token that exceeds bufio.Scanner's default
	// MaxScanTokenSize (64 KiB), triggering ErrTooLong.
	if err := os.WriteFile(gitf, []byte("gitdir: "+strings.Repeat("x", 70*1024)), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := parseGitDirPointer(t.Context(), gitf)
	if !errors.Is(err, bufio.ErrTooLong) {
		t.Fatalf("parseGitDirPointer error = %v, want bufio.ErrTooLong", err)
	}
}

func TestParseLastCoreHooksPath_lastWins(t *testing.T) {
	t.Parallel()
	data := []byte("[core]\nhooksPath = first\nhooksPath = second\n")
	raw, def, configError := parseLastCoreHooksPathFromBytes(data)
	if !def || raw != "second" || configError {
		t.Fatalf("got raw=%q defined=%v configError=%v", raw, def, configError)
	}
}

func TestParseLastCoreHooksPath_otherSectionIgnored(t *testing.T) {
	t.Parallel()
	data := []byte("[other]\nhooksPath = bogus\n[core]\nhooksPath = good\n")
	raw, def, configError := parseLastCoreHooksPathFromBytes(data)
	if !def || raw != "good" || configError {
		t.Fatalf("got raw=%q defined=%v configError=%v", raw, def, configError)
	}
}

func TestParseLastCoreHooksPath_quotedHash(t *testing.T) {
	t.Parallel()
	data := []byte("[core]\nhooksPath = \"foo#bar\"\n")
	raw, def, configError := parseLastCoreHooksPathFromBytes(data)
	if !def || raw != "foo#bar" || configError {
		t.Fatalf("got raw=%q defined=%v configError=%v", raw, def, configError)
	}
}

func TestParseLastCoreHooksPath_quotedSemicolon(t *testing.T) {
	t.Parallel()
	data := []byte("[core]\nhooksPath = \"foo;bar\"\n")
	raw, def, configError := parseLastCoreHooksPathFromBytes(data)
	if !def || raw != "foo;bar" || configError {
		t.Fatalf("got raw=%q defined=%v configError=%v", raw, def, configError)
	}
}

func TestParseLastCoreHooksPath_lastWinsAndComments(t *testing.T) {
	t.Parallel()
	data := []byte("[core]\nhooksPath = first # comment\nhooksPath = second ; comment\n")
	raw, def, configError := parseLastCoreHooksPathFromBytes(data)
	if !def || raw != "second" || configError {
		t.Fatalf("got raw=%q defined=%v configError=%v", raw, def, configError)
	}
}

func TestParseLastCoreHooksPath_quotedBackspace(t *testing.T) {
	t.Parallel()
	data := []byte("[core]\nhooksPath = \"foo\\bbar\"\n")
	raw, def, configError := parseLastCoreHooksPathFromBytes(data)
	if !def || raw != "foo\bbar" || configError {
		t.Fatalf("got raw=%q defined=%v configError=%v", raw, def, configError)
	}
}

func TestParseLastCoreHooksPath_invalidQuotedEscapes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		data []byte
	}{
		{name: "form_feed", data: []byte("[core]\nhooksPath = \"bad\\fpath\"\n")},
		{name: "octal", data: []byte("[core]\nhooksPath = \"bad\\040path\"\n")},
		{name: "unquoted_form_feed", data: []byte("[core]\nhooksPath = bad\\fpath\n")},
		{name: "unquoted_octal", data: []byte("[core]\nhooksPath = bad\\040path\n")},
		{name: "unquoted_hash", data: []byte("[core]\nhooksPath = bad\\#path\n")},
		{name: "unquoted_semicolon", data: []byte("[core]\nhooksPath = bad\\;path\n")},
		{name: "unquoted_unknown", data: []byte("[core]\nhooksPath = bad\\qpath\n")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw, def, configError := parseLastCoreHooksPathFromBytes(tc.data)
			if def || raw != "" || !configError {
				t.Fatalf("got raw=%q defined=%v configError=%v, want no confident hooksPath and configError=true", raw, def, configError)
			}
		})
	}
}

func TestParseLastCoreHooksPath_unquotedEscapedQuote(t *testing.T) {
	t.Parallel()
	data := []byte("[core]\nhooksPath = bad\\\"path\n")
	raw, def, configError := parseLastCoreHooksPathFromBytes(data)
	if !def || raw != "bad\"path" || configError {
		t.Fatalf("got raw=%q defined=%v configError=%v, want raw=%q", raw, def, configError, "bad\"path")
	}
}

func TestParseLastCoreHooksPath_invalidAssignmentPoisonsConfig(t *testing.T) {
	t.Parallel()
	data := []byte("[core]\nhooksPath = before\nhooksPath = \"bad\\fpath\"\nhooksPath = after\n")
	raw, def, configError := parseLastCoreHooksPathFromBytes(data)
	if def || raw != "" || !configError {
		t.Fatalf("got raw=%q defined=%v configError=%v, want no confident hooksPath and configError=true", raw, def, configError)
	}
}

func TestParseLastCoreHooksPath_lineContinuation(t *testing.T) {
	t.Parallel()
	data := []byte("[core]\nhooksPath = custom_\\\nhooks\n")
	raw, def, configError := parseLastCoreHooksPathFromBytes(data)
	if !def || raw != "custom_hooks" || configError {
		t.Fatalf("got raw=%q defined=%v configError=%v", raw, def, configError)
	}
}

func TestParseLastCoreHooksPath_commentBackslashDoesNotContinue(t *testing.T) {
	t.Parallel()
	data := []byte("# comment \\\n[core]\nhooksPath = good\n")
	raw, def, configError := parseLastCoreHooksPathFromBytes(data)
	if !def || raw != "good" || configError {
		t.Fatalf("got raw=%q defined=%v configError=%v", raw, def, configError)
	}
}

func TestParseLastCoreHooksPath_bareKeyClearsPreviousHooksPath(t *testing.T) {
	t.Parallel()
	data := []byte("[core]\nhooksPath = custom\nhooksPath\n")
	raw, def, configError := parseLastCoreHooksPathFromBytes(data)
	if !def || raw != "" || configError {
		t.Fatalf("got raw=%q defined=%v configError=%v, want present empty hooksPath", raw, def, configError)
	}
}

func TestParseLastCoreHooksPath_bareKeyWithWhitespaceIsEmptyValue(t *testing.T) {
	t.Parallel()
	data := []byte("[core]\nhooksPath\t\n")
	raw, def, configError := parseLastCoreHooksPathFromBytes(data)
	if !def || raw != "" || configError {
		t.Fatalf("got raw=%q defined=%v configError=%v, want present empty hooksPath", raw, def, configError)
	}
}

func TestParseLastCoreHooksPath_malformedBareKey(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		data []byte
	}{
		{name: "hash_comment", data: []byte("[core]\nhooksPath # comment\n")},
		{name: "semicolon_comment", data: []byte("[core]\nhooksPath ; comment\n")},
		{name: "custom_value", data: []byte("[core]\nhooksPath custom\n")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw, def, configError := parseLastCoreHooksPathFromBytes(tc.data)
			if def || raw != "" || !configError {
				t.Fatalf("got raw=%q defined=%v configError=%v, want no confident hooksPath and configError=true", raw, def, configError)
			}
		})
	}
}

func TestParseLastCoreHooksPath_commentMarkersWithoutWhitespace(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{name: "hash_unquoted", data: []byte("[core]\nhooksPath = .githooks#ignored\n"), want: ".githooks"},
		{name: "hash_after_quote", data: []byte("[core]\nhooksPath = \"foo\"#bar\n"), want: "foo"},
		{name: "hash_no_space", data: []byte("[core]\nhooksPath = no#space\n"), want: "no"},
		{name: "semicolon_unquoted", data: []byte("[core]\nhooksPath = .githooks;ignored\n"), want: ".githooks"},
		{name: "semicolon_after_quote", data: []byte("[core]\nhooksPath = \"foo\";bar\n"), want: "foo"},
		{name: "semicolon_no_space", data: []byte("[core]\nhooksPath = no;space\n"), want: "no"},
		{name: "quoted_hash_literal", data: []byte("[core]\nhooksPath = \"foo#bar\"\n"), want: "foo#bar"},
		{name: "quoted_semicolon_literal", data: []byte("[core]\nhooksPath = \"foo;bar\"\n"), want: "foo;bar"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw, def, configError := parseLastCoreHooksPathFromBytes(tc.data)
			if !def || raw != tc.want || configError {
				t.Fatalf("got raw=%q defined=%v configError=%v, want raw=%q", raw, def, configError, tc.want)
			}
		})
	}
}

func TestParseLastCoreHooksPath_quotedSuffixAndComment(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{name: "suffix", data: []byte("[core]\nhooksPath = \"foo\"bar\n"), want: "foobar"},
		{name: "comment", data: []byte("[core]\nhooksPath = \"foo\" # comment\n"), want: "foo"},
		{name: "adjacent_quotes", data: []byte("[core]\nhooksPath = \"foo\"\"bar\"\n"), want: "foobar"},
		{name: "unquoted_prefix_quote", data: []byte("[core]\nhooksPath = foo\"bar\"\n"), want: "foobar"},
		{name: "hash_without_whitespace", data: []byte("[core]\nhooksPath = \"foo\"#bar\n"), want: "foo"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw, def, configError := parseLastCoreHooksPathFromBytes(tc.data)
			if !def || raw != tc.want || configError {
				t.Fatalf("got raw=%q defined=%v configError=%v, want raw=%q", raw, def, configError, tc.want)
			}
		})
	}
}

func TestMergeCoreHooksPath_preservesQuotedEdgeSpaces(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\nhooksPath = \" spaced hooks \"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hpc := mergeCoreHooksPath(gitDir, gitDir, repo)
	if !hpc.defined || hpc.raw != " spaced hooks " || hpc.configError {
		t.Fatalf("got defined=%v raw=%q configError=%v", hpc.defined, hpc.raw, hpc.configError)
	}
	wantResolved := filepath.Join(repo, " spaced hooks ")
	if hpc.resolved != wantResolved {
		t.Fatalf("resolved = %q, want %q", hpc.resolved, wantResolved)
	}
}

func TestMergeCoreHooksPath_unquotedEscapedQuote(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\nhooksPath = bad\\\"path\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hpc := mergeCoreHooksPath(gitDir, gitDir, repo)
	if !hpc.defined || hpc.raw != "bad\"path" || hpc.configError {
		t.Fatalf("got defined=%v raw=%q configError=%v", hpc.defined, hpc.raw, hpc.configError)
	}
	wantResolved := filepath.Join(repo, "bad\"path")
	if hpc.resolved != wantResolved {
		t.Fatalf("resolved = %q, want %q", hpc.resolved, wantResolved)
	}
}

// TestStream_* integration tests intentionally omit t.Parallel() because they all mutate the
// package-level useSearchRoots and testGitHooksSystemPaths seams, which are not safe to set in
// parallel with other tests.
func TestStream_commondirHooks(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	if err := os.MkdirAll(scan, 0o755); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(root, "shared.git")
	if err := os.MkdirAll(filepath.Join(shared, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shared, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	commonBody := []byte("from-common-git-dir")
	if err := os.WriteFile(filepath.Join(shared, "hooks", "pre-applypatch"), commonBody, 0o755); err != nil {
		t.Fatal(err)
	}

	repo := filepath.Join(scan, "proj")
	extraHooks := filepath.Join(repo, "extra_hooks")
	if err := os.MkdirAll(extraHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	extraBody := []byte("#!/bin/sh\necho extra\n")
	if err := os.WriteFile(filepath.Join(extraHooks, "pre-auto-gc"), extraBody, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := "[core]\n\thooksPath = extra_hooks\n"
	if err := os.WriteFile(filepath.Join(shared, "config"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(gitDir, shared)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "commondir"), []byte(rel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if o, _ := rec.Data["core_hooks_path_config_origin"].(string); !strings.Contains(o, "config") {
		t.Fatalf("expected core_hooks_path_config_origin to name a config file, got %q", o)
	}
	if raw, _ := rec.Data["core_hooks_path_raw"].(string); raw != "extra_hooks" {
		t.Fatalf("core_hooks_path_raw = %q", raw)
	}
	if hc, _ := rec.Data["hook_count"].(int); hc != 2 {
		t.Fatalf("hook_count = %d, want 2", hc)
	}
	assertHookSHA(t, records, rec, "pre-applypatch", sha1Hex(commonBody))
	assertHookSHA(t, records, rec, "pre-auto-gc", sha1Hex(extraBody))
	assertHookFieldBool(t, records, rec, "pre-applypatch", "active_by_git", false)
	assertHookFieldBool(t, records, rec, "pre-auto-gc", "active_by_git", true)
	assertHookFieldString(t, records, rec, "pre-applypatch", "hook_source", "default_hooks")
	assertHookFieldString(t, records, rec, "pre-auto-gc", "hook_source", "core_hooks_path")
}

func TestResolveHooksBaseDir_configOnlyCommon(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	common := filepath.Join(root, "shared")
	repoGit := filepath.Join(root, "repo", ".git")
	if err := os.MkdirAll(common, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repoGit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(common, "config"), []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(repoGit, common)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoGit, "commondir"), []byte(rel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hb := resolveHooksBaseDir(t.Context(), filepath.Clean(repoGit))
	want := filepath.Clean(common)
	if hb.base != want {
		t.Fatalf("resolveHooksBaseDir base = %q, want %q", hb.base, want)
	}
	// The common dir validates via its config file, so no commondir error is surfaced.
	if hb.commondirErr != nil {
		t.Fatalf("resolveHooksBaseDir commondirErr = %v, want nil (validated via config)", hb.commondirErr)
	}
}

// TestResolveHooksBaseDir_oversizedCommondir asserts the bounded commondir read (P2b): a commondir
// file larger than maxCommondirBytes is not parsed into a (truncated) path — instead the resolution
// falls back to the local .git (base == gitDir) and surfaces commondirErr mentioning the cap.
func TestResolveHooksBaseDir_oversizedCommondir(t *testing.T) {
	t.Parallel()
	gitDir := filepath.Join(t.TempDir(), ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 8 KiB of 'x' — well over the 4 KiB cap, so the bounded read trips the oversized branch.
	big := bytes.Repeat([]byte("x"), 8192)
	if err := os.WriteFile(filepath.Join(gitDir, "commondir"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	hb := resolveHooksBaseDir(t.Context(), gitDir)
	if hb.commondirErr == nil {
		t.Fatalf("commondirErr = nil, want non-nil for an oversized commondir file")
	}
	if !strings.Contains(hb.commondirErr.Error(), "exceeds") {
		t.Fatalf("commondirErr = %q, want a message mentioning the cap (\"exceeds\")", hb.commondirErr)
	}
	if want := filepath.Clean(gitDir); hb.base != want {
		t.Fatalf("base = %q, want %q (fall back to local .git, not a truncated path)", hb.base, want)
	}
}

func TestGitDirLooksLikeRepo(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	valid := filepath.Join(root, "ok", ".git")
	if err := os.MkdirAll(valid, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(valid, "HEAD"), []byte("ref: refs/heads/x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !gitDirLooksLikeRepo(valid) {
		t.Fatal("expected HEAD-only git dir to be valid")
	}
	empty := filepath.Join(root, "empty")
	if err := os.MkdirAll(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	if gitDirLooksLikeRepo(empty) {
		t.Fatal("expected directory without HEAD/config to be invalid")
	}
}

func TestStream_symlinkedSearchRootIsNotFollowed(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real_scan")
	link := filepath.Join(root, "link_scan")
	if err := os.MkdirAll(filepath.Join(real, "proj", ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "proj", ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	body := []byte("#!/bin/sh\necho x\n")
	if err := os.WriteFile(filepath.Join(real, "proj", ".git", "hooks", "pre-commit"), body, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	useSearchRoots(t, link)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	repos := repoRecords(records)
	if len(repos) != 0 {
		t.Fatalf("got %d repository records, want none through a symlinked root: %v", len(repos), recordPaths(records))
	}
	status := findRecordByType(t, records, "collection_status")
	if got, _ := status.Data["symlinks_excluded"].(int); got != 1 {
		t.Fatalf("symlinks_excluded = %d, want 1", got)
	}
}

// TestStream_devInoDedup proves the (device, inode) visited-set dedup terminates and de-duplicates
// when symlinks introduce cycles and aliases: a symlink cycle (child -> ancestor) must not hang the
// walk, and a symlink that points at an already-visited directory must not re-emit the repo it
// contains. The single real repo must appear exactly once. Omits t.Parallel(); mutates useSearchRoots.
func TestStream_devInoDedup(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	// One real repo, reachable directly under the scan root.
	repo := filepath.Join(scan, "proj")
	writeRepo(t, repo)

	// (1) Symlink cycle: scan/proj/loop -> scan (an ancestor). Following it re-enters scan, whose
	// (dev,ino) is already in the visited set, so the recursion returns without descending again.
	if err := os.Symlink(scan, filepath.Join(repo, "loop")); err != nil {
		t.Fatal(err)
	}
	// (2) Alias symlink: scan/alias -> scan/proj (an already-visited sibling). Following it must
	// not produce a second record for the same repo, because proj's (dev,ino) is already visited.
	if err := os.Symlink(repo, filepath.Join(scan, "alias")); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var repoPaths []string
	done := make(chan error, 1)
	go func() {
		done <- mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
			if rt, _ := r.Data["record_kind"].(string); rt == "repository" {
				repoPaths = append(repoPaths, r.SourcePath)
			}
			return nil
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Stream did not terminate: symlink cycle was not collapsed by (dev,ino) dedup")
	}
	if len(repoPaths) != 1 {
		t.Fatalf("want exactly 1 repo record (cycle + alias deduped), got %d: %v", len(repoPaths), repoPaths)
	}
}

// TestStream_staleGitDirPointer asserts that a .git pointer whose gitdir: target does not exist
// is not dropped silently but surfaced as a placeholder repo_resolve_error record carrying
// resolve_error and resolve_stage (C2). Omits t.Parallel(); see comment above TestStream_commondirHooks.
func TestStream_staleGitDirPointer(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	proj := filepath.Join(scan, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	gitf := filepath.Join(proj, ".git")
	if err := os.WriteFile(gitf, []byte("gitdir: ../nonexistent.git\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ph := findRecordByType(t, records, "repo_resolve_error")
	stage, _ := ph.Data["resolve_stage"].(string)
	// A nonexistent gitdir: target resolves a path but fails the HEAD/config check.
	if stage != "looks_like_repo" {
		t.Fatalf("resolve_stage = %q, want looks_like_repo", stage)
	}
	if re, _ := ph.Data["resolve_error"].(string); re == "" {
		t.Fatalf("placeholder record missing resolve_error")
	}
	if gp, _ := ph.Data["git_entry_path"].(string); !strings.HasSuffix(gp, ".git") {
		t.Fatalf("git_entry_path = %q, want a .git path", gp)
	}
}

// TestStream_unreadableGitEntryPlaceholder asserts that a .git FILE that exists but cannot be
// opened/read (mode 000) is not dropped silently but surfaced as a placeholder repo_resolve_error
// record with resolve_stage "git_entry_unreadable". Skipped as root, which bypasses file mode bits.
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_unreadableGitEntryPlaceholder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses file mode bits; cannot simulate an unreadable .git file")
	}
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	proj := filepath.Join(scan, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	gitf := filepath.Join(proj, ".git")
	if err := os.WriteFile(gitf, []byte("gitdir: ../real/.git\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// chmod the FILE to 000 (unreadable) while leaving the parent dir at 0o755 so the callback's
	// os.Stat(gitEntryPath) still succeeds (stat needs parent read, not file read); only the
	// probe's os.Open fails, exercising the gitEntryUnreadable branch.
	if err := os.Chmod(gitf, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(gitf, 0o644) })

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ph := findRecordByType(t, records, "repo_resolve_error")
	if stage, _ := ph.Data["resolve_stage"].(string); stage != "git_entry_unreadable" {
		t.Errorf("resolve_stage = %q, want git_entry_unreadable", stage)
	}
	if re, _ := ph.Data["resolve_error"].(string); re == "" {
		t.Errorf("resolve_error = %q, want non-empty", re)
	}
	if gp, _ := ph.Data["git_entry_path"].(string); !strings.HasSuffix(gp, ".git") {
		t.Errorf("git_entry_path = %q, want a path ending in .git", gp)
	}
}

// repoRecords returns the repository summary records (record_kind "repository") among records.
func repoRecords(records []types.Record) []types.Record {
	var out []types.Record
	for _, r := range records {
		if rt, _ := r.Data["record_kind"].(string); rt == "repository" {
			out = append(out, r)
		}
	}
	return out
}

func recordsByType(records []types.Record, recordType string) []types.Record {
	var matching []types.Record
	for _, record := range records {
		if got, _ := record.Data["record_kind"].(string); got == recordType {
			matching = append(matching, record)
		}
	}
	return matching
}

// theRepoRecord returns the single repository summary record, failing if there is not exactly one.
func theRepoRecord(t *testing.T, records []types.Record) types.Record {
	t.Helper()
	repos := repoRecords(records)
	if len(repos) != 1 {
		t.Fatalf("want exactly 1 repository record, got %d among %d records: %v", len(repos), len(records), recordPaths(records))
	}
	return repos[0]
}

// findRecordByType returns the first record whose Data["record_kind"] equals want, failing if none.
func findRecordByType(t *testing.T, records []types.Record, want string) types.Record {
	t.Helper()
	for _, r := range records {
		if rt, _ := r.Data["record_kind"].(string); rt == want {
			return r
		}
	}
	t.Fatalf("no record with record_kind=%q among %d records", want, len(records))
	return types.Record{}
}

// TestStream_commondir_configOnlyCommonHooksPath intentionally omits t.Parallel(); see comment above TestStream_commondirHooks.
func TestStream_commondir_configOnlyCommonHooksPath(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	if err := os.MkdirAll(scan, 0o755); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(root, "shared")
	if err := os.MkdirAll(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shared, "config"), []byte("[core]\n\thooksPath = extra_hooks\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	repo := filepath.Join(scan, "proj")
	extraHooks := filepath.Join(repo, "extra_hooks")
	if err := os.MkdirAll(extraHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	extraBody := []byte("#!/bin/sh\necho extra\n")
	if err := os.WriteFile(filepath.Join(extraHooks, "pre-auto-gc"), extraBody, 0o755); err != nil {
		t.Fatal(err)
	}

	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(gitDir, shared)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "commondir"), []byte(rel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if o, _ := rec.Data["core_hooks_path_config_origin"].(string); !strings.Contains(o, "config") {
		t.Fatalf("expected core_hooks_path_config_origin to name a config file, got %q", o)
	}
	assertHookSHA(t, records, rec, "pre-auto-gc", sha1Hex(extraBody))
}

// TestStream_zeroHookRepoEmitsRepositoryRecord asserts that a repository with no hooks still emits
// exactly one "repository" summary record (hook_count 0) and zero "hook" detail records, under the
// header+detail schema. Intentionally omits t.Parallel(); see comment above TestStream_commondirHooks.
func TestStream_zeroHookRepoEmitsRepositoryRecord(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	repo := filepath.Join(scan, "bareish")
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := len(repoRecords(records)); got != 1 {
		t.Fatalf("repository records = %d, want 1 for a zero-hook repo: %v", got, recordPaths(records))
	}
	rec := theRepoRecord(t, records)
	if hc, _ := rec.Data["hook_count"].(int); hc != 0 {
		t.Fatalf("hook_count = %d, want 0", hc)
	}
	if hooks := toHookMaps(t, records, rec); len(hooks) != 0 {
		t.Fatalf("want 0 hook records for a zero-hook repo, got %d: %v", len(hooks), hooks)
	}
}

// TestStream_coreHooksPathSymlinkToDefaultHooks intentionally omits t.Parallel(); see comment above TestStream_commondirHooks.
func TestStream_coreHooksPathSymlinkToDefaultHooks(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	repo := filepath.Join(scan, "r")
	gitDir := filepath.Join(repo, ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	body := []byte("#!/bin/sh\necho one\n")
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), body, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".git/hooks", filepath.Join(repo, "same_hooks")); err != nil {
		t.Fatal(err)
	}
	cfg := "[core]\n\thooksPath = same_hooks\n"
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	n := hookListLen(t, records, rec)
	if n != 1 {
		t.Fatalf("want 1 hook row (no duplicate default vs core_hooks_path), got %d", n)
	}
	m := findHookMap(t, records, rec, "pre-commit")
	if src, _ := m["hook_source"].(string); src != "core_hooks_path" {
		t.Fatalf("hook_source = %q, want core_hooks_path", src)
	}
	assertHookFieldBool(t, records, rec, "pre-commit", "active_by_git", true)
	assertHookSHA(t, records, rec, "pre-commit", sha1Hex(body))
}

// TestStream_coreHooksPathCommentMarkerDoesNotScanSuffix asserts that an unquoted comment marker
// immediately after a core.hooksPath value terminates the value instead of becoming part of the
// directory name. Omits t.Parallel(); see comment above TestStream_commondirHooks.
func TestStream_coreHooksPathCommentMarkerDoesNotScanSuffix(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	repo := filepath.Join(scan, "r")
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	configuredHooks := filepath.Join(repo, ".githooks")
	if err := os.MkdirAll(configuredHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	rightBody := []byte("#!/bin/sh\necho right\n")
	if err := os.WriteFile(filepath.Join(configuredHooks, "pre-commit"), rightBody, 0o755); err != nil {
		t.Fatal(err)
	}

	suffixedHooks := filepath.Join(repo, ".githooks#ignored")
	if err := os.MkdirAll(suffixedHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(suffixedHooks, "pre-push"), []byte("#!/bin/sh\necho wrong\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n\thooksPath = .githooks#ignored\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if raw, _ := rec.Data["core_hooks_path_raw"].(string); raw != ".githooks" {
		t.Fatalf("core_hooks_path_raw = %q, want .githooks; data=%v", raw, rec.Data)
	}
	if resolved, _ := rec.Data["core_hooks_path_resolved"].(string); canonicalRealPath(resolved) != canonicalRealPath(configuredHooks) {
		t.Fatalf("core_hooks_path_resolved = %q, want %q", resolved, configuredHooks)
	}
	if n := hookListLen(t, records, rec); n != 1 {
		t.Fatalf("want only the comment-trimmed hooks directory to be scanned, got %d hooks: %v", n, toHookMaps(t, records, rec))
	}
	assertHookSHA(t, records, rec, "pre-commit", sha1Hex(rightBody))
	for _, h := range toHookMaps(t, records, rec) {
		if name, _ := h["hook_name"].(string); name == "pre-push" {
			t.Fatalf("suffixed hooks directory was scanned despite comment marker; hook=%v", h)
		}
	}
}

func hookListLen(t *testing.T, records []types.Record, repo types.Record) int {
	t.Helper()
	return len(toHookMaps(t, records, repo))
}

// TestStream_hookPreviewAlwaysOn asserts that content_preview and shebang are emitted by default:
// hook body preview is a baked-in behavior with no opt-in. Omits t.Parallel(); see comment above
// TestStream_commondirHooks.
func TestStream_hookPreviewAlwaysOn(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	repo := filepath.Join(scan, "r")
	gitDir := filepath.Join(repo, ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hookBody := []byte("#!/bin/sh\nSECRET_TOKEN=abc\n")
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), hookBody, 0o755); err != nil {
		t.Fatal(err)
	}
	useSearchRoots(t, scan)

	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	m := findHookMap(t, records, rec, "pre-commit")
	// content_preview and shebang are hook record keys, not file object keys.
	fm := m
	if cp, _ := fm["content_preview"].(string); cp == "" {
		t.Fatalf("expected content_preview to be emitted by default, file=%v", fm)
	}
	if sb, _ := fm["shebang"].(string); sb != "#!/bin/sh" {
		t.Fatalf("shebang = %q, want %q; file=%v", sb, "#!/bin/sh", fm)
	}
}

// TestStream_gitHooks intentionally omits t.Parallel(); see comment above TestStream_commondirHooks.
func TestStream_gitHooks(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	if err := os.MkdirAll(scan, 0o755); err != nil {
		t.Fatal(err)
	}

	// --- myrepo: default hooks overridden by core.hooksPath + submodule hooks ---
	repo := filepath.Join(scan, "myrepo")
	gitDir := filepath.Join(repo, ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	subHooks := filepath.Join(gitDir, "modules", "foo", "hooks")
	for _, p := range []string{hooksDir, subHooks} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(gitDir, "modules", "foo", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mainHookBody := []byte("test-hook-content")
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), mainHookBody, 0o755); err != nil {
		t.Fatal(err)
	}
	customHooks := filepath.Join(repo, "alt_hooks")
	if err := os.MkdirAll(customHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	coreHooksBody := []byte("#!/bin/sh\necho core-hooks-path\n")
	if err := os.WriteFile(filepath.Join(customHooks, "applypatch-msg"), coreHooksBody, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := "[core]\n\thooksPath = alt_hooks\n"
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	subBody := []byte("submodule-hook")
	if err := os.WriteFile(filepath.Join(subHooks, "post-checkout"), subBody, 0o755); err != nil {
		t.Fatal(err)
	}
	nestedHooks := filepath.Join(gitDir, "modules", "nest", "child", "hooks")
	if err := os.MkdirAll(nestedHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "modules", "nest", "child", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	nestedBody := []byte("nested-submodule-hook")
	if err := os.WriteFile(filepath.Join(nestedHooks, "prepare-commit-msg"), nestedBody, 0o755); err != nil {
		t.Fatal(err)
	}

	// --- CaseRepo: case-insensitive .GIT entry on APFS ---
	cased := filepath.Join(scan, "CaseRepo")
	gitUpper := filepath.Join(cased, ".GIT")
	if err := os.MkdirAll(filepath.Join(gitUpper, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitUpper, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	caseHook := []byte("#!/bin/sh\necho case-git\n")
	if err := os.WriteFile(filepath.Join(gitUpper, "hooks", "pre-merge-commit"), caseHook, 0o755); err != nil {
		t.Fatal(err)
	}

	// --- linkedwt: linked worktree whose GIT_DIR lives outside the walk root ---
	// Real GIT_DIR lives outside the walk root so WalkDir does not emit a third record for mainrepo.
	mainrepo := filepath.Join(root, "backing", "mainrepo")
	mainGit := filepath.Join(mainrepo, ".git")
	wtDir := filepath.Join(mainGit, "worktrees", "lex")
	mainHooks := filepath.Join(mainGit, "hooks")
	if err := os.MkdirAll(wtDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(mainHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mainGit, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wtBody := []byte("worktree-main-hook")
	if err := os.WriteFile(filepath.Join(mainHooks, "commit-msg"), wtBody, 0o755); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(scan, "linkedwt")
	if err := os.MkdirAll(linked, 0o755); err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(linked, wtDir)
	if err != nil {
		t.Fatal(err)
	}
	gitFile := filepath.Join(linked, ".git")
	if err := os.WriteFile(gitFile, []byte("gitdir: "+rel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)

	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	repos := repoRecords(records)
	if len(repos) != 3 {
		t.Fatalf("want 3 repository records, got %d", len(repos))
	}

	byPath := make(map[string]types.Record)
	for _, r := range repos {
		byPath[canonicalRealPath(r.SourcePath)] = r
	}
	recC, ok := byPath[canonicalRealPath(cased)]
	if !ok {
		t.Fatalf("missing CaseRepo record, have paths: %v", recordPaths(records))
	}
	assertHookSHA(t, records, recC, "pre-merge-commit", sha1Hex(caseHook))

	recA, ok := byPath[canonicalRealPath(repo)]
	if !ok {
		t.Fatalf("missing myrepo record, have paths: %v", recordPaths(records))
	}
	if raw, _ := recA.Data["core_hooks_path_raw"].(string); raw != "alt_hooks" {
		t.Fatalf("core_hooks_path_raw = %q, want alt_hooks", raw)
	}
	// hooks_executable_count counts only successfully read executable rows.
	if n, _ := recA.Data["hooks_executable_count"].(int); n != 4 {
		t.Fatalf("hooks_executable_count = %d, want 4 (pre-commit, applypatch-msg, post-checkout, prepare-commit-msg)", n)
	}
	assertHookSHA(t, records, recA, "pre-commit", sha1Hex(mainHookBody))
	assertHookSHA(t, records, recA, "post-checkout", sha1Hex(subBody))
	assertHookSHA(t, records, recA, "prepare-commit-msg", sha1Hex(nestedBody))
	assertHookSHA(t, records, recA, "applypatch-msg", sha1Hex(coreHooksBody))
	assertHookFieldBool(t, records, recA, "pre-commit", "active_by_git", false)
	assertHookFieldBool(t, records, recA, "applypatch-msg", "active_by_git", true)
	assertHookFieldBool(t, records, recA, "post-checkout", "active_by_git", true)

	recB, ok := byPath[canonicalRealPath(linked)]
	if !ok {
		t.Fatalf("missing linkedwt record")
	}
	assertHookSHA(t, records, recB, "commit-msg", sha1Hex(wtBody))
}

// TestStream_oldRepoStillEmits intentionally omits t.Parallel(); see comment above TestStream_commondirHooks.
func TestStream_oldRepoStillEmits(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "old")
	gitDir := filepath.Join(repo, ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hookPath := filepath.Join(hooksDir, "pre-commit")
	if err := os.WriteFile(hookPath, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(hookPath, old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(gitDir, old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(repo, old, old); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, root)
	var mod gitHooksModule
	var n int
	err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(_ types.Record) error {
		n++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("expected records")
	}
}

// TestStream_unreadableWalkDir asserts that a shared-provider walk issue is retained in the
// terminal collection status instead of being dropped silently. Skipped as root, which bypasses
// mode bits.
func TestStream_unreadableWalkDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory mode bits; cannot simulate an unreadable directory")
	}
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	// A readable repo so the walk still produces a normal record alongside the diagnostic.
	repoGit := filepath.Join(scan, "ok", ".git", "hooks")
	if err := os.MkdirAll(repoGit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scan, "ok", ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// An unreadable sibling directory whose subtree must not be silently lost.
	blocked := filepath.Join(scan, "blocked")
	if err := os.MkdirAll(blocked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(blocked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(blocked, 0o755) })

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	status := findRecordByType(t, records, "collection_status")
	issues, ok := status.Data["source_issues"].([]map[string]any)
	if !ok || len(issues) == 0 {
		t.Fatalf("source_issues = %T(%v), want a retained walk issue", status.Data["source_issues"], status.Data["source_issues"])
	}
	found := false
	for _, issue := range issues {
		path, _ := issue["path"].(string)
		if path == blocked || strings.HasSuffix(path, string(filepath.Separator)+"blocked") {
			found = true
		}
	}
	if !found {
		t.Fatalf("source_issues %v do not contain %q", issues, blocked)
	}
	if count, _ := status.Data["source_issue_count"].(int); count < len(issues) {
		t.Fatalf("source_issue_count = %d, want at least %d", count, len(issues))
	}
}

// TestStream_unreadableHooksDir asserts that a hooks directory that cannot be read (chmod 000)
// yields a placeholder hook entry with read_error and that hooks_dir_read_error_count is set (C3).
// Skipped as root. Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_unreadableHooksDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory mode bits; cannot simulate an unreadable directory")
	}
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hooksDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hooksDir, 0o755) })

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if c, _ := rec.Data["hooks_dir_read_error_count"].(int); c != 1 {
		t.Fatalf("hooks_dir_read_error_count = %d, want 1; data=%v", c, rec.Data)
	}
	// The unreadable hooks dir is represented as a placeholder hook entry with read_error.
	hooks := toHookMaps(t, records, rec)
	var found map[string]any
	for _, h := range hooks {
		if _, ok := h["read_error"]; ok {
			found = h
		}
	}
	if found == nil {
		t.Fatalf("no hook entry with read_error; hooks=%v", hooks)
	}
	if _, ok := found["hook_dir"].(string); !ok {
		t.Fatalf("placeholder hook entry missing hook_dir: %v", found)
	}
	status := findRecordByType(t, records, "collection_status")
	if got := status.Data["hook_directory_errors"]; got != 1 {
		t.Errorf("hook_directory_errors = %v, want 1", got)
	}
	if got := status.Data["partial"]; got != true {
		t.Errorf("partial = %v, want true", got)
	}
}

// TestStream_unreadableModulesHooksDir asserts that a submodule hooks directory under
// .git/modules/<sub>/hooks that cannot be walked (chmod 000) is surfaced via
// modules_walk_error_count plus a placeholder hook entry carrying walk_error, rather than
// dropping a submodule-planted hook silently. Skipped as root, which bypasses mode bits.
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_unreadableModulesHooksDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory mode bits; cannot simulate an unreadable directory")
	}
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A submodule directory holding a planted hooks tree, then made unreadable so the
	// modules/ walk cannot descend into it to discover the hooks dir behind it. The
	// unreadable directory must be one WalkDir tries to descend into (an intermediate
	// modules/<sub> dir), not the leaf hooks/ dir itself (which the walk SkipDir's).
	sub := filepath.Join(gitDir, "modules", "sub")
	subHooks := filepath.Join(sub, "hooks")
	if err := os.MkdirAll(subHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subHooks, "pre-commit"), []byte("#!/bin/sh\necho planted\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o000); err != nil {
		t.Fatal(err)
	}
	// Restore before t.TempDir cleanup so the harness can remove the tree.
	t.Cleanup(func() { _ = os.Chmod(sub, 0o700) })

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if c, _ := rec.Data["modules_walk_error_count"].(int); c < 1 {
		t.Fatalf("modules_walk_error_count = %d, want >= 1; data=%v", c, rec.Data)
	}
	// The unreadable submodule hooks tree is represented as a placeholder hook entry with walk_error.
	hooks := toHookMaps(t, records, rec)
	var found map[string]any
	for _, h := range hooks {
		if _, ok := h["walk_error"]; ok {
			found = h
		}
	}
	if found == nil {
		t.Fatalf("no hook entry with walk_error; hooks=%v", hooks)
	}
	if _, ok := found["hook_dir"].(string); !ok {
		t.Fatalf("walk_error placeholder entry missing hook_dir: %v", found)
	}
	// The placeholder must not be miscounted as an executable hook.
	if _, ok := found["sha1"]; ok {
		t.Fatalf("walk_error placeholder must not carry sha1; hook=%v", found)
	}
	status := findRecordByType(t, records, "collection_status")
	if count, _ := status.Data["modules_walk_errors"].(int); count < 1 {
		t.Errorf("modules_walk_errors = %d, want at least 1", count)
	}
	if got := status.Data["partial"]; got != true {
		t.Errorf("partial = %v, want true", got)
	}
}

// TestBuildHookFileMap_symlinkReadError asserts that when os.Readlink fails for a symlinked hook,
// buildHookFileMap still records entry_file as a symlink and surfaces symlink_target_error (M2). The
// readlink-failure branch cannot be triggered deterministically through the OS, so the wiring is
// asserted directly here; TestStream_symlinkedHook covers the readable-target path end to end.
func TestBuildHookFileMap_symlinkReadError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := filepath.Join(dir, "real-hook.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(dir, "pre-commit")
	if err := os.Symlink(p, entry); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	lfi, err := os.Lstat(entry)
	if err != nil {
		t.Fatal(err)
	}
	cf := hookComputedFields{
		fi:             fi,
		entryInfo:      lfi,
		symlinkReadErr: "readlink x: permission denied",
	}
	m := buildHookFileMap(p, cf, hookReadOpts{entryPath: entry}, false)
	ef := assertFileObject(t, "entry_file", m["entry_file"], collection.FileSourceLstat)
	if ef["object_type"] != "symlink" {
		t.Fatalf("entry_file.object_type = %v, want symlink", ef["object_type"])
	}
	if re, _ := ef["symlink_target_error"].(string); re == "" {
		t.Fatalf("symlink_target_error not emitted; entry_file=%v", ef)
	}
	if ef["symlink_target"] != nil {
		t.Fatalf("symlink_target should be null when readlink failed; entry_file=%v", ef)
	}
}

// TestBuildHookFileMap_execFromFd asserts buildHookFileMap reads the executable field from the
// fdExec argument (the exec bit observed on the open fd) and computes
// active_by_git = opts.activeIfExecutable && fdExec. This guards the TOCTOU-consistency fix: the
// emitted executable/active_by_git reflect the opened file, not the caller's pre-open stat. The
// real TOCTOU race is not simulated here (it would be non-deterministic); only the pure wiring is.
func TestBuildHookFileMap_execFromFd(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := filepath.Join(dir, "pre-commit")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	cf := hookComputedFields{fi: fi}
	tests := []struct {
		name               string
		activeIfExecutable bool
		fdExec             bool
		wantExec           bool
		wantActive         bool
	}{
		{name: "active name, executable fd", activeIfExecutable: true, fdExec: true, wantExec: true, wantActive: true},
		{name: "active name, non-executable fd", activeIfExecutable: true, fdExec: false, wantExec: false, wantActive: false},
		{name: "inactive name, executable fd", activeIfExecutable: false, fdExec: true, wantExec: true, wantActive: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := buildHookFileMap(p, cf, hookReadOpts{activeIfExecutable: tc.activeIfExecutable}, tc.fdExec)
			if got, _ := m["executable"].(bool); got != tc.wantExec {
				t.Errorf("buildHookFileMap(activeIfExecutable=%v, fdExec=%v) executable = %v, want %v",
					tc.activeIfExecutable, tc.fdExec, got, tc.wantExec)
			}
			if got, _ := m["active_by_git"].(bool); got != tc.wantActive {
				t.Errorf("buildHookFileMap(activeIfExecutable=%v, fdExec=%v) active_by_git = %v, want %v",
					tc.activeIfExecutable, tc.fdExec, got, tc.wantActive)
			}
		})
	}
}

// TestStream_symlinkedHook asserts entry_file (symlink) + symlink_target for a valid symlinked hook (M2).
// Omits t.Parallel(); mutates the useSearchRoots seam.
func TestStream_symlinkedHook(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Valid symlink: target is a real executable script outside the hooks dir.
	realTarget := filepath.Join(root, "real-hook.sh")
	if err := os.WriteFile(realTarget, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realTarget, filepath.Join(hooksDir, "pre-commit")); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	// hook_path is the canonical (symlink-resolved) target, but hook_name is the directory
	// ENTRY basename ("pre-commit") — the name Git dispatches on — not the resolved target
	// basename ("real-hook.sh").
	hooks := toHookMaps(t, records, rec)
	if len(hooks) != 1 {
		t.Fatalf("want 1 hook, got %d: %v", len(hooks), hooks)
	}
	if n, _ := hooks[0]["hook_name"].(string); n != "pre-commit" {
		t.Fatalf("hook_name = %q, want %q (entry name, not resolved target basename)", n, "pre-commit")
	}
	fm := assertFileObject(t, "entry_file", hooks[0]["entry_file"], collection.FileSourceLstat)
	if fm["object_type"] != "symlink" {
		t.Fatalf("entry_file.object_type = %v, want symlink; entry_file=%v", fm["object_type"], fm)
	}
	if tgt, _ := fm["symlink_target"].(string); tgt == "" {
		t.Fatalf("symlink_target empty for a valid symlink; file=%v", fm)
	}
}

// TestStream_perFileReadErrorPlaceholder asserts that an inventoried hook whose
// content cannot be read (no read permission) is surfaced as a per-file read_error placeholder
// row (hooks_read_error_count incremented, sha1 omitted) rather than dropped. Skipped as root.
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_perFileReadErrorPlaceholder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read mode-000 files; cannot simulate an unreadable hook")
	}
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Executable bit set (so it passes the inventory filter) but no read permission, so
	// os.Open fails and the per-file read_error placeholder path fires.
	hookPath := filepath.Join(hooksDir, "pre-commit")
	if err := os.WriteFile(hookPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hookPath, 0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hookPath, 0o755) })

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if c, _ := rec.Data["hooks_read_error_count"].(int); c != 1 {
		t.Fatalf("hooks_read_error_count = %d, want 1; data=%v", c, rec.Data)
	}
	m := findHookMap(t, records, rec, "pre-commit")
	if re, _ := m["read_error"].(string); re == "" {
		t.Fatalf("expected read_error on unreadable hook, got none; hook=%v", m)
	}
	if _, ok := m["sha1"]; ok {
		t.Fatalf("read_error placeholder must not carry sha1; hook=%v", m)
	}
}

// TestStream_nonRegularHookEntrySurfaced asserts that a non-regular entry in a hooks directory
// is not silently skipped. Git will not execute it as a hook file, but the filesystem entry is
// still evidence and must be visible in the hook inventory.
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_nonRegularHookEntrySurfaced(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(filepath.Join(hooksDir, "pre-commit"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	m := findHookMap(t, records, rec, "pre-commit")
	if v, _ := m["non_regular_entry"].(bool); !v {
		t.Fatalf("non_regular_entry = %v, want true; hook=%v", m["non_regular_entry"], m)
	}
	if sr, _ := m["skip_reason"].(string); sr != "non_regular_hook_entry" {
		t.Fatalf("skip_reason = %q, want non_regular_hook_entry; hook=%v", sr, m)
	}
	if hp, _ := m["hook_entry_path"].(string); hp != canonicalRealPath(filepath.Join(hooksDir, "pre-commit")) {
		t.Fatalf("hook_entry_path = %q, want enumerated path; hook=%v", hp, m)
	}
	if active, _ := m["active_by_git"].(bool); active {
		t.Fatalf("active_by_git = true for non-regular hook entry; hook=%v", m)
	}
	if _, ok := m["sha1"]; ok {
		t.Fatalf("non-regular placeholder must not carry sha1; hook=%v", m)
	}
}

// TestStream_sampleTemplatesCounted asserts that *.sample templates are inventoried as is_sample
// hook records (so a modified or planted *.sample is evidence) and exact-counted via
// hooks_sample_count, while never being marked active_by_git (Git never runs *.sample).
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_sampleTemplatesCounted(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	body := []byte("# sample\n")
	for _, name := range []string{"pre-commit.sample", "post-commit.sample"} {
		if err := os.WriteFile(filepath.Join(hooksDir, name), body, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	useSearchRoots(t, scan)
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if got, _ := rec.Data["hooks_sample_count"].(int); got != 2 {
		t.Fatalf("hooks_sample_count = %d, want 2; data=%v", got, rec.Data)
	}
	// Both samples must now be inventoried as is_sample hook records, hashed, and inactive.
	hooks := toHookMaps(t, records, rec)
	if len(hooks) != 2 {
		t.Fatalf("sample templates should be inventoried as 2 hook records; got %d: %v", len(hooks), hooks)
	}
	for _, h := range hooks {
		name, _ := h["hook_name"].(string)
		if isSample, _ := h["is_sample"].(bool); !isSample {
			t.Errorf("hook %q: is_sample = %v, want true", name, h["is_sample"])
		}
		if active, _ := h["active_by_git"].(bool); active {
			t.Errorf("hook %q: active_by_git = true, want false (*.sample is never executed)", name)
		}
		if got, _ := h["sha1"].(string); got != sha1Hex(body) {
			t.Errorf("hook %q: sha1 = %q, want full-body hash %q", name, got, sha1Hex(body))
		}
	}
	// Samples are inert: they must not count toward hooks_executable_count.
	if got, _ := rec.Data["hooks_executable_count"].(int); got != 0 {
		t.Fatalf("hooks_executable_count = %d, want 0 (samples are inert); data=%v", got, rec.Data)
	}
}

// TestStream_configuredHooksPathMissingPlaceholder asserts that an explicit core.hooksPath
// candidate is surfaced even when the target path cannot be stat'd.
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_configuredHooksPathMissingPlaceholder(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	repo := filepath.Join(scan, "r")
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n\thooksPath = .githooks\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if c, _ := rec.Data["hooks_dir_read_error_count"].(int); c != 1 {
		t.Fatalf("hooks_dir_read_error_count = %d, want 1; data=%v", c, rec.Data)
	}
	var found map[string]any
	for _, h := range toHookMaps(t, records, rec) {
		if src, _ := h["hook_source"].(string); src == "core_hooks_path" {
			found = h
			break
		}
	}
	if found == nil {
		t.Fatalf("missing core_hooks_path placeholder row; hooks=%v", toHookMaps(t, records, rec))
	}
	if re, _ := found["read_error"].(string); re == "" {
		t.Fatalf("core_hooks_path placeholder missing read_error; row=%v", found)
	}
	if active, _ := found["active_by_git"].(bool); !active {
		t.Fatalf("core_hooks_path placeholder active_by_git = %v, want true; row=%v", active, found)
	}
}

// TestStream_defaultHooksDanglingSymlinkPlaceholder asserts that a present-but-dangling
// .git/hooks symlink is not treated as a genuinely absent default hooks directory.
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_defaultHooksDanglingSymlinkPlaceholder(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "missing-hooks")
	if err := os.Symlink(target, filepath.Join(gitDir, "hooks")); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if c, _ := rec.Data["hooks_dir_read_error_count"].(int); c != 1 {
		t.Fatalf("hooks_dir_read_error_count = %d, want 1; data=%v", c, rec.Data)
	}
	hooks := toHookMaps(t, records, rec)
	if len(hooks) != 1 {
		t.Fatalf("got %d hooks, want dangling default-hooks placeholder only: %v", len(hooks), hooks)
	}
	row := hooks[0]
	if src, _ := row["hook_source"].(string); src != "default_hooks" {
		t.Fatalf("hook_source = %q, want default_hooks; row=%v", src, row)
	}
	if re, _ := row["read_error"].(string); re == "" {
		t.Fatalf("read_error empty on dangling default hooks symlink; row=%v", row)
	}
	if tgt, _ := row["symlink_target"].(string); tgt != target {
		t.Fatalf("symlink_target = %q, want %q; row=%v", tgt, target, row)
	}
}

// TestStream_modulesRootNotDirectorySurfaced asserts that a present non-directory modules path is
// surfaced as a modules placeholder instead of being treated like an absent modules tree.
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_modulesRootNotDirectorySurfaced(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "modules"), []byte("not a directory\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if c, _ := rec.Data["modules_walk_error_count"].(int); c != 1 {
		t.Fatalf("modules_walk_error_count = %d, want 1; data=%v", c, rec.Data)
	}
	hooks := toHookMaps(t, records, rec)
	if len(hooks) != 1 {
		t.Fatalf("got %d hooks, want modules placeholder only: %v", len(hooks), hooks)
	}
	row := hooks[0]
	if src, _ := row["hook_source"].(string); src != "submodule_hooks" {
		t.Fatalf("hook_source = %q, want submodule_hooks; row=%v", src, row)
	}
	if nd, _ := row["not_directory"].(bool); !nd {
		t.Fatalf("not_directory = %v, want true; row=%v", row["not_directory"], row)
	}
	if sr, _ := row["skip_reason"].(string); sr != "hook_dir_not_directory" {
		t.Fatalf("skip_reason = %q, want hook_dir_not_directory; row=%v", sr, row)
	}
}

// TestStream_activeByGitRepoLocalScopeSurfaced asserts that active_by_git stays a boolean while
// machine-visible metadata explains that it is computed from repository-local config only.
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_activeByGitRepoLocalScopeSurfaced(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	// No core.hooksPath is defined anywhere, so core_hooks_path_scope (the WINNING scope) is omitted,
	// but core_hooks_path_scopes_searched still records the scopes consulted in precedence order.
	if _, ok := rec.Data["core_hooks_path_scope"]; ok {
		t.Fatalf("core_hooks_path_scope present despite no hooksPath defined; data=%v", rec.Data)
	}
	searched := toStringSlice(rec.Data["core_hooks_path_scopes_searched"])
	if !slices.Contains(searched, coreHooksPathScopeSystem) || !slices.Contains(searched, coreHooksPathScopeRepoLocal) {
		t.Fatalf("core_hooks_path_scopes_searched = %v, want it to include system and repo_local; data=%v", searched, rec.Data)
	}
	assertHookFieldBool(t, records, rec, "pre-commit", "active_by_git", true)
	m := findHookMap(t, records, rec, "pre-commit")
	if u, _ := m["active_by_git_uncertain"].(bool); !u {
		t.Fatalf("active_by_git_uncertain = %v, want true for residual config uncertainty; hook=%v", m["active_by_git_uncertain"], m)
	}
	assertUncertainReason(t, m, activeByGitUncertainConfigUnevaluated)
	assertNoUncertainReason(t, m, activeByGitUncertainConfigTruncated)
}

// TestStream_symlinkedModulesIntermediateDirSurfaced asserts that a modules/<sub> symlink to a
// directory is surfaced as a modules placeholder because filepath.WalkDir will not descend it.
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_symlinkedModulesIntermediateDirSurfaced(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	modulesRoot := filepath.Join(gitDir, "modules")
	targetAdmin := filepath.Join(root, "target-submodule-admin")
	targetHooks := filepath.Join(targetAdmin, "hooks")
	if err := os.MkdirAll(modulesRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(targetHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetHooks, "pre-commit"), []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(modulesRoot, "linked-sub")
	if err := os.Symlink(targetAdmin, linkPath); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if c, _ := rec.Data["modules_walk_error_count"].(int); c != 1 {
		t.Fatalf("modules_walk_error_count = %d, want 1; data=%v", c, rec.Data)
	}
	hooks := toHookMaps(t, records, rec)
	if len(hooks) != 1 {
		t.Fatalf("got %d hooks, want symlinked modules placeholder only: %v", len(hooks), hooks)
	}
	hooksBase, _ := rec.Data["hooks_base_dir"].(string)
	wantHookDir := filepath.Join(hooksBase, "modules", filepath.Base(linkPath))
	row := hooks[0]
	if src, _ := row["hook_source"].(string); src != "submodule_hooks" {
		t.Fatalf("hook_source = %q, want submodule_hooks; row=%v", src, row)
	}
	if active, _ := row["active_by_git"].(bool); active {
		t.Fatalf("active_by_git = %v, want false for placeholder; row=%v", active, row)
	}
	if _, ok := row["not_directory"]; ok {
		t.Fatalf("not_directory present for symlinked directory target; row=%v", row)
	}
	if _, ok := row["symlinked_directory"]; ok {
		t.Fatalf("symlinked_directory present for symlinked modules intermediate placeholder; row=%v", row)
	}
	if nd, _ := row["not_descended"].(bool); !nd {
		t.Fatalf("not_descended = %v, want true; row=%v", row["not_descended"], row)
	}
	if hd, _ := row["hook_dir"].(string); hd != wantHookDir {
		t.Fatalf("hook_dir = %q, want unresolved symlink entry path %q; row=%v", hd, wantHookDir, row)
	}
	if sr, _ := row["skip_reason"].(string); sr != "symlinked_modules_intermediate_dir" {
		t.Fatalf("skip_reason = %q, want symlinked_modules_intermediate_dir; row=%v", sr, row)
	}
	if we, _ := row["walk_error"].(string); we == "" {
		t.Fatalf("walk_error empty on symlinked modules placeholder; row=%v", row)
	}
	if tgt, _ := row["symlink_target"].(string); tgt != targetAdmin {
		t.Fatalf("symlink_target = %q, want %q; row=%v", tgt, targetAdmin, row)
	}
}

// TestStream_danglingModulesIntermediateSymlinkSurfaced asserts that a modules/<sub> symlink
// with a missing target is surfaced even though filepath.WalkDir will not descend it.
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_danglingModulesIntermediateSymlinkSurfaced(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	modulesRoot := filepath.Join(gitDir, "modules")
	if err := os.MkdirAll(modulesRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "missing-submodule-admin")
	linkPath := filepath.Join(modulesRoot, "dangling-sub")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if c, _ := rec.Data["modules_walk_error_count"].(int); c != 1 {
		t.Fatalf("modules_walk_error_count = %d, want 1; data=%v", c, rec.Data)
	}
	hooks := toHookMaps(t, records, rec)
	if len(hooks) != 1 {
		t.Fatalf("got %d hooks, want dangling symlink placeholder only: %v", len(hooks), hooks)
	}
	hooksBase, _ := rec.Data["hooks_base_dir"].(string)
	wantHookDir := filepath.Join(hooksBase, "modules", filepath.Base(linkPath))
	row := hooks[0]
	if src, _ := row["hook_source"].(string); src != "submodule_hooks" {
		t.Fatalf("hook_source = %q, want submodule_hooks; row=%v", src, row)
	}
	if sr, _ := row["skip_reason"].(string); sr != "symlinked_modules_intermediate_dir" {
		t.Fatalf("skip_reason = %q, want symlinked_modules_intermediate_dir; row=%v", sr, row)
	}
	if tgt, _ := row["symlink_target"].(string); tgt != target {
		t.Fatalf("symlink_target = %q, want %q; row=%v", tgt, target, row)
	}
	if we, _ := row["walk_error"].(string); !strings.Contains(we, "not descended") {
		t.Fatalf("walk_error = %q, want not-descended detail; row=%v", we, row)
	}
	if _, ok := row["not_directory"]; ok {
		t.Fatalf("not_directory present for dangling symlink target; row=%v", row)
	}
	if _, ok := row["symlinked_directory"]; ok {
		t.Fatalf("symlinked_directory present for dangling symlink target; row=%v", row)
	}
	if nd, _ := row["not_descended"].(bool); !nd {
		t.Fatalf("not_descended = %v, want true; row=%v", row["not_descended"], row)
	}
	if hd, _ := row["hook_dir"].(string); hd != wantHookDir {
		t.Fatalf("hook_dir = %q, want unresolved symlink entry path %q; row=%v", hd, wantHookDir, row)
	}
}

// TestStream_caseMismatchedHookNameUncertain keeps Darwin/APFS-friendly case-insensitive matching
// but marks the active_by_git conclusion uncertain when the on-disk basename is not canonical.
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_caseMismatchedHookNameUncertain(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hooksDir, "Pre-Commit"), []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	m := findHookMap(t, records, rec, "Pre-Commit")
	if active, _ := m["active_by_git"].(bool); !active {
		t.Fatalf("active_by_git = %v, want true under current case-insensitive model; hook=%v", active, m)
	}
	if u, _ := m["active_by_git_uncertain"].(bool); !u {
		t.Fatalf("active_by_git_uncertain = %v, want true for case mismatch; hook=%v", m["active_by_git_uncertain"], m)
	}
	assertUncertainReason(t, m, activeByGitUncertainHookCaseMismatch)
	assertUncertainReason(t, m, activeByGitUncertainConfigUnevaluated)
}

func TestLogicalHookTimeFromInfo_usesBirthWhenLater(t *testing.T) {
	t.Parallel()
	mod := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	birth := time.Date(2021, 2, 3, 4, 5, 6, 7, time.UTC)
	fi := fakeFileInfo{
		name: "pre-commit",
		mode: 0o755,
		mod:  mod,
		sys: &syscall.Stat_t{
			Birthtimespec: syscall.Timespec{Sec: birth.Unix(), Nsec: int64(birth.Nanosecond())},
		},
	}
	if got := logicalHookTimeFromInfo(fi); !got.Equal(birth) {
		t.Fatalf("logicalHookTimeFromInfo = %v, want later birth time %v", got, birth)
	}

	olderBirth := mod.Add(-time.Hour)
	fi.sys = &syscall.Stat_t{
		Birthtimespec: syscall.Timespec{Sec: olderBirth.Unix(), Nsec: int64(olderBirth.Nanosecond())},
	}
	if got := logicalHookTimeFromInfo(fi); !got.Equal(mod) {
		t.Fatalf("logicalHookTimeFromInfo = %v, want later mod time %v", got, mod)
	}
}

type fakeFileInfo struct {
	name string
	size int64
	mode os.FileMode
	mod  time.Time
	sys  any
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return f.size }
func (f fakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return f.mod }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return f.sys }

// toStringSlice normalizes a Data value that may be []string (in-process) or []any (round-tripped).
func toStringSlice(v any) []string {
	switch s := v.(type) {
	case []string:
		return s
	case []any:
		out := make([]string, 0, len(s))
		for _, x := range s {
			if str, ok := x.(string); ok {
				out = append(out, str)
			}
		}
		return out
	default:
		return nil
	}
}

func assertUncertainReason(t *testing.T, hook map[string]any, want string) {
	t.Helper()
	if !slices.Contains(toStringSlice(hook["active_by_git_uncertain_reasons"]), want) {
		t.Fatalf("uncertain reasons = %v, want %s; hook=%v", hook["active_by_git_uncertain_reasons"], want, hook)
	}
}

func assertNoUncertainReason(t *testing.T, hook map[string]any, unwanted string) {
	t.Helper()
	if slices.Contains(toStringSlice(hook["active_by_git_uncertain_reasons"]), unwanted) {
		t.Fatalf("uncertain reasons = %v, did not want %s; hook=%v", hook["active_by_git_uncertain_reasons"], unwanted, hook)
	}
}

// repoHookKey returns the value used to correlate a repository summary record with its per-hook
// records: the repository's path (the repo record's repository_path, the hook records' repository_path).
func repoHookKey(rec types.Record) string {
	if p, _ := rec.Data["repository_path"].(string); p != "" {
		return p
	}
	return rec.SourcePath
}

// toHookMaps returns the per-hook records' Data maps for the given repository summary record, drawn
// from the full set of records emitted by one Stream. Under the header+detail schema each hook is its
// own record (record_kind "hook"); they are correlated back to their repository by repository_path.
func toHookMaps(t *testing.T, records []types.Record, repo types.Record) []map[string]any {
	t.Helper()
	key := repoHookKey(repo)
	var out []map[string]any
	for _, r := range records {
		if rt, _ := r.Data["record_kind"].(string); rt != "hook" {
			continue
		}
		if rp, _ := r.Data["repository_path"].(string); rp != key {
			continue
		}
		out = append(out, r.Data)
	}
	return out
}

func recordPaths(rs []types.Record) []string {
	out := make([]string, len(rs))
	for i := range rs {
		out[i] = rs[i].SourcePath
	}
	return out
}

func sha1Hex(b []byte) string {
	sum := sha1.Sum(b)
	return hex.EncodeToString(sum[:])
}

func assertHookSHA(t *testing.T, records []types.Record, repo types.Record, hookName, wantSHA string) {
	t.Helper()
	m := findHookMap(t, records, repo, hookName)
	if got, _ := m["sha1"].(string); got != wantSHA {
		t.Fatalf("hook %q sha1 = %q, want %q", hookName, got, wantSHA)
	}
}

func assertHookFieldBool(t *testing.T, records []types.Record, repo types.Record, hookName, field string, want bool) {
	t.Helper()
	m := findHookMap(t, records, repo, hookName)
	got, ok := m[field].(bool)
	if !ok {
		t.Fatalf("hook %q field %q missing or not bool", hookName, field)
	}
	if got != want {
		t.Fatalf("hook %q %s = %v, want %v", hookName, field, got, want)
	}
}

func findHookMap(t *testing.T, records []types.Record, repo types.Record, hookName string) map[string]any {
	t.Helper()
	hookList := toHookMaps(t, records, repo)
	for _, m := range hookList {
		if m["hook_name"] == hookName {
			return m
		}
	}
	var available []string
	for _, m := range hookList {
		if n, ok := m["hook_name"].(string); ok {
			available = append(available, n)
		}
	}
	t.Fatalf("hook %q not found among %d hook records for repo %q; available: %v", hookName, len(hookList), repoHookKey(repo), available)
	return nil
}

func assertHookFieldString(t *testing.T, records []types.Record, repo types.Record, hookName, field, want string) {
	t.Helper()
	m := findHookMap(t, records, repo, hookName)
	got, ok := m[field].(string)
	if !ok {
		t.Fatalf("hook %q field %q missing or not string", hookName, field)
	}
	if got != want {
		t.Fatalf("hook %q %s = %q, want %q", hookName, field, got, want)
	}
}

func TestParseGitConfigValue(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{"simple", `"simple"`, "simple", false},
		{"with_space", `"with space"`, "with space", false},
		{"quoted_edge_spaces", `" edge spaces "`, " edge spaces ", false},
		{"escape_newline", `"escape\nnewline"`, "escape\nnewline", false},
		{"escape_tab", `"tab\there"`, "tab\there", false},
		{"escape_backspace", `"back\bspace"`, "back\bspace", false},
		{"escape_quote", `"quote\""`, `quote"`, false},
		{"escape_backslash", `"back\\slash"`, `back\slash`, false},
		{"unquoted_escape_newline", `foo\nbar`, "foo\nbar", false},
		{"unquoted_escape_tab", `foo\tbar`, "foo\tbar", false},
		{"unquoted_escape_backspace", `foo\bbar`, "foo\bbar", false},
		{"unquoted_escape_backslash", `foo\\bar`, `foo\bar`, false},
		{"unquoted_escape_quote", `bad\"escape`, `bad"escape`, false},
		{"unquoted_prefix_quote", `foo"bar"`, "foobar", false},
		{"suffix_after_quote", `"foo"bar`, "foobar", false},
		{"comment_after_quote", `"foo" # comment`, "foo", false},
		{"adjacent_quoted_segments", `"foo""bar"`, "foobar", false},
		{"space_between_quoted_segments", `"foo" "bar"`, "foo bar", false},
		{"trailing_unquoted_padding", `"foo"   `, "foo", false},
		{"hash_after_quote_without_space", `"foo"#bar`, "foo", false},
		{"semicolon_after_quote_without_space", `"foo";bar`, "foo", false},
		{"unquoted_hash_without_space", `no#space`, "no", false},
		{"unquoted_semicolon_without_space", `no;space`, "no", false},
		{"invalid_form_feed", `"bad\fescape"`, "", true},
		{"invalid_octal", `"bad\040escape"`, "", true},
		{"invalid_unquoted_form_feed", `bad\fescape`, "", true},
		{"invalid_unquoted_octal", `bad\040escape`, "", true},
		{"invalid_unquoted_hash_escape", `bad\#escape`, "", true},
		{"invalid_unquoted_semicolon_escape", `bad\;escape`, "", true},
		{"invalid_unquoted_unknown_escape", `bad\qescape`, "", true},
		{"unknown_escape", `"unknown\escape"`, "", true},
		{"unterminated", `"unterminated`, "", true},
		{"single_char", `"a"`, "a", false},
		{"empty_quoted", `""`, "", false},
		{"not_quoted", `notquoted`, `notquoted`, false}, // no leading quote: return as-is
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseGitConfigValue(tc.in)
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBufferLooksBinary(t *testing.T) {
	t.Parallel()
	if bufferLooksBinary([]byte("#!/bin/sh\necho hello\n")) {
		t.Fatal("plain text should not be binary")
	}
	if bufferLooksBinary([]byte{}) {
		t.Fatal("empty buffer should not be binary")
	}
	if !bufferLooksBinary([]byte{0x00, 0x01, 0x02}) {
		t.Fatal("buffer with null byte should be binary")
	}
	if !bufferLooksBinary([]byte{0xff, 0xfe}) {
		t.Fatal("invalid UTF-8 should be binary")
	}
}

func TestIsDevNullHooksPath(t *testing.T) {
	t.Parallel()
	if !isDevNullHooksPath("/dev/null") {
		t.Fatal("/dev/null should be detected as dev null")
	}
	if !isDevNullHooksPath("/dev//null") {
		t.Fatal("/dev//null (cleaned to /dev/null) should be detected")
	}
	if isDevNullHooksPath("/tmp/hooks") {
		t.Fatal("/tmp/hooks should not be dev null")
	}
	if isDevNullHooksPath("") {
		t.Fatal("empty string should not be dev null")
	}
}

func TestHookSourceForDirectory(t *testing.T) {
	t.Parallel()
	def := "/repo/.git/hooks"
	custom := "/repo/custom-hooks"

	// core.hooksPath undefined → default hooks dir is "default_hooks"
	noHP := hooksPathConfig{}
	if got := hookSourceForDirectory(def, noHP, def); got != "default_hooks" {
		t.Fatalf("want default_hooks got %q", got)
	}

	// core.hooksPath pointing at a different dir
	hp := hooksPathConfig{defined: true, resolved: custom}
	if got := hookSourceForDirectory(custom, hp, def); got != "core_hooks_path" {
		t.Fatalf("want core_hooks_path got %q", got)
	}

	// default hooks dir when core.hooksPath points elsewhere
	if got := hookSourceForDirectory(def, hp, def); got != "default_hooks" {
		t.Fatalf("want default_hooks got %q", got)
	}

	// core.hooksPath pointing at the default hooks dir → "core_hooks_path" takes precedence
	hpSame := hooksPathConfig{defined: true, resolved: def}
	if got := hookSourceForDirectory(def, hpSame, def); got != "core_hooks_path" {
		t.Fatalf("want core_hooks_path (hooksPath == default) got %q", got)
	}

	// submodule hooks
	sub := "/repo/.git/modules/foo/hooks"
	if got := hookSourceForDirectory(sub, noHP, def); got != "submodule_hooks" {
		t.Fatalf("want submodule_hooks got %q", got)
	}
}

func TestTruncatePreviewRunes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		in        string
		max       int
		wantOut   string
		wantTrunc bool
	}{
		{"empty", "", 10, "", false},
		{"under_limit", "hello", 10, "hello", false},
		{"at_limit", "hello", 5, "hello", false},              // exactly at limit: no truncation
		{"one_over", "hello!", 5, "hello…", true},             // one rune over limit
		{"zero_max", "hello", 0, "", false},                   // zero max: empty, not truncated
		{"multibyte_at_limit", "abcé", 4, "abcé", false},      // exactly at limit with 2-byte rune
		{"multibyte_one_over", "abcdé", 4, "abcd…", true},     // one rune over limit, last rune is 2-byte é
		{"multibyte_over_limit", "abcdeé", 5, "abcde…", true}, // 6 runes over 5-rune limit
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, trunc := truncatePreviewRunes(tc.in, tc.max)
			if got != tc.wantOut || trunc != tc.wantTrunc {
				t.Errorf("truncatePreviewRunes(%q, %d) = (%q, %v), want (%q, %v)",
					tc.in, tc.max, got, trunc, tc.wantOut, tc.wantTrunc)
			}
		})
	}
}

func TestProbeGitEntry(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		isDir bool
		// setup creates the .git entry under dir and returns its path.
		setup func(t *testing.T, dir string) string
		want  gitEntryProbe
	}{
		{
			name:  "dir with HEAD",
			isDir: true,
			setup: func(t *testing.T, dir string) string {
				p := filepath.Join(dir, "with_head")
				if err := os.MkdirAll(p, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(p, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				return p
			},
			want: gitEntryLikely,
		},
		{
			name:  "dir without HEAD or config",
			isDir: true,
			setup: func(t *testing.T, dir string) string {
				p := filepath.Join(dir, "empty_dir")
				if err := os.MkdirAll(p, 0o755); err != nil {
					t.Fatal(err)
				}
				return p
			},
			want: gitEntryNotGit,
		},
		{
			name:  "file with gitdir: pointer",
			isDir: false,
			setup: func(t *testing.T, dir string) string {
				p := filepath.Join(dir, "gitfile")
				if err := os.WriteFile(p, []byte("gitdir: ../real/.git\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				return p
			},
			want: gitEntryLikely,
		},
		{
			name:  "file without gitdir: pointer",
			isDir: false,
			setup: func(t *testing.T, dir string) string {
				p := filepath.Join(dir, "not_git")
				if err := os.WriteFile(p, []byte("not a git pointer\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				return p
			},
			want: gitEntryNotGit,
		},
		{
			// Read returns n=0, err=io.EOF, which the probe must treat as success; an empty
			// 0-byte file cannot contain "gitdir:".
			name:  "empty readable file",
			isDir: false,
			setup: func(t *testing.T, dir string) string {
				p := filepath.Join(dir, "empty_file")
				if err := os.WriteFile(p, nil, 0o644); err != nil {
					t.Fatal(err)
				}
				return p
			},
			want: gitEntryNotGit,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := tc.setup(t, t.TempDir())
			got, err := probeGitEntry(t.Context(), p, tc.isDir)
			if got != tc.want {
				t.Errorf("probeGitEntry(%q, %v) probe = %d, want %d", p, tc.isDir, got, tc.want)
			}
			if err != nil {
				t.Errorf("probeGitEntry(%q, %v) err = %v, want nil", p, tc.isDir, err)
			}
		})
	}

	// File that exists but cannot be opened (mode 000) → gitEntryUnreadable + non-nil error.
	// In its own subtest so the root-skip does not suppress the readable cases above.
	t.Run("unreadable mode-000 file", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses file mode bits; cannot simulate an unreadable .git file")
		}
		t.Parallel()
		p := filepath.Join(t.TempDir(), "unreadable")
		if err := os.WriteFile(p, []byte("gitdir: ../real/.git\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o644) })
		got, err := probeGitEntry(t.Context(), p, false)
		if got != gitEntryUnreadable {
			t.Errorf("probeGitEntry(%q, false) probe = %d, want gitEntryUnreadable", p, got)
		}
		if err == nil {
			t.Errorf("probeGitEntry(%q, false) err = nil, want non-nil", p)
		}
	})
}

func TestHookDirIsActive(t *testing.T) {
	t.Parallel()
	def := "/repo/.git/hooks"
	custom := "/repo/custom"

	// No hooksPath: default hooks are active, submodule hooks always active
	noHP := hooksPathConfig{}
	if !hookDirIsActive("default_hooks", noHP, def) {
		t.Fatal("default_hooks with no hooksPath should be active")
	}
	if !hookDirIsActive("submodule_hooks", noHP, def) {
		t.Fatal("submodule_hooks should always be active")
	}

	// hooksPath points elsewhere: default hooks are inactive
	hp := hooksPathConfig{defined: true, resolved: custom}
	if hookDirIsActive("default_hooks", hp, def) {
		t.Fatal("default_hooks should be inactive when hooksPath points elsewhere")
	}
	if !hookDirIsActive("core_hooks_path", hp, def) {
		t.Fatal("core_hooks_path should be active when hooksPath is set and not disabled")
	}

	// hooksPath disabled (points at /dev/null): core_hooks_path inactive, default also inactive
	hpDis := hooksPathConfig{defined: true, disabled: true}
	if hookDirIsActive("core_hooks_path", hpDis, def) {
		t.Fatal("core_hooks_path should be inactive when hooksPath is disabled")
	}
	if hookDirIsActive("default_hooks", hpDis, def) {
		t.Fatal("default_hooks should be inactive when hooksPath is disabled")
	}

	// hooksPath points at default hooks dir: default_hooks are active (same dir)
	hpSame := hooksPathConfig{defined: true, resolved: def}
	if !hookDirIsActive("default_hooks", hpSame, def) {
		t.Fatal("default_hooks should be active when hooksPath resolves to the same dir")
	}
}

func TestIsRecognizedGitHookName(t *testing.T) {
	t.Parallel()
	recognized := []string{"pre-commit", "post-checkout", "pre-auto-gc", "commit-msg", "post-index-change"}
	for _, n := range recognized {
		if !isRecognizedGitHookName(n) {
			t.Errorf("%q should be a recognized Git hook name", n)
		}
	}
	// Case-insensitive (APFS): a differently cased name still resolves to the hook on disk.
	if !isRecognizedGitHookName("Pre-Commit") {
		t.Error("recognition should be case-insensitive on Darwin")
	}
	unrecognized := []string{"backdoor", "pre-commit.bak", "evil", "hooks", ""}
	for _, n := range unrecognized {
		if isRecognizedGitHookName(n) {
			t.Errorf("%q should not be a recognized Git hook name", n)
		}
	}
}

// TestStream_unrecognizedHookNameInactive verifies that an executable file with a non-Git
// hook name living in an active hooks directory is inventoried but reported active_by_git=false,
// since Git only invokes files whose basename is a defined hook (githooks(5)).
// It omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_unrecognizedHookNameInactive(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	repo := filepath.Join(scan, "r")
	gitDir := filepath.Join(repo, ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	body := []byte("#!/bin/sh\necho hi\n")
	// Recognized hook name: active. Non-hook name in the same active dir: inventoried, inactive.
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), body, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hooksDir, "backdoor"), body, 0o755); err != nil {
		t.Fatal(err)
	}
	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if n := hookListLen(t, records, rec); n != 2 {
		t.Fatalf("want 2 inventoried hooks (pre-commit + backdoor), got %d", n)
	}
	assertHookFieldBool(t, records, rec, "pre-commit", "active_by_git", true)
	assertHookFieldBool(t, records, rec, "backdoor", "active_by_git", false)
	// Non-standard name is still classified by directory, not dropped from the inventory.
	assertHookFieldString(t, records, rec, "backdoor", "hook_source", "default_hooks")
}

// TestStream_repoOutsideDevDirName proves the full-filesystem sweep is not a dev-dir-name allowlist:
// a repository at a path that contains no recognized developer directory name (e.g. "random/clients/
// acme") is still discovered. Omits t.Parallel(); mutates the useSearchRoots seam.
func TestStream_repoOutsideDevDirName(t *testing.T) {
	scan := filepath.Join(t.TempDir(), "scan")
	// A path with no "src"/"Projects"/"go"/… segment anywhere in it.
	repo := filepath.Join(scan, "random", "clients", "acme")
	writeRepo(t, repo)

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var repoPaths []string
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		if rt, _ := r.Data["record_kind"].(string); rt == "repository" {
			repoPaths = append(repoPaths, r.SourcePath)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(repoPaths) != 1 {
		t.Fatalf("want 1 repo discovered by the full sweep, got %d: %v", len(repoPaths), repoPaths)
	}
	if canonicalRealPath(repoPaths[0]) != canonicalRealPath(repo) {
		t.Fatalf("discovered %q, want %q", repoPaths[0], repo)
	}
}

// TestStream_sampleHookInventoried proves a *.sample template is inventoried as an is_sample hook
// record (so a modified/planted sample is evidence) but never marked active_by_git, while a real
// executable hook in the same directory is inventoried as an active hook.
// Omits t.Parallel(); mutates the useSearchRoots seam.
func TestStream_sampleHookInventoried(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A *.sample template (executable, as Git ships them): inventoried with is_sample:true, inactive.
	sampleBody := []byte("#!/bin/sh\n# Git's shipped sample\nexit 0\n")
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit.sample"), sampleBody, 0o755); err != nil {
		t.Fatal(err)
	}
	// A real hook in the same directory: inventoried as an active hook.
	realBody := []byte("#!/bin/sh\necho real\n")
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), realBody, 0o755); err != nil {
		t.Fatal(err)
	}
	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	// The sample is inventoried with is_sample:true, active_by_git:false, and its full-body hash.
	sample := findHookMap(t, records, rec, "pre-commit.sample")
	if isSample, _ := sample["is_sample"].(bool); !isSample {
		t.Errorf("sample is_sample = %v, want true", sample["is_sample"])
	}
	if active, _ := sample["active_by_git"].(bool); active {
		t.Errorf("sample active_by_git = true, want false (*.sample is never executed)")
	}
	if got, _ := sample["sha1"].(string); got != sha1Hex(sampleBody) {
		t.Errorf("sample sha1 = %q, want %q", got, sha1Hex(sampleBody))
	}
	// The real hook is inventoried and active.
	assertHookSHA(t, records, rec, "pre-commit", sha1Hex(realBody))
	assertHookFieldBool(t, records, rec, "pre-commit", "active_by_git", true)
}

// TestStream_nonExecutableFileInventoried proves a mode-0644 regular file in a hooks directory is
// inventoried with executable:false and active_by_git:false (and a sha1), so a hooks directory of
// staged payloads is never silently empty. Omits t.Parallel(); mutates the useSearchRoots seam.
func TestStream_nonExecutableFileInventoried(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	payload := []byte("#!/bin/sh\necho staged payload\n")
	// Recognized hook name but mode 0644 (no execute bit): Git would not run it, but it must be
	// inventoried so the staged file is not invisible.
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if n := hookListLen(t, records, rec); n != 1 {
		t.Fatalf("want 1 inventoried hook row, got %d (non-exec file must not be silently empty)", n)
	}
	assertHookSHA(t, records, rec, "pre-commit", sha1Hex(payload))
	assertHookFieldBool(t, records, rec, "pre-commit", "executable", false)
	assertHookFieldBool(t, records, rec, "pre-commit", "active_by_git", false)
	// A non-executable file does not count toward hooks_executable_count.
	if n, _ := rec.Data["hooks_executable_count"].(int); n != 0 {
		t.Fatalf("hooks_executable_count = %d, want 0 (the only row is non-executable)", n)
	}
}

// TestStream_noBogusEpochBirthTime asserts no inventoried hook reports a 1970-01-01 birth_time: the
// birthTimeFromInfo epoch sentinel guard omits an unavailable birthtime rather than leaking the Unix
// epoch. Omits t.Parallel(); mutates the useSearchRoots seam.
func TestStream_noBogusEpochBirthTime(t *testing.T) {
	useSearchRoots(t, setupSingleRepoFixture(t))
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	for _, h := range toHookMaps(t, records, rec) {
		fm, _ := h["file"].(map[string]any)
		if fm == nil {
			continue
		}
		if bt, _ := fm["birth_time"].(string); bt == "1970-01-01T00:00:00Z" {
			t.Fatalf("hook %v leaked epoch sentinel birth_time %q", h["hook_name"], bt)
		}
	}
}

// TestBirthTimeFromInfo_epochSentinel unit-tests the guard directly: a Stat_t with a zero/epoch
// Birthtimespec yields a zero time.Time (so birth_time is omitted), while a real birthtime is kept.
func TestBirthTimeFromInfo_epochSentinel(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	// A freshly created file has a real (non-epoch) birthtime on APFS; the guard must keep it.
	if got := birthTimeFromInfo(fi); got.IsZero() {
		t.Fatalf("birthTimeFromInfo returned zero for a freshly written file (real birth expected): %v", got)
	}
	if got := birthTimeFromInfo(fi); got.Equal(time.Unix(0, 0).UTC()) {
		t.Fatalf("birthTimeFromInfo returned the epoch for a real file: %v", got)
	}
}

type fakeGitHooksFilesystemHandle struct {
	candidates []collection.FilesystemCandidate
	exclusions []collection.Exclusion
	summary    collection.FilesystemSummary
	err        error
}

func newGitHooksTestCandidate(t *testing.T, root, path, observationError string) collection.FilesystemCandidate {
	t.Helper()
	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); err != nil {
		t.Fatalf("Lstat(%q): %v", path, err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("os.Lstat(%q): %v", path, err)
	}
	linkTarget := ""
	if info.Mode()&os.ModeSymlink != 0 {
		linkTarget, err = os.Readlink(path)
		if err != nil {
			t.Fatalf("Readlink(%q): %v", path, err)
		}
	}
	candidate, err := collection.NewFilesystemCandidate(
		filepath.Clean(root),
		filepath.Clean(path),
		info.Mode().Type(),
		fileIdentityFromUnixStat(stat),
		linkTarget,
		observationError,
		[]collection.FilesystemInterest{collection.FilesystemInterestGitHooks},
	)
	if err != nil {
		t.Fatalf("NewFilesystemCandidate(%q): %v", path, err)
	}
	return candidate
}

func (h *fakeGitHooksFilesystemHandle) Consume(
	ctx context.Context,
	callbacks collection.FilesystemCallbacks,
) (collection.FilesystemSummary, error) {
	if err := context.Cause(ctx); err != nil {
		return h.summary, err
	}
	for _, candidate := range h.candidates {
		if err := context.Cause(ctx); err != nil {
			return h.summary, err
		}
		if err := callbacks.Candidate(candidate); err != nil {
			return h.summary, err
		}
	}
	for _, exclusion := range h.exclusions {
		if callbacks.Exclusion == nil {
			return h.summary, errors.New("exclusion callback is nil")
		}
		if err := callbacks.Exclusion(exclusion); err != nil {
			return h.summary, err
		}
	}
	return h.summary, h.err
}

var testGitHooksFilesystemHandle collection.FilesystemHandle

func newGitHooksTestRun(t *testing.T) *collection.Run {
	t.Helper()
	handle := testGitHooksFilesystemHandle
	if handle == nil {
		handle = &fakeGitHooksFilesystemHandle{}
	}
	return newGitHooksTestRunWithHandle(t, handle)
}

func newGitHooksTestRunWithHandle(t *testing.T, handle collection.FilesystemHandle) *collection.Run {
	t.Helper()
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{
		gitHooksModuleName: (gitHooksModule{}).Plan(),
	})
	if err != nil {
		t.Fatalf("WithModulePlans: %v", err)
	}
	handles, err := collection.WithFilesystemHandles(map[string]collection.FilesystemHandle{
		gitHooksModuleName: handle,
	})
	if err != nil {
		t.Fatalf("WithFilesystemHandles: %v", err)
	}
	snapshot := collection.NewSnapshot("test-collection", time.Unix(1, 0).UTC(), "test-host")
	return collection.NewRun(snapshot, plans, handles)
}

// useSearchRoots builds the fake shared-provider stream from the given fixture roots. The helper
// uses filepath.WalkDir only to assemble test candidates; production discovery remains exclusively
// in the orchestration provider. The fixture walk follows the production no-directory-symlink
// policy and never enters a routed .git directory.
func useSearchRoots(t *testing.T, roots ...string) {
	t.Helper()
	var candidates []collection.FilesystemCandidate
	summary := collection.FilesystemSummary{Roots: slices.Clone(roots), QueueCapacity: 64}
	for _, root := range roots {
		root = filepath.Clean(root)
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				summary.IssueCount++
				summary.Issues = append(summary.Issues, collection.FilesystemIssue{
					Kind: collection.FilesystemIssueWalk, Path: path, Error: walkErr.Error(),
				})
				if entry != nil && entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			summary.SourceEntries++
			if entry.IsDir() {
				summary.SourceDirectories++
			}
			if entry.Type()&os.ModeSymlink != 0 {
				summary.SymlinksExcluded++
			}
			if path == root || !strings.EqualFold(entry.Name(), ".git") {
				return nil
			}
			candidate := newGitHooksTestCandidate(t, root, filepath.Clean(path), "")
			candidates = append(candidates, candidate)
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		})
		if err != nil {
			t.Fatalf("WalkDir(%q): %v", root, err)
		}
	}
	summary.RoutedCandidates = len(candidates)
	testGitHooksFilesystemHandle = &fakeGitHooksFilesystemHandle{candidates: candidates, summary: summary}
	t.Cleanup(func() { testGitHooksFilesystemHandle = nil })
	isolateGitHooksConfigScopes(t)
}

// isolatedGitHooksSystemPaths returns system paths under a new temporary root. None of the paths
// exists, so every Git installation's system scope is empty until a test creates a file.
func isolatedGitHooksSystemPaths(t *testing.T) gitHooksSystemPaths {
	t.Helper()
	root := t.TempDir()
	return gitHooksSystemPaths{
		xcodeSelectLink:        filepath.Join(root, "var", "db", "xcode_select_link"),
		xcodeDeveloperDir:      filepath.Join(root, "Applications", "Xcode.app", "Contents", "Developer"),
		cltDeveloperDir:        filepath.Join(root, "Library", "Developer", "CommandLineTools"),
		etcGitconfig:           filepath.Join(root, "etc", "gitconfig"),
		homebrewArm64Gitconfig: filepath.Join(root, "opt", "homebrew", "etc", "gitconfig"),
		homebrewX8664Gitconfig: filepath.Join(root, "usr", "local", "etc", "gitconfig"),
		homebrewArm64Git:       filepath.Join(root, "opt", "homebrew", "bin", "git"),
		homebrewX8664Git:       filepath.Join(root, "usr", "local", "bin", "git"),
	}
}

// useGitHooksSystemPaths points the system config candidates at paths. The cleanup resets the seam.
func useGitHooksSystemPaths(t *testing.T, paths gitHooksSystemPaths) {
	t.Helper()
	testGitHooksSystemPaths = &paths
	t.Cleanup(func() { testGitHooksSystemPaths = nil })
}

// useGitHooksSystemConfigFiles points the default Apple Git installation's /etc/gitconfig at file.
// Every other system path is a missing file under a temporary root, so the host's real system files
// are never read.
func useGitHooksSystemConfigFiles(t *testing.T, file string) {
	t.Helper()
	paths := isolatedGitHooksSystemPaths(t)
	paths.etcGitconfig = file
	useGitHooksSystemPaths(t, paths)
}

// gitHooksEnvironmentNames are the variables that change which system config files Git or xcrun read.
var gitHooksEnvironmentNames = []string{"GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM", "DEVELOPER_DIR", "HOMEBREW_PREFIX", "PREFIX"}

// TestGitHooksDefaultSystemPathsAreFixed pins the production system paths to literal values.
func TestGitHooksDefaultSystemPathsAreFixed(t *testing.T) {
	want := gitHooksSystemPaths{
		xcodeSelectLink:        "/var/db/xcode_select_link",
		xcodeDeveloperDir:      "/Applications/Xcode.app/Contents/Developer",
		cltDeveloperDir:        "/Library/Developer/CommandLineTools",
		etcGitconfig:           "/etc/gitconfig",
		homebrewArm64Gitconfig: "/opt/homebrew/etc/gitconfig",
		homebrewX8664Gitconfig: "/usr/local/etc/gitconfig",
		homebrewArm64Git:       "/opt/homebrew/bin/git",
		homebrewX8664Git:       "/usr/local/bin/git",
	}
	if gitHooksDefaultSystemPaths != want {
		t.Fatalf("gitHooksDefaultSystemPaths = %+v, want %+v", gitHooksDefaultSystemPaths, want)
	}
	if gitHooksShareConfigRelPath != "usr/share/git-core/gitconfig" {
		t.Fatalf("gitHooksShareConfigRelPath = %q", gitHooksShareConfigRelPath)
	}
}

// TestGitHooksSystemConfigFilesIgnoreEnvironment checks that the analyst's environment does not change
// which system config files Kangal reads, or which Apple Git installation is the default. The
// analyst's environment is not evidence about the host. sudo -E passes GIT_CONFIG_SYSTEM,
// DEVELOPER_DIR and HOMEBREW_PREFIX from the shell to the root process. The test uses isolated seam
// paths, so the host's real installations do not change the result.
func TestGitHooksSystemConfigFilesIgnoreEnvironment(t *testing.T) {
	p := isolatedGitHooksSystemPaths(t)
	for _, dir := range []string{p.xcodeDeveloperDir, p.cltDeveloperDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	wantFiles := map[string][]string{
		gitHooksInstallAppleXcode:    {filepath.Join(p.xcodeDeveloperDir, gitHooksShareConfigRelPath), p.etcGitconfig},
		gitHooksInstallAppleCLT:      {filepath.Join(p.cltDeveloperDir, gitHooksShareConfigRelPath), p.etcGitconfig},
		gitHooksInstallHomebrewArm64: {p.homebrewArm64Gitconfig},
		gitHooksInstallHomebrewX8664: {p.homebrewX8664Gitconfig},
	}
	check := func(t *testing.T, label string) {
		t.Helper()
		installs, defaultIndex, linkErr := gitHooksSystemInstalls(p)
		if linkErr != nil {
			t.Fatalf("%s: link error %v", label, linkErr)
		}
		if got := installs[defaultIndex].install; got != gitHooksInstallAppleXcode {
			t.Fatalf("%s: default = %q, want %q", label, got, gitHooksInstallAppleXcode)
		}
		byName := make(map[string][]string, len(installs))
		for _, install := range installs {
			if _, dup := byName[install.install]; dup {
				t.Fatalf("%s: duplicate installation %q in %v", label, install.install, installs)
			}
			byName[install.install] = install.files
		}
		if len(byName) != len(wantFiles) {
			t.Fatalf("%s: installations = %v, want %v", label, byName, wantFiles)
		}
		for name, want := range wantFiles {
			if got := byName[name]; !slices.Equal(got, want) {
				t.Fatalf("%s: %s files = %v, want %v", label, name, got, want)
			}
		}
	}
	for _, name := range gitHooksEnvironmentNames {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	check(t, "unset")
	for _, value := range []string{"/dev/null", filepath.Join(t.TempDir(), "decoy"), ""} {
		t.Run(filepath.Base(value), func(t *testing.T) {
			for _, name := range gitHooksEnvironmentNames {
				t.Setenv(name, value)
			}
			check(t, "set to "+value)
		})
	}
}

// TestStream_gitHooksDecoyGitConfigSystemIgnored sets GIT_CONFIG_SYSTEM to a decoy file that defines
// core.hooksPath. Stream must not read it: the system scope stays empty. Omits t.Parallel(); mutates
// the package-level seams.
func TestStream_gitHooksDecoyGitConfigSystemIgnored(t *testing.T) {
	scan := setupSingleRepoFixture(t)
	useSearchRoots(t, scan)
	decoy := filepath.Join(t.TempDir(), "decoy-gitconfig")
	if err := os.WriteFile(decoy, []byte("[core]\n\thooksPath = /tmp/decoy-hooks\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_SYSTEM", decoy)

	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	for _, key := range []string{"core_hooks_path_defined", "core_hooks_path_raw", "core_hooks_path_config_origin", "core_hooks_path_system_candidates"} {
		if v, ok := rec.Data[key]; ok {
			t.Fatalf("%s = %v, want absent: the decoy GIT_CONFIG_SYSTEM was read", key, v)
		}
	}
}

func isolateGitHooksConfigScopes(t *testing.T) {
	t.Helper()
	testHomeDirForUID = func(uint64) (string, bool) { return "", false }
	t.Cleanup(func() { testHomeDirForUID = nil })

	// Nonexistent system config files: parseLastCoreHooksPathFromFile treats a missing file as
	// "not defined", so every installation's system scope is empty and deterministic.
	useGitHooksSystemPaths(t, isolatedGitHooksSystemPaths(t))
}

// setupSingleRepoFixture creates scan/r/.git with HEAD and one executable pre-commit hook,
// returning the scan root to point the useSearchRoots seam at.
func setupSingleRepoFixture(t *testing.T) string {
	t.Helper()
	scan := filepath.Join(t.TempDir(), "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return scan
}

// canonicalRealPath is a test path-comparison helper: it symlink-resolves a path so tests can
// compare a record's reported path against a fixture path regardless of /private firmlinks on
// macOS TempDir. It is not the walk dedup key (the walk dedups by (dev,ino)).
func canonicalRealPath(dir string) string {
	if ev, err := filepath.EvalSymlinks(dir); err == nil {
		return filepath.Clean(ev)
	}
	if abs, err := filepath.Abs(dir); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(dir)
}

// writeRepo creates dir/.git with HEAD and one executable pre-commit hook so the path is
// discovered and inventoried as a repository by Stream.
func writeRepo(t *testing.T, dir string) {
	t.Helper()
	hooksDir := filepath.Join(dir, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// TestStream_repoUnderDependencyDirScanned asserts that dependency directories are walked: a
// repository planted under node_modules is discovered and inventoried, alongside a normal
// top-level repository. Omits t.Parallel().
func TestStream_repoUnderDependencyDirScanned(t *testing.T) {
	scan := filepath.Join(t.TempDir(), "scan")
	writeRepo(t, filepath.Join(scan, "realproj"))
	nestedRepo := filepath.Join(scan, "node_modules", "pkg")
	writeRepo(t, nestedRepo)

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var sawReal, sawNested bool
	for _, r := range records {
		if rt, _ := r.Data["record_kind"].(string); rt != "repository" {
			continue
		}
		rp := canonicalRealPath(r.SourcePath)
		if rp == canonicalRealPath(filepath.Join(scan, "realproj")) {
			sawReal = true
		}
		if rp == canonicalRealPath(nestedRepo) {
			sawNested = true
		}
	}
	if !sawReal {
		t.Fatalf("realproj must be inventoried; records=%v", recordPaths(records))
	}
	if !sawNested {
		t.Fatalf("node_modules-nested repo must be inventoried; records=%v", recordPaths(records))
	}
}

// TestStream_contextCancellation verifies a pre-canceled context aborts collection before any
// evidence record. Only the cancelled status record is emitted. Omits t.Parallel() because it
// mutates the useSearchRoots seam.
func TestStream_contextCancellation(t *testing.T) {
	useSearchRoots(t, setupSingleRepoFixture(t))

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var records []types.Record
	err := (gitHooksModule{}).Stream(ctx, newGitHooksTestRun(t), func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	if len(records) != 1 || records[0].Data["termination"] != collection.TerminationCancelled {
		t.Fatalf("expected one cancelled status record, got %#v", records)
	}
}

// TestStream_callbackErrorPropagates verifies an error returned by the Stream callback propagates
// back to the caller (wrapped by the walk). Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_callbackErrorPropagates(t *testing.T) {
	useSearchRoots(t, setupSingleRepoFixture(t))

	sentinel := errors.New("stop")
	var calls int
	err := gitHooksModule{}.Stream(t.Context(), newGitHooksTestRun(t), func(types.Record) error {
		calls++
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error to propagate, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("callback should be invoked exactly once before propagation, got %d", calls)
	}
}

// TestStream_nonGitDotGitFileNoPlaceholder guards that a regular file literally named ".git" whose
// content is not a "gitdir:" pointer is Debug+skipped as a genuine non-git entry, producing no
// placeholder noise: no repo_resolve_error record and no repo record. This protects against the
// probe regressing to emit placeholders for ordinary files that merely share the .git name.
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_nonGitDotGitFileNoPlaceholder(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	proj := filepath.Join(scan, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	// A readable regular file named ".git" that is NOT a gitdir: pointer.
	if err := os.WriteFile(filepath.Join(proj, ".git"), []byte("just some text\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, r := range records {
		if rt, _ := r.Data["record_kind"].(string); rt == "repo_resolve_error" {
			t.Fatalf("non-git .git file produced a repo_resolve_error placeholder: %v", r.Data)
		}
		if rt, _ := r.Data["record_kind"].(string); rt == "repository" {
			t.Fatalf("non-git .git file produced a repo record: %v", r.Data)
		}
	}
}

// TestStream_directorySymlinkNotFollowed asserts that broad discovery does not enter a directory
// symlink. The shared source reports the boundary in its terminal status.
func TestStream_directorySymlinkNotFollowed(t *testing.T) {
	const sysDir = "/System"
	if _, err := os.Stat(sysDir); err != nil {
		t.Skipf("%s not present; test is darwin-system-path specific", sysDir)
	}
	scan := filepath.Join(t.TempDir(), "scan")
	if err := os.MkdirAll(scan, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sysDir, filepath.Join(scan, "link")); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// No artifact row may reference a path under /System because the link was not descended.
	for _, r := range records {
		if r.Data["record_kind"] == "collection_status" {
			continue
		}
		if r.SourcePath == sysDir || strings.HasPrefix(r.SourcePath, sysDir+"/") {
			t.Fatalf("record produced from under %s (link descended): source=%q data=%v", sysDir, r.SourcePath, r.Data)
		}
	}
	status := findRecordByType(t, records, "collection_status")
	if got, _ := status.Data["symlinks_excluded"].(int); got != 1 {
		t.Fatalf("symlinks_excluded = %d, want 1", got)
	}
}

// TestStream_symlinkedHookNameIsEntryName asserts that a symlinked recognized hook
// (.git/hooks/pre-commit -> ../scripts/real-hook.sh) emits hook_name = "pre-commit" (the directory
// entry name Git dispatches on) rather than the resolved target basename "real-hook.sh", while
// hook_path is the resolved target and symlink_target captures the resolution. active_by_git must
// be true since "pre-commit" is a recognized hook and the link target is executable.
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_symlinkedHookNameIsEntryName(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	scriptsDir := filepath.Join(gitDir, "scripts")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(scriptsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	realTarget := filepath.Join(scriptsDir, "real-hook.sh")
	if err := os.WriteFile(realTarget, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// pre-commit -> ../scripts/real-hook.sh (a differently-named executable target).
	if err := os.Symlink(filepath.Join("..", "scripts", "real-hook.sh"), filepath.Join(hooksDir, "pre-commit")); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	hooks := toHookMaps(t, records, rec)
	if len(hooks) != 1 {
		t.Fatalf("want 1 hook, got %d: %v", len(hooks), hooks)
	}
	h := hooks[0]
	if n, _ := h["hook_name"].(string); n != "pre-commit" {
		t.Fatalf("hook_name = %q, want %q (entry name, not resolved target basename)", n, "pre-commit")
	}
	assertHookFieldBool(t, records, rec, "pre-commit", "active_by_git", true)
	wantPath := canonicalRealPath(realTarget)
	if hp, _ := h["hook_path"].(string); hp != wantPath {
		t.Fatalf("hook_path = %q, want resolved target %q", hp, wantPath)
	}
	wantEntryPath := filepath.Join(canonicalRealPath(hooksDir), "pre-commit")
	if hep, _ := h["hook_entry_path"].(string); hep != wantEntryPath {
		t.Fatalf("hook_entry_path = %q, want unresolved entry path %q", hep, wantEntryPath)
	}
	fm := assertFileObject(t, "entry_file", h["entry_file"], collection.FileSourceLstat)
	if tgt, _ := fm["symlink_target"].(string); tgt == "" {
		t.Fatalf("symlink_target empty for a valid symlink; file=%v", fm)
	}
}

// TestStream_unreadableGitDirPlaceholder asserts that a .git DIRECTORY that exists but whose
// HEAD/config children cannot be stat'd (the directory itself is mode 000) is not silently dropped
// as "not git", but surfaced as a placeholder repo_resolve_error record with resolve_stage
// "git_entry_unreadable" (P1a). Skipped as root, which bypasses directory mode bits. Omits
// t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_unreadableGitDirPlaceholder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory mode bits; cannot simulate an unreadable .git directory")
	}
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	proj := filepath.Join(scan, "proj")
	gitDir := filepath.Join(proj, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// chmod the .git DIRECTORY to 000 while leaving the parent proj at 0o755 so the callback's
	// os.Stat(gitEntryPath) (which needs parent read, not gitDir read) still succeeds; only the
	// child stats of HEAD/config inside gitDir fail with EACCES, exercising the new directory
	// gitEntryUnreadable branch in probeGitEntry.
	if err := os.Chmod(gitDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(gitDir, 0o755) })

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ph := findRecordByType(t, records, "repo_resolve_error")
	if stage, _ := ph.Data["resolve_stage"].(string); stage != "git_entry_unreadable" {
		t.Errorf("resolve_stage = %q, want git_entry_unreadable", stage)
	}
	if re, _ := ph.Data["resolve_error"].(string); re == "" {
		t.Errorf("resolve_error = %q, want non-empty", re)
	}
}

// TestStream_submoduleHooksSymlink asserts that a submodule hooks directory reached via a symlink
// (.git/modules/foo/hooks -> /elsewhere) is followed and its hooks are discovered with
// hook_source="submodule_hooks" (P2b). filepath.WalkDir does not follow links, so without the
// os.Stat handling the symlinked hooks dir would be dropped. Omits t.Parallel(); mutates the seam.
func TestStream_submoduleHooksSymlink(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	subMod := filepath.Join(gitDir, "modules", "foo")
	if err := os.MkdirAll(subMod, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subMod, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A real hooks directory living outside modules/, with an executable hook, that the
	// submodule reaches via a symlink named "hooks".
	realHooks := filepath.Join(root, "real_sub_hooks")
	if err := os.MkdirAll(realHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	body := []byte("#!/bin/sh\necho submodule\n")
	if err := os.WriteFile(filepath.Join(realHooks, "pre-commit"), body, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realHooks, filepath.Join(subMod, "hooks")); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	assertHookSHA(t, records, rec, "pre-commit", sha1Hex(body))
	assertHookFieldString(t, records, rec, "pre-commit", "hook_source", "submodule_hooks")
}

// TestStream_danglingModulesHooksSymlink asserts that a submodule "hooks" entry that is a symlink to
// a non-existent target (os.Stat fails) is not silently dropped (P2a): it surfaces as a walk-error
// placeholder hook row with the symlink target recorded, mirroring the unreadable-dir placeholder.
// Omits t.Parallel(); mutates the useSearchRoots seam.
func TestStream_danglingModulesHooksSymlink(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	subMod := filepath.Join(gitDir, "modules", "foo")
	if err := os.MkdirAll(subMod, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subMod, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	danglingTarget := filepath.Join(t.TempDir(), "missing-hooks")
	hooksLink := filepath.Join(subMod, "hooks")
	if err := os.Symlink(danglingTarget, hooksLink); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if c, _ := rec.Data["modules_walk_error_count"].(int); c < 1 {
		t.Fatalf("modules_walk_error_count = %d, want >= 1; data=%v", c, rec.Data)
	}
	// Match by the dangling target (deterministic) rather than hook_dir: the emitted hook_dir is
	// canonicalized, which resolves the /var→/private/var firmlink on the existing parent dirs but
	// leaves the dangling leaf, so it does not equal a naive join of the fixture path.
	var found map[string]any
	for _, h := range toHookMaps(t, records, rec) {
		if tgt, _ := h["symlink_target"].(string); tgt == danglingTarget {
			found = h
			break
		}
	}
	if found == nil {
		t.Fatalf("no hook row with symlink_target=%q; hooks=%v", danglingTarget, toHookMaps(t, records, rec))
	}
	if hd, _ := found["hook_dir"].(string); !strings.HasSuffix(hd, filepath.Join("modules", "foo", "hooks")) {
		t.Fatalf("hook_dir = %q, want a path ending in modules/foo/hooks; row=%v", hd, found)
	}
	if we, _ := found["walk_error"].(string); we == "" {
		t.Fatalf("walk_error empty on dangling hooks symlink row; row=%v", found)
	}
	if hs, _ := found["hook_source"].(string); hs != "submodule_hooks" {
		t.Fatalf("hook_source = %q, want submodule_hooks; row=%v", hs, found)
	}
	if a, _ := found["active_by_git"].(bool); a {
		t.Fatalf("active_by_git = %v, want false; row=%v", a, found)
	}
	// symlink_target is the row's selection key above, so it needs no separate assertion here.
}

// TestStream_commondirUnreadable asserts that a worktree-style .git whose commondir file points at
// a sibling directory that is unreadable (mode 000, so the layout stats fail with EACCES) surfaces
// data["commondir_error"] rather than silently falling back to the local .git (P2a). Skipped as
// root, which bypasses directory mode bits. Omits t.Parallel(); mutates the useSearchRoots seam.
func TestStream_commondirUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory mode bits; cannot simulate an unreadable common dir")
	}
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	repo := filepath.Join(scan, "repo")
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Sibling shared dir the commondir points at; made unreadable so ReadFile(commondir)
	// succeeds but every layout stat (hooks/, modules/, config) under it fails with EACCES,
	// hitting the unvalidatable-target case that surfaces commondir_error.
	shared := filepath.Join(scan, "shared")
	if err := os.MkdirAll(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(gitDir, shared)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "commondir"), []byte(rel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(shared, 0o755) })

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if ce, _ := rec.Data["commondir_error"].(string); ce == "" {
		t.Fatalf("commondir_error empty; want non-empty for an unvalidatable commondir target; data=%v", rec.Data)
	}
}

// TestParseLastCoreHooksPathFromFile_pastOneMiB asserts the parser now streams the WHOLE config
// file: a hooksPath defined well past the old 1 MiB read cap (after ~2 MiB of padding) is still
// found, defined==true and raw correct, with no truncation (the default 256 MiB backstop is not hit).
func TestParseLastCoreHooksPathFromFile_pastOneMiB(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	var sb strings.Builder
	// ~2 MiB of comment padding (each line ~6 bytes incl newline), so the assignment sits well
	// past the historical 1 MiB prefix cap but well under the 256 MiB DoS backstop.
	for sb.Len() < 2<<20 {
		sb.WriteString("# pad\n")
	}
	sb.WriteString("[core]\n\thooksPath = /x/y\n")
	if err := os.WriteFile(cfg, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	fr := parseLastCoreHooksPathFromFile(cfg)
	raw, defined, truncated, configError := fr.raw, fr.defined, fr.truncated, fr.configError
	if !defined {
		t.Fatalf("defined = false, want true (hooksPath past 1 MiB must be found)")
	}
	if raw != "/x/y" {
		t.Fatalf("raw = %q, want %q", raw, "/x/y")
	}
	if truncated {
		t.Fatalf("truncated = true, want false (file is ~2 MiB, far under the 256 MiB backstop)")
	}
	if configError {
		t.Fatalf("configError = true, want false")
	}
}

// TestParseLastCoreHooksPathFromFile_exceedsCeiling asserts the DoS backstop: with
// maxConfigScanBytes lowered, a config whose hooksPath sits past the cut is not read, and the parser
// reports truncated==true with defined==false (the late hooksPath was never reached).
func TestParseLastCoreHooksPathFromFile_exceedsCeiling(t *testing.T) {
	// Not parallel: mutates the package-level maxConfigScanBytes seam.
	saved := maxConfigScanBytes
	t.Cleanup(func() { maxConfigScanBytes = saved })
	maxConfigScanBytes = 4096

	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	var sb strings.Builder
	for sb.Len() < 8192 { // exceed the lowered 4096-byte ceiling before the assignment
		sb.WriteString("# pad\n")
	}
	sb.WriteString("[core]\n\thooksPath = /late/value\n")
	if err := os.WriteFile(cfg, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	fr := parseLastCoreHooksPathFromFile(cfg)
	raw, defined, truncated, configError := fr.raw, fr.defined, fr.truncated, fr.configError
	if !truncated {
		t.Fatalf("truncated = false, want true (config exceeds the lowered byte ceiling)")
	}
	if defined {
		t.Fatalf("defined = %v (raw=%q), want false (hooksPath sits past the cut)", defined, raw)
	}
	if configError {
		t.Fatalf("configError = true, want false for a scan backstop")
	}
}

// TestStream_configTruncatedDefaultHooksUncertain asserts the end-to-end uncertainty wiring (P1b):
// with maxConfigScanBytes lowered so the repo config is truncated before any hooksPath is seen, the
// repo record carries core_hooks_path_config_truncated==true and an active default_hooks row carries
// active_by_git_uncertain==true while active_by_git stays true. Omits t.Parallel(); mutates seams.
func TestStream_configTruncatedDefaultHooksUncertain(t *testing.T) {
	saved := maxConfigScanBytes
	t.Cleanup(func() { maxConfigScanBytes = saved })
	maxConfigScanBytes = 4096

	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A config padded past the lowered ceiling with NO hooksPath in the read portion: the scan
	// truncates with !defined, so default hooks are active "assuming hooksPath is unset".
	var sb strings.Builder
	for sb.Len() < 8192 {
		sb.WriteString("# pad\n")
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	body := []byte("#!/bin/sh\necho hi\n")
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), body, 0o755); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if tr, _ := rec.Data["core_hooks_path_config_truncated"].(bool); !tr {
		t.Fatalf("core_hooks_path_config_truncated = %v, want true; data=%v", rec.Data["core_hooks_path_config_truncated"], rec.Data)
	}
	assertHookFieldBool(t, records, rec, "pre-commit", "active_by_git", true)
	m := findHookMap(t, records, rec, "pre-commit")
	if u, _ := m["active_by_git_uncertain"].(bool); !u {
		t.Fatalf("active_by_git_uncertain = %v, want true (config truncated, hooksPath unseen); hook=%v", m["active_by_git_uncertain"], m)
	}
	assertUncertainReason(t, m, activeByGitUncertainConfigTruncated)
	assertUncertainReason(t, m, activeByGitUncertainConfigUnevaluated)
}

// TestStream_configTruncatedEarlyDevNullUncertain asserts the broadened uncertainty (P1): when an
// early core.hooksPath=/dev/null disables default hooks (active_by_git==false) but the config scan
// then truncates, that disable is non-definitive — a later hooksPath past the cut could re-enable
// the dir. So a recognized+executable default_hooks row carries active_by_git_uncertain==true even
// though active_by_git is false. Omits t.Parallel(); mutates the maxConfigScanBytes + useSearchRoots seams.
func TestStream_configTruncatedEarlyDevNullUncertain(t *testing.T) {
	saved := maxConfigScanBytes
	t.Cleanup(func() { maxConfigScanBytes = saved })
	maxConfigScanBytes = 4096

	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// hooksPath=/dev/null disables default hooks (active_by_git==false), then padding past the
	// lowered ceiling truncates the scan: the disable is no longer definitive (a later hooksPath
	// could re-enable the dir), so the row is flagged uncertain.
	var sb strings.Builder
	sb.WriteString("[core]\n\thooksPath = /dev/null\n")
	for sb.Len() < 8192 {
		sb.WriteString("# pad\n")
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if tr, _ := rec.Data["core_hooks_path_config_truncated"].(bool); !tr {
		t.Fatalf("core_hooks_path_config_truncated = %v, want true; data=%v", rec.Data["core_hooks_path_config_truncated"], rec.Data)
	}
	assertHookFieldBool(t, records, rec, "pre-commit", "active_by_git", false)
	m := findHookMap(t, records, rec, "pre-commit")
	if u, _ := m["active_by_git_uncertain"].(bool); !u {
		t.Fatalf("active_by_git_uncertain = %v, want true (early /dev/null overridable past the cut); hook=%v", m["active_by_git_uncertain"], m)
	}
	assertUncertainReason(t, m, activeByGitUncertainConfigTruncated)
	assertUncertainReason(t, m, activeByGitUncertainConfigUnevaluated)
}

// TestParseLastCoreHooksPathFromFile_unreadable asserts the open-failure path: a config that exists
// but cannot be opened (mode 000, EACCES) reports truncated==true with defined==false, so a hooksPath
// that may be hidden inside the unreadable file is treated as uncertainty, not a confident "unset".
func TestParseLastCoreHooksPathFromFile_unreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: mode-000 file is still readable, cannot exercise EACCES")
	}
	t.Parallel()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	if err := os.WriteFile(cfg, []byte("[core]\n\thooksPath = /x/y\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfg, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cfg, 0o644) })
	fr := parseLastCoreHooksPathFromFile(cfg)
	raw, defined, truncated, configError := fr.raw, fr.defined, fr.truncated, fr.configError
	if !truncated {
		t.Fatalf("truncated = false, want true (config exists but is unreadable)")
	}
	if defined {
		t.Fatalf("defined = %v (raw=%q), want false (unreadable file yields no value)", defined, raw)
	}
	if configError {
		t.Fatalf("configError = true, want false for an unreadable file")
	}
}

// TestStream_unreadableConfigDefaultHooksUncertain asserts the end-to-end uncertainty wiring for an
// unreadable (not truncated-by-size) config: a repo whose .git/config exists but is mode 000 cannot
// be read, so the repo record carries core_hooks_path_config_truncated==true and an active
// default_hooks row carries active_by_git_uncertain==true while active_by_git stays true — the same
// uncertainty an over-large/over-long config produces. Root-skip: mode-000 is still readable as root.
func TestStream_unreadableConfigDefaultHooksUncertain(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: mode-000 config is still readable, cannot exercise EACCES")
	}
	// Omits t.Parallel(); mutates the package-global useSearchRoots seam.

	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// .git/HEAD makes the repo resolve; the .git dir itself stays 0o755 so only config is blocked.
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(gitDir, "config")
	if err := os.WriteFile(cfg, []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfg, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cfg, 0o644) })
	body := []byte("#!/bin/sh\necho hi\n")
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), body, 0o755); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if tr, _ := rec.Data["core_hooks_path_config_truncated"].(bool); !tr {
		t.Fatalf("core_hooks_path_config_truncated = %v, want true (config unreadable); data=%v", rec.Data["core_hooks_path_config_truncated"], rec.Data)
	}
	assertHookFieldBool(t, records, rec, "pre-commit", "active_by_git", true)
	m := findHookMap(t, records, rec, "pre-commit")
	if u, _ := m["active_by_git_uncertain"].(bool); !u {
		t.Fatalf("active_by_git_uncertain = %v, want true (config unreadable, hooksPath unknowable); hook=%v", m["active_by_git_uncertain"], m)
	}
	assertUncertainReason(t, m, activeByGitUncertainConfigTruncated)
	assertUncertainReason(t, m, activeByGitUncertainConfigUnevaluated)
}

// TestStream_invalidHooksPathEscapeConfigError asserts that an invalid quoted core.hooksPath escape
// is not decoded into a confident hooksPath and is surfaced separately from scan truncation.
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_invalidHooksPathEscapeConfigError(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	repo := filepath.Join(scan, "r")
	gitDir := filepath.Join(repo, ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), []byte("#!/bin/sh\necho default\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	beforeHooks := filepath.Join(repo, "before_hooks")
	if err := os.MkdirAll(beforeHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(beforeHooks, "post-commit"), []byte("#!/bin/sh\necho before\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	afterHooks := filepath.Join(repo, "after_hooks")
	if err := os.MkdirAll(afterHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(afterHooks, "pre-push"), []byte("#!/bin/sh\necho after\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// This is the path the old parser would have produced by dropping the invalid backslash.
	badDecodedHooks := filepath.Join(repo, "badfpath")
	if err := os.MkdirAll(badDecodedHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDecodedHooks, "post-rewrite"), []byte("#!/bin/sh\necho bad\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n\thooksPath = before_hooks\n\thooksPath = \"bad\\fpath\"\n\thooksPath = after_hooks\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if got, _ := rec.Data["core_hooks_path_config_error"].(bool); !got {
		t.Fatalf("core_hooks_path_config_error = %v, want true; data=%v", rec.Data["core_hooks_path_config_error"], rec.Data)
	}
	if got, _ := rec.Data["core_hooks_path_config_truncated"].(bool); got {
		t.Fatalf("core_hooks_path_config_truncated = true, want false for malformed value; data=%v", rec.Data)
	}
	if _, ok := rec.Data["core_hooks_path_raw"]; ok {
		t.Fatalf("core_hooks_path_raw present for malformed value; data=%v", rec.Data)
	}
	for _, h := range toHookMaps(t, records, rec) {
		if src, _ := h["hook_source"].(string); src == "core_hooks_path" {
			t.Fatalf("malformed hooksPath produced core_hooks_path row: %v", h)
		}
		hookPath, _ := h["hook_path"].(string)
		for _, forbidden := range []string{beforeHooks, badDecodedHooks, afterHooks} {
			if hookPath == forbidden || strings.HasPrefix(hookPath, forbidden+string(os.PathSeparator)) {
				t.Fatalf("hooksPath directory was scanned despite malformed config; hook=%v forbidden_dir=%q", h, forbidden)
			}
		}
	}
	assertHookFieldBool(t, records, rec, "pre-commit", "active_by_git", true)
	m := findHookMap(t, records, rec, "pre-commit")
	if u, _ := m["active_by_git_uncertain"].(bool); !u {
		t.Fatalf("active_by_git_uncertain = %v, want true for malformed core.hooksPath; hook=%v", m["active_by_git_uncertain"], m)
	}
	assertUncertainReason(t, m, activeByGitUncertainConfigError)
	assertUncertainReason(t, m, activeByGitUncertainConfigUnevaluated)
	assertNoUncertainReason(t, m, activeByGitUncertainConfigTruncated)
}

// TestStream_hooksPathLineContinuation asserts that repository config file scanning folds
// backslash-newline continuations before parsing core.hooksPath.
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_hooksPathLineContinuation(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	repo := filepath.Join(scan, "r")
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	customHooks := filepath.Join(repo, "custom_hooks")
	if err := os.MkdirAll(customHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	body := []byte("#!/bin/sh\necho continued\n")
	if err := os.WriteFile(filepath.Join(customHooks, "pre-commit"), body, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n\thooksPath = custom_\\\nhooks\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if raw, _ := rec.Data["core_hooks_path_raw"].(string); raw != "custom_hooks" {
		t.Fatalf("core_hooks_path_raw = %q, want custom_hooks; data=%v", raw, rec.Data)
	}
	if got, _ := rec.Data["core_hooks_path_config_error"].(bool); got {
		t.Fatalf("core_hooks_path_config_error = true, want false; data=%v", rec.Data)
	}
	m := findHookMap(t, records, rec, "pre-commit")
	if src, _ := m["hook_source"].(string); src != "core_hooks_path" {
		t.Fatalf("hook_source = %q, want core_hooks_path; hook=%v", src, m)
	}
	assertHookFieldBool(t, records, rec, "pre-commit", "active_by_git", true)
	assertHookSHA(t, records, rec, "pre-commit", sha1Hex(body))
}

// TestStream_bareHooksPathClearsPreviousCustomPath asserts that a bare core.hooksPath key is a
// present empty value that participates in last-wins parsing and falls back to default hooks.
// Omits t.Parallel() because it mutates the useSearchRoots seam.
func TestStream_bareHooksPathClearsPreviousCustomPath(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	repo := filepath.Join(scan, "r")
	gitDir := filepath.Join(repo, ".git")
	defaultHooks := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(defaultHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	defaultBody := []byte("#!/bin/sh\necho default\n")
	if err := os.WriteFile(filepath.Join(defaultHooks, "pre-commit"), defaultBody, 0o755); err != nil {
		t.Fatal(err)
	}
	customHooks := filepath.Join(repo, "custom_hooks")
	if err := os.MkdirAll(customHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customHooks, "post-commit"), []byte("#!/bin/sh\necho custom\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n\thooksPath = custom_hooks\n\thooksPath\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if _, ok := rec.Data["core_hooks_path_raw"]; ok {
		t.Fatalf("core_hooks_path_raw present for empty final hooksPath; data=%v", rec.Data)
	}
	if got, _ := rec.Data["core_hooks_path_config_error"].(bool); got {
		t.Fatalf("core_hooks_path_config_error = true, want false; data=%v", rec.Data)
	}
	assertHookFieldBool(t, records, rec, "pre-commit", "active_by_git", true)
	assertHookSHA(t, records, rec, "pre-commit", sha1Hex(defaultBody))
	for _, h := range toHookMaps(t, records, rec) {
		hookPath, _ := h["hook_path"].(string)
		if strings.HasPrefix(hookPath, customHooks+string(os.PathSeparator)) {
			t.Fatalf("custom hooksPath directory was scanned despite empty final hooksPath; hook=%v", h)
		}
	}
}

// TestStream_repoLocalScopeUncertaintyWhenConfigNotTruncated is the negative companion to the
// truncation tests: a normal repo with a small, complete .git/config (no hooksPath) is read to EOF,
// so configTruncated stays false, but active_by_git still carries config_includes_env_not_evaluated because
// global/system/worktree/include config is outside this module's scope. Omits t.Parallel() because
// it mutates the useSearchRoots seam (maxConfigScanBytes is left untouched).
func TestStream_repoLocalScopeUncertaintyWhenConfigNotTruncated(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A small, valid config with no hooksPath: the streaming parser reads it to EOF, so the scan
	// is NOT truncated and the default hooks dir is definitively active.
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n\trepositoryformatversion = 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	body := []byte("#!/bin/sh\necho hi\n")
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), body, 0o755); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if tr, _ := rec.Data["core_hooks_path_config_truncated"].(bool); tr {
		t.Fatalf("core_hooks_path_config_truncated = %v, want absent/false (config read to EOF); data=%v", rec.Data["core_hooks_path_config_truncated"], rec.Data)
	}
	assertHookFieldBool(t, records, rec, "pre-commit", "active_by_git", true)
	m := findHookMap(t, records, rec, "pre-commit")
	if u, _ := m["active_by_git_uncertain"].(bool); !u {
		t.Fatalf("active_by_git_uncertain = %v, want true for repo-local config scope; hook=%v", m["active_by_git_uncertain"], m)
	}
	assertUncertainReason(t, m, activeByGitUncertainConfigUnevaluated)
	assertNoUncertainReason(t, m, activeByGitUncertainConfigTruncated)
	assertNoUncertainReason(t, m, activeByGitUncertainConfigError)
}

// TestStream_configTruncatedCoreHooksPathUncertain covers the core_hooks_path branch of the broadened
// uncertainty predicate (P1): a repo whose .git/config defines core.hooksPath pointing at a custom
// hooks dir BEFORE the truncation cut, then pads past the lowered maxConfigScanBytes. The hooksPath
// assignment is seen (so the custom dir is classified hook_source=="core_hooks_path" and active), but
// the scan still truncates — a later hooksPath past the cut could redirect Git away from this dir, so
// the recognized+executable hook row is flagged active_by_git_uncertain==true while active_by_git
// stays true. Repo-relative hooksPath resolves against the work tree (the dir holding .git). Omits
// t.Parallel(); mutates the maxConfigScanBytes + useSearchRoots seams.
func TestStream_configTruncatedCoreHooksPathUncertain(t *testing.T) {
	saved := maxConfigScanBytes
	t.Cleanup(func() { maxConfigScanBytes = saved })
	maxConfigScanBytes = 4096

	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	repo := filepath.Join(scan, "r")
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Custom hooks dir at <repo>/.githooks, reached via a repo-relative hooksPath resolved against
	// the work tree; it differs from the default <gitDir>/hooks dir, so it is classified
	// core_hooks_path.
	customHooks := filepath.Join(repo, ".githooks")
	if err := os.MkdirAll(customHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	body := []byte("#!/bin/sh\necho hi\n")
	if err := os.WriteFile(filepath.Join(customHooks, "pre-commit"), body, 0o755); err != nil {
		t.Fatal(err)
	}
	// hooksPath assignment lands before the cut; padding then pushes the file past the lowered
	// ceiling so the scan truncates after the value is seen.
	var sb strings.Builder
	sb.WriteString("[core]\n\thooksPath = .githooks\n")
	for sb.Len() < 8192 {
		sb.WriteString("# pad\n")
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if tr, _ := rec.Data["core_hooks_path_config_truncated"].(bool); !tr {
		t.Fatalf("core_hooks_path_config_truncated = %v, want true; data=%v", rec.Data["core_hooks_path_config_truncated"], rec.Data)
	}
	m := findHookMap(t, records, rec, "pre-commit")
	if src, _ := m["hook_source"].(string); src != "core_hooks_path" {
		t.Fatalf("hook_source = %q, want core_hooks_path; hook=%v", m["hook_source"], m)
	}
	assertHookFieldBool(t, records, rec, "pre-commit", "active_by_git", true)
	if u, _ := m["active_by_git_uncertain"].(bool); !u {
		t.Fatalf("active_by_git_uncertain = %v, want true (config truncated past the hooksPath assignment); hook=%v", m["active_by_git_uncertain"], m)
	}
	assertUncertainReason(t, m, activeByGitUncertainConfigTruncated)
	assertUncertainReason(t, m, activeByGitUncertainConfigUnevaluated)
}

// findHookRecord returns the per-hook record (record_kind "hook") for the given hook_name, failing if
// none. Unlike findHookMap (which returns the Data map), this returns the whole types.Record so the
// envelope fields (SourcePath, EventTime, Username) can be asserted.
func findHookRecord(t *testing.T, records []types.Record, repoPath, hookName string) types.Record {
	t.Helper()
	for _, r := range records {
		if rt, _ := r.Data["record_kind"].(string); rt != "hook" {
			continue
		}
		if rp, _ := r.Data["repository_path"].(string); rp != repoPath {
			continue
		}
		if n, _ := r.Data["hook_name"].(string); n == hookName {
			return r
		}
	}
	t.Fatalf("no hook record with hook_name=%q for repo %q among %d records", hookName, repoPath, len(records))
	return types.Record{}
}

// TestStream_perHookRecordEnvelope asserts the header+detail schema: a repository summary record
// (record_kind "repository", hook_count) plus one per-hook record (record_kind "hook") carrying the
// repo-correlation fields and a per-hook envelope (SourcePath = hook_path, EventTime non-zero).
// Omits t.Parallel(); mutates the useSearchRoots seam.
func TestStream_perHookRecordEnvelope(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	repo := filepath.Join(scan, "r")
	gitDir := filepath.Join(repo, ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	body := []byte("#!/bin/sh\necho hi\n")
	hookPath := filepath.Join(hooksDir, "pre-commit")
	if err := os.WriteFile(hookPath, body, 0o755); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	rec := theRepoRecord(t, records)
	if _, ok := rec.Data["hooks"]; ok {
		t.Fatalf("repository record must not carry a hooks array; data=%v", rec.Data)
	}
	if hc, _ := rec.Data["hook_count"].(int); hc != 1 {
		t.Fatalf("hook_count = %d, want 1", hc)
	}

	repoPath, _ := rec.Data["repository_path"].(string)
	hr := findHookRecord(t, records, repoPath, "pre-commit")
	if rp, _ := hr.Data["repository_path"].(string); rp != repoPath {
		t.Fatalf("hook repository_path = %q, want %q", rp, repoPath)
	}
	if rn, _ := hr.Data["repository_name"].(string); rn != filepath.Base(repoPath) {
		t.Fatalf("hook repository_name = %q, want %q", rn, filepath.Base(repoPath))
	}
	if gd, _ := hr.Data["git_dir"].(string); gd != rec.Data["git_dir"] {
		t.Fatalf("hook git_dir = %q, want %q", gd, rec.Data["git_dir"])
	}
	if dr, _ := hr.Data["discovery_root"].(string); dr != rec.Data["discovery_root"] {
		t.Fatalf("hook discovery_root = %q, want %q", dr, rec.Data["discovery_root"])
	}
	if hr.SourcePath != canonicalRealPath(hookPath) {
		t.Fatalf("hook SourcePath = %q, want %q", hr.SourcePath, canonicalRealPath(hookPath))
	}
	if hr.EventTime.IsZero() {
		t.Fatalf("hook EventTime is zero; want the hook's logical time")
	}
	assertHookSHA(t, records, rec, "pre-commit", sha1Hex(body))
}

// TestStream_largeHookBodyPreviewTruncated asserts that a hook whose body exceeds the 256 KiB read
// window (maxHookPreviewBytes) sets file.preview_truncated, while still hashing the FULL body.
// Omits t.Parallel(); mutates the useSearchRoots seam.
func TestStream_largeHookBodyPreviewTruncated(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	repo := filepath.Join(scan, "r")
	gitDir := filepath.Join(repo, ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	body := append([]byte("#!/bin/sh\n"), bytes.Repeat([]byte("a"), maxHookPreviewBytes+4096)...)
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), body, 0o755); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	m := findHookMap(t, records, rec, "pre-commit")
	fm := m
	if pt, _ := fm["preview_truncated"].(bool); !pt {
		t.Fatalf("preview_truncated = %v, want true for a hook larger than %d bytes; file=%v", fm["preview_truncated"], maxHookPreviewBytes, fm)
	}
	// The body exceeds the preview window but the sha1 must still cover the WHOLE file, and no
	// partial-hash flag is ever emitted (hashing is uncapped).
	assertHookSHA(t, records, rec, "pre-commit", sha1Hex(body))
	if _, ok := fm["sha1_truncated"]; ok {
		t.Fatalf("file.sha1_truncated must never be emitted (hashing is uncapped); file=%v", fm)
	}
	if _, ok := m["sha1_truncated"]; ok {
		t.Fatalf("top-level sha1_truncated must never be emitted (hashing is uncapped); hook=%v", m)
	}
}

// TestStream_largeHookRecordEncodedSizeGuard asserts that a pathologically large hook body keeps the
// emitted per-hook record under Datadog's 1 MiB (1048576 bytes) per-entry hard limit: the encoded-size
// guard shrinks content_preview and sets file.content_preview_size_capped while keeping the full
// sha1. Omits t.Parallel(); mutates the useSearchRoots seam.
func TestStream_largeHookRecordEncodedSizeGuard(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	repo := filepath.Join(scan, "r")
	gitDir := filepath.Join(repo, ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Fill the entire 256 KiB read window with a control byte (0x1f) that JSON-escapes to ~6 bytes
	// (""), so the encoded content_preview alone would blow past 1 MiB if not capped. 0x1f is
	// valid UTF-8 and not a null byte, so the body is not classified as binary.
	body := append([]byte("#!/bin/sh\n"), bytes.Repeat([]byte{0x1f}, maxHookPreviewBytes)...)
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), body, 0o755); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	repoPath, _ := rec.Data["repository_path"].(string)
	hr := findHookRecord(t, records, repoPath, "pre-commit")

	encoded, err := hr.JSONLine()
	if err != nil {
		t.Fatalf("JSONLine: %v", err)
	}
	const ddPerEntryLimit = 1048576
	if len(encoded) >= ddPerEntryLimit {
		t.Fatalf("encoded per-hook record = %d bytes, must be < %d (Datadog per-entry limit)", len(encoded), ddPerEntryLimit)
	}
	if len(encoded) > maxHookRecordEncodedBytes {
		t.Fatalf("encoded per-hook record = %d bytes, exceeds the guard cap %d", len(encoded), maxHookRecordEncodedBytes)
	}
	fm := hr.Data
	if c, _ := fm["content_preview_size_capped"].(bool); !c {
		t.Fatalf("content_preview_size_capped = %v, want true; file keys=%v", fm["content_preview_size_capped"], fm)
	}
	if pt, _ := fm["preview_truncated"].(bool); !pt {
		t.Fatalf("preview_truncated = %v, want true after size capping", fm["preview_truncated"])
	}
	if got, _ := hr.Data["sha1"].(string); got != sha1Hex(body) {
		t.Fatalf("sha1 = %q, want full-body hash %q", got, sha1Hex(body))
	}
}

// sharedHookRecords returns the "hook" records that are NOT correlated to any repository (no
// repository_path) — i.e. the shared global/system core.hooksPath hook records emitted once per run.
func sharedHookRecords(records []types.Record) []types.Record {
	var out []types.Record
	for _, r := range records {
		if rt, _ := r.Data["record_kind"].(string); rt != "hook" {
			continue
		}
		if rp, _ := r.Data["repository_path"].(string); rp != "" {
			continue
		}
		out = append(out, r)
	}
	return out
}

// TestStream_systemScopeHooksPath sets testGitHooksSystemPaths to drive the SYSTEM core.hooksPath scope: the
// repo defines no repo-local hooksPath, so the system value wins. The repository record carries
// core_hooks_path_scope:"system", a resolved path, and scopes_searched including "system"; the hooks
// in the system dir are emitted as SHARED hook records (no repository_path) with scope "system" and
// active_by_git true for a recognized name. Omits t.Parallel(); mutates the useSearchRoots seam.
func TestStream_systemScopeHooksPath(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	gitDir := filepath.Join(scan, "r", ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sharedHooks := filepath.Join(root, "global_hooks")
	if err := os.MkdirAll(sharedHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	body := []byte("#!/bin/sh\necho system-hook\n")
	if err := os.WriteFile(filepath.Join(sharedHooks, "pre-commit"), body, 0o755); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	// Override the system scope (useSearchRoots disabled it by default) to point at a config that
	// defines an absolute system core.hooksPath.
	sysCfg := filepath.Join(root, "system-gitconfig")
	if err := os.WriteFile(sysCfg, []byte("[core]\n\thooksPath = "+sharedHooks+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	useGitHooksSystemConfigFiles(t, sysCfg)

	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if got, _ := rec.Data["core_hooks_path_scope"].(string); got != coreHooksPathScopeSystem {
		t.Fatalf("core_hooks_path_scope = %q, want system; data=%v", got, rec.Data)
	}
	if resolved, _ := rec.Data["core_hooks_path_resolved"].(string); canonicalRealPath(resolved) != canonicalRealPath(sharedHooks) {
		t.Fatalf("core_hooks_path_resolved = %q, want %q", resolved, sharedHooks)
	}
	searched := toStringSlice(rec.Data["core_hooks_path_scopes_searched"])
	if !slices.Contains(searched, coreHooksPathScopeSystem) {
		t.Fatalf("scopes_searched = %v, want it to include system", searched)
	}
	// The system dir is shared, so its hooks are NOT per-repo hook records.
	if perRepo := toHookMaps(t, records, rec); len(perRepo) != 0 {
		t.Fatalf("want 0 per-repo hook records (system hooksPath is shared), got %d: %v", len(perRepo), perRepo)
	}
	shared := sharedHookRecords(records)
	if len(shared) != 1 {
		t.Fatalf("want exactly 1 shared hook record, got %d: %v", len(shared), recordPaths(shared))
	}
	sh := shared[0].Data
	if _, ok := sh["repository_path"]; ok {
		t.Fatalf("shared hook record must not carry repository_path; data=%v", sh)
	}
	if sc, _ := sh["core_hooks_path_scope"].(string); sc != coreHooksPathScopeSystem {
		t.Fatalf("shared hook core_hooks_path_scope = %q, want system; data=%v", sc, sh)
	}
	if src, _ := sh["hook_source"].(string); src != "core_hooks_path" {
		t.Fatalf("shared hook hook_source = %q, want core_hooks_path; data=%v", src, sh)
	}
	if active, _ := sh["active_by_git"].(bool); !active {
		t.Fatalf("shared hook active_by_git = %v, want true for recognized name; data=%v", active, sh)
	}
	if got, _ := sh["sha1"].(string); got != sha1Hex(body) {
		t.Fatalf("shared hook sha1 = %q, want %q", got, sha1Hex(body))
	}
}

// TestStream_repoLocalWinsOverSystem asserts precedence: a repo with BOTH a system hooksPath AND a
// repo-local core.hooksPath resolves to the repo-local value (scope "repo_local"), and its hooks are
// per-repo records, not shared. Omits t.Parallel(); mutates the useSearchRoots seam.
func TestStream_repoLocalWinsOverSystem(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	repo := filepath.Join(scan, "r")
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	localHooks := filepath.Join(repo, "local_hooks")
	if err := os.MkdirAll(localHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	localBody := []byte("#!/bin/sh\necho local\n")
	if err := os.WriteFile(filepath.Join(localHooks, "pre-commit"), localBody, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n\thooksPath = local_hooks\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	systemHooks := filepath.Join(root, "system_hooks")
	if err := os.MkdirAll(systemHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(systemHooks, "pre-commit"), []byte("#!/bin/sh\necho system\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	sysCfg := filepath.Join(root, "system-gitconfig")
	if err := os.WriteFile(sysCfg, []byte("[core]\n\thooksPath = "+systemHooks+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	useGitHooksSystemConfigFiles(t, sysCfg)

	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if got, _ := rec.Data["core_hooks_path_scope"].(string); got != coreHooksPathScopeRepoLocal {
		t.Fatalf("core_hooks_path_scope = %q, want repo_local (repo-local wins over system); data=%v", got, rec.Data)
	}
	if resolved, _ := rec.Data["core_hooks_path_resolved"].(string); canonicalRealPath(resolved) != canonicalRealPath(localHooks) {
		t.Fatalf("core_hooks_path_resolved = %q, want repo-local %q", resolved, localHooks)
	}
	// Repo-local hooks are per-repo records (not shared), and the system dir is NOT inventoried.
	assertHookSHA(t, records, rec, "pre-commit", sha1Hex(localBody))
	if shared := sharedHookRecords(records); len(shared) != 0 {
		t.Fatalf("want 0 shared hook records (repo-local wins, system not scanned), got %d: %v", len(shared), recordPaths(shared))
	}
}

// TestStream_sharedHooksPathDedup asserts that two repos resolving to the SAME shared (system)
// hooksPath dir inventory it ONCE total, and both repository records reference the same resolved path.
// Omits t.Parallel(); mutates the useSearchRoots seam.
func TestStream_sharedHooksPathDedup(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	for _, name := range []string{"repo_a", "repo_b"} {
		gitDir := filepath.Join(scan, name, ".git")
		if err := os.MkdirAll(gitDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	sharedHooks := filepath.Join(root, "fleet_hooks")
	if err := os.MkdirAll(sharedHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	body := []byte("#!/bin/sh\necho fleet\n")
	if err := os.WriteFile(filepath.Join(sharedHooks, "pre-commit"), body, 0o755); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	sysCfg := filepath.Join(root, "system-gitconfig")
	if err := os.WriteFile(sysCfg, []byte("[core]\n\thooksPath = "+sharedHooks+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	useGitHooksSystemConfigFiles(t, sysCfg)

	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	repos := repoRecords(records)
	if len(repos) != 2 {
		t.Fatalf("want 2 repository records, got %d: %v", len(repos), recordPaths(records))
	}
	wantResolved := canonicalRealPath(sharedHooks)
	for _, r := range repos {
		if resolved, _ := r.Data["core_hooks_path_resolved"].(string); canonicalRealPath(resolved) != wantResolved {
			t.Fatalf("repo %q core_hooks_path_resolved = %q, want %q", r.SourcePath, resolved, wantResolved)
		}
		if sc, _ := r.Data["core_hooks_path_scope"].(string); sc != coreHooksPathScopeSystem {
			t.Fatalf("repo %q core_hooks_path_scope = %q, want system", r.SourcePath, sc)
		}
	}
	// The shared dir's single hook is emitted exactly once across the whole run despite two repos.
	shared := sharedHookRecords(records)
	if len(shared) != 1 {
		t.Fatalf("want exactly 1 shared hook record (deduped across 2 repos), got %d: %v", len(shared), recordPaths(shared))
	}
	if got, _ := shared[0].Data["sha1"].(string); got != sha1Hex(body) {
		t.Fatalf("shared hook sha1 = %q, want %q", got, sha1Hex(body))
	}
}

// TestStream_scopesSearchedOmitsGlobalWhenHomeUnresolved asserts the auditable omission: when the
// owner's home dir cannot be resolved, "global" is dropped from core_hooks_path_scopes_searched while
// "system" and "repo_local" remain. useSearchRoots already disables global by default (testHomeDirForUID
// returns no home), so this is the default state. Omits t.Parallel(); mutates the useSearchRoots seam.
func TestStream_scopesSearchedOmitsGlobalWhenHomeUnresolved(t *testing.T) {
	scan := setupSingleRepoFixture(t)
	useSearchRoots(t, scan)

	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	searched := toStringSlice(rec.Data["core_hooks_path_scopes_searched"])
	if slices.Contains(searched, coreHooksPathScopeGlobal) {
		t.Fatalf("scopes_searched = %v, must omit global when owner home unresolved", searched)
	}
	if !slices.Contains(searched, coreHooksPathScopeSystem) || !slices.Contains(searched, coreHooksPathScopeRepoLocal) {
		t.Fatalf("scopes_searched = %v, want system and repo_local present", searched)
	}
}

// TestResolveEffectiveHooksPath_globalScope unit-tests the GLOBAL scope via an injected home dir: with
// no system/repo-local hooksPath but a ~/.gitconfig defining one, the effective value wins at global
// scope with scopes_searched including "global". Also asserts repo-local still wins over global.
func TestResolveEffectiveHooksPath_globalScope(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	globalHooks := filepath.Join(root, "global_hooks")
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[core]\n\thooksPath = "+globalHooks+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(root, "repo")
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}

	const uid = uint64(4242)
	testHomeDirForUID = func(u uint64) (string, bool) {
		if u == uid {
			return home, true
		}
		return "", false
	}
	t.Cleanup(func() { testHomeDirForUID = nil })
	useGitHooksSystemConfigFiles(t, filepath.Join(root, "no-system"))

	// (a) Global wins when nothing repo-local is defined.
	rc := newRunConfigCache()
	hpc := resolveEffectiveHooksPath(gitDir, gitDir, repo, uid, rc)
	if !hpc.defined || hpc.scope != coreHooksPathScopeGlobal {
		t.Fatalf("got defined=%v scope=%q, want global scope; hpc=%+v", hpc.defined, hpc.scope, hpc)
	}
	if hpc.resolved != filepath.Clean(globalHooks) {
		t.Fatalf("resolved = %q, want %q", hpc.resolved, filepath.Clean(globalHooks))
	}
	if !slices.Contains(hpc.scopesSearched, coreHooksPathScopeGlobal) {
		t.Fatalf("scopesSearched = %v, want it to include global", hpc.scopesSearched)
	}

	// (b) Repo-local wins over global (precedence).
	localHooks := filepath.Join(repo, "local_hooks")
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n\thooksPath = local_hooks\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rc2 := newRunConfigCache()
	hpc2 := resolveEffectiveHooksPath(gitDir, gitDir, repo, uid, rc2)
	if hpc2.scope != coreHooksPathScopeRepoLocal {
		t.Fatalf("scope = %q, want repo_local (repo-local wins over global)", hpc2.scope)
	}
	if hpc2.resolved != filepath.Clean(localHooks) {
		t.Fatalf("resolved = %q, want repo-local %q", hpc2.resolved, filepath.Clean(localHooks))
	}
}

// The test omits t.Parallel(): isolateGitHooksConfigScopes sets package seams.
func TestGitHooksStatusContract(t *testing.T) {
	isolateGitHooksConfigScopes(t)
	statustest.Completed(t, "git_hooks", gitHooksModule{}, newGitHooksTestRunWithHandle(t, &fakeGitHooksFilesystemHandle{}))
	statustest.SinkFailure(t, gitHooksModule{}, newGitHooksTestRunWithHandle(t, &fakeGitHooksFilesystemHandle{}), 1)
}

// The test omits t.Parallel(): isolateGitHooksConfigScopes sets package seams.
func TestGitHooksConsumeFailureEmitsStatus(t *testing.T) {
	isolateGitHooksConfigScopes(t)
	wantErr := errors.New("filesystem stream stopped")
	run := newGitHooksTestRunWithHandle(t, &fakeGitHooksFilesystemHandle{err: wantErr})
	var records []types.Record
	err := (gitHooksModule{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("Stream() error = %v, want %v", err, wantErr)
	}
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	if len(records) != 2 || records[0].Data["record_kind"] != collection.ErrorRecordKind ||
		records[0].Data["error"] != "consume: "+wantErr.Error() {
		t.Fatalf("records = %#v, want one collection_error and the status", records)
	}
	status := records[1].Data
	sourceErrors, _ := status["source_errors"].(map[string]string)
	if sourceErrors["filesystem"] != "consume: "+wantErr.Error() || status["termination"] != collection.TerminationFailed {
		t.Fatalf("status = %#v, want a failed status with the consume error", status)
	}
}

// The test omits t.Parallel(): isolateGitHooksConfigScopes sets package seams.
func TestGitHooksWalkerErrorsGoOnlyToSourceErrors(t *testing.T) {
	isolateGitHooksConfigScopes(t)
	run := newGitHooksTestRunWithHandle(t, &fakeGitHooksFilesystemHandle{
		summary: collection.FilesystemSummary{PrepareError: "roots unavailable", WalkError: "walk stopped"},
	})
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	}); err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	// R15: the provider owns its failure. The consumer writes no
	// collection_error record for it.
	if len(records) != 1 || records[0].Data["record_kind"] == collection.ErrorRecordKind {
		t.Fatalf("records = %#v, want only the status", records)
	}
	status := records[0].Data
	sourceErrors, _ := status["source_errors"].(map[string]string)
	if sourceErrors["filesystem"] != "prepare: roots unavailable; walk: walk stopped" || status["partial"] != true {
		t.Fatalf("status = %#v, want each walker error one time in source_errors", status)
	}
}

// A hook whose birth time is later than its modification time has
// logical_max_time and logical_max_time_raw beside the file object: the later
// of the two times. A hook with no later birth time has neither key.
func TestBuildHookFileMapLogicalMaxTime(t *testing.T) {
	t.Parallel()
	mod := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	birth := time.Date(2021, 2, 3, 4, 5, 6, 7, time.UTC)
	info := func(birth time.Time) fakeFileInfo {
		return fakeFileInfo{name: "pre-commit", mode: 0o755, mod: mod, sys: &syscall.Stat_t{
			Mode:          syscall.S_IFREG | 0o755,
			Mtimespec:     syscall.Timespec{Sec: mod.Unix(), Nsec: int64(mod.Nanosecond())},
			Birthtimespec: syscall.Timespec{Sec: birth.Unix(), Nsec: int64(birth.Nanosecond())},
		}}
	}
	m := buildHookFileMap("/repo/.git/hooks/pre-commit", hookComputedFields{fi: info(birth)}, hookReadOpts{}, true)
	if m["logical_max_time"] != "2021-02-03T04:05:06.000000007Z" || m["logical_max_time_raw"] != "1612325106.000000007" {
		t.Fatalf("logical_max_time, logical_max_time_raw = %v, %v; want the later birth time", m["logical_max_time"], m["logical_max_time_raw"])
	}
	file := m["file"].(map[string]any)
	if _, ok := file["logical_max_time"]; ok {
		t.Fatalf("file has logical_max_time, want it only beside the file object")
	}

	m = buildHookFileMap("/repo/.git/hooks/pre-commit", hookComputedFields{fi: info(mod.Add(-time.Hour))}, hookReadOpts{}, true)
	for _, key := range []string{"logical_max_time", "logical_max_time_raw"} {
		if value, ok := m[key]; ok {
			t.Fatalf("%s = %v, want absent when the birth time is not later", key, value)
		}
	}
}

// A directory that macOS protects, which the walker delivers through the
// Exclusion callback, gets an excluded_entry and counts one time. It does
// not set partial.
func TestGitHooksRecordsWalkerExclusions(t *testing.T) {
	isolateGitHooksConfigScopes(t)
	issue := collection.FilesystemIssue{Kind: collection.FilesystemIssueDataVault, Path: "/Library/Caches/com.apple.aned", Error: "operation not permitted"}
	exclusion, _ := collection.FilesystemIssueExclusion(issue, nil)
	run := newGitHooksTestRunWithHandle(t, &fakeGitHooksFilesystemHandle{
		exclusions: []collection.Exclusion{exclusion},
		summary:    collection.FilesystemSummary{IssueCount: 1, KeptEvidenceIssueCount: 1, Issues: []collection.FilesystemIssue{issue}},
	})
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	}); err != nil {
		t.Fatalf("Stream() error = %v", err)
	}
	walkerExclusionsCheck(t, records, issue.Path)
}

// walkerExclusionsCheck checks one excluded_entry for path, counted in
// data_vaults_excluded, and a status that is not partial.
func walkerExclusionsCheck(t *testing.T, records []types.Record, path string) {
	t.Helper()
	excluded := 0
	for _, record := range records {
		if record.Data["record_kind"] == collection.ExcludedRecordKind && record.Data["path"] == path {
			excluded++
		}
	}
	status := records[len(records)-1].Data
	if excluded != 1 || status[collection.DataVaultCounter] != 1 || status["partial"] != false {
		t.Fatalf("excluded_entry records = %d, status = %v; want one record, data_vaults_excluded 1 and not partial", excluded, status)
	}
}
