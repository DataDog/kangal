// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

// streamGitHooksCandidate runs the module on one routed .git entry under
// root and returns its records and status record.
func streamGitHooksCandidate(t *testing.T, root, gitEntry string) ([]types.Record, types.Record) {
	t.Helper()
	isolateGitHooksConfigScopes(t)
	candidate := newGitHooksTestCandidate(t, root, gitEntry, "")
	run := newGitHooksTestRunWithHandle(t, &fakeGitHooksFilesystemHandle{
		candidates: []collection.FilesystemCandidate{candidate},
		summary:    collection.FilesystemSummary{Roots: []string{root}, SourceEntries: 1, RoutedCandidates: 1, QueueCapacity: 64},
	})
	var records []types.Record
	if err := (gitHooksModule{}).Stream(t.Context(), run, func(record types.Record) error {
		records = append(records, record)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	statusRecords := recordsByType(records, "collection_status")
	if len(statusRecords) != 1 {
		t.Fatalf("collection-status records = %d, want 1", len(statusRecords))
	}
	return records, statusRecords[0]
}

// A .git symlink whose target, or a component of its target, does not
// exist is described and excluded: one excluded_entry with the link text,
// the resolved target, target_exists false and the file object of the link.
// It is not a resolve error and does not set partial (the repository no
// longer exists, so no evidence is lost).
func TestGitHooksDanglingGitLinkIsExcluded(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target func(base string) string
	}{
		{name: "absolute target deleted", target: func(base string) string { return filepath.Join(base, "deleted-worktree") }},
		{name: "relative target with a missing component", target: func(string) string { return filepath.Join("..", "missing-dir", "gitdir") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			root := filepath.Join(base, "scan")
			workTree := filepath.Join(root, "execroot", "_main")
			if err := os.MkdirAll(workTree, 0o755); err != nil {
				t.Fatal(err)
			}
			gitEntry := filepath.Join(workTree, ".git")
			target := tc.target(base)
			if err := os.Symlink(target, gitEntry); err != nil {
				t.Fatal(err)
			}
			records, status := streamGitHooksCandidate(t, root, gitEntry)
			if got := recordsByType(records, "repo_resolve_error"); len(got) != 0 {
				t.Fatalf("repo_resolve_error records = %v, want none", got)
			}
			if status.Data["partial"] != false || status.Data["resolve_errors"] != 0 || status.Data[gitHooksDanglingLinksCounter] != 1 {
				t.Fatalf("status = %v; want not partial, resolve_errors 0, %s 1", status.Data, gitHooksDanglingLinksCounter)
			}
			excluded := recordsByType(records, collection.ExcludedRecordKind)
			if len(excluded) != 1 {
				t.Fatalf("excluded_entry records = %d, want 1", len(excluded))
			}
			rec := excluded[0]
			wantResolved := target
			if !filepath.IsAbs(target) {
				wantResolved = filepath.Join(workTree, target)
			}
			if rec.Data["path"] != gitEntry || rec.Data["symlink_target"] != target || rec.Data["symlink_target_resolved"] != wantResolved || rec.Data["target_exists"] != false {
				t.Errorf("excluded_entry = %v; want path %s, link text %s, resolved %s, target_exists false", rec.Data, gitEntry, target, wantResolved)
			}
			if text, _ := rec.Data["target_error"].(string); !strings.Contains(text, "resolve .git symlink") || !strings.Contains(text, "no such file or directory") {
				t.Errorf("target_error = %v, want the ENOENT resolve text", rec.Data["target_error"])
			}
			wantRepo, err := filepath.EvalSymlinks(workTree)
			if err != nil {
				t.Fatal(err)
			}
			if rec.Data["repository_path"] != wantRepo {
				t.Errorf("repository_path = %v, want the work tree %s", rec.Data["repository_path"], wantRepo)
			}
			if rec.Data["reason"] != gitHooksDanglingLinkReason {
				t.Errorf("reason = %v, want %q", rec.Data["reason"], gitHooksDanglingLinkReason)
			}
			file, _ := rec.Data["file"].(map[string]any)
			if file == nil || file["symlink_target"] != target {
				t.Errorf("file = %v, want the file object of the link", rec.Data["file"])
			}
			if observation, _ := rec.Data["filesystem_observation"].(map[string]any); observation["path"] != gitEntry {
				t.Errorf("filesystem_observation = %v, want the walker observation of %s", rec.Data["filesystem_observation"], gitEntry)
			}
		})
	}
}

// A .git symlink that cannot be resolved for another reason (here a link
// loop) stays a resolve error and sets partial.
func TestGitHooksLoopingGitLinkStaysResolveError(t *testing.T) {
	root := filepath.Join(t.TempDir(), "scan")
	workTree := filepath.Join(root, "repo")
	if err := os.MkdirAll(workTree, 0o755); err != nil {
		t.Fatal(err)
	}
	gitEntry := filepath.Join(workTree, ".git")
	other := filepath.Join(workTree, "loop")
	if err := os.Symlink(other, gitEntry); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(gitEntry, other); err != nil {
		t.Fatal(err)
	}
	records, status := streamGitHooksCandidate(t, root, gitEntry)
	if got := recordsByType(records, "repo_resolve_error"); len(got) != 1 || got[0].Data["resolve_stage"] != "git_entry_unreadable" {
		t.Fatalf("repo_resolve_error records = %v, want one at git_entry_unreadable", got)
	}
	if status.Data["partial"] != true || status.Data["resolve_errors"] != 1 || status.Data[gitHooksDanglingLinksCounter] != 0 {
		t.Fatalf("status = %v; want partial, resolve_errors 1, %s 0", status.Data, gitHooksDanglingLinksCounter)
	}
}
