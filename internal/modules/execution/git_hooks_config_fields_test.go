// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/DataDog/kangal/internal/types"
)

func gitHooksCandidateEntries(t *testing.T, rec types.Record) []map[string]any {
	t.Helper()
	v, ok := rec.Data["core_hooks_path_system_candidates"]
	if !ok {
		return nil
	}
	entries, ok := v.([]map[string]any)
	if !ok {
		t.Fatalf("core_hooks_path_system_candidates has type %T, want []map[string]any", v)
	}
	return entries
}

func gitHooksCandidateByInstall(entries []map[string]any, install string) map[string]any {
	for _, e := range entries {
		if e["git_install"] == install {
			return e
		}
	}
	return nil
}

func gitHooksConfigErrorPaths(t *testing.T, v any) []string {
	t.Helper()
	if v == nil {
		return nil
	}
	entries, ok := v.([]map[string]any)
	if !ok {
		t.Fatalf("config_errors has type %T, want []map[string]any", v)
	}
	var paths []string
	for _, e := range entries {
		path, _ := e["path"].(string)
		text, _ := e["error"].(string)
		if path == "" || text == "" {
			t.Fatalf("config_errors entry %v needs path and error", e)
		}
		paths = append(paths, path)
	}
	return paths
}

// TestStream_gitHooksOtherInstallErrorCandidate puts a FIFO at the Homebrew arm64 gitconfig while no
// scope sets core.hooksPath. The Homebrew installation must appear as a candidate with config_error
// and config_errors, and the repository record must carry the flag and the config_errors entry.
func TestStream_gitHooksOtherInstallErrorCandidate(t *testing.T) {
	root := t.TempDir()
	scan := setupGitHooksHooklessRepo(t, root)
	useSearchRoots(t, scan)
	p := isolatedGitHooksSystemPaths(t)
	if err := os.MkdirAll(filepath.Dir(p.homebrewArm64Gitconfig), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p.homebrewArm64Gitconfig, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	useGitHooksSystemPaths(t, p)

	rec := theRepoRecord(t, runGitHooksStreamRecords(t))
	if got, _ := rec.Data["core_hooks_path_config_error"].(bool); !got {
		t.Fatalf("core_hooks_path_config_error = %v, want true", rec.Data["core_hooks_path_config_error"])
	}
	if paths := gitHooksConfigErrorPaths(t, rec.Data["config_errors"]); !slices.Contains(paths, p.homebrewArm64Gitconfig) {
		t.Fatalf("repository config_errors paths = %v, want %q", paths, p.homebrewArm64Gitconfig)
	}
	c := gitHooksCandidateByInstall(gitHooksCandidateEntries(t, rec), gitHooksInstallHomebrewArm64)
	if c == nil {
		t.Fatalf("no homebrew_arm64 candidate; candidates=%v", rec.Data["core_hooks_path_system_candidates"])
	}
	if got, _ := c["config_error"].(bool); !got {
		t.Fatalf("candidate config_error = %v, want true; candidate=%v", c["config_error"], c)
	}
	if _, ok := c["raw"]; ok {
		t.Fatalf("candidate without a value has raw; candidate=%v", c)
	}
	if paths := gitHooksConfigErrorPaths(t, c["config_errors"]); !slices.Equal(paths, []string{p.homebrewArm64Gitconfig}) {
		t.Fatalf("candidate config_errors paths = %v, want [%q]", paths, p.homebrewArm64Gitconfig)
	}
}

// TestStream_gitHooksOtherInstallTruncatedCandidate puts an oversized line in the Homebrew x86_64
// gitconfig while /etc/gitconfig sets core.hooksPath. The winner stays the /etc value, and the
// truncation is on the candidate and on the repository record.
func TestStream_gitHooksOtherInstallTruncatedCandidate(t *testing.T) {
	root := t.TempDir()
	scan := setupGitHooksHooklessRepo(t, root)
	useSearchRoots(t, scan)
	p := isolatedGitHooksSystemPaths(t)
	appleHooks := filepath.Join(root, "apple_hooks")
	makeGitHooksTestHookDir(t, appleHooks, "#!/bin/sh\necho apple\n")
	writeGitHooksTestFile(t, p.etcGitconfig, "[core]\n\thooksPath = "+appleHooks+"\n")
	writeGitHooksTestFile(t, p.homebrewX86_64Gitconfig, "# "+strings.Repeat("x", maxConfigLineBytes+16)+"\n")
	useGitHooksSystemPaths(t, p)

	rec := theRepoRecord(t, runGitHooksStreamRecords(t))
	if got, _ := rec.Data["core_hooks_path_config_origin"].(string); got != p.etcGitconfig {
		t.Fatalf("core_hooks_path_config_origin = %q, want %q", got, p.etcGitconfig)
	}
	if got, _ := rec.Data["core_hooks_path_config_truncated"].(bool); !got {
		t.Fatalf("core_hooks_path_config_truncated = %v, want true", rec.Data["core_hooks_path_config_truncated"])
	}
	c := gitHooksCandidateByInstall(gitHooksCandidateEntries(t, rec), gitHooksInstallHomebrewX86_64)
	if c == nil {
		t.Fatalf("no homebrew_x86_64 candidate; candidates=%v", rec.Data["core_hooks_path_system_candidates"])
	}
	if got, _ := c["config_truncated"].(bool); !got {
		t.Fatalf("candidate config_truncated = %v, want true; candidate=%v", c["config_truncated"], c)
	}
}

// TestStream_gitHooksRepoConfigErrorsListsFile puts a FIFO at $GIT_DIR/config. The repository record
// must list it in config_errors with the Go error text.
func TestStream_gitHooksRepoConfigErrorsListsFile(t *testing.T) {
	root := t.TempDir()
	scan := setupGitHooksHooklessRepo(t, root)
	cfg := filepath.Join(scan, "r", ".git", "config")
	if err := syscall.Mkfifo(cfg, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	useSearchRoots(t, scan)
	rec := theRepoRecord(t, runGitHooksStreamRecords(t))
	paths := gitHooksConfigErrorPaths(t, rec.Data["config_errors"])
	if len(paths) != 1 || canonicalRealPath(paths[0]) != canonicalRealPath(cfg) {
		t.Fatalf("config_errors paths = %v, want [%q]", paths, cfg)
	}
}

// TestStream_gitHooksSystemDiffersUncertainty sets core.hooksPath in /etc/gitconfig only. A present
// Homebrew installation (its gitconfig exists) does not set it, so the default hooks of the repository
// carry system_config_differs_by_git_install.
func TestStream_gitHooksSystemDiffersUncertainty(t *testing.T) {
	scan := setupSingleRepoFixture(t)
	useSearchRoots(t, scan)
	root := t.TempDir()
	p := isolatedGitHooksSystemPaths(t)
	missingHooks := filepath.Join(root, "missing_hooks")
	writeGitHooksTestFile(t, p.etcGitconfig, "[core]\n\thooksPath = "+missingHooks+"\n")
	writeGitHooksTestFile(t, p.homebrewArm64Gitconfig, "[credential]\n\thelper = osxkeychain\n")
	useGitHooksSystemPaths(t, p)

	records := runGitHooksStreamRecords(t)
	rec := theRepoRecord(t, records)
	found := false
	for _, r := range records {
		if r.Data["record_kind"] != "hook" || r.Data["hook_source"] != hookSourceDefault {
			continue
		}
		found = true
		reasons := toStringSlice(r.Data["active_by_git_uncertain_reasons"])
		if !slices.Contains(reasons, activeByGitUncertainSystemDiffers) {
			t.Fatalf("default hook reasons = %v, want %q; repo=%v", reasons, activeByGitUncertainSystemDiffers, rec.Data)
		}
		if active, _ := r.Data["active_by_git"].(bool); active {
			t.Fatalf("default hook active_by_git = true, want false for the default Apple Git")
		}
	}
	if !found {
		t.Fatal("no default_hooks record")
	}
}

// TestStream_gitHooksConfigSymlinkTarget makes /etc/gitconfig a symlink. The repository record and
// the candidate entry must carry the link text next to the config origin.
func TestStream_gitHooksConfigSymlinkTarget(t *testing.T) {
	root := t.TempDir()
	scan := setupGitHooksHooklessRepo(t, root)
	useSearchRoots(t, scan)
	p := isolatedGitHooksSystemPaths(t)
	real := filepath.Join(root, "real-gitconfig")
	writeGitHooksTestFile(t, real, "[core]\n\thooksPath = "+filepath.Join(root, "hooks")+"\n")
	if err := os.MkdirAll(filepath.Dir(p.etcGitconfig), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, p.etcGitconfig); err != nil {
		t.Fatal(err)
	}
	useGitHooksSystemPaths(t, p)

	rec := theRepoRecord(t, runGitHooksStreamRecords(t))
	if got, _ := rec.Data["core_hooks_path_config_symlink_target"].(string); got != real {
		t.Fatalf("core_hooks_path_config_symlink_target = %q, want %q", got, real)
	}
	c := gitHooksCandidateByInstall(gitHooksCandidateEntries(t, rec), gitHooksInstallAppleCLT)
	if c == nil || c["config_symlink_target"] != real {
		t.Fatalf("candidate = %v, want config_symlink_target %q", c, real)
	}
}

// TestStream_gitHooksStatusDefaultInstall checks the status record fields for the default Apple Git:
// default_git_install, and xcode_select_link_error when the link path cannot be read as a link.
func TestStream_gitHooksStatusDefaultInstall(t *testing.T) {
	scan := setupGitHooksHooklessRepo(t, t.TempDir())
	useSearchRoots(t, scan)
	p := isolatedGitHooksSystemPaths(t)
	// A regular file at the link path: os.Readlink fails with EINVAL, not "not exist".
	writeGitHooksTestFile(t, p.xcodeSelectLink, "not a link\n")
	useGitHooksSystemPaths(t, p)

	status := findRecordByType(t, runGitHooksStreamRecords(t), "collection_status")
	if got := status.Data["default_git_install"]; got != gitHooksInstallAppleCLT {
		t.Fatalf("default_git_install = %v, want %q", got, gitHooksInstallAppleCLT)
	}
	if got, _ := status.Data["xcode_select_link_error"].(string); got == "" {
		t.Fatalf("xcode_select_link_error = %q, want the readlink error; status=%v", got, status.Data)
	}
	if status.Data["partial"] != true {
		t.Fatalf("partial = %v, want true with xcode_select_link_error", status.Data["partial"])
	}
}
