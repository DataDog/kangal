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

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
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

func gitHooksConfigFileIssuePaths(t *testing.T, v any) []string {
	t.Helper()
	if v == nil {
		return nil
	}
	entries, ok := v.([]map[string]any)
	if !ok {
		t.Fatalf("config_file_issues has type %T, want []map[string]any", v)
	}
	var paths []string
	for _, e := range entries {
		path, _ := e["path"].(string)
		text, _ := e["error"].(string)
		if path == "" || text == "" {
			t.Fatalf("config_file_issues entry %v needs path and error", e)
		}
		paths = append(paths, path)
	}
	return paths
}

// TestStream_gitHooksOtherInstallErrorCandidate puts a FIFO at the Homebrew arm64 gitconfig while no
// scope sets core.hooksPath. The Homebrew installation must appear as a candidate with config_error
// and config_file_issues, and the repository record must carry the flag and the config_file_issues entry.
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

	rec := theRepoRecord(t, runGitHooksStreamRecords(t, p.homebrewArm64Gitconfig))
	if got, _ := rec.Data["core_hooks_path_config_error"].(bool); !got {
		t.Fatalf("core_hooks_path_config_error = %v, want true", rec.Data["core_hooks_path_config_error"])
	}
	if paths := gitHooksConfigFileIssuePaths(t, rec.Data["config_file_issues"]); !slices.Contains(paths, p.homebrewArm64Gitconfig) {
		t.Fatalf("repository config_file_issues paths = %v, want %q", paths, p.homebrewArm64Gitconfig)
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
	if paths := gitHooksConfigFileIssuePaths(t, c["config_file_issues"]); !slices.Equal(paths, []string{p.homebrewArm64Gitconfig}) {
		t.Fatalf("candidate config_file_issues paths = %v, want [%q]", paths, p.homebrewArm64Gitconfig)
	}
}

// TestStream_gitHooksOtherInstallLongLineKeepsValue puts a line over 1 MiB (the old line limit) before
// core.hooksPath in the Homebrew x86_64 gitconfig while /etc/gitconfig sets core.hooksPath. The scan
// reads past the long line: the candidate carries its value, and no config error is set.
func TestStream_gitHooksOtherInstallLongLineKeepsValue(t *testing.T) {
	root := t.TempDir()
	scan := setupGitHooksHooklessRepo(t, root)
	useSearchRoots(t, scan)
	p := isolatedGitHooksSystemPaths(t)
	appleHooks := filepath.Join(root, "apple_hooks")
	makeGitHooksTestHookDir(t, appleHooks, "#!/bin/sh\necho apple\n")
	writeGitHooksTestFile(t, p.etcGitconfig, "[core]\n\thooksPath = "+appleHooks+"\n")
	x86Hooks := filepath.Join(root, "x86_hooks")
	writeGitHooksTestFile(t, p.homebrewX8664Gitconfig, "# "+strings.Repeat("x", 1<<20+16)+"\n[core]\n\thooksPath = "+x86Hooks+"\n")
	useGitHooksSystemPaths(t, p)

	rec := theRepoRecord(t, runGitHooksStreamRecords(t))
	if got, _ := rec.Data["core_hooks_path_config_origin"].(string); got != p.etcGitconfig {
		t.Fatalf("core_hooks_path_config_origin = %q, want %q", got, p.etcGitconfig)
	}
	if v, ok := rec.Data["core_hooks_path_config_error"]; ok {
		t.Fatalf("core_hooks_path_config_error = %v, want absent", v)
	}
	c := gitHooksCandidateByInstall(gitHooksCandidateEntries(t, rec), gitHooksInstallHomebrewX8664)
	if c == nil {
		t.Fatalf("no homebrew_x86_64 candidate; candidates=%v", rec.Data["core_hooks_path_system_candidates"])
	}
	if got, _ := c["raw"].(string); got != x86Hooks {
		t.Fatalf("candidate raw = %q, want %q; candidate=%v", got, x86Hooks, c)
	}
	if v, ok := c["config_error"]; ok {
		t.Fatalf("candidate config_error = %v, want absent; candidate=%v", v, c)
	}
}

// TestStream_gitHooksRepoConfigFileIssuesListsFile puts a FIFO at $GIT_DIR/config. The repository record
// must list it in config_file_issues with the Go error text.
func TestStream_gitHooksRepoConfigFileIssuesListsFile(t *testing.T) {
	root := t.TempDir()
	scan := setupGitHooksHooklessRepo(t, root)
	cfg := filepath.Join(scan, "r", ".git", "config")
	if err := syscall.Mkfifo(cfg, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	useSearchRoots(t, scan)
	rec := theRepoRecord(t, runGitHooksStreamRecords(t, cfg))
	paths := gitHooksConfigFileIssuePaths(t, rec.Data["config_file_issues"])
	if len(paths) != 1 || canonicalRealPath(paths[0]) != canonicalRealPath(cfg) {
		t.Fatalf("config_file_issues paths = %v, want [%q]", paths, cfg)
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
// default_git_install, and source_errors["xcode-select"] with a collection_error record when the
// link path cannot be read as a link.
func TestStream_gitHooksStatusDefaultInstall(t *testing.T) {
	scan := setupGitHooksHooklessRepo(t, t.TempDir())
	useSearchRoots(t, scan)
	p := isolatedGitHooksSystemPaths(t)
	// A regular file at the link path: os.Readlink fails with EINVAL, not "not exist".
	writeGitHooksTestFile(t, p.xcodeSelectLink, "not a link\n")
	useGitHooksSystemPaths(t, p)

	records := runGitHooksStreamRecords(t)
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status record: %v", err)
	}
	status := findRecordByType(t, records, "collection_status")
	if got := status.Data["default_git_install"]; got != gitHooksInstallAppleCLT {
		t.Fatalf("default_git_install = %v, want %q", got, gitHooksInstallAppleCLT)
	}
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if sourceErrors["xcode-select"] == "" {
		t.Fatalf("source_errors = %v, want the readlink error under xcode-select", status.Data["source_errors"])
	}
	if status.Data["partial"] != true {
		t.Fatalf("partial = %v, want true with the xcode-select error", status.Data["partial"])
	}
	collectionErrors := recordsByType(records, collection.ErrorRecordKind)
	if len(collectionErrors) != 1 || collectionErrors[0].Data["source"] != "xcode-select" ||
		collectionErrors[0].Data["path"] != p.xcodeSelectLink || collectionErrors[0].Data["error"] != sourceErrors["xcode-select"] {
		t.Fatalf("collection_error records = %#v, want one for xcode-select", collectionErrors)
	}
}

// gitHooksDefaultHookReasons returns the uncertain reasons of the first default_hooks record.
func gitHooksDefaultHookReasons(t *testing.T, records []types.Record) []string {
	t.Helper()
	for _, r := range records {
		if r.Data["record_kind"] == "hook" && r.Data["hook_source"] == hookSourceDefault {
			return toStringSlice(r.Data["active_by_git_uncertain_reasons"])
		}
	}
	t.Fatal("no default_hooks record")
	return nil
}

// TestStream_gitHooksHomebrewBinaryPresentDiffers checks that a Homebrew installation with a git binary
// and no gitconfig counts as present: /etc/gitconfig sets core.hooksPath, so the values differ.
func TestStream_gitHooksHomebrewBinaryPresentDiffers(t *testing.T) {
	scan := setupSingleRepoFixture(t)
	useSearchRoots(t, scan)
	p := isolatedGitHooksSystemPaths(t)
	writeGitHooksTestFile(t, p.etcGitconfig, "[core]\n\thooksPath = "+filepath.Join(t.TempDir(), "missing_hooks")+"\n")
	writeGitHooksTestFile(t, p.homebrewArm64Git, "#!/bin/sh\n")
	useGitHooksSystemPaths(t, p)

	if reasons := gitHooksDefaultHookReasons(t, runGitHooksStreamRecords(t)); !slices.Contains(reasons, activeByGitUncertainSystemDiffers) {
		t.Fatalf("default hook reasons = %v, want %q", reasons, activeByGitUncertainSystemDiffers)
	}
}

// TestStream_gitHooksBrokenHomebrewFileDiffers checks that an installation with an invalid system file
// adds system_config_differs_by_git_install: its value is unknown.
func TestStream_gitHooksBrokenHomebrewFileDiffers(t *testing.T) {
	scan := setupSingleRepoFixture(t)
	useSearchRoots(t, scan)
	p := isolatedGitHooksSystemPaths(t)
	if err := os.MkdirAll(filepath.Dir(p.homebrewX8664Gitconfig), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p.homebrewX8664Gitconfig, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	useGitHooksSystemPaths(t, p)

	if reasons := gitHooksDefaultHookReasons(t, runGitHooksStreamRecords(t, p.homebrewX8664Gitconfig)); !slices.Contains(reasons, activeByGitUncertainSystemDiffers) {
		t.Fatalf("default hook reasons = %v, want %q", reasons, activeByGitUncertainSystemDiffers)
	}
}

// TestStream_gitHooksHomebrewAbsentNoDiffers checks the negative presence case: no Homebrew binary and
// no Homebrew gitconfig, so /etc/gitconfig alone sets core.hooksPath and no reason is added.
func TestStream_gitHooksHomebrewAbsentNoDiffers(t *testing.T) {
	scan := setupSingleRepoFixture(t)
	useSearchRoots(t, scan)
	p := isolatedGitHooksSystemPaths(t)
	writeGitHooksTestFile(t, p.etcGitconfig, "[core]\n\thooksPath = "+filepath.Join(t.TempDir(), "missing_hooks")+"\n")
	useGitHooksSystemPaths(t, p)

	if reasons := gitHooksDefaultHookReasons(t, runGitHooksStreamRecords(t)); slices.Contains(reasons, activeByGitUncertainSystemDiffers) {
		t.Fatalf("default hook reasons = %v, want no %q", reasons, activeByGitUncertainSystemDiffers)
	}
}

// TestStream_gitHooksCrossInstallFlagsOffWhenHigherScopeWins puts a FIFO at the Homebrew gitconfig.
// When a repo-local or global value wins, the repository flags do not include that system file, and
// no install-difference reason is added. config_file_issues still lists the file.
func TestStream_gitHooksCrossInstallFlagsOffWhenHigherScopeWins(t *testing.T) {
	for _, scope := range []string{coreHooksPathScopeRepoLocal, coreHooksPathScopeGlobal} {
		t.Run(scope, func(t *testing.T) {
			root := t.TempDir()
			scan := setupGitHooksHooklessRepo(t, root)
			p := isolatedGitHooksSystemPaths(t)
			if err := os.MkdirAll(filepath.Dir(p.homebrewArm64Gitconfig), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(p.homebrewArm64Gitconfig, 0o600); err != nil {
				t.Fatalf("Mkfifo: %v", err)
			}
			useGitHooksSystemPaths(t, p)
			hooks := filepath.Join(root, "higher_hooks")
			makeGitHooksTestHookDir(t, hooks, "#!/bin/sh\necho higher\n")
			cfg := "[core]\n\thooksPath = " + hooks + "\n"
			if scope == coreHooksPathScopeRepoLocal {
				writeGitHooksTestFile(t, filepath.Join(scan, "r", ".git", "config"), cfg)
			} else {
				home := filepath.Join(root, "home")
				writeGitHooksTestFile(t, filepath.Join(home, ".gitconfig"), cfg)
			}
			// useSearchRoots snapshots the .git identity, so it runs after the repo config is written.
			useSearchRoots(t, scan)
			if scope == coreHooksPathScopeGlobal {
				// useSearchRoots isolated the global scope; point it at the fixture home again.
				home := filepath.Join(root, "home")
				testHomeDirForUID = func(uint64) (string, bool) { return home, true }
				t.Cleanup(func() { testHomeDirForUID = nil })
			}
			useGitHooksSystemPaths(t, p)

			records := runGitHooksStreamRecords(t, p.homebrewArm64Gitconfig)
			rec := theRepoRecord(t, records)
			if got := rec.Data["core_hooks_path_scope"]; got != scope {
				t.Fatalf("core_hooks_path_scope = %v, want %q", got, scope)
			}
			if v, ok := rec.Data["core_hooks_path_config_error"]; ok {
				t.Fatalf("core_hooks_path_config_error = %v, want absent when %s wins", v, scope)
			}
			if paths := gitHooksConfigFileIssuePaths(t, rec.Data["config_file_issues"]); !slices.Contains(paths, p.homebrewArm64Gitconfig) {
				t.Fatalf("config_file_issues paths = %v, want %q", paths, p.homebrewArm64Gitconfig)
			}
			for _, r := range records {
				if slices.Contains(toStringSlice(r.Data["active_by_git_uncertain_reasons"]), activeByGitUncertainSystemDiffers) {
					t.Fatalf("record %v has %q when %s wins", r.Data, activeByGitUncertainSystemDiffers, scope)
				}
			}
		})
	}
}
