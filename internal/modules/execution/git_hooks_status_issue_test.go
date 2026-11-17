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
)

// TestGitHooksParseConfigDanglingSymlinkAddsIssue checks that a symlink to a missing target stays
// "not defined", as in Git, but adds an issue that names the missing target.
func TestGitHooksParseConfigDanglingSymlinkAddsIssue(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	link := filepath.Join(dir, "gitconfig")
	if err := os.Symlink(missing, link); err != nil {
		t.Fatal(err)
	}
	res := parseGitHooksConfigWithTimeout(t, link)
	if res.defined || res.configError || res.truncated {
		t.Fatalf("got %+v, want not defined and no flags", res)
	}
	if len(res.fileIssues) != 1 || !strings.Contains(res.fileIssues[0], missing) {
		t.Fatalf("fileIssues = %q, want one issue that names %q", res.fileIssues, missing)
	}
}

// TestGitHooksParseConfigLimitKeepsSymlinkTarget checks that a limit cut on a symlinked config keeps
// the symlink target in the issue text.
func TestGitHooksParseConfigLimitKeepsSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	writeGitHooksTestFile(t, target, "# "+strings.Repeat("x", maxConfigLineBytes+16)+"\n")
	link := filepath.Join(dir, "gitconfig")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	res := parseGitHooksConfigWithTimeout(t, link)
	if len(res.fileIssues) != 1 || !strings.Contains(res.fileIssues[0], "limit") || !strings.Contains(res.fileIssues[0], target) {
		t.Fatalf("fileIssues = %q, want one limit issue with the symlink target %q", res.fileIssues, target)
	}
}

// TestGitHooksParseConfigByteLimitAddsIssue lowers the byte limit and checks the issue text.
func TestGitHooksParseConfigByteLimitAddsIssue(t *testing.T) {
	saved := maxConfigScanBytes
	maxConfigScanBytes = 64
	t.Cleanup(func() { maxConfigScanBytes = saved })
	cfg := filepath.Join(t.TempDir(), "gitconfig")
	writeGitHooksTestFile(t, cfg, strings.Repeat("# padding line\n", 16))
	res := parseGitHooksConfigWithTimeout(t, cfg)
	if !res.truncated || len(res.fileIssues) != 1 || !strings.Contains(res.fileIssues[0], "scan limit") {
		t.Fatalf("got %+v, want truncated with one scan-limit issue", res)
	}
}

// TestGitHooksParseConfigContinuationLimitAddsIssue joins short physical lines with backslash
// continuations into a logical line over the line limit.
func TestGitHooksParseConfigContinuationLimitAddsIssue(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "gitconfig")
	part := strings.Repeat("y", 1024) + "\\\n"
	writeGitHooksTestFile(t, cfg, "[core]\n\thooksPath = "+strings.Repeat(part, maxConfigLineBytes/1024+2)+"end\n")
	res := parseGitHooksConfigWithTimeout(t, cfg)
	if !res.truncated || len(res.fileIssues) != 1 || !strings.Contains(res.fileIssues[0], "line limit") {
		t.Fatalf("got truncated=%v fileIssues=%q, want truncated with one line-limit issue", res.truncated, res.fileIssues)
	}
}

func TestGitHooksPathPresenceNotDirectoryIsAbsent(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "file")
	writeGitHooksTestFile(t, parent, "x")
	exists, issues := gitHooksPathPresence(filepath.Join(parent, "git"), os.Lstat)
	if exists || len(issues) != 0 {
		t.Fatalf("ENOTDIR: exists=%v issues=%v, want absent with no issue", exists, issues)
	}
}

// TestStream_gitHooksAppleStatErrorIsPresentWithIssue makes the Xcode developer directory's parent
// unreadable, so Stat fails with EACCES. Xcode counts as present with an issue. Omits t.Parallel().
func TestStream_gitHooksAppleStatErrorIsPresentWithIssue(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	scan := setupGitHooksHooklessRepo(t, t.TempDir())
	useSearchRoots(t, scan)
	p := isolatedGitHooksSystemPaths(t)
	locked := filepath.Dir(p.xcodeDeveloperDir)
	if err := os.MkdirAll(p.xcodeDeveloperDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	useGitHooksSystemPaths(t, p)

	records := runGitHooksStreamRecords(t)
	rec := theRepoRecord(t, records)
	if paths := gitHooksConfigFileIssuePaths(t, rec.Data["config_file_issues"]); !slices.Contains(paths, p.xcodeDeveloperDir) {
		t.Fatalf("config_file_issues paths = %v, want %q", paths, p.xcodeDeveloperDir)
	}
	status := findRecordByType(t, records, "collection_status")
	if got := status.Data["default_git_install"]; got != gitHooksInstallAppleXcode {
		t.Fatalf("default_git_install = %v, want %q", got, gitHooksInstallAppleXcode)
	}
}

// TestStream_gitHooksRepoConfigFileIssuesSetPartial checks that a repository record with
// config_file_issues makes the status record partial. Omits t.Parallel().
func TestStream_gitHooksRepoConfigFileIssuesSetPartial(t *testing.T) {
	root := t.TempDir()
	scan := setupGitHooksHooklessRepo(t, root)
	link := filepath.Join(scan, "r", ".git", "config")
	if err := os.Symlink(filepath.Join(root, "missing-config"), link); err != nil {
		t.Fatal(err)
	}
	useSearchRoots(t, scan)
	records := runGitHooksStreamRecords(t)
	rec := theRepoRecord(t, records)
	if paths := gitHooksConfigFileIssuePaths(t, rec.Data["config_file_issues"]); len(paths) != 1 {
		t.Fatalf("config_file_issues paths = %v, want the dangling config symlink", paths)
	}
	if status := findRecordByType(t, records, "collection_status"); status.Data["partial"] != true {
		t.Fatalf("partial = %v, want true with config_file_issues", status.Data["partial"])
	}
}

// TestStream_gitHooksNoRepositoryStatusKeepsSystemIssues runs with no repository. A FIFO at a system
// config path must still appear in the status record, with default_git_install. Omits t.Parallel().
func TestStream_gitHooksNoRepositoryStatusKeepsSystemIssues(t *testing.T) {
	useSearchRoots(t, t.TempDir())
	p := isolatedGitHooksSystemPaths(t)
	if err := os.MkdirAll(filepath.Dir(p.etcGitconfig), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p.etcGitconfig, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	useGitHooksSystemPaths(t, p)

	records := runGitHooksStreamRecords(t, p.etcGitconfig)
	if len(recordsByType(records, "repository")) != 0 {
		t.Fatalf("want no repository record, got %v", recordPaths(records))
	}
	status := findRecordByType(t, records, "collection_status")
	if got := status.Data["default_git_install"]; got != gitHooksInstallAppleCLT {
		t.Fatalf("default_git_install = %v, want %q", got, gitHooksInstallAppleCLT)
	}
	if paths := gitHooksConfigFileIssuePaths(t, status.Data["system_config_file_issues"]); !slices.Contains(paths, p.etcGitconfig) {
		t.Fatalf("system_config_file_issues paths = %v, want %q", paths, p.etcGitconfig)
	}
	if status.Data["partial"] != true {
		t.Fatalf("partial = %v, want true with system_config_file_issues", status.Data["partial"])
	}
}
