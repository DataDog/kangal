// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"errors"
	"io"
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
	useGitHooksSystemPaths(t, isolatedGitHooksSystemPaths(t))
	records := runGitHooksStreamRecords(t)
	rec := theRepoRecord(t, records)
	issues, ok := rec.Data["config_file_issues"].([]map[string]any)
	if !ok || len(issues) != 1 {
		t.Fatalf("config_file_issues = %#v, want one entry for the dangling config symlink", rec.Data["config_file_issues"])
	}
	missing := filepath.Join(root, "missing-config")
	path, _ := issues[0]["path"].(string)
	text, _ := issues[0]["error"].(string)
	if filepath.Base(path) != "config" || canonicalRealPath(filepath.Dir(path)) != canonicalRealPath(filepath.Dir(link)) || !strings.Contains(text, "missing target") || !strings.Contains(text, missing) {
		t.Fatalf("config_file_issues[0] = %v, want path %q and a missing-target error that names %q", issues[0], link, missing)
	}
	if status := findRecordByType(t, records, "collection_status"); status.Data["partial"] != true || status.Data["config_file_errors"] != 1 {
		t.Fatalf("status = %v, want partial true and config_file_errors 1 with config_file_issues", status.Data)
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
	var paths []string
	issues, _ := status.Data["source_issues"].([]map[string]any)
	for _, issue := range issues {
		if issue["kind"] == "system_config" {
			paths = append(paths, issue["path"].(string))
		}
	}
	if !slices.Contains(paths, p.etcGitconfig) {
		t.Fatalf("system_config issue paths = %v, want %q; source_issues=%v", paths, p.etcGitconfig, issues)
	}
	if status.Data["partial"] != true {
		t.Fatalf("partial = %v, want true with a system_config issue", status.Data["partial"])
	}
}

// TestGitHooksParseConfigSymlinkByteLimitKeepsTarget lowers the byte limit for a symlinked config: the
// limit issue keeps the symlink target.
func TestGitHooksParseConfigSymlinkByteLimitKeepsTarget(t *testing.T) {
	saved := maxConfigScanBytes
	maxConfigScanBytes = 64
	t.Cleanup(func() { maxConfigScanBytes = saved })
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	writeGitHooksTestFile(t, target, strings.Repeat("# padding line\n", 16))
	link := filepath.Join(dir, "gitconfig")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	res := parseGitHooksConfigWithTimeout(t, link)
	if len(res.fileIssues) != 1 || !strings.Contains(res.fileIssues[0], "scan limit") || !strings.Contains(res.fileIssues[0], target) {
		t.Fatalf("fileIssues = %q, want one scan-limit issue with the symlink target %q", res.fileIssues, target)
	}
}

// gitHooksFailingReader returns its error on every read.
type gitHooksFailingReader struct{ err error }

func (r gitHooksFailingReader) Read([]byte) (int, error) { return 0, r.err }

// TestGitHooksParseConfigSymlinkReadErrorKeepsTarget injects a read error for a symlinked config: the
// read issue keeps the symlink target.
func TestGitHooksParseConfigSymlinkReadErrorKeepsTarget(t *testing.T) {
	testGitHooksWrapConfigReader = func(io.Reader) io.Reader {
		return gitHooksFailingReader{err: errors.New("injected read failure")}
	}
	t.Cleanup(func() { testGitHooksWrapConfigReader = nil })
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	writeGitHooksTestFile(t, target, "[core]\n\thooksPath = /tmp/h\n")
	link := filepath.Join(dir, "gitconfig")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	res := parseGitHooksConfigWithTimeout(t, link)
	if !res.truncated || len(res.fileIssues) != 1 || !strings.Contains(res.fileIssues[0], "injected read failure") || !strings.Contains(res.fileIssues[0], target) {
		t.Fatalf("got truncated=%v fileIssues=%q, want one read issue with the symlink target %q", res.truncated, res.fileIssues, target)
	}
}

// TestGitHooksSelectDefaultKeepsInstallIssues checks the cancelled-context branch: the path checks
// still run, and their issues stay for the status record.
func TestGitHooksSelectDefaultKeepsInstallIssues(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	p := isolatedGitHooksSystemPaths(t)
	binDir := filepath.Dir(p.homebrewArm64Git)
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(binDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(binDir, 0o755) })
	useGitHooksSystemPaths(t, p)

	rc := newRunConfigCache()
	rc.selectDefaultGitInstall()
	var stats gitHooksStats
	stats.recordSystemConfigState(rc)
	if stats.defaultGitInstall != gitHooksInstallAppleCLT {
		t.Errorf("defaultGitInstall = %q, want %q", stats.defaultGitInstall, gitHooksInstallAppleCLT)
	}
	found := false
	for _, issue := range stats.systemConfigFileIssues {
		found = found || issue.path == p.homebrewArm64Git
	}
	if !found {
		t.Fatalf("systemConfigFileIssues = %v, want an issue for %q", stats.systemConfigFileIssues, p.homebrewArm64Git)
	}
}
