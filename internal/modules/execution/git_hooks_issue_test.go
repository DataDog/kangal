// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// TestGitHooksParseConfigLongLinesKeptWhole checks that config lines over 1 MiB (the old line limit) are
// read whole: a long comment does not stop the scan, and a long core.hooksPath value is kept in full
// with no config error and no file issue.
func TestGitHooksParseConfigLongLinesKeptWhole(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "gitconfig")
	value := "/" + strings.Repeat("h", 1<<20+16)
	writeGitHooksTestFile(t, cfg, "# "+strings.Repeat("x", 1<<20+16)+"\n[core]\n\thooksPath = "+value+"\n")
	res := parseGitHooksConfigWithTimeout(t, cfg)
	if !res.defined || res.raw != value {
		t.Fatalf("defined=%v len(raw)=%d, want the whole %d-byte value", res.defined, len(res.raw), len(value))
	}
	if res.configError || len(res.fileIssues) != 0 {
		t.Fatalf("configError=%v fileIssues=%q, want none for long lines", res.configError, res.fileIssues)
	}
}

// TestGitHooksParseConfigUnusableSymlinkKeepsTarget checks that a symlink to a FIFO keeps its link text
// in the issue error text: the file is not the origin, so config_symlink_target does not apply.
func TestGitHooksParseConfigUnusableSymlinkKeepsTarget(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	link := filepath.Join(dir, "gitconfig")
	if err := os.Symlink(fifo, link); err != nil {
		t.Fatal(err)
	}
	res := parseGitHooksConfigWithTimeout(t, link)
	if len(res.fileIssues) != 1 || !strings.Contains(res.fileIssues[0], fifo) {
		t.Fatalf("fileIssues = %q, want one issue with the symlink target %q", res.fileIssues, fifo)
	}
}

// TestGitHooksParseConfigReadlinkFailureAddsIssue checks that a failed readlink on a symlinked config
// adds an issue and leaves the symlink target empty.
func TestGitHooksParseConfigReadlinkFailureAddsIssue(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	writeGitHooksTestFile(t, target, "[core]\n\thooksPath = /tmp/h\n")
	link := filepath.Join(dir, "gitconfig")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	testGitHooksReadlink = func(string) (string, error) { return "", errors.New("injected readlink failure") }
	t.Cleanup(func() { testGitHooksReadlink = nil })
	res := parseGitHooksConfigWithTimeout(t, link)
	if res.symlinkTarget != "" || !res.defined {
		t.Fatalf("got %+v, want the value with an empty symlink target", res)
	}
	if len(res.fileIssues) != 1 || !strings.Contains(res.fileIssues[0], "injected readlink failure") {
		t.Fatalf("fileIssues = %q, want the readlink failure", res.fileIssues)
	}
}

// TestStream_gitHooksHomebrewLstatErrorIsPresentWithIssue makes the Homebrew prefix directory (the
// parent of bin) unreadable, so Lstat of its git fails with EACCES. The installation must not be dropped: it adds
// a config_file_issues entry and system_config_differs_by_git_install. Omits t.Parallel().
func TestStream_gitHooksHomebrewLstatErrorIsPresentWithIssue(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	scan := setupSingleRepoFixture(t)
	useSearchRoots(t, scan)
	p := isolatedGitHooksSystemPaths(t)
	binDir := filepath.Dir(p.homebrewArm64Git)
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(binDir), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(binDir), 0o755) })
	useGitHooksSystemPaths(t, p)

	records := runGitHooksStreamRecords(t)
	rec := theRepoRecord(t, records)
	if paths := gitHooksConfigFileIssuePaths(t, rec.Data["config_file_issues"]); !slices.Contains(paths, p.homebrewArm64Git) {
		t.Fatalf("config_file_issues paths = %v, want %q", paths, p.homebrewArm64Git)
	}
	if reasons := gitHooksDefaultHookReasons(t, records); !slices.Contains(reasons, activeByGitUncertainSystemDiffers) {
		t.Fatalf("default hook reasons = %v, want %q", reasons, activeByGitUncertainSystemDiffers)
	}
}
