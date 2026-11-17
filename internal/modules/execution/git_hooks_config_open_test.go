// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/types"
)

// parseConfigFileWithTimeout runs parseLastCoreHooksPathFromFile in a goroutine and fails the test when
// it does not return before the timeout, so a blocking open (for example of a FIFO) fails fast.
func parseConfigFileWithTimeout(t *testing.T, path string) coreHooksPathFileResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan coreHooksPathFileResult, 1)
	go func() { done <- parseLastCoreHooksPathFromFile(path) }()
	select {
	case res := <-done:
		return res
	case <-ctx.Done():
		t.Fatalf("parseLastCoreHooksPathFromFile(%q) did not return: %v", path, context.Cause(ctx))
		return coreHooksPathFileResult{}
	}
}

func TestParseLastCoreHooksPathFromFileFIFOIsConfigError(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "gitconfig")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	res := parseConfigFileWithTimeout(t, fifo)
	if !res.configError || res.defined {
		t.Fatalf("FIFO config: got %+v, want configError and not defined", res)
	}
}

// TestParseLastCoreHooksPathFromFileSymlinkFollowed checks that a symlinked config is read, as Git
// reads it (for example a dotfile manager's ~/.gitconfig link).
func TestParseLastCoreHooksPathFromFileSymlinkFollowed(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real-gitconfig")
	if err := os.WriteFile(target, []byte("[core]\n\thooksPath = /tmp/followed-hooks\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "gitconfig")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	res := parseConfigFileWithTimeout(t, link)
	want := coreHooksPathFileResult{raw: "/tmp/followed-hooks", defined: true, symlinkTarget: target}
	if res != want {
		t.Fatalf("symlinked config: got %+v, want %+v", res, want)
	}
}

// TestParseLastCoreHooksPathFromFileSymlinkToFIFOIsConfigError checks that a symlink to a FIFO does
// not block and is a config error.
func TestParseLastCoreHooksPathFromFileSymlinkToFIFOIsConfigError(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	link := filepath.Join(dir, "gitconfig")
	if err := os.Symlink(fifo, link); err != nil {
		t.Fatal(err)
	}
	res := parseConfigFileWithTimeout(t, link)
	if !res.configError || res.defined {
		t.Fatalf("symlink to FIFO: got %+v, want configError and not defined", res)
	}
}

func TestParseLastCoreHooksPathFromFileDirectoryIsConfigError(t *testing.T) {
	res := parseConfigFileWithTimeout(t, t.TempDir())
	if !res.configError || res.defined {
		t.Fatalf("directory config: got %+v, want configError and not defined", res)
	}
}

func TestParseLastCoreHooksPathFromFileMissingIsNotDefined(t *testing.T) {
	res := parseConfigFileWithTimeout(t, filepath.Join(t.TempDir(), "missing"))
	if res != (coreHooksPathFileResult{}) {
		t.Fatalf("missing config: got %+v, want zero result", res)
	}
}

// TestStream_systemConfigFIFOReportsConfigError puts a FIFO at the system config path. Stream must
// return without blocking, and the repository record must carry core_hooks_path_config_error. Omits
// t.Parallel(); mutates the package-level seams.
func TestStream_systemConfigFIFOReportsConfigError(t *testing.T) {
	scan := setupSingleRepoFixture(t)
	useSearchRoots(t, scan)
	fifo := filepath.Join(t.TempDir(), "gitconfig")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	useGitHooksSystemConfigFiles(t, fifo)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type result struct {
		records []types.Record
		err     error
	}
	done := make(chan result, 1)
	run := newGitHooksTestRun(t)
	go func() {
		var records []types.Record
		err := (gitHooksModule{}).Stream(ctx, run, func(r types.Record) error {
			records = append(records, r)
			return nil
		})
		done <- result{records: records, err: err}
	}()
	var res result
	select {
	case res = <-done:
	case <-ctx.Done():
		t.Fatalf("Stream blocked on a FIFO system config: %v", context.Cause(ctx))
	}
	if res.err != nil {
		t.Fatal(res.err)
	}
	rec := theRepoRecord(t, res.records)
	if got, _ := rec.Data["core_hooks_path_config_error"].(bool); !got {
		t.Fatalf("core_hooks_path_config_error = %v, want true; data=%v", rec.Data["core_hooks_path_config_error"], rec.Data)
	}
}
