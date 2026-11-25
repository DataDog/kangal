// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/types"
)

// gitHooksEINTRCounts counts the EINTR results that interruptGitHooksCalls
// gave, by system call.
type gitHooksEINTRCounts struct {
	mu                          sync.Mutex
	open, fstat, fstatat, lstat int
}

// interruptGitHooksCalls makes each git_hooks system call return EINTR once
// before each real call. The test must not run in parallel: it replaces the
// package seam and restores it with t.Cleanup.
func interruptGitHooksCalls(t *testing.T) *gitHooksEINTRCounts {
	t.Helper()
	saved := gitHooksCalls
	t.Cleanup(func() { gitHooksCalls = saved })
	counts := &gitHooksEINTRCounts{}
	var openPending, fstatPending, fstatatPending, lstatPending bool
	// interrupt tells if this call returns EINTR: every second call does.
	interrupt := func(pending *bool, count *int) bool {
		counts.mu.Lock()
		defer counts.mu.Unlock()
		*pending = !*pending
		if *pending {
			*count++
		}
		return *pending
	}
	gitHooksCalls.open = func(path string, flags int, mode uint32) (int, error) {
		if interrupt(&openPending, &counts.open) {
			return -1, unix.EINTR
		}
		return saved.open(path, flags, mode)
	}
	gitHooksCalls.fstat = func(fd int, stat *unix.Stat_t) error {
		if interrupt(&fstatPending, &counts.fstat) {
			return unix.EINTR
		}
		return saved.fstat(fd, stat)
	}
	gitHooksCalls.fstatat = func(dirfd int, path string, stat *unix.Stat_t, flags int) error {
		if interrupt(&fstatatPending, &counts.fstatat) {
			return unix.EINTR
		}
		return saved.fstatat(dirfd, path, stat, flags)
	}
	gitHooksCalls.lstat = func(path string, stat *unix.Stat_t) error {
		if interrupt(&lstatPending, &counts.lstat) {
			return unix.EINTR
		}
		return saved.lstat(path, stat)
	}
	return counts
}

// TestStream_gitHooksRepeatsInterruptedSystemCalls interrupts each git_hooks
// system call once. The module still opens the .git entry, the commondir,
// the config and every hook, and loses no record.
func TestStream_gitHooksRepeatsInterruptedSystemCalls(t *testing.T) {
	scan := filepath.Join(t.TempDir(), "scan")
	repo := filepath.Join(scan, "proj")
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(filepath.Join(gitDir, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "commondir"), []byte(".\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n\thooksPath = extra_hooks\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	defaultBody := []byte("#!/bin/sh\necho default\n")
	if err := os.WriteFile(filepath.Join(gitDir, "hooks", "pre-commit"), defaultBody, 0o755); err != nil {
		t.Fatal(err)
	}
	extraBody := []byte("#!/bin/sh\necho extra\n")
	if err := os.MkdirAll(filepath.Join(repo, "extra_hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "extra_hooks", "pre-push"), extraBody, 0o755); err != nil {
		t.Fatal(err)
	}

	useSearchRoots(t, scan)
	counts := interruptGitHooksCalls(t)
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
		t.Fatalf("core_hooks_path_config_origin = %q, want a config file", o)
	}
	if hc, _ := rec.Data["hook_count"].(int); hc != 2 {
		t.Fatalf("hook_count = %d, want 2", hc)
	}
	assertHookSHA(t, records, rec, "pre-commit", sha1Hex(defaultBody))
	assertHookSHA(t, records, rec, "pre-push", sha1Hex(extraBody))
	assertHookFieldBool(t, records, rec, "pre-push", "active_by_git", true)
	counts.mu.Lock()
	defer counts.mu.Unlock()
	if counts.open == 0 || counts.fstat == 0 || counts.fstatat == 0 || counts.lstat == 0 {
		t.Fatalf("EINTR results = open %d, fstat %d, fstatat %d, lstat %d; want at least one each",
			counts.open, counts.fstat, counts.fstatat, counts.lstat)
	}
}
