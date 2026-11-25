// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/DataDog/kangal/internal/types"
)

// gitHooksEINTRCalls records the EINTR count by call name and each call that
// repeated after its EINTR.
type gitHooksEINTRCalls struct {
	mu sync.Mutex
	// interrupted counts the EINTR results by call name.
	interrupted map[string]int
	// repeated holds the "call path" of each call that ran after an EINTR of
	// the same call on the same path.
	repeated map[string]bool
}

// interruptGitHooksCalls makes every second call of each git_hooks system call
// return EINTR, so each call gets EINTR once before it runs. The test must not
// run in parallel: it sets the package seam and clears it with t.Cleanup.
func interruptGitHooksCalls(t *testing.T) *gitHooksEINTRCalls {
	t.Helper()
	t.Cleanup(func() { gitHooksInterrupt = nil })
	calls := &gitHooksEINTRCalls{interrupted: map[string]int{}, repeated: map[string]bool{}}
	pending := map[string]bool{}
	// lastPath is the path of the last call that got EINTR, by call name.
	lastPath := map[string]string{}
	gitHooksInterrupt = func(call, path string) bool {
		calls.mu.Lock()
		defer calls.mu.Unlock()
		pending[call] = !pending[call]
		if pending[call] {
			calls.interrupted[call]++
			lastPath[call] = path
		} else if lastPath[call] == path {
			calls.repeated[call+" "+path] = true
		}
		return pending[call]
	}
	return calls
}

// TestStream_gitHooksRepeatsInterruptedSystemCalls interrupts each git_hooks
// system call once. The module still opens the .git entry, the commondir,
// the config and every hook, and loses no record.
func TestStream_gitHooksRepeatsInterruptedSystemCalls(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	scan := filepath.Join(root, "scan")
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
	calls := interruptGitHooksCalls(t)
	var mod gitHooksModule
	var records []types.Record
	if err := mod.Stream(t.Context(), newGitHooksTestRun(t), func(r types.Record) error {
		records = append(records, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := theRepoRecord(t, records)
	if o, _ := rec.Data["core_hooks_path_config_origin"].(string); o != filepath.Join(gitDir, "config") {
		t.Fatalf("core_hooks_path_config_origin = %q, want %q", o, filepath.Join(gitDir, "config"))
	}
	if hc, _ := rec.Data["hook_count"].(int); hc != 2 {
		t.Fatalf("hook_count = %d, want 2", hc)
	}
	assertHookSHA(t, records, rec, "pre-commit", sha1Hex(defaultBody))
	assertHookSHA(t, records, rec, "pre-push", sha1Hex(extraBody))
	assertHookFieldBool(t, records, rec, "pre-push", "active_by_git", true)
	calls.mu.Lock()
	defer calls.mu.Unlock()
	for _, call := range []string{"open", "fstat", "fstatat", "lstat"} {
		if calls.interrupted[call] == 0 {
			t.Errorf("%s EINTR results = 0, want at least one (all: %v)", call, calls.interrupted)
		}
	}
	// The .git probe stats HEAD first. Its EINTR must repeat that stat: a
	// fallback to the config stat would hide a lost repeat.
	if !calls.repeated["fstatat HEAD"] {
		t.Errorf("repeated calls = %v, want the HEAD fstatat repeated after its EINTR", calls.repeated)
	}
}
