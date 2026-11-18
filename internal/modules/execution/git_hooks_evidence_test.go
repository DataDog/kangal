// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// gitHooksTestTimeout bounds a call that must not block, and the cleanup wait after a timeout. It is
// long enough for -race.
const gitHooksTestTimeout = 10 * time.Second

// runGitHooksWithTimeout runs fn in a goroutine and fails the test when fn does not return before
// gitHooksTestTimeout, so a blocking open (for example of a FIFO) fails fast. On timeout, the cleanup
// opens each FIFO for writing without blocking, so a goroutine blocked in open of that FIFO returns.
// The cleanup reports an error when the goroutine still does not return.
func runGitHooksWithTimeout(t *testing.T, what string, fn func(), fifos ...string) {
	t.Helper()
	done := make(chan struct{})
	timedOut := false
	// Register the unblock cleanup before the goroutine starts. Cleanups run in reverse order, so
	// this one runs before the seam resets that the caller registered earlier: a goroutine that is
	// still running cannot race with them.
	t.Cleanup(func() {
		if !timedOut {
			return
		}
		for _, fifo := range fifos {
			if fd, err := unix.Open(fifo, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); err == nil {
				_ = unix.Close(fd)
			}
		}
		select {
		case <-done:
		case <-time.After(gitHooksTestTimeout):
			t.Errorf("%s: cannot unblock the goroutine through FIFOs %v", what, fifos)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), gitHooksTestTimeout)
	defer cancel()
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-ctx.Done():
		timedOut = true
		t.Fatalf("%s did not return: %v", what, context.Cause(ctx))
	}
}

func TestGitHooksResolveHooksBaseDirFIFOCommondir(t *testing.T) {
	gitDir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(gitDir, "commondir"), 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	var hb hooksBaseResolution
	runGitHooksWithTimeout(t, "resolveHooksBaseDir", func() { hb = resolveHooksBaseDir(gitDir) }, filepath.Join(gitDir, "commondir"))
	if hb.commondirErr == nil {
		t.Fatalf("FIFO commondir: commondirErr = nil, want an error; hb=%+v", hb)
	}
	if hb.base != filepath.Clean(gitDir) {
		t.Fatalf("FIFO commondir: base = %q, want %q", hb.base, gitDir)
	}
}

func TestGitHooksHookFileToMapFIFODoesNotBlock(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "pre-commit")
	if err := syscall.Mkfifo(fifo, 0o700); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	var err error
	runGitHooksWithTimeout(t, "hookFileToMap", func() {
		_, _, _, err = hookFileToMap(t.Context(), fifo, hookReadOpts{entryName: "pre-commit", entryPath: fifo}, newOwnerCache())
	}, fifo)
	if err == nil {
		t.Fatal("hookFileToMap(FIFO) error = nil, want a not-regular error")
	}
}

func TestGitHooksConfigParentNotDirectoryIsMissing(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(parent, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := parseGitHooksConfigWithTimeout(t, filepath.Join(parent, "config"))
	if !reflect.DeepEqual(res, coreHooksPathFileResult{}) {
		t.Fatalf("ENOTDIR config: got %+v, want zero result (missing)", res)
	}
}

// TestGitHooksRepoLocalErrorKeepsCommonValue puts a FIFO at $GIT_DIR/config and a valid hooksPath in
// $GIT_COMMON_DIR/config. The common value must stay, with the config error marked.
func TestGitHooksRepoLocalErrorKeepsCommonValue(t *testing.T) {
	root := t.TempDir()
	workTree := filepath.Join(root, "wt")
	gitDir := filepath.Join(root, "common", "worktrees", "wt")
	common := filepath.Join(root, "common")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workTree, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(gitDir, "config"), 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	hooks := filepath.Join(root, "common_hooks")
	if err := os.WriteFile(filepath.Join(common, "config"), []byte("[core]\n\thooksPath = "+hooks+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var hpc hooksPathConfig
	runGitHooksWithTimeout(t, "mergeCoreHooksPath", func() { hpc = mergeCoreHooksPath(gitDir, common, workTree) }, filepath.Join(gitDir, "config"))
	if !hpc.defined || hpc.raw != hooks || hpc.origin != filepath.Join(common, "config") {
		t.Fatalf("got %+v, want the $GIT_COMMON_DIR/config value %q", hpc, hooks)
	}
	if !hpc.configError {
		t.Fatalf("got %+v, want configError for the FIFO $GIT_DIR/config", hpc)
	}
}

// TestGitHooksGlobalErrorKeepsOtherGlobalFile puts a FIFO at ~/.gitconfig and a valid hooksPath in
// ~/.config/git/config. The global value must win over system, with the config error marked.
func TestGitHooksGlobalErrorKeepsOtherGlobalFile(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	xdgHooks := filepath.Join(root, "xdg_hooks")
	writeGitHooksTestFile(t, filepath.Join(home, ".config", "git", "config"), "[core]\n\thooksPath = "+xdgHooks+"\n")
	if err := syscall.Mkfifo(filepath.Join(home, ".gitconfig"), 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	sysCfg := filepath.Join(root, "system-gitconfig")
	writeGitHooksTestFile(t, sysCfg, "[core]\n\thooksPath = "+filepath.Join(root, "system_hooks")+"\n")
	useGitHooksSystemConfigFiles(t, sysCfg)
	testHomeDirForUID = func(uint64) (string, bool) { return home, true }
	t.Cleanup(func() { testHomeDirForUID = nil })
	repo := filepath.Join(root, "repo")
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}

	var hpc hooksPathConfig
	runGitHooksWithTimeout(t, "resolveEffectiveHooksPath", func() {
		hpc = resolveEffectiveHooksPath(gitDir, gitDir, repo, 1, newRunConfigCache())
	}, filepath.Join(home, ".gitconfig"))
	if hpc.scope != coreHooksPathScopeGlobal || hpc.raw != xdgHooks {
		t.Fatalf("got scope %q raw %q, want global %q; hpc=%+v", hpc.scope, hpc.raw, xdgHooks, hpc)
	}
	if !hpc.configError {
		t.Fatalf("got %+v, want configError for the FIFO ~/.gitconfig", hpc)
	}
}

// TestGitHooksBuildRepoRecordKeepsCancelCause checks that a cancelled build returns the custom cause.
func TestGitHooksBuildRepoRecordKeepsCancelCause(t *testing.T) {
	cause := errors.New("custom stop")
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(cause)
	repo := t.TempDir()
	_, err := buildRepoRecord(ctx, repo, filepath.Join(repo, ".git"), repo, "h", newOwnerCache(), newRunConfigCache())
	if !errors.Is(err, cause) {
		t.Fatalf("buildRepoRecord error = %v, want the cancel cause %v", err, cause)
	}
}
