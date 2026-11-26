// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/sysretry"
)

// interruptVerifiedCalls makes every second call of each verified system call
// return EINTR, so each call gets EINTR once before it runs. It returns the
// EINTR count by call name. The test must not run in parallel: it sets the
// package seam and clears it with t.Cleanup.
func interruptVerifiedCalls(t *testing.T) map[string]int {
	t.Helper()
	t.Cleanup(func() { verifiedInterrupt = nil })
	counts := map[string]int{}
	pending := map[string]bool{}
	verifiedInterrupt = func(call, _ string) bool {
		pending[call] = !pending[call]
		if pending[call] {
			counts[call]++
		}
		return pending[call]
	}
	return counts
}

func TestFileSHA1ServiceRepeatsInterruptedSystemCalls(t *testing.T) {
	dir := resolvedSHA1TempDir(t)
	nested := filepath.Join(dir, "a", "b")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	content := []byte("interrupted evidence")
	path := writeSHA1TestFile(t, nested, "artifact", content)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	counts := interruptVerifiedCalls(t)
	service := newSHA1TestService(t, 1)

	result := digestSHA1TestFile(t, service, observeSHA1TestFile(t, service, path))
	sum := sha1.Sum(content)
	if want := hex.EncodeToString(sum[:]); result.Digest != want {
		t.Errorf("Digest() = %q, want %q", result.Digest, want)
	}
	// A symbolic link is still evidence. The provider reads its target after
	// EINTR.
	_, err := service.Observe(t.Context(), link)
	var symlinkErr *collection.FileSymlinkError
	if !errors.As(err, &symlinkErr) || symlinkErr.Target != path || symlinkErr.ReadlinkError != nil {
		t.Fatalf("Observe(link) error = %v, want a symlink error with target %q", err, path)
	}
	// The bundle, code-signing and notarization providers share the verified
	// directory open.
	if _, err := validateBundleDirectory(t.Context(), nested, "eintr"); err != nil {
		t.Fatalf("validateBundleDirectory() error = %v, want nil", err)
	}
	for _, call := range []string{"open", "openat", "fstat", "fstatat", "readlinkat"} {
		if counts[call] == 0 {
			t.Errorf("%s EINTR results = 0, want at least one (all: %v)", call, counts)
		}
	}
}

// TestFileSHA1ServiceReportsPersistentEINTR checks that a call that returns
// EINTR on every attempt stays a failure: the error keeps EINTR, and the call
// ran Limit+1 times.
func TestFileSHA1ServiceReportsPersistentEINTR(t *testing.T) {
	path := writeSHA1TestFile(t, resolvedSHA1TempDir(t), "artifact", []byte("x"))
	t.Cleanup(func() { verifiedInterrupt = nil })
	calls := 0
	verifiedInterrupt = func(call, _ string) bool {
		if call != "openat" {
			return false
		}
		calls++
		return true
	}
	service := newSHA1TestService(t, 1)
	if _, err := service.Observe(t.Context(), path); !errors.Is(err, unix.EINTR) {
		t.Fatalf("Observe() error = %v, want EINTR", err)
	}
	if calls != sysretry.Limit+1 {
		t.Fatalf("openat calls = %d, want %d", calls, sysretry.Limit+1)
	}
}
