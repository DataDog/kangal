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

// verifiedEINTRCounts counts the EINTR results that interruptVerifiedOpenCalls
// gave, by system call.
type verifiedEINTRCounts struct {
	open, openat, fstat, fstatat, readlinkat int
}

// interruptVerifiedOpenCalls makes each verified open system call return
// EINTR once before each real call. The test must not run in parallel: it
// replaces the package seam and restores it with t.Cleanup.
func interruptVerifiedOpenCalls(t *testing.T) *verifiedEINTRCounts {
	t.Helper()
	saved := verifiedOpenCalls
	t.Cleanup(func() { verifiedOpenCalls = saved })
	counts := &verifiedEINTRCounts{}
	var openPending, openatPending, fstatPending, fstatatPending, readlinkatPending bool
	// interrupt tells if this call returns EINTR: every second call does.
	interrupt := func(pending *bool, count *int) bool {
		*pending = !*pending
		if *pending {
			*count++
		}
		return *pending
	}
	verifiedOpenCalls.open = func(path string, flags int, mode uint32) (int, error) {
		if interrupt(&openPending, &counts.open) {
			return -1, unix.EINTR
		}
		return saved.open(path, flags, mode)
	}
	verifiedOpenCalls.openat = func(dirfd int, path string, flags int, mode uint32) (int, error) {
		if interrupt(&openatPending, &counts.openat) {
			return -1, unix.EINTR
		}
		return saved.openat(dirfd, path, flags, mode)
	}
	verifiedOpenCalls.fstat = func(fd int, stat *unix.Stat_t) error {
		if interrupt(&fstatPending, &counts.fstat) {
			return unix.EINTR
		}
		return saved.fstat(fd, stat)
	}
	verifiedOpenCalls.fstatat = func(dirfd int, path string, stat *unix.Stat_t, flags int) error {
		if interrupt(&fstatatPending, &counts.fstatat) {
			return unix.EINTR
		}
		return saved.fstatat(dirfd, path, stat, flags)
	}
	verifiedOpenCalls.readlinkat = func(dirfd int, path string, buffer []byte) (int, error) {
		if interrupt(&readlinkatPending, &counts.readlinkat) {
			return -1, unix.EINTR
		}
		return saved.readlinkat(dirfd, path, buffer)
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
	counts := interruptVerifiedOpenCalls(t)
	service := newSHA1TestService(t, 1)

	result := digestSHA1TestFile(t, service, observeSHA1TestFile(t, service, path))
	sum := sha1.Sum(content)
	if want := hex.EncodeToString(sum[:]); result.Digest != want {
		t.Errorf("Digest() = %q, want %q", result.Digest, want)
	}
	// A symbolic link is still evidence: its target is read after EINTR.
	_, err := service.Observe(t.Context(), link)
	var symlinkErr *collection.FileSymlinkError
	if !errors.As(err, &symlinkErr) || symlinkErr.Target != path || symlinkErr.ReadlinkError != nil {
		t.Fatalf("Observe(link) error = %v, want a symlink error with target %q", err, path)
	}
	// The bundle and security providers share the verified directory open.
	if _, err := validateBundleDirectory(t.Context(), nested, "eintr"); err != nil {
		t.Fatalf("validateBundleDirectory() error = %v, want nil", err)
	}
	if counts.open == 0 || counts.openat == 0 || counts.fstat == 0 || counts.fstatat == 0 || counts.readlinkat == 0 {
		t.Fatalf("EINTR results = %+v, want at least one for each system call", *counts)
	}
}

// A call that returns EINTR on every try stays a failure: the error keeps
// EINTR, and the call ran Limit+1 times.
func TestFileSHA1ServiceReportsPersistentEINTR(t *testing.T) {
	path := writeSHA1TestFile(t, resolvedSHA1TempDir(t), "artifact", []byte("x"))
	saved := verifiedOpenCalls
	t.Cleanup(func() { verifiedOpenCalls = saved })
	calls := 0
	verifiedOpenCalls.openat = func(int, string, int, uint32) (int, error) {
		calls++
		return -1, unix.EINTR
	}
	service := newSHA1TestService(t, 1)
	if _, err := service.Observe(t.Context(), path); !errors.Is(err, unix.EINTR) {
		t.Fatalf("Observe() error = %v, want EINTR", err)
	}
	if calls != sysretry.Limit+1 {
		t.Fatalf("openat calls = %d, want %d", calls, sysretry.Limit+1)
	}
}
