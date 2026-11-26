// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package sysretry

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// interruptedCall returns EINTR for the first n calls, then result. It
// counts every call.
func interruptedCall(n int, result error, calls *int) func() error {
	return func() error {
		*calls++
		if *calls <= n {
			return unix.EINTR
		}
		return result
	}
}

// inline makes the first call as a helper does, then repeats only after
// EINTR.
func inline(ctx context.Context, call func() error) error {
	if err := call(); !errors.Is(err, unix.EINTR) {
		return err
	}
	return Again(ctx, call)
}

func TestAgainRepeatsUntilSuccess(t *testing.T) {
	for _, n := range []int{1, 5, Limit} {
		calls := 0
		if err := inline(t.Context(), interruptedCall(n, nil, &calls)); err != nil {
			t.Fatalf("n=%d: error = %v, want nil", n, err)
		}
		if calls != n+1 {
			t.Fatalf("n=%d: calls = %d, want %d", n, calls, n+1)
		}
	}
}

func TestAgainLimit(t *testing.T) {
	calls := 0
	err := inline(t.Context(), interruptedCall(Limit+10, nil, &calls))
	if !errors.Is(err, unix.EINTR) {
		t.Fatalf("error = %v, want EINTR", err)
	}
	if calls != Limit+1 {
		t.Fatalf("calls = %d, want %d", calls, Limit+1)
	}
}

func TestAgainStopsWhenTheContextStops(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	calls := 0
	err := inline(ctx, func() error {
		calls++
		if calls == 3 {
			cancel()
		}
		return unix.EINTR
	})
	if !errors.Is(err, unix.EINTR) || calls != 3 {
		t.Fatalf("error, calls = %v, %d; want EINTR, 3", err, calls)
	}
	// A stopped context gets no repeat.
	calls = 0
	if err := inline(ctx, interruptedCall(1, nil, &calls)); !errors.Is(err, unix.EINTR) || calls != 1 {
		t.Fatalf("stopped context: error, calls = %v, %d; want EINTR, 1", err, calls)
	}
}

func TestAgainNilContext(t *testing.T) {
	calls := 0
	//nolint:staticcheck // SA1012: the helpers accept a nil context.
	if err := inline(nil, interruptedCall(3, nil, &calls)); err != nil || calls != 4 {
		t.Fatalf("error, calls = %v, %d; want nil, 4", err, calls)
	}
}

func TestAgainKeepsOtherErrors(t *testing.T) {
	calls := 0
	want := fmt.Errorf("open: %w", unix.EPERM)
	if err := inline(t.Context(), interruptedCall(2, want, &calls)); err != want || calls != 3 {
		t.Fatalf("error, calls = %v, %d; want %v, 3", err, calls, want)
	}
	calls = 0
	if err := inline(t.Context(), interruptedCall(0, unix.ENOENT, &calls)); err != unix.ENOENT || calls != 1 {
		t.Fatalf("error, calls = %v, %d; want ENOENT, 1", err, calls)
	}
	// A wrapped EINTR is repeated too.
	calls = 0
	wrapped := func() error {
		calls++
		if calls < 3 {
			return fmt.Errorf("read: %w", unix.EINTR)
		}
		return nil
	}
	if err := inline(t.Context(), wrapped); err != nil || calls != 3 {
		t.Fatalf("wrapped EINTR: error, calls = %v, %d; want nil, 3", err, calls)
	}
}

func TestAgainValue(t *testing.T) {
	calls := 0
	value, err := AgainValue(t.Context(), func() (int, error) {
		calls++
		if calls < 4 {
			return -1, unix.EINTR
		}
		return 7, nil
	})
	if value != 7 || err != nil || calls != 4 {
		t.Fatalf("value, error, calls = %d, %v, %d; want 7, nil, 4", value, err, calls)
	}
	calls = 0
	_, err = AgainValue(t.Context(), func() (int, error) { calls++; return -1, unix.EINTR })
	if !errors.Is(err, unix.EINTR) || calls != Limit {
		t.Fatalf("limit: error, repeats = %v, %d; want EINTR, %d", err, calls, Limit)
	}
}

func TestAgainErrno(t *testing.T) {
	calls := 0
	code := AgainErrno(t.Context(), func() unix.Errno {
		calls++
		if calls < 2 {
			return unix.EINTR
		}
		return 0
	})
	if code != 0 || calls != 2 {
		t.Fatalf("code, calls = %v, %d; want 0, 2", code, calls)
	}
	calls = 0
	if code := AgainErrno(t.Context(), func() unix.Errno { calls++; return unix.EINTR }); code != unix.EINTR || calls != Limit {
		t.Fatalf("limit: code, repeats = %v, %d; want EINTR, %d", code, calls, Limit)
	}
	calls = 0
	if code := AgainErrno(t.Context(), func() unix.Errno { calls++; return unix.EPERM }); code != unix.EPERM || calls != 1 {
		t.Fatalf("other errno: code, repeats = %v, %d; want EPERM, 1", code, calls)
	}
}

// The system call helpers return the result of the call unchanged when it
// is not EINTR.
func TestSystemCallHelpers(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirFD, err := Open(t.Context(), dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dirFD)
	fd, err := Openat(t.Context(), dirFD, "file", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	var byFD, byName unix.Stat_t
	if err := Fstat(t.Context(), fd, &byFD); err != nil {
		t.Fatal(err)
	}
	if err := Fstatat(t.Context(), unix.AT_FDCWD, file, &byName, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		t.Fatal(err)
	}
	if byFD.Ino != byName.Ino || byFD.Size != 1 {
		t.Fatalf("Fstat inode, size = %d, %d; Fstatat inode = %d", byFD.Ino, byFD.Size, byName.Ino)
	}
	if _, err := Openat(t.Context(), dirFD, "missing", unix.O_RDONLY, 0); err != unix.ENOENT {
		t.Fatalf("Openat(missing) error = %v, want ENOENT", err)
	}
	if _, err := Open(t.Context(), filepath.Join(dir, "missing"), unix.O_RDONLY, 0); err != unix.ENOENT {
		t.Fatalf("Open(missing) error = %v, want ENOENT", err)
	}
	if err := Fstatat(t.Context(), dirFD, "missing", &byName, 0); err != unix.ENOENT {
		t.Fatalf("Fstatat(missing) error = %v, want ENOENT", err)
	}
	if err := Fstat(t.Context(), -1, &byFD); err != unix.EBADF {
		t.Fatalf("Fstat(-1) error = %v, want EBADF", err)
	}
	if err := os.Symlink("file", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	var link unix.Stat_t
	if err := Lstat(t.Context(), filepath.Join(dir, "link"), &link); err != nil || uint32(link.Mode)&unix.S_IFMT != unix.S_IFLNK {
		t.Fatalf("Lstat(link) mode, error = %#o, %v; want a symbolic link", link.Mode, err)
	}
	if err := Lstat(t.Context(), filepath.Join(dir, "missing"), &link); err != unix.ENOENT {
		t.Fatalf("Lstat(missing) error = %v, want ENOENT", err)
	}
	buffer := make([]byte, 16)
	if count, err := Readlinkat(t.Context(), dirFD, "link", buffer); err != nil || string(buffer[:count]) != "file" {
		t.Fatalf("Readlinkat(link) = %q, %d, %v; want the target file", buffer[:max(count, 0)], count, err)
	}
	if _, err := Readlinkat(t.Context(), dirFD, "file", buffer); err != unix.EINVAL {
		t.Fatalf("Readlinkat(file) error = %v, want EINVAL", err)
	}
	count, err := Getfsstat(t.Context(), nil, unix.MNT_NOWAIT)
	if err != nil || count == 0 {
		t.Fatalf("Getfsstat(nil) = %d, %v; want at least one mount", count, err)
	}
	mounts := make([]unix.Statfs_t, count)
	if observed, err := Getfsstat(t.Context(), mounts, unix.MNT_NOWAIT); err != nil || observed == 0 {
		t.Fatalf("Getfsstat(buffer) = %d, %v; want at least one mount", observed, err)
	}
}
