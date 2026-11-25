// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/bulkattr"
	"github.com/DataDog/kangal/internal/sysretry"
)

// eintrTestFixture makes root/a/target/b/c/file and root/a/other/file. The
// "target" directory is the one that the tests interrupt.
func eintrTestFixture(t *testing.T) (root, target, deepFile string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target = filepath.Join(root, "a", "target")
	deepFile = filepath.Join(target, "b", "c", "file")
	for _, dir := range []string{filepath.Dir(deepFile), filepath.Join(root, "a", "other")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{deepFile, filepath.Join(root, "a", "other", "file")} {
		if err := os.WriteFile(file, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root, target, deepFile
}

// eintrTestWalk walks root and returns the paths seen without an error and
// the walk errors by path.
func eintrTestWalk(ctx context.Context, t *testing.T, root string, workers, cacheSize int, options filesystemWalkOptions) (map[string]bool, map[string]error, filesystemMetrics, error) {
	t.Helper()
	seen := map[string]bool{}
	walkErrs := map[string]error{}
	metrics, err := filesystemWalkWithOptions(ctx, root, workers, cacheSize, func(path string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			walkErrs[path] = walkErr
			return nil
		}
		seen[path] = true
		return nil
	}, bulkattr.Getattrlistbulk, options)
	return seen, walkErrs, metrics, err
}

func TestParallelFilesystemRetriesInterruptedOpen(t *testing.T) {
	for _, workers := range []int{1, 4} {
		for _, cacheSize := range []int{0, 16} {
			t.Run(fmt.Sprintf("readers_%d_cache_%d", workers, cacheSize), func(t *testing.T) {
				root, target, deepFile := eintrTestFixture(t)
				var interrupted atomic.Bool
				options := filesystemWalkOptions{descriptors: filesystemDescriptorHooks{openat: func(dirfd int, name string) (int, error) {
					if name == filepath.Base(target) && interrupted.CompareAndSwap(false, true) {
						return -1, unix.EINTR
					}
					return unix.Openat(dirfd, name, filesystemDirectoryOpenFlags, 0)
				}}}
				seen, walkErrs, metrics, err := eintrTestWalk(t.Context(), t, root, workers, cacheSize, options)
				if err != nil {
					t.Fatalf("walk error = %v", err)
				}
				if !interrupted.Load() {
					t.Fatal("the test did not interrupt the open of the target directory")
				}
				if len(walkErrs) != 0 {
					t.Fatalf("walk errors = %v, want none after the retry", walkErrs)
				}
				for _, path := range []string{target, filepath.Join(target, "b"), filepath.Join(target, "b", "c"), deepFile} {
					if !seen[path] {
						t.Errorf("path %q not walked after the interrupted open", path)
					}
				}
				if cacheSize > 0 && metrics.CacheHits == 0 {
					t.Error("the cached-parent open was not used")
				}
			})
		}
	}
}

func TestParallelFilesystemInterruptedOpenRetryLimit(t *testing.T) {
	for _, cacheSize := range []int{0, 16} {
		t.Run(fmt.Sprintf("cache_%d", cacheSize), func(t *testing.T) {
			root, target, deepFile := eintrTestFixture(t)
			var calls atomic.Int32
			options := filesystemWalkOptions{descriptors: filesystemDescriptorHooks{openat: func(dirfd int, name string) (int, error) {
				if name == filepath.Base(target) {
					calls.Add(1)
					return -1, unix.EINTR
				}
				return unix.Openat(dirfd, name, filesystemDirectoryOpenFlags, 0)
			}}}
			seen, walkErrs, _, err := eintrTestWalk(t.Context(), t, root, 1, cacheSize, options)
			if err != nil {
				t.Fatalf("walk error = %v", err)
			}
			if got := calls.Load(); got != sysretry.Limit+1 {
				t.Fatalf("openat calls = %d, want %d", got, sysretry.Limit+1)
			}
			if walkErr := walkErrs[target]; !errors.Is(walkErr, unix.EINTR) || len(walkErrs) != 1 {
				t.Fatalf("walk errors = %v, want one EINTR error for %q", walkErrs, target)
			}
			if seen[deepFile] {
				t.Fatal("the walk entered a directory that it could not open")
			}
			if !seen[filepath.Join(root, "a", "other", "file")] {
				t.Fatal("the failed directory stopped the walk of its siblings")
			}
		})
	}
}

func TestParallelFilesystemInterruptedOpenStopsOnCancellation(t *testing.T) {
	root, target, _ := eintrTestFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls atomic.Int32
	options := filesystemWalkOptions{descriptors: filesystemDescriptorHooks{openat: func(dirfd int, name string) (int, error) {
		if name == filepath.Base(target) {
			calls.Add(1)
			cancel()
			return -1, unix.EINTR
		}
		return unix.Openat(dirfd, name, filesystemDirectoryOpenFlags, 0)
	}}}
	_, _, _, err := eintrTestWalk(ctx, t, root, 1, 0, options)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("walk error = %v, want cancellation", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("openat calls = %d, want 1: no retry after cancellation", got)
	}
}

func TestParallelFilesystemRetriesInterruptedFstat(t *testing.T) {
	for _, workers := range []int{1, 4} {
		t.Run(fmt.Sprintf("readers_%d", workers), func(t *testing.T) {
			root, _, deepFile := eintrTestFixture(t)
			var calls, interrupted atomic.Int32
			options := filesystemWalkOptions{descriptors: filesystemDescriptorHooks{fstat: func(fd int, stat *unix.Stat_t) error {
				// Call 1 is the root. Interrupt the first directory below it.
				if calls.Add(1) == 2 {
					interrupted.Add(1)
					return unix.EINTR
				}
				return unix.Fstat(fd, stat)
			}}}
			seen, walkErrs, _, err := eintrTestWalk(t.Context(), t, root, workers, 16, options)
			if err != nil {
				t.Fatalf("walk error = %v", err)
			}
			if interrupted.Load() != 1 {
				t.Fatal("the test did not interrupt a directory fstat")
			}
			if len(walkErrs) != 0 {
				t.Fatalf("walk errors = %v, want none after the retry", walkErrs)
			}
			if !seen[deepFile] {
				t.Fatalf("path %q not walked after the interrupted fstat", deepFile)
			}
		})
	}
}

func TestFilesystemDescriptorCloseInterrupted(t *testing.T) {
	file, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Dup(int(file.Fd()))
	if closeErr := file.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	m := &filesystemDescriptors{hooks: filesystemDescriptorHooks{closeFD: func(fd int) error {
		calls.Add(1)
		// Darwin releases the descriptor before close returns EINTR.
		if err := unix.Close(fd); err != nil {
			t.Error(err)
		}
		return unix.EINTR
	}}}
	m.opened()
	if err := m.close(fd); err != nil {
		t.Fatalf("close error = %v, want nil: EINTR from close means closed", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("close calls = %d, want 1: close is never retried", got)
	}
	if got := m.open.Load(); got != 0 {
		t.Fatalf("open descriptors = %d, want 0", got)
	}
}

// The root open uses the same descriptor hook and EINTR repeat as the
// directory opens below it.
func TestParallelFilesystemRetriesInterruptedRootOpen(t *testing.T) {
	root, _, deepFile := eintrTestFixture(t)
	var rootCalls atomic.Int32
	options := filesystemWalkOptions{descriptors: filesystemDescriptorHooks{openat: func(dirfd int, name string) (int, error) {
		if dirfd == unix.AT_FDCWD && name == root && rootCalls.Add(1) <= 3 {
			return -1, unix.EINTR
		}
		return unix.Openat(dirfd, name, filesystemDirectoryOpenFlags, 0)
	}}}
	seen, walkErrs, _, err := eintrTestWalk(t.Context(), t, root, 1, 0, options)
	if err != nil || len(walkErrs) != 0 {
		t.Fatalf("walk error = %v, walk errors = %v; want none after the repeat", err, walkErrs)
	}
	if got := rootCalls.Load(); got != 4 {
		t.Fatalf("root open calls = %d, want 4", got)
	}
	if !seen[deepFile] {
		t.Fatalf("path %q not walked after the interrupted root open", deepFile)
	}
}

// A getattrlistbulk read that gets EINTR every time stops after
// sysretry.Limit repeats. The directory gets an EINTR walk error and the walk
// goes on.
func TestParallelFilesystemInterruptedReadRetryLimit(t *testing.T) {
	for _, workers := range []int{1, 4} {
		t.Run(fmt.Sprintf("readers_%d", workers), func(t *testing.T) {
			root, target, deepFile := eintrTestFixture(t)
			var targetFD atomic.Int64
			targetFD.Store(-1)
			var calls atomic.Int32
			options := filesystemWalkOptions{descriptors: filesystemDescriptorHooks{openat: func(dirfd int, name string) (int, error) {
				fd, err := unix.Openat(dirfd, name, filesystemDirectoryOpenFlags, 0)
				if err == nil && name == filepath.Base(target) {
					targetFD.Store(int64(fd))
				}
				return fd, err
			}, closeFD: func(fd int) error {
				// The number can come back for another directory.
				targetFD.CompareAndSwap(int64(fd), -1)
				return unix.Close(fd)
			}}}
			read := func(fd int, common, directory, file uint32, buffer []byte, opts uint64) (int, error) {
				if int64(fd) == targetFD.Load() {
					calls.Add(1)
					return 0, unix.EINTR
				}
				return bulkattr.Getattrlistbulk(fd, common, directory, file, buffer, opts)
			}
			seen := map[string]bool{}
			walkErrs := map[string]error{}
			_, err := filesystemWalkWithOptions(t.Context(), root, workers, 0, func(path string, _ fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					walkErrs[path] = walkErr
					return nil
				}
				seen[path] = true
				return nil
			}, read, options)
			if err != nil {
				t.Fatalf("walk error = %v", err)
			}
			if got := calls.Load(); got != sysretry.Limit+1 {
				t.Fatalf("interrupted reads = %d, want %d", got, sysretry.Limit+1)
			}
			if walkErr := walkErrs[target]; !errors.Is(walkErr, unix.EINTR) || len(walkErrs) != 1 {
				t.Fatalf("walk errors = %v, want one EINTR error for %q", walkErrs, target)
			}
			if seen[deepFile] || !seen[filepath.Join(root, "a", "other", "file")] {
				t.Fatal("the walk entered the unread directory or stopped at it")
			}
		})
	}
}

// A read that gets EINTR and then a cancellation stops without a repeat and
// without an EINTR walk error: the cancellation is the result of the walk.
func TestParallelFilesystemInterruptedReadStopsOnCancellation(t *testing.T) {
	root, target, _ := eintrTestFixture(t)
	stopErr := errors.New("stop")
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	var targetFD atomic.Int64
	targetFD.Store(-1)
	var calls atomic.Int32
	options := filesystemWalkOptions{descriptors: filesystemDescriptorHooks{openat: func(dirfd int, name string) (int, error) {
		fd, err := unix.Openat(dirfd, name, filesystemDirectoryOpenFlags, 0)
		if err == nil && name == filepath.Base(target) {
			targetFD.Store(int64(fd))
		}
		return fd, err
	}}}
	read := func(fd int, common, directory, file uint32, buffer []byte, opts uint64) (int, error) {
		if int64(fd) == targetFD.Load() {
			calls.Add(1)
			cancel(stopErr)
			return 0, unix.EINTR
		}
		return bulkattr.Getattrlistbulk(fd, common, directory, file, buffer, opts)
	}
	walkErrs := map[string]error{}
	_, err := filesystemWalkWithOptions(ctx, root, 1, 0, func(path string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			walkErrs[path] = walkErr
		}
		return nil
	}, read, options)
	if !errors.Is(err, stopErr) {
		t.Fatalf("walk error = %v, want the cancellation cause", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("interrupted reads = %d, want 1: no repeat after the cancellation", got)
	}
	if walkErr, ok := walkErrs[target]; ok {
		t.Fatalf("walk error for %q = %v, want none after the cancellation", target, walkErr)
	}
}
