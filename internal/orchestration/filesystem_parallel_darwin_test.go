// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/bulkattr"
	"github.com/DataDog/kangal/internal/collection"
)

func TestParallelFilesystemSourceStopsUnderBackpressure(t *testing.T) {
	for _, stop := range []string{"cancel", "release"} {
		t.Run(stop, func(t *testing.T) {
			root := t.TempDir()
			for i := range 32 {
				writeFilesystemTestFile(t, filepath.Join(root, fmt.Sprintf("d%d", i), "tasks.json"))
			}
			source, _, err := newFilesystemSource(t.Context(), filesystemTestRequest("ide"),
				func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
				parallelFilesystemWalkDir, 1, filesystemIssueLimit)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := source.Close(); err != nil {
					t.Error(err)
				}
			})
			if err := source.Prepare(t.Context()); err != nil {
				t.Fatal(err)
			}
			pressure := make(chan struct{}, 1)
			source.onBackpressure = func(string) {
				select {
				case pressure <- struct{}{}:
				default:
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- source.Run(ctx) }()
			waitForFilesystemBackpressure(t, pressure)
			if stop == "cancel" {
				cancel()
			} else {
				source.Release("ide")
			}
			select {
			case err := <-done:
				if stop == "cancel" && !errors.Is(err, context.Canceled) {
					t.Fatalf("got %v", err)
				}
				if stop == "release" && err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("parallel source did not stop under backpressure")
			}
		})
	}
}

func TestParallelFilesystemMalformedBatchContinues(t *testing.T) {
	root := t.TempDir()
	good := filesystemBulkTestRecord(t, "before", filesystemVnodeRegular)
	bad := make([]byte, 8)
	binary.LittleEndian.PutUint32(bad, 8)
	first := append(good, bad...)
	after := filesystemBulkTestRecord(t, "after", filesystemVnodeRegular)
	var calls atomic.Int32
	read := func(_ int, _, _, _ uint32, buffer []byte, _ uint64) (int, error) {
		switch calls.Add(1) {
		case 1:
			copy(buffer, first)
			return 2, nil
		case 2:
			copy(buffer, after)
			return 1, nil
		default:
			return 0, nil
		}
	}
	seen := make(map[string]bool)
	issues := 0
	_, err := filesystemWalkWithCache(t.Context(), root, 4, 16, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			issues++
			if !strings.Contains(err.Error(), "discarded 1 record(s)") {
				t.Errorf("missing framing loss: %v", err)
			}
			return nil
		}
		seen[filepath.Base(path)] = true
		return nil
	}, read)
	if err != nil {
		t.Fatal(err)
	}
	if issues != 1 || !seen["before"] || !seen["after"] {
		t.Fatalf("issues=%d seen=%v", issues, seen)
	}
}

func TestParallelFilesystemClassificationErrorKeepsEntry(t *testing.T) {
	root := t.TempDir()
	record := filesystemBulkTestRecord(t, "missing", 99)
	var calls atomic.Int32
	read := func(_ int, _, _, _ uint32, buffer []byte, _ uint64) (int, error) {
		if calls.Add(1) > 1 {
			return 0, nil
		}
		copy(buffer, record)
		return 1, nil
	}
	issues, entries := 0, 0
	_, err := filesystemWalkWithCache(t.Context(), root, 4, 16, func(path string, e fs.DirEntry, err error) error {
		if path == root {
			return nil
		}
		if err != nil {
			issues++
			var classificationErr *filesystemClassificationError
			if !errors.As(err, &classificationErr) {
				t.Errorf("expected typed classification error, got %v", err)
			}
		}
		entries++
		if e.(filesystemObservedDirEntry).filesystemObservationError() == "" {
			t.Error("lost partial observation")
		}
		return nil
	}, read)
	if err != nil {
		t.Fatal(err)
	}
	if issues != 1 || entries != 1 {
		t.Fatalf("issues=%d entries=%d", issues, entries)
	}
}

func TestParallelFilesystemInterruptedReadCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls atomic.Int32
	read := func(_ int, _, _, _ uint32, _ []byte, _ uint64) (int, error) {
		if calls.Add(1) == 3 {
			cancel()
		}
		return 0, unix.EINTR
	}
	_, err := filesystemWalkWithCache(ctx, t.TempDir(), 4, 16, func(string, fs.DirEntry, error) error { return nil }, read)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if calls.Load() != 3 {
		t.Fatalf("cancellation failed to stop EINTR loop: %d", calls.Load())
	}
}

func TestParallelFilesystemFinalReadCancellation(t *testing.T) {
	for _, workers := range []int{1, 4} {
		t.Run(fmt.Sprintf("readers_%d", workers), func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			cause := errors.New("cancel during final directory read")
			read := func(_ int, _, _, _ uint32, _ []byte, _ uint64) (int, error) {
				cancel(cause)
				return 0, nil
			}
			_, err := filesystemWalkWithCache(ctx, t.TempDir(), workers, 16, func(string, fs.DirEntry, error) error { return nil }, read)
			if !errors.Is(err, cause) {
				t.Fatalf("got %v, want cancellation cause %v", err, cause)
			}
		})
	}
}

func TestParallelFilesystemAncestorCycle(t *testing.T) {
	a := &filesystemWalkAncestor{key: filesystemCacheKey{path: "/a", device: 1, inode: 2}}
	b := &filesystemWalkAncestor{key: filesystemCacheKey{path: "/a/b", device: 1, inode: 3}, parent: a}
	if err := filesystemAncestorCycle(filesystemCacheKey{path: "/a/b/a", device: 1, inode: 2}, b); err == nil {
		t.Fatal("cycle not reported")
	}
	if err := filesystemAncestorCycle(filesystemCacheKey{path: "/a/b/c", device: 2, inode: 2}, b); err != nil {
		t.Fatal(err)
	}
}

func parallelTestWalk(ctx context.Context, root string, workers, cacheSize int, fn fs.WalkDirFunc) (filesystemMetrics, error) {
	return filesystemWalkWithCache(ctx, root, workers, cacheSize, fn, bulkattr.Getattrlistbulk)
}

func parallelTestFixture(t *testing.T, shape string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mkdir := func(path string) {
		t.Helper()
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	file := func(path string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	switch shape {
	case "mixed":
		for i := range 64 {
			for j := range 64 {
				path := filepath.Join(root, fmt.Sprintf("p%03d", i), fmt.Sprintf("d%03d", j))
				mkdir(path)
				for k := range 8 {
					file(filepath.Join(path, fmt.Sprintf("f%d", k)))
				}
			}
		}
	case "wide":
		for i := range 2048 {
			mkdir(filepath.Join(root, fmt.Sprintf("d%05d", i)))
		}
	case "flat":
		for i := range 16000 {
			file(filepath.Join(root, fmt.Sprintf("f%05d", i)))
		}
	case "deep":
		path := root
		for range 160 {
			path = filepath.Join(path, "d")
			mkdir(path)
			file(filepath.Join(path, "f"))
		}
	case "small":
		for i := range 12 {
			path := filepath.Join(root, fmt.Sprintf("d%d", i))
			mkdir(path)
			for j := range 200 {
				file(filepath.Join(path, fmt.Sprintf("f%d", j)))
			}
		}
	default:
		t.Fatalf("unknown fixture %q", shape)
	}
	return root
}

// Compare every returned metadata field except access time, which enumeration
// itself can change. Entry order is explicitly not part of the provider contract.
func parallelTestSnapshot(t *testing.T, root string, workers int, prune string) map[string]any {
	t.Helper()
	return parallelTestSnapshotWithCache(t, root, workers, 0, prune)
}

func parallelTestSnapshotWithCache(t *testing.T, root string, workers, cacheSize int, prune string) map[string]any {
	t.Helper()
	got := make(map[string]any)
	fn := func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if _, duplicate := got[path]; duplicate {
			return fmt.Errorf("duplicate entry %q", path)
		}
		observed := e.(filesystemObservedDirEntry)
		evidence := observed.filesystemMetadata().Evidence()
		delete(evidence, "accessed_time")
		delete(evidence, "accessed_time_raw")
		got[path] = struct {
			Mode     fs.FileMode
			Identity any
			Error    string
		}{e.Type(), evidence, observed.filesystemObservationError()}
		if path == prune {
			return fs.SkipDir
		}
		return nil
	}
	var err error
	if workers == 0 {
		err = getattrlistbulkWalkDir(root, fn)
	} else {
		var metrics filesystemMetrics
		metrics, err = filesystemWalkWithCache(t.Context(), root, workers, cacheSize, fn, bulkattr.Getattrlistbulk)
		if metrics.OpenPeak > int64(1+workers*2+cacheSize) {
			t.Fatalf("descriptor bound exceeded: %d", metrics.OpenPeak)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestParallelFilesystemParity(t *testing.T) {
	shapes := []string{"small"}
	if !testing.Short() {
		shapes = append(shapes, "mixed", "wide", "flat", "deep")
	}
	for _, shape := range shapes {
		t.Run(shape, func(t *testing.T) {
			root := parallelTestFixture(t, shape)
			if err := os.Symlink(root, filepath.Join(root, "loop")); err != nil {
				t.Fatal(err)
			}
			prune := ""
			if shape == "small" {
				prune = filepath.Join(root, "d3")
			}
			want := parallelTestSnapshot(t, root, 0, prune)
			for _, size := range []int{1, 16} {
				for _, workers := range []int{1, 2, 4} {
					got := parallelTestSnapshotWithCache(t, root, workers, size, prune)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("cache=%d workers=%d: metadata or paths differ", size, workers)
					}
				}
			}
		})
	}
}

func TestParallelFilesystemStops(t *testing.T) {
	root := parallelTestFixture(t, "small")
	for _, mode := range []string{"cancel", "callback_error"} {
		for _, workers := range []int{1, 4} {
			t.Run(fmt.Sprintf("%s/workers%d", mode, workers), func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				want := errors.New("callback stopped")
				count := 0
				metrics, err := parallelTestWalk(ctx, root, workers, 16, func(_ string, _ fs.DirEntry, err error) error {
					if err != nil {
						return err
					}
					count++
					if count == 200 {
						if mode == "cancel" {
							cancel()
							return nil
						}
						return want
					}
					return nil
				})
				if mode == "cancel" {
					want = context.Canceled
				}
				if !errors.Is(err, want) {
					t.Fatalf("got %v, want %v", err, want)
				}
				if metrics.OpenPeak > 25 {
					t.Fatalf("descriptor bound exceeded: %d", metrics.OpenPeak)
				}
			})
		}
	}
}

func TestParallelFilesystemStatsOnlyOpenedDirectories(t *testing.T) {
	root := parallelTestFixture(t, "small")
	for _, missingIdentity := range []bool{false, true} {
		t.Run(fmt.Sprint(missingIdentity), func(t *testing.T) {
			read := func(fd int, common, directory, file uint32, buffer []byte, options uint64) (int, error) {
				n, err := bulkattr.Getattrlistbulk(fd, common, directory, file, buffer, options)
				if missingIdentity && err == nil {
					for offset, index := 0, 0; index < n; index++ {
						length := int(binary.LittleEndian.Uint32(buffer[offset:]))
						attrs := binary.LittleEndian.Uint32(buffer[offset+4:])
						binary.LittleEndian.PutUint32(buffer[offset+4:], attrs&^(unix.ATTR_CMN_DEVID|unix.ATTR_CMN_FILEID))
						offset += length
					}
				}
				return n, err
			}
			dirs, files := 0, 0
			stats, err := filesystemWalkWithCache(t.Context(), root, 4, 16, func(path string, entry fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if entry.IsDir() {
					dirs++
				} else {
					files++
				}
				if missingIdentity && path != root && entry.(filesystemBulkDirEntry).metadata.Has(collection.FilesystemMetadataInode) {
					t.Error("descriptor identity overwrote unavailable bulk evidence")
				}
				return nil
			}, read)
			if err != nil {
				t.Fatal(err)
			}
			if files == 0 || stats.StatCalls != int64(dirs) {
				t.Fatalf("stat calls=%d directories=%d files=%d", stats.StatCalls, dirs, files)
			}
		})
	}
}

func TestParallelFilesystemReplacement(t *testing.T) {
	for _, replacement := range []string{"symlink", "directory"} {
		t.Run(replacement, func(t *testing.T) {
			root := parallelTestFixture(t, "small")
			target := filepath.Join(root, "d3")
			blocked := false
			metrics, err := parallelTestWalk(t.Context(), root, 4, 16, func(path string, _ fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					if path == target {
						blocked = true
						return nil
					}
					return walkErr
				}
				if path == target {
					if err := os.Rename(target, target+"-moved"); err != nil {
						return err
					}
					if replacement == "symlink" {
						return os.Symlink(target+"-moved", target)
					}
					return os.Mkdir(target, 0o700)
				}
				if strings.HasPrefix(path, target+"/") {
					return fmt.Errorf("entered replacement path: %s", path)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if !blocked || metrics.CacheHits == 0 {
				t.Fatalf("replacement was not rejected through cache (blocked=%t hits=%d)", blocked, metrics.CacheHits)
			}
		})
	}
}

func TestParallelFilesystemBorrowSurvivesEviction(t *testing.T) {
	root := parallelTestFixture(t, "small")
	m := &filesystemDescriptors{}
	c := newFilesystemDirectoryCache(1, m)
	defer func() {
		if err := c.close(); err != nil {
			t.Error(err)
		}
		if m.open.Load() != 0 {
			t.Errorf("leaked descriptors: %d", m.open.Load())
		}
	}()
	put := func(path string) filesystemCacheKey {
		t.Helper()
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			t.Fatal(err)
		}
		m.opened()
		defer func() {
			if err := m.close(fd); err != nil {
				t.Error(err)
			}
		}()
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			t.Fatal(err)
		}
		key := filesystemCacheKey{path: path, device: uint64(stat.Dev), inode: stat.Ino}
		if err := c.put(key, fd); err != nil {
			t.Fatal(err)
		}
		return key
	}
	first := put(filepath.Join(root, "d0"))
	borrowed, ok := c.borrow(first)
	if !ok {
		t.Fatal("borrow failed")
	}
	defer func() {
		if borrowed != nil {
			c.release(borrowed)
		}
	}()
	_ = put(filepath.Join(root, "d1"))
	if c.evictions != 0 || len(c.entries) != 1 {
		t.Fatalf("evictions=%d", c.evictions)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(borrowed.fd, &stat); err != nil {
		t.Fatal(err)
	}
	if stat.Ino != first.inode {
		t.Fatal("borrowed descriptor changed identity")
	}
	c.release(borrowed)
	borrowed = nil
	_ = put(filepath.Join(root, "d1"))
	if c.evictions != 1 {
		t.Fatalf("released entry was not evicted: %d", c.evictions)
	}
	if _, hit := c.borrow(first); hit {
		t.Fatal("evicted entry is still cached")
	}
}

func TestParallelFilesystemPinnedParent(t *testing.T) {
	// Document the semantic tradeoff: a renamed parent stays pinned. Its saved
	// path is discovery evidence, not a guarantee about the current namespace.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(root, "parent")
	child := filepath.Join(parent, "child")
	if err := os.MkdirAll(child, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(child, "original"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	seen := false
	_, err = parallelTestWalk(t.Context(), root, 1, 16, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == child {
			if err := os.Rename(parent, parent+"-moved"); err != nil {
				return err
			}
			if err := os.MkdirAll(child, 0o700); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(child, "replacement"), nil, 0o600)
		}
		if path == filepath.Join(child, "replacement") {
			return errors.New("read replacement tree")
		}
		if path == filepath.Join(child, "original") {
			seen = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !seen {
		t.Fatal("did not enumerate pinned original parent")
	}
}
