// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin && kangal_walk_prototype

package orchestration

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// The cache holds at most limit directory descriptors. A worker borrows a dup
// under the mutex, then opens the child outside the mutex. Eviction cannot close
// a descriptor while a worker uses it. No directory read runs under the lock.
// Keys include discovery identity: matching a path alone is insufficient.
type prototypeCacheKey struct {
	path   string
	device uint64
	inode  uint64
}

func prototypeKey(path string, entry filesystemBulkDirEntry) prototypeCacheKey {
	id, ok := filesystemDirectoryIDFromMetadata(entry.metadata)
	if !ok {
		return prototypeCacheKey{}
	}
	return prototypeCacheKey{path: path, device: id.device, inode: id.inode}
}

type prototypeCachedDirectory struct {
	key prototypeCacheKey
	fd  int
}

type prototypeDirectoryCache struct {
	mu                      sync.Mutex
	limit                   int
	entries                 map[prototypeCacheKey]*list.Element
	order                   list.List
	metrics                 *prototypeDescriptors
	hits, misses, evictions int
}

func newPrototypeDirectoryCache(limit int, metrics *prototypeDescriptors) *prototypeDirectoryCache {
	return &prototypeDirectoryCache{limit: limit, entries: make(map[prototypeCacheKey]*list.Element), metrics: metrics}
}

func (c *prototypeDirectoryCache) borrow(key prototypeCacheKey) (int, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		c.misses++
		return -1, false, nil
	}
	fd, err := unix.FcntlInt(uintptr(entry.Value.(prototypeCachedDirectory).fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return -1, true, fmt.Errorf("duplicate cached directory: %w", err)
	}
	c.metrics.opened()
	c.order.MoveToFront(entry)
	c.hits++
	return fd, true, nil
}

func (c *prototypeDirectoryCache) put(key prototypeCacheKey, fd int) error {
	if key.path == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if existing, ok := c.entries[key]; ok {
		c.order.MoveToFront(existing)
		return nil
	}
	if len(c.entries) == c.limit {
		old := c.order.Back()
		value := old.Value.(prototypeCachedDirectory)
		delete(c.entries, value.key)
		c.order.Remove(old)
		c.evictions++
		if err := c.metrics.close(value.fd); err != nil {
			return fmt.Errorf("close evicted directory: %w", err)
		}
	}
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("retain directory: %w", err)
	}
	c.metrics.opened()
	entry := c.order.PushFront(prototypeCachedDirectory{key: key, fd: dup})
	c.entries[key] = entry
	return nil
}

func (c *prototypeDirectoryCache) close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var err error
	for key, entry := range c.entries {
		err = errors.Join(err, c.metrics.close(entry.Value.(prototypeCachedDirectory).fd))
		delete(c.entries, key)
	}
	c.order.Init()
	return err
}

func prototypeOpenCached(root string, anchor int, job prototypeDirectory, m *prototypeDescriptors, cache *prototypeDirectoryCache) (int, error) {
	if cache == nil || job.parent.path == "" {
		return prototypeOpen(root, anchor, job, m)
	}
	if filepath.Dir(job.path) != job.parent.path {
		return -1, fmt.Errorf("cached parent does not match job path")
	}
	parent, found, err := cache.borrow(job.parent)
	if err != nil {
		return -1, err
	}
	if !found {
		return prototypeOpen(root, anchor, job, m)
	}
	// The parent descriptor pins the original directory, as in recursive walking.
	// It does not prove that the original absolute path still names that parent.
	// Open only the direct child and verify its discovery identity before reading.
	fd, openErr := unix.Openat(parent, filepath.Base(job.path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if openErr == nil {
		m.opened()
	}
	closeErr := m.close(parent)
	if openErr != nil {
		return -1, errors.Join(openErr, closeErr)
	}
	if closeErr != nil {
		return -1, errors.Join(closeErr, m.close(fd))
	}
	var stat unix.Stat_t
	if err = unix.Fstat(fd, &stat); err == nil {
		err = validateFilesystemBulkIdentity(job.entry.metadata, stat, "fstat")
	}
	if err != nil {
		return -1, errors.Join(err, m.close(fd))
	}
	return fd, nil
}

func TestPrototypeCacheParity(t *testing.T) {
	shapes := []string{"small"}
	if !testing.Short() {
		shapes = append(shapes, "mixed", "wide", "flat", "deep")
	}
	for _, shape := range shapes {
		t.Run(shape, func(t *testing.T) {
			root := prototypeFixture(t, shape)
			if err := os.Symlink(root, filepath.Join(root, "loop")); err != nil {
				t.Fatal(err)
			}
			prune := ""
			if shape == "small" {
				prune = filepath.Join(root, "d3")
			}
			want := prototypeSnapshot(t, root, 0, prune)
			for _, size := range []int{1, 16} {
				for _, workers := range []int{1, 2, 4} {
					got := prototypeSnapshotWithCache(t, root, workers, size, prune)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("cache=%d workers=%d: metadata or paths differ", size, workers)
					}
				}
			}
		})
	}
}

func TestPrototypeCacheStops(t *testing.T) {
	root := prototypeFixture(t, "small")
	for _, mode := range []string{"cancel", "callback_error"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := errors.New("callback stopped")
			count := 0
			metrics, err := prototypeWalkWithCache(ctx, root, 4, 16, func(_ string, _ fs.DirEntry, err error) error {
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

func TestPrototypeCacheReplacement(t *testing.T) {
	for _, replacement := range []string{"symlink", "directory"} {
		t.Run(replacement, func(t *testing.T) {
			root := prototypeFixture(t, "small")
			target := filepath.Join(root, "d3")
			blocked := false
			metrics, err := prototypeWalkWithCache(t.Context(), root, 4, 16, func(path string, _ fs.DirEntry, walkErr error) error {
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

func TestPrototypeCacheBorrowSurvivesEviction(t *testing.T) {
	root := prototypeFixture(t, "small")
	m := &prototypeDescriptors{}
	c := newPrototypeDirectoryCache(1, m)
	defer func() {
		if err := c.close(); err != nil {
			t.Error(err)
		}
		if m.open.Load() != 0 {
			t.Errorf("leaked descriptors: %d", m.open.Load())
		}
	}()
	put := func(path string) prototypeCacheKey {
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
		key := prototypeCacheKey{path: path, device: uint64(stat.Dev), inode: stat.Ino}
		if err := c.put(key, fd); err != nil {
			t.Fatal(err)
		}
		return key
	}
	first := put(filepath.Join(root, "d0"))
	borrowed, ok, err := c.borrow(first)
	if err != nil || !ok {
		t.Fatalf("borrow failed: %v", err)
	}
	defer func() {
		if err := m.close(borrowed); err != nil {
			t.Error(err)
		}
	}()
	_ = put(filepath.Join(root, "d1"))
	if c.evictions != 1 {
		t.Fatalf("evictions=%d", c.evictions)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(borrowed, &stat); err != nil {
		t.Fatal(err)
	}
	if stat.Ino != first.inode {
		t.Fatal("borrowed descriptor changed identity")
	}
	if _, hit, err := c.borrow(first); hit || err != nil {
		t.Fatalf("evicted entry is still cached: %v", err)
	}
}

func TestPrototypeCachePinnedParent(t *testing.T) {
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
	_, err = prototypeWalkWithCache(t.Context(), root, 1, 16, func(path string, _ fs.DirEntry, err error) error {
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

func TestPrototypeCachePerformance(t *testing.T) {
	prototypePerformance(t, []prototypeVariant{
		{name: "current"},
		{name: "queue4", workers: 4},
		{name: "cache1", workers: 1, cacheSize: 16},
		{name: "cache2", workers: 2, cacheSize: 16},
		{name: "cache4", workers: 4, cacheSize: 16},
	})
}
