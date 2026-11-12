// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Keep source handles separate from cache-owned duplicates so the test can
// count retained handles while close is deliberately blocked.
func filesystemCacheTestDirectory(t *testing.T, m *filesystemDescriptors, root, name string) (filesystemCacheKey, int) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	m.opened()
	t.Cleanup(func() {
		if err := m.close(fd); err != nil {
			t.Error(err)
		}
	})
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		t.Fatal(err)
	}
	return filesystemCacheKey{path: path, device: uint64(stat.Dev), inode: stat.Ino}, fd
}

func TestFilesystemCacheEvictionDescriptorBound(t *testing.T) {
	for _, sameKey := range []bool{false, true} {
		t.Run(fmt.Sprintf("same_key_%v", sameKey), func(t *testing.T) {
			root := t.TempDir()
			m := &filesystemDescriptors{}
			c := newFilesystemDirectoryCache(filesystemDirectoryCacheCapacity, m)
			t.Cleanup(func() {
				if err := c.close(); err != nil {
					t.Error(err)
				}
				if got := m.open.Load(); got != 0 {
					t.Errorf("leaked %d descriptors", got)
				}
			})
			var pinned []*filesystemCachedDirectory
			t.Cleanup(func() {
				for _, entry := range pinned {
					c.release(entry)
				}
			})
			for i := range c.limit {
				key, fd := filesystemCacheTestDirectory(t, m, root, fmt.Sprintf("cached-%d", i))
				if err := c.put(key, fd); err != nil {
					t.Fatal(err)
				}
				if i >= filesystemDirectoryWorkers {
					entry, ok := c.borrow(key)
					if !ok {
						t.Fatal("cannot pin cached parent")
					}
					pinned = append(pinned, entry)
				}
			}
			keys := make([]filesystemCacheKey, filesystemDirectoryWorkers)
			fds := make([]int, filesystemDirectoryWorkers)
			for i := range keys {
				keys[i], fds[i] = filesystemCacheTestDirectory(t, m, root, fmt.Sprintf("replacement-%d", i))
				if sameKey && i > 0 {
					keys[i], fds[i] = keys[0], fds[0]
				}
			}
			extraKey, extraFD := filesystemCacheTestDirectory(t, m, root, "extra")
			sourceHandles := m.open.Load() - int64(c.limit)
			started := make(chan struct{}, filesystemDirectoryWorkers)
			release := make(chan struct{})
			c.closeEvicted = func(fd int) error {
				started <- struct{}{}
				<-release
				return m.close(fd)
			}
			var wg sync.WaitGroup
			var releaseOnce sync.Once
			t.Cleanup(func() {
				releaseOnce.Do(func() { close(release) })
				wg.Wait()
			})
			results := make(chan error, filesystemDirectoryWorkers)
			for i := range keys {
				wg.Go(func() { results <- c.put(keys[i], fds[i]) })
			}
			// All evictions must reach close independently. Closing under the
			// cache lock would leave the other workers unable to progress.
			for range keys {
				select {
				case <-started:
				case <-time.After(5 * time.Second):
					t.Fatal("concurrent cache evictions blocked each other")
				}
			}
			if got := m.open.Load() - sourceHandles; got > int64(c.limit) {
				t.Fatalf("cache owns %d open handles during eviction, limit %d", got, c.limit)
			}
			// Occupied closing slots and pinned entries must skip an optional
			// insertion without waiting, while cached parents remain usable.
			progress := make(chan error, 1)
			wg.Go(func() {
				entry, ok := c.borrow(pinned[0].key)
				if !ok {
					progress <- errors.New("cached parent unavailable during close")
					return
				}
				c.release(entry)
				progress <- c.put(extraKey, extraFD)
			})
			select {
			case err := <-progress:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("cache user waited for an unrelated close")
			}
			releaseOnce.Do(func() { close(release) })
			wg.Wait()
			if c.closing != 0 {
				t.Fatalf("closing slots left after workers joined: %d", c.closing)
			}
			for range keys {
				if err := <-results; err != nil {
					t.Fatal(err)
				}
			}
			want := c.limit
			if sameKey {
				want -= filesystemDirectoryWorkers - 1
			}
			if len(c.entries) != want || m.open.Load()-sourceHandles != int64(want) {
				t.Fatalf("cache entries=%d open handles=%d, want %d", len(c.entries), m.open.Load()-sourceHandles, want)
			}
			if got := m.peak.Load() - sourceHandles; got > int64(c.limit) {
				t.Fatalf("cache descriptor peak=%d, limit %d", got, c.limit)
			}
		})
	}
}

func TestFilesystemCacheEvictionCloseError(t *testing.T) {
	root := t.TempDir()
	m := &filesystemDescriptors{}
	c := newFilesystemDirectoryCache(1, m)
	t.Cleanup(func() {
		if err := c.close(); err != nil {
			t.Error(err)
		}
		if got := m.open.Load(); got != 0 {
			t.Errorf("leaked %d descriptors", got)
		}
	})
	first, firstFD := filesystemCacheTestDirectory(t, m, root, "first")
	second, secondFD := filesystemCacheTestDirectory(t, m, root, "second")
	if err := c.put(first, firstFD); err != nil {
		t.Fatal(err)
	}
	want := errors.New("fixture close failure")
	c.closeEvicted = func(fd int) error {
		return errors.Join(m.close(fd), want)
	}
	if err := c.put(second, secondFD); !errors.Is(err, want) {
		t.Fatalf("eviction error=%v, want %v", err, want)
	}
	if c.closing != 0 || len(c.entries) != 0 {
		t.Fatalf("failed eviction left closing=%d entries=%d", c.closing, len(c.entries))
	}
	if err := c.put(second, secondFD); err != nil {
		t.Fatalf("retry after close failure: %v", err)
	}
	if got := m.open.Load(); got != 3 {
		t.Fatalf("open handles=%d, want two sources plus one cache entry", got)
	}
}
