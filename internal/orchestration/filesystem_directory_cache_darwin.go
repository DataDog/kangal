// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// The cache holds at most limit directory descriptors. A worker pins an entry
// under the mutex, then opens the child outside the mutex. Eviction only selects
// unpinned entries. No directory read or child open runs under the lock.
// Keys include discovery identity: matching a path alone is insufficient.
type filesystemCacheKey struct {
	path   string
	device uint64
	inode  uint64
}

func filesystemKey(path string, entry filesystemBulkDirEntry) filesystemCacheKey {
	id, ok := filesystemDirectoryIDFromMetadata(entry.metadata)
	if !ok {
		return filesystemCacheKey{}
	}
	return filesystemCacheKey{path: path, device: id.device, inode: id.inode}
}

type filesystemCachedDirectory struct {
	key  filesystemCacheKey
	fd   int
	pins int
}

type filesystemDirectoryCache struct {
	mu                      sync.Mutex
	limit                   int
	closing                 int // removed handles still occupy slots until close returns
	entries                 map[filesystemCacheKey]*list.Element
	order                   list.List
	metrics                 *filesystemDescriptors
	closeEvicted            func(int) error
	hits, misses, evictions int
}

func newFilesystemDirectoryCache(limit int, metrics *filesystemDescriptors) *filesystemDirectoryCache {
	return &filesystemDirectoryCache{
		limit: limit, entries: make(map[filesystemCacheKey]*list.Element),
		metrics: metrics, closeEvicted: metrics.close,
	}
}

func (c *filesystemDirectoryCache) borrow(key filesystemCacheKey) (*filesystemCachedDirectory, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		c.misses++
		return nil, false
	}
	value := entry.Value.(*filesystemCachedDirectory)
	value.pins++
	c.order.MoveToFront(entry)
	c.hits++
	return value, true
}

func (c *filesystemDirectoryCache) release(entry *filesystemCachedDirectory) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry.pins--
}

func (c *filesystemDirectoryCache) put(key filesystemCacheKey, fd int) error {
	if key.path == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if existing, ok := c.entries[key]; ok {
		c.order.MoveToFront(existing)
		return nil
	}
	if len(c.entries)+c.closing == c.limit {
		old := c.order.Back()
		for old != nil && old.Value.(*filesystemCachedDirectory).pins != 0 {
			old = old.Prev()
		}
		if old == nil {
			// A cache optimization must not wait for a busy reader. The entry
			// remains collectable through the safe cache-miss path.
			return nil
		}
		value := old.Value.(*filesystemCachedDirectory)
		delete(c.entries, value.key)
		c.order.Remove(old)
		c.evictions++
		// Reserve the removed handle's slot until close finishes. Other puts
		// must not fill it while the old descriptor is still open. Borrowers
		// and independent evictions can proceed while this close is blocked.
		c.closing++
		c.mu.Unlock()
		err := c.closeEvicted(value.fd)
		c.mu.Lock()
		c.closing--
		if err != nil {
			return fmt.Errorf("close evicted directory: %w", err)
		}
		// Another worker may have retained the same parent while unlocked.
		if existing, ok := c.entries[key]; ok {
			c.order.MoveToFront(existing)
			return nil
		}
	}
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("retain directory: %w", err)
	}
	c.metrics.opened()
	entry := c.order.PushFront(&filesystemCachedDirectory{key: key, fd: dup})
	c.entries[key] = entry
	return nil
}

func (c *filesystemDirectoryCache) close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var err error
	for key, entry := range c.entries {
		value := entry.Value.(*filesystemCachedDirectory)
		if value.pins != 0 {
			err = errors.Join(err, fmt.Errorf("close directory cache with active borrower"))
			continue
		}
		err = errors.Join(err, c.metrics.close(value.fd))
		delete(c.entries, key)
		c.order.Remove(entry)
	}
	return err
}

func filesystemOpenCached(ctx context.Context, root string, anchor int, job filesystemDirectory, m *filesystemDescriptors, cache *filesystemDirectoryCache) (filesystemOpenedDirectory, error) {
	if cause := context.Cause(ctx); cause != nil {
		return filesystemOpenedDirectory{}, cause
	}
	if cache == nil || job.parent.path == "" {
		return filesystemOpen(ctx, root, anchor, job, m)
	}
	if filepath.Dir(job.path) != job.parent.path {
		return filesystemOpenedDirectory{}, fmt.Errorf("cached parent does not match job path")
	}
	parent, found := cache.borrow(job.parent)
	if !found {
		return filesystemOpen(ctx, root, anchor, job, m)
	}
	// The parent descriptor pins the original directory, as in recursive walking.
	// It does not prove that the original absolute path still names that parent.
	// Open only the direct child and verify its discovery identity before reading.
	fd, openErr := unix.Openat(parent.fd, filepath.Base(job.path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if openErr == nil {
		m.opened()
	}
	cache.release(parent)
	if openErr != nil {
		return filesystemOpenedDirectory{}, openErr
	}
	return filesystemCheckOpened(fd, job, m)
}
