// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

// The shared provider owns this bounded reader pool. All discovery callbacks
// run serially on its coordinator; workers only enumerate approved directories.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
)

type filesystemDirectory struct {
	path      string
	entry     filesystemBulkDirEntry
	parent    filesystemCacheKey
	ancestors *filesystemWalkAncestor
}

// Only pending work retains ancestor chains. There is no whole-scan inode set;
// independent aliases can still have different path-based module semantics.
type filesystemWalkAncestor struct {
	key    filesystemCacheKey
	parent *filesystemWalkAncestor
}

type filesystemEvent struct {
	path  string
	entry filesystemBulkDirEntry
	err   error
}

type filesystemBatch struct {
	events    []filesystemEvent
	done      bool
	parent    filesystemCacheKey
	ancestors *filesystemWalkAncestor
}

type filesystemMetrics struct {
	PendingPeak    int
	OpenPeak       int64
	CacheHits      int
	CacheMisses    int
	CacheEvictions int
	StatCalls      int64
}

type filesystemDescriptors struct {
	open      atomic.Int64
	peak      atomic.Int64
	statCalls atomic.Int64
	// Test hooks. A nil hook uses unix.Openat, unix.Fstat or unix.Close.
	openatHook func(int, string, int, uint32) (int, error)
	fstatHook  func(int, *unix.Stat_t) error
	closeHook  func(int) error
}

const filesystemDirectoryOpenFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW

// filesystemEINTRRetries is the largest number of times that the walker
// repeats one system call that a signal interrupted (EINTR). Go sends
// SIGURG to preempt goroutines, and Darwin can then end an open or a stat
// with EINTR. The caller gets the error when the retries are used up or the
// context stops.
const filesystemEINTRRetries = 100

// stat retries an fstat that a signal interrupted (filesystemEINTRRetries).
// The retry check runs only after EINTR.
func (m *filesystemDescriptors) stat(ctx context.Context, fd int, stat *unix.Stat_t) error {
	m.statCalls.Add(1)
	err := m.fstat(fd, stat)
	for attempt := 0; err == unix.EINTR && attempt < filesystemEINTRRetries && context.Cause(ctx) == nil; attempt++ {
		err = m.fstat(fd, stat)
	}
	return err
}

func (m *filesystemDescriptors) fstat(fd int, stat *unix.Stat_t) error {
	if m.fstatHook != nil {
		return m.fstatHook(fd, stat)
	}
	return unix.Fstat(fd, stat)
}

func (m *filesystemDescriptors) openat(dirfd int, name string) (int, error) {
	if m.openatHook != nil {
		return m.openatHook(dirfd, name, filesystemDirectoryOpenFlags, 0)
	}
	return unix.Openat(dirfd, name, filesystemDirectoryOpenFlags, 0)
}

// openDirectoryAt opens the directory name below dirfd without following a
// symbolic link. It retries an open that a signal interrupted
// (filesystemEINTRRetries). The retry check runs only after EINTR.
func (m *filesystemDescriptors) openDirectoryAt(ctx context.Context, dirfd int, name string) (int, error) {
	fd, err := m.openat(dirfd, name)
	for attempt := 0; err == unix.EINTR && attempt < filesystemEINTRRetries && context.Cause(ctx) == nil; attempt++ {
		fd, err = m.openat(dirfd, name)
	}
	return fd, err
}

// filesystemDirectoryOpenError marks a failed open or fstat of a directory
// before its listing starts. Only such an error can mean that macOS protects
// the directory; an error in the middle of a listing loses entries. It is
// made only on the failure path.
type filesystemDirectoryOpenError struct{ err error }

func (e *filesystemDirectoryOpenError) Error() string { return e.err.Error() }
func (e *filesystemDirectoryOpenError) Unwrap() error { return e.err }

type filesystemOpenedDirectory struct {
	fd  int
	key filesystemCacheKey
}

func filesystemCheckOpened(ctx context.Context, fd int, job filesystemDirectory, m *filesystemDescriptors) (filesystemOpenedDirectory, error) {
	var stat unix.Stat_t
	err := m.stat(ctx, fd, &stat)
	// Directory type is already known from bulk metadata. Compare an inode
	// when available; otherwise keep the opened identity for cache/cycle checks
	// without inventing a bulk value or dropping the subtree. Classification
	// fallback remains stricter because it combines two metadata observations.
	if err == nil && (job.entry.transition || job.entry.metadata.Has(collection.FilesystemMetadataInode)) {
		err = validateFilesystemEntryIdentity(job.entry, stat, "fstat")
	}
	if err != nil {
		return filesystemOpenedDirectory{}, errors.Join(err, m.close(fd))
	}
	return filesystemOpenedDirectory{fd: fd, key: filesystemCacheKey{path: job.path, device: uint64(stat.Dev), inode: stat.Ino}}, nil
}

func (m *filesystemDescriptors) opened() {
	n := m.open.Add(1)
	for old := m.peak.Load(); n > old; old = m.peak.Load() {
		if m.peak.CompareAndSwap(old, n) {
			break
		}
	}
}

func (m *filesystemDescriptors) close(fd int) error {
	var err error
	if m.closeHook != nil {
		err = m.closeHook(fd)
	} else {
		err = unix.Close(fd)
	}
	m.open.Add(-1)
	// Never retry close. Darwin releases the descriptor before close returns
	// EINTR, and another worker can get the same number at once. A second
	// close could close that worker's directory.
	if err == unix.EINTR {
		return nil
	}
	return err
}

// Reopen through no-follow component opens, starting at the pinned scan root.
// Check the final descriptor against discovery. Intermediate ancestors are not
// re-statted: avoiding those queries is a deliberate live-collection tradeoff,
// not a guarantee that the complete path still has its discovery identity.
// This intentionally pays for path validation rather than benchmarking an unsafe
// absolute-path Open whose intermediate components could be symlinks.
func filesystemOpen(ctx context.Context, root string, anchor int, job filesystemDirectory, m *filesystemDescriptors) (filesystemOpenedDirectory, error) {
	rel, err := filepath.Rel(root, job.path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return filesystemOpenedDirectory{}, fmt.Errorf("invalid relative directory %q", job.path)
	}
	if rel == "." {
		// Duplicate the pinned root rather than reopen its pathname. This is
		// the same verified object and needs no second identity query.
		fd, err := unix.FcntlInt(uintptr(anchor), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return filesystemOpenedDirectory{}, err
		}
		m.opened()
		return filesystemOpenedDirectory{fd: fd, key: filesystemKey(root, job.entry)}, nil
	}
	fd := anchor
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if cause := context.Cause(ctx); cause != nil {
			if fd != anchor {
				cause = errors.Join(cause, m.close(fd))
			}
			return filesystemOpenedDirectory{}, cause
		}
		next, openErr := m.openDirectoryAt(ctx, fd, part)
		if openErr == nil {
			m.opened()
		}
		if fd != anchor {
			if closeErr := m.close(fd); closeErr != nil {
				if openErr == nil {
					closeErr = errors.Join(closeErr, m.close(next))
				}
				return filesystemOpenedDirectory{}, errors.Join(openErr, closeErr)
			}
		}
		if openErr != nil {
			return filesystemOpenedDirectory{}, openErr
		}
		fd = next
	}
	return filesystemCheckOpened(ctx, fd, job, m)
}

type filesystemWalkOptions struct {
	// Admission is a read-only scope check, not a module callback. Nil admits
	// all paths. Source routing and counters remain on the coordinator.
	admitTransition   func(string) bool
	observeTransition func(context.Context, int, filesystemBulkDirEntry) (filesystemBulkDirEntry, error)
	// Test hooks for the directory descriptors. Nil uses unix.Openat,
	// unix.Fstat and unix.Close.
	openat  func(int, string, int, uint32) (int, error)
	fstat   func(int, *unix.Stat_t) error
	closeFD func(int) error
}

func filesystemScan(ctx context.Context, root string, anchor int, job filesystemDirectory, buffer []byte, publish func(*filesystemBatch) bool, pool *sync.Pool, m *filesystemDescriptors, cache *filesystemDirectoryCache, read filesystemBulkReader, options filesystemWalkOptions) {
	batch := pool.Get().(*filesystemBatch)
	var current *filesystemWalkAncestor
	flush := func(done bool) bool {
		batch.done = done
		batch.ancestors = current
		if current != nil {
			batch.parent = current.key
		}
		if publish(batch) {
			if !done {
				batch = pool.Get().(*filesystemBatch)
			}
			return true
		}
		return false
	}
	emit := func(e filesystemEvent) error {
		batch.events = append(batch.events, e)
		if len(batch.events) == cap(batch.events) && !flush(false) {
			return context.Cause(ctx)
		}
		return nil
	}
	opened, err := filesystemOpenCached(ctx, root, anchor, job, m, cache)
	if err != nil {
		err = &filesystemDirectoryOpenError{err: err}
		batch.events = append(batch.events, filesystemEvent{path: job.path, entry: job.entry, err: err})
		flush(true)
		return
	}
	fd, key := opened.fd, opened.key
	err = filesystemAncestorCycle(key, job.ancestors)
	if err != nil {
		batch.events = append(batch.events, filesystemEvent{path: job.path, entry: job.entry, err: errors.Join(err, m.close(fd))})
		flush(true)
		return
	}
	current = &filesystemWalkAncestor{key: key, parent: job.ancestors}
	cacheAttempted := false
	for context.Cause(ctx) == nil {
		n, readErr := read(fd, filesystemBulkCommonAttributes, filesystemBulkDirectoryAttributes, filesystemBulkFileAttributes, buffer, filesystemBulkOptions)
		if errors.Is(readErr, unix.EINTR) {
			continue
		}
		if readErr != nil {
			_ = emit(filesystemEvent{path: job.path, entry: job.entry, err: readErr})
			break
		}
		if n == 0 {
			break
		}
		parseErr := visitFilesystemBulkEntries(buffer, n, func(e filesystemBulkDirEntry) error {
			path := filepath.Join(job.path, e.Name())
			classified, classifyErr := classifyFilesystemBulkEntry(ctx, fd, e)
			if classifyErr == nil && classified.transition &&
				(options.admitTransition == nil || options.admitTransition(path)) {
				classified, classifyErr = options.observeTransition(ctx, fd, classified)
				if classifyErr != nil {
					classified, classifyErr = filesystemBulkEntryClassificationError(classified, classifyErr)
				}
			}
			// Cache only directories that have child directories. Empty or file-only
			// leaves must not evict parent handles that queued work can reuse.
			if cache != nil && classified.IsDir() && !cacheAttempted {
				cacheAttempted = true
				if err := cache.put(current.key, fd); err != nil {
					if err := emit(filesystemEvent{path: job.path, entry: job.entry, err: err}); err != nil {
						return err
					}
				}
			}
			// One delivery carries the partial observation and its classification
			// error, so the timeline emits the entry once plus a coverage error.
			return emit(filesystemEvent{path: path, entry: classified, err: classifyErr})
		}, func(err error) error {
			return emit(filesystemEvent{path: job.path, entry: job.entry, err: fmt.Errorf("getattrlistbulk result for %q: %w", job.path, err)})
		})
		if parseErr != nil {
			if context.Cause(ctx) != nil {
				break
			}
			var framingErr *filesystemBulkFramingError
			if errors.As(parseErr, &framingErr) {
				parseErr = fmt.Errorf("getattrlistbulk result for %q discarded %d record(s) from a malformed batch: %w", job.path, n-framingErr.recordIndex, parseErr)
			}
			if err := emit(filesystemEvent{path: job.path, entry: job.entry, err: parseErr}); err != nil {
				break
			}
		}
	}
	if err := m.close(fd); err != nil {
		batch.events = append(batch.events, filesystemEvent{path: job.path, entry: job.entry, err: err})
	}
	flush(true)
}

func filesystemWalkWithCache(ctx context.Context, root string, workers, cacheSize int, fn fs.WalkDirFunc, read filesystemBulkReader) (metrics filesystemMetrics, retErr error) {
	return filesystemWalkWithOptions(ctx, root, workers, cacheSize, fn, read, filesystemWalkOptions{})
}

func filesystemWalkWithOptions(ctx context.Context, root string, workers, cacheSize int, fn fs.WalkDirFunc, read filesystemBulkReader, options filesystemWalkOptions) (metrics filesystemMetrics, retErr error) {
	if workers < 1 || cacheSize < 0 || fn == nil || read == nil {
		return metrics, fmt.Errorf("positive worker count, nonnegative cache capacity, callback and bulk reader required")
	}
	if err := context.Cause(ctx); err != nil {
		return metrics, err
	}
	if options.observeTransition == nil {
		options.observeTransition = filesystemCaptureTransition
	}
	if err := validateFilesystemRoot(root); err != nil {
		return metrics, err
	}
	// Do not return atomics after use; the returned value contains scalar metrics only.
	m := &filesystemDescriptors{openatHook: options.openat, fstatHook: options.fstat, closeHook: options.closeFD}
	var cache *filesystemDirectoryCache
	anchor, err := filesystemOpenRoot(ctx, root)
	if err != nil {
		return metrics, normalizeFilesystemWalkCallbackError(root, true, fn(root, nil, err))
	}
	m.opened()
	defer func() {
		if cache != nil {
			metrics.CacheHits, metrics.CacheMisses, metrics.CacheEvictions = cache.hits, cache.misses, cache.evictions
			retErr = errors.Join(retErr, cache.close())
		}
		retErr = errors.Join(retErr, m.close(anchor))
		metrics.OpenPeak = m.peak.Load()
		metrics.StatCalls = m.statCalls.Load()
		if m.open.Load() != 0 {
			retErr = errors.Join(retErr, fmt.Errorf("filesystem leaked directory descriptors"))
		}
	}()
	var stat unix.Stat_t
	if err := m.stat(ctx, anchor, &stat); err != nil {
		return metrics, normalizeFilesystemWalkCallbackError(root, true, fn(root, nil, err))
	}
	metadata, err := filesystemMetadataFromStat(stat, "fstat")
	if err != nil {
		return metrics, err
	}
	entry := filesystemBulkDirEntry{name: filepath.Base(root), entryType: filesystemModeFromUnix(stat.Mode), metadata: metadata}
	if cacheSize > 0 {
		cache = newFilesystemDirectoryCache(cacheSize, m)
	}
	if err := fn(root, entry, nil); err != nil {
		if errors.Is(err, fs.SkipDir) {
			return metrics, nil
		}
		return metrics, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan filesystemDirectory)
	results := make(chan *filesystemBatch, workers*2)
	pool := &sync.Pool{New: func() any { return &filesystemBatch{events: make([]filesystemEvent, 0, 128)} }}
	pending := []filesystemDirectory{{path: root, entry: entry}}
	consume := func(result *filesystemBatch) error {
		for _, event := range result.events {
			if cause := context.Cause(ctx); cause != nil {
				return cause
			}
			err := fn(event.path, event.entry, event.err)
			if errors.Is(err, fs.SkipDir) && event.entry.IsDir() {
				continue
			}
			if err != nil {
				return err
			}
			if event.err == nil && event.entry.IsDir() {
				pending = append(pending, filesystemDirectory{path: event.path, entry: event.entry, parent: result.parent, ancestors: result.ancestors})
			}
		}
		clear(result.events)
		result.events = result.events[:0]
		result.done = false
		result.parent = filesystemCacheKey{}
		result.ancestors = nil
		pool.Put(result)
		return nil
	}
	if workers == 1 {
		buffer := make([]byte, filesystemBulkBufferBytes)
		var callbackErr error
		publish := func(batch *filesystemBatch) bool {
			if callbackErr == nil {
				callbackErr = consume(batch)
			}
			if callbackErr != nil {
				cancel()
				return false
			}
			return true
		}
		for len(pending) > 0 && context.Cause(ctx) == nil {
			metrics.PendingPeak = max(metrics.PendingPeak, len(pending))
			job := pending[len(pending)-1]
			pending[len(pending)-1] = filesystemDirectory{}
			pending = pending[:len(pending)-1]
			filesystemScan(ctx, root, anchor, job, buffer, publish, pool, m, cache, read, options)
		}
		return metrics, errors.Join(callbackErr, context.Cause(ctx))
	}
	publish := func(batch *filesystemBatch) bool {
		select {
		case results <- batch:
			return true
		case <-ctx.Done():
			return false
		}
	}
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			buffer := make([]byte, filesystemBulkBufferBytes)
			for {
				select {
				case <-ctx.Done():
					return
				case job, ok := <-jobs:
					if !ok {
						return
					}
					filesystemScan(ctx, root, anchor, job, buffer, publish, pool, m, cache, read, options)
				}
			}
		})
	}
	defer func() { cancel(); close(jobs); wg.Wait() }()
	active := 0
	for len(pending) > 0 || active > 0 {
		metrics.PendingPeak = max(metrics.PendingPeak, len(pending))
		var out chan filesystemDirectory
		var next filesystemDirectory
		if len(pending) > 0 {
			out = jobs
			next = pending[len(pending)-1]
		}
		select {
		case <-ctx.Done():
			return metrics, context.Cause(ctx)
		case out <- next:
			pending[len(pending)-1] = filesystemDirectory{}
			pending = pending[:len(pending)-1]
			active++
		case result := <-results:
			if result.done {
				active--
			}
			if err := consume(result); err != nil {
				return metrics, err
			}
		}
	}
	// The final empty result can win the select when cancellation is also
	// ready. Do not report success merely because it completed the job count.
	return metrics, context.Cause(ctx)
}

// filesystemOpenRoot opens the walk root without following a final symbolic
// link. It retries an open that a signal interrupted (filesystemEINTRRetries).
func filesystemOpenRoot(ctx context.Context, root string) (int, error) {
	fd, err := unix.Open(root, filesystemDirectoryOpenFlags, 0)
	for attempt := 0; err == unix.EINTR && attempt < filesystemEINTRRetries && context.Cause(ctx) == nil; attempt++ {
		fd, err = unix.Open(root, filesystemDirectoryOpenFlags, 0)
	}
	return fd, err
}

func filesystemAncestorCycle(key filesystemCacheKey, ancestors *filesystemWalkAncestor) error {
	for ancestor := ancestors; ancestor != nil; ancestor = ancestor.parent {
		if key.device == ancestor.key.device && key.inode == ancestor.key.inode {
			return fmt.Errorf("directory %q repeats ancestor %q (device %d, inode %d); subtree not entered", key.path, ancestor.key.path, key.device, key.inode)
		}
	}
	return nil
}

const (
	filesystemDirectoryWorkers       = 4
	filesystemDirectoryCacheCapacity = 16
)

func parallelFilesystemWalkDir(ctx context.Context, root string, fn fs.WalkDirFunc) error {
	return parallelFilesystemWalkDirWithOptions(ctx, root, fn, filesystemWalkOptions{})
}

func parallelFilesystemWalkDirWithOptions(ctx context.Context, root string, fn fs.WalkDirFunc, options filesystemWalkOptions) error {
	started := time.Now()
	stats, err := filesystemWalkWithOptions(ctx, root, filesystemDirectoryWorkers, filesystemDirectoryCacheCapacity, fn, darwinGetattrlistbulk, options)
	log.Debug().Str("source", "filesystem").Str("root", root).
		Int("directory_readers", filesystemDirectoryWorkers).
		Int("directory_cache_capacity", filesystemDirectoryCacheCapacity).
		Int("directory_cache_hits", stats.CacheHits).Int("directory_cache_misses", stats.CacheMisses).
		Int("directory_cache_evictions", stats.CacheEvictions).
		Int64("directory_stat_calls", stats.StatCalls).
		Int("pending_directories_peak", stats.PendingPeak).Int64("directory_descriptors_peak", stats.OpenPeak).
		Dur("duration", time.Since(started)).Err(err).Msg("filesystem partition walk finished")
	return err
}
