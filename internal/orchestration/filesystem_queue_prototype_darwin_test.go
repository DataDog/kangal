// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin && kangal_walk_prototype

package orchestration

// This experiment is compiled only with -tags kangal_walk_prototype. It changes
// no production code. The queue owns directory discovery; workers only enumerate
// directories, and all WalkDir callbacks run on the coordinator goroutine.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/bulkattr"
)

type prototypeDirectory struct {
	path   string
	entry  filesystemBulkDirEntry
	parent prototypeCacheKey
}

type prototypeEvent struct {
	path  string
	entry filesystemBulkDirEntry
	err   error
}

type prototypeBatch struct {
	events []prototypeEvent
	done   bool
	parent prototypeCacheKey
}

type prototypeMetrics struct {
	PendingPeak    int
	OpenPeak       int64
	CacheHits      int
	CacheMisses    int
	CacheEvictions int
}

type prototypeDescriptors struct {
	open atomic.Int64
	peak atomic.Int64
}

func (m *prototypeDescriptors) opened() {
	n := m.open.Add(1)
	for old := m.peak.Load(); n > old; old = m.peak.Load() {
		if m.peak.CompareAndSwap(old, n) {
			break
		}
	}
}

func (m *prototypeDescriptors) close(fd int) error {
	err := unix.Close(fd)
	m.open.Add(-1)
	return err
}

// Reopen through no-follow component opens, starting at the pinned scan root.
// Checking the final descriptor against discovery catches directory replacement.
// This intentionally pays for path validation rather than benchmarking an unsafe
// absolute-path Open whose intermediate components could be symlinks.
func prototypeOpen(root string, anchor int, job prototypeDirectory, m *prototypeDescriptors) (int, error) {
	rel, err := filepath.Rel(root, job.path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return -1, fmt.Errorf("invalid relative directory %q", job.path)
	}
	fd := anchor
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		next, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr == nil {
			m.opened()
		}
		if fd != anchor {
			if closeErr := m.close(fd); closeErr != nil {
				if openErr == nil {
					closeErr = errors.Join(closeErr, m.close(next))
				}
				return -1, errors.Join(openErr, closeErr)
			}
		}
		if openErr != nil {
			return -1, openErr
		}
		fd = next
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

func prototypeScan(ctx context.Context, root string, anchor int, job prototypeDirectory, buffer []byte, results chan<- *prototypeBatch, pool *sync.Pool, m *prototypeDescriptors, cache *prototypeDirectoryCache) {
	batch := pool.Get().(*prototypeBatch)
	flush := func(done bool) bool {
		batch.done = done
		batch.parent = prototypeKey(job.path, job.entry)
		select {
		case results <- batch:
			if !done {
				batch = pool.Get().(*prototypeBatch)
			}
			return true
		case <-ctx.Done():
			return false
		}
	}
	emit := func(e prototypeEvent) error {
		batch.events = append(batch.events, e)
		if len(batch.events) == cap(batch.events) && !flush(false) {
			return context.Cause(ctx)
		}
		return nil
	}
	fd, err := prototypeOpenCached(root, anchor, job, m, cache)
	if err != nil {
		batch.events = append(batch.events, prototypeEvent{path: job.path, entry: job.entry, err: err})
		flush(true)
		return
	}
	cacheAttempted := false
	for context.Cause(ctx) == nil {
		n, readErr := bulkattr.Getattrlistbulk(fd, filesystemBulkCommonAttributes, filesystemBulkDirectoryAttributes, filesystemBulkFileAttributes, buffer, filesystemBulkOptions)
		if errors.Is(readErr, unix.EINTR) {
			continue
		}
		if readErr != nil {
			_ = emit(prototypeEvent{path: job.path, entry: job.entry, err: readErr})
			break
		}
		if n == 0 {
			break
		}
		parseErr := visitFilesystemBulkEntries(buffer, n, func(e filesystemBulkDirEntry) error {
			path := filepath.Join(job.path, e.Name())
			classified, classifyErr := classifyFilesystemBulkEntry(t.Context(), fd, e)
			// Cache only directories that have child directories. Empty or file-only
			// leaves must not evict parent handles that queued work can reuse.
			if cache != nil && classified.IsDir() && !cacheAttempted {
				cacheAttempted = true
				if err := cache.put(prototypeKey(job.path, job.entry), fd); err != nil {
					if err := emit(prototypeEvent{path: job.path, entry: job.entry, err: err}); err != nil {
						return err
					}
				}
			}
			return emit(prototypeEvent{path: path, entry: classified, err: classifyErr})
		}, func(err error) error {
			return emit(prototypeEvent{path: job.path, entry: job.entry, err: err})
		})
		if parseErr != nil {
			if context.Cause(ctx) != nil {
				break
			}
			if err := emit(prototypeEvent{path: job.path, entry: job.entry, err: parseErr}); err != nil {
				break
			}
		}
	}
	if err := m.close(fd); err != nil {
		batch.events = append(batch.events, prototypeEvent{path: job.path, entry: job.entry, err: err})
	}
	flush(true)
}

func prototypeQueuedWalk(ctx context.Context, root string, workers int, fn fs.WalkDirFunc) (metrics prototypeMetrics, retErr error) {
	return prototypeWalkWithCache(ctx, root, workers, 0, fn)
}

func prototypeWalkWithCache(ctx context.Context, root string, workers, cacheSize int, fn fs.WalkDirFunc) (metrics prototypeMetrics, retErr error) {
	if workers < 1 || fn == nil {
		return metrics, fmt.Errorf("positive worker count and callback required")
	}
	if err := context.Cause(ctx); err != nil {
		return metrics, err
	}
	// Do not return atomics after use; the returned value contains scalar metrics only.
	m := &prototypeDescriptors{}
	var cache *prototypeDirectoryCache
	anchor, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return metrics, fn(root, nil, err)
	}
	m.opened()
	defer func() {
		if cache != nil {
			metrics.CacheHits, metrics.CacheMisses, metrics.CacheEvictions = cache.hits, cache.misses, cache.evictions
			retErr = errors.Join(retErr, cache.close())
		}
		retErr = errors.Join(retErr, m.close(anchor))
		metrics.OpenPeak = m.peak.Load()
		if m.open.Load() != 0 {
			retErr = errors.Join(retErr, fmt.Errorf("prototype leaked directory descriptors"))
		}
	}()
	var stat unix.Stat_t
	if err := unix.Fstat(anchor, &stat); err != nil {
		return metrics, err
	}
	metadata, err := filesystemMetadataFromStat(stat, "fstat")
	if err != nil {
		return metrics, err
	}
	entry := filesystemBulkDirEntry{name: filepath.Base(root), entryType: filesystemModeFromUnix(stat.Mode), metadata: metadata}
	if cacheSize > 0 {
		cache = newPrototypeDirectoryCache(cacheSize, m)
	}
	if err := fn(root, entry, nil); err != nil {
		if errors.Is(err, fs.SkipDir) {
			return metrics, nil
		}
		return metrics, err
	}
	ctx, cancel := context.WithCancel(ctx)
	jobs := make(chan prototypeDirectory)
	results := make(chan *prototypeBatch, workers*2)
	pool := &sync.Pool{New: func() any { return &prototypeBatch{events: make([]prototypeEvent, 0, 128)} }}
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
					prototypeScan(ctx, root, anchor, job, buffer, results, pool, m, cache)
				}
			}
		})
	}
	defer func() { cancel(); close(jobs); wg.Wait() }()
	pending := []prototypeDirectory{{path: root, entry: entry}}
	active := 0
	for len(pending) > 0 || active > 0 {
		metrics.PendingPeak = max(metrics.PendingPeak, len(pending))
		var out chan prototypeDirectory
		var next prototypeDirectory
		if len(pending) > 0 {
			out = jobs
			next = pending[len(pending)-1]
		}
		select {
		case <-ctx.Done():
			return metrics, context.Cause(ctx)
		case out <- next:
			pending[len(pending)-1] = prototypeDirectory{}
			pending = pending[:len(pending)-1]
			active++
		case result := <-results:
			for _, event := range result.events {
				if context.Cause(ctx) != nil {
					return metrics, context.Cause(ctx)
				}
				err := fn(event.path, event.entry, event.err)
				if errors.Is(err, fs.SkipDir) && event.entry.IsDir() {
					continue
				}
				if err != nil {
					return metrics, err
				}
				if event.err == nil && event.entry.IsDir() {
					pending = append(pending, prototypeDirectory{path: event.path, entry: event.entry, parent: result.parent})
				}
			}
			if result.done {
				active--
			}
			clear(result.events)
			result.events = result.events[:0]
			result.done = false
			result.parent = prototypeCacheKey{}
			pool.Put(result)
		}
	}
	return metrics, nil
}

func prototypeFixture(t *testing.T, shape string) string {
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
func prototypeSnapshot(t *testing.T, root string, workers int, prune string) map[string]any {
	t.Helper()
	return prototypeSnapshotWithCache(t, root, workers, 0, prune)
}

func prototypeSnapshotWithCache(t *testing.T, root string, workers, cacheSize int, prune string) map[string]any {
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
		var metrics prototypeMetrics
		metrics, err = prototypeWalkWithCache(t.Context(), root, workers, cacheSize, fn)
		if metrics.OpenPeak > int64(1+workers*2+cacheSize) {
			t.Fatalf("descriptor bound exceeded: %d", metrics.OpenPeak)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestPrototypeQueueParity(t *testing.T) {
	root := prototypeFixture(t, "small")
	if err := os.Symlink(root, filepath.Join(root, "loop")); err != nil {
		t.Fatal(err)
	}
	for _, prune := range []string{"", filepath.Join(root, "d3")} {
		want := prototypeSnapshot(t, root, 0, prune)
		for _, workers := range []int{1, 2, 4} {
			got := prototypeSnapshot(t, root, workers, prune)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%d workers: evidence differs (got %d, want %d)", workers, len(got), len(want))
			}
		}
	}
}

func TestPrototypeQueueStops(t *testing.T) {
	root := prototypeFixture(t, "small")
	for _, mode := range []string{"cancel", "callback_error"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := errors.New("callback stopped")
			count := 0
			_, err := prototypeQueuedWalk(ctx, root, 4, func(_ string, _ fs.DirEntry, err error) error {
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
		})
	}
}

func TestPrototypeQueueShapeParity(t *testing.T) {
	if testing.Short() {
		t.Skip("large fixture comparison")
	}
	for _, shape := range []string{"mixed", "wide", "flat", "deep"} {
		t.Run(shape, func(t *testing.T) {
			root := prototypeFixture(t, shape)
			want := prototypeSnapshot(t, root, 0, "")
			for _, workers := range []int{1, 2, 4} {
				got := prototypeSnapshot(t, root, workers, "")
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("%d readers: metadata or paths differ", workers)
				}
			}
		})
	}
}

func TestPrototypeQueueSafeReopen(t *testing.T) {
	root := prototypeFixture(t, "small")
	target := filepath.Join(root, "d3")
	blocked := false
	_, err := prototypeQueuedWalk(t.Context(), root, 4, func(path string, e fs.DirEntry, walkErr error) error {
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
			return os.Symlink(target+"-moved", target)
		}
		if strings.HasPrefix(path, target+"/") {
			return fmt.Errorf("followed replacement symlink: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !blocked {
		t.Fatal("replacement directory was not reported")
	}
}

func TestPrototypeWalkPerformance(t *testing.T) {
	prototypePerformance(t, []prototypeVariant{{name: "current"}, {name: "queue1", workers: 1}, {name: "queue2", workers: 2}, {name: "queue4", workers: 4}})
}

type prototypeVariant struct {
	name      string
	workers   int
	cacheSize int
}

func prototypePerformance(t *testing.T, variants []prototypeVariant) {
	t.Helper()
	if testing.Short() {
		t.Skip("performance experiment")
	}
	for _, shape := range []string{"mixed", "wide", "flat", "deep", "repository"} {
		t.Run(shape, func(t *testing.T) {
			var root string
			if shape == "repository" {
				var err error
				root, err = filepath.Abs("../..")
				if err != nil {
					t.Fatal(err)
				}
			} else {
				root = prototypeFixture(t, shape)
			}
			counts := make(map[string]int)
			for round := range 6 {
				// Rotate order. Round zero is a warm-up, excluded from analysis.
				order := append(slices.Clone(variants[round%len(variants):]), variants[:round%len(variants)]...)
				for _, variant := range order {
					workers := variant.workers
					runtime.GC()
					var before, after runtime.MemStats
					var cpuBefore, cpuAfter unix.Rusage
					runtime.ReadMemStats(&before)
					if err := unix.Getrusage(unix.RUSAGE_SELF, &cpuBefore); err != nil {
						t.Fatal(err)
					}
					count, dirs := 0, 0
					fn := func(path string, e fs.DirEntry, err error) error {
						if err != nil {
							return err
						}
						count++
						if e.IsDir() {
							dirs++
						}
						if e.IsDir() && e.Name() == ".git" {
							return fs.SkipDir
						}
						return nil
					}
					started := time.Now()
					var metrics prototypeMetrics
					var err error
					if workers == 0 {
						err = getattrlistbulkWalkDir(root, fn)
					} else if strings.HasPrefix(variant.name, "integrated") {
						var stats filesystemMetrics
						stats, err = filesystemWalkWithCache(t.Context(), root, workers, variant.cacheSize, fn, bulkattr.Getattrlistbulk)
						metrics = prototypeMetrics{PendingPeak: stats.PendingPeak, OpenPeak: stats.OpenPeak, CacheHits: stats.CacheHits, CacheMisses: stats.CacheMisses, CacheEvictions: stats.CacheEvictions}
					} else {
						metrics, err = prototypeWalkWithCache(t.Context(), root, workers, variant.cacheSize, fn)
					}
					elapsed := time.Since(started)
					if err != nil {
						t.Fatal(err)
					}
					if err := unix.Getrusage(unix.RUSAGE_SELF, &cpuAfter); err != nil {
						t.Fatal(err)
					}
					runtime.ReadMemStats(&after)
					if want, ok := counts["current"]; ok && count != want {
						t.Fatalf("entry count changed: %d vs %d", count, want)
					}
					counts[variant.name] = count
					cpu := float64(cpuAfter.Utime.Nano()+cpuAfter.Stime.Nano()-cpuBefore.Utime.Nano()-cpuBefore.Stime.Nano()) / 1e6
					t.Logf("PERF shape=%s round=%d variant=%s workers=%d cache=%d entries=%d dirs=%d wall_ms=%.3f cpu_ms=%.3f alloc_mb=%.3f pending_peak=%d open_peak=%d cache_hits=%d cache_misses=%d evictions=%d", shape, round, variant.name, workers, variant.cacheSize, count, dirs, float64(elapsed)/float64(time.Millisecond), cpu, float64(after.TotalAlloc-before.TotalAlloc)/(1<<20), metrics.PendingPeak, metrics.OpenPeak, metrics.CacheHits, metrics.CacheMisses, metrics.CacheEvictions)
				}
			}
		})
	}
}
