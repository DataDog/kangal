// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin && kangal_walk_prototype

package orchestration

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/bulkattr"
	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/output"
	"github.com/DataDog/kangal/internal/types"
)

func TestFilesystemTimelineFeedParity(t *testing.T) {
	root := parallelTestFixture(t, "small")
	dir := t.TempDir()
	var reference map[[32]byte]int
	for _, workers := range []int{0, -1, 1, 2, 4, 8} {
		path := filepath.Join(dir, fmt.Sprintf("%d.jsonl", workers))
		_, err := prototypeTimelineFeed(t.Context(), root, path, "json", workers)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		digests, _ := normalizedFilesystemRecords(t, data)
		if reference == nil {
			reference = digests
		} else if !equalFilesystemDigests(reference, digests) {
			t.Fatalf("%d readers: timeline-model metadata differs", workers)
		}
	}
}

func TestFilesystemReaderScanPerformance(t *testing.T) {
	prototypePerformance(t, []prototypeVariant{{name: "current"}, {name: "integrated1", workers: 1, cacheSize: 16}, {name: "integrated2", workers: 2, cacheSize: 16}, {name: "integrated4", workers: 4, cacheSize: 16}, {name: "integrated8", workers: 8, cacheSize: 16}})
}

// This isolates a timeline-like feed for comparison with the earlier prototype.
// It accepts every bulk observation through a bounded queue and uses all metadata.
// It does not run the filesystem_timeline module or its scope controls.
func TestFilesystemTimelineFeedPerformance(t *testing.T) {
	if testing.Short() {
		t.Skip("performance experiment")
	}
	root := parallelTestFixture(t, "mixed")
	for _, mode := range []string{"typed", "json"} {
		t.Run(mode, func(t *testing.T) {
			// Zero is the original recursive walker; -1 is the v1 queue.
			variants := []int{0, -1, 1, 2, 4, 8}
			for round := range 4 {
				order := append(slices.Clone(variants[round%len(variants):]), variants[:round%len(variants)]...)
				for _, workers := range order {
					runtime.GC()
					var before, after runtime.MemStats
					var cpuBefore, cpuAfter unix.Rusage
					runtime.ReadMemStats(&before)
					if err := unix.Getrusage(unix.RUSAGE_SELF, &cpuBefore); err != nil {
						t.Fatal(err)
					}
					path := filepath.Join(t.TempDir(), "timeline.jsonl")
					started := time.Now()
					count, err := prototypeTimelineFeed(t.Context(), root, path, mode, workers)
					elapsed := time.Since(started)
					if err != nil {
						t.Fatal(err)
					}
					if count != 36929 {
						t.Fatalf("records=%d, want 36929", count)
					}
					if err := unix.Getrusage(unix.RUSAGE_SELF, &cpuAfter); err != nil {
						t.Fatal(err)
					}
					runtime.ReadMemStats(&after)
					cpu := float64(cpuAfter.Utime.Nano()+cpuAfter.Stime.Nano()-cpuBefore.Utime.Nano()-cpuBefore.Stime.Nano()) / 1e6
					t.Logf("TIMELINE mode=%s round=%d workers=%d records=%d wall_ms=%.3f cpu_ms=%.3f alloc_mb=%.3f", mode, round, workers, count, elapsed.Seconds()*1000, cpu, float64(after.TotalAlloc-before.TotalAlloc)/(1<<20))
				}
			}
		})
	}
}

func prototypeTimelineFeed(ctx context.Context, root, outputPath, mode string, workers int) (int, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	candidates := make(chan collection.FilesystemCandidate, 64)
	type result struct {
		count int
		err   error
	}
	done := make(chan result, 1)
	go func() {
		var writer output.Writer
		var err error
		if mode == "json" {
			writer, err = output.NewWriter(output.Config{
				OutPath:       outputPath,
				NoCompression: true,
			})
		}
		count := 0
		for candidate := range candidates {
			if err != nil {
				cancel()
				continue
			}
			if !candidate.Metadata().Has(collection.FilesystemMetadataInode) {
				err = fmt.Errorf("fixture inode missing")
				continue
			}
			count++
			if writer != nil {
				err = writer.Write(ctx, types.Record{Module: "timeline_benchmark", Category: "filesystem", Tool: "kangal", Data: candidate.ObservationData()})
			}
		}
		if writer != nil {
			err = errors.Join(err, writer.Close())
		}
		done <- result{count: count, err: err}
	}()
	fn := func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		candidate, err := collection.NewFilesystemCandidateWithMetadata(root, path, entry.Type(), entry.(filesystemBulkDirEntry).metadata, "", "", []collection.FilesystemInterest{collection.FilesystemInterestTimeline})
		if err != nil {
			return err
		}
		select {
		case candidates <- candidate:
			return nil
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
	var err error
	if workers == 0 {
		err = getattrlistbulkWalkDir(root, fn)
	} else if workers == -1 {
		_, err = prototypeQueuedWalk(ctx, root, 4, fn)
	} else {
		_, err = filesystemWalkWithCache(ctx, root, workers, 16, fn, bulkattr.Getattrlistbulk)
	}
	close(candidates)
	got := <-done
	return got.count, errors.Join(err, got.err)
}
