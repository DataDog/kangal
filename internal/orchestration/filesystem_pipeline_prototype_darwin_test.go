// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin && kangal_walk_prototype

package orchestration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/bulkattr"
	"github.com/DataDog/kangal/internal/collection"
	_ "github.com/DataDog/kangal/internal/modules/apps/ide"
	_ "github.com/DataDog/kangal/internal/modules/execution"
	_ "github.com/DataDog/kangal/internal/modules/packages"
	"github.com/DataDog/kangal/internal/output"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

func TestIntegratedFilesystemWalkPerformance(t *testing.T) {
	prototypePerformance(t, []prototypeVariant{{name: "current"}, {name: "queue4", workers: 4}, {name: "integrated4", workers: 4, cacheSize: 16}})
}

// This runs the real planner, shared source, three module parsers, JSON encoder,
// and a local file writer. Only root discovery and the chosen traversal differ.
// The synthetic / partition is empty, so no broad host scan is performed.
func TestIntegratedFilesystemPipelinePerformance(t *testing.T) {
	filesystemPipelinePerformance(t, []string{"current", "v1", "integrated"})
}

func TestFilesystemReaderSelectionPerformance(t *testing.T) {
	filesystemPipelinePerformance(t, []string{"current", "cached1", "cached2", "integrated", "cached8"})
}

func prototypePipelineFixture(t *testing.T, projects int) string {
	t.Helper()
	root := parallelTestFixture(t, "mixed")
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for index := range projects {
		project := filepath.Join(root, fmt.Sprintf("project-%03d", index))
		write(filepath.Join(project, ".git", "HEAD"), "ref: refs/heads/main\n")
		write(filepath.Join(project, ".git", "config"), "[core]\nrepositoryformatversion = 0\n")
		write(filepath.Join(project, ".git", "hooks", "pre-commit"), "#!/bin/sh\nexit 0\n")
		write(filepath.Join(project, ".vscode", "tasks.json"), `{"version":"2.0.0","tasks":[{"label":"test","command":"echo fixture"}]}`)
		write(filepath.Join(project, "package.json"), `{"name":"fixture-parent","version":"1.0.0"}`)
		for child := range 4 {
			name := fmt.Sprintf("package-%d", child)
			write(filepath.Join(project, "node_modules", name, "package.json"), fmt.Sprintf(`{"name":%q,"version":"1.0.0","scripts":{"postinstall":"echo fixture"}}`, name))
		}
	}
	return root
}

func filesystemPipelinePerformance(t *testing.T, variants []string) {
	t.Helper()
	if testing.Short() {
		t.Skip("performance experiment")
	}
	level := zerolog.GlobalLevel()
	zerolog.SetGlobalLevel(zerolog.ErrorLevel)
	t.Cleanup(func() { zerolog.SetGlobalLevel(level) })
	for _, workload := range []string{"discovery_heavy", "artifact_heavy"} {
		t.Run(workload, func(t *testing.T) {
			projects := 32
			if workload == "artifact_heavy" {
				projects = 256
			}
			root := prototypePipelineFixture(t, projects)
			outputDir := t.TempDir()
			var reference map[[32]byte]int
			for round := range 6 {
				order := append(slices.Clone(variants[round%len(variants):]), variants[:round%len(variants)]...)
				for _, variant := range order {
					output := filepath.Join(outputDir, fmt.Sprintf("%s-%d.jsonl", variant, round))
					runtime.GC()
					var before, after runtime.MemStats
					var cpuBefore, cpuAfter unix.Rusage
					runtime.ReadMemStats(&before)
					if err := unix.Getrusage(unix.RUSAGE_SELF, &cpuBefore); err != nil {
						t.Fatal(err)
					}
					start := time.Now()
					var pressure int
					var phases map[string]time.Duration
					var stats filesystemMetrics
					var runErr error
					pprof.Do(t.Context(), pprof.Labels("variant", variant, "round", fmt.Sprint(round)), func(ctx context.Context) {
						pressure, phases, stats, runErr = runFilesystemPipeline(ctx, root, output, variant)
					})
					elapsed := time.Since(start)
					if runErr != nil {
						t.Fatal(runErr)
					}
					if err := unix.Getrusage(unix.RUSAGE_SELF, &cpuAfter); err != nil {
						t.Fatal(err)
					}
					runtime.ReadMemStats(&after)
					data, err := os.ReadFile(output)
					if err != nil {
						t.Fatal(err)
					}
					digests, records := normalizedFilesystemRecords(t, data)
					if reference == nil {
						reference = digests
					} else if !equalFilesystemDigests(reference, digests) {
						t.Fatalf("%s round %d: normalized output differs; inspect %s", variant, round, output)
					}
					cpu := float64(cpuAfter.Utime.Nano()+cpuAfter.Stime.Nano()-cpuBefore.Utime.Nano()-cpuBefore.Stime.Nano()) / 1e6
					t.Logf("PIPE workload=%s round=%d variant=%s records=%d bytes=%d wall_ms=%.3f cpu_ms=%.3f alloc_mb=%.3f backpressure=%d", workload, round, variant, records, len(data), float64(elapsed)/float64(time.Millisecond), cpu, float64(after.TotalAlloc-before.TotalAlloc)/(1<<20), pressure)
					t.Logf("PHASE workload=%s round=%d variant=%s walk_ms=%.3f git_ms=%.3f npm_ms=%.3f ide_ms=%.3f", workload, round, variant, phases["walk"].Seconds()*1000, phases["git_hooks"].Seconds()*1000, phases["npm_packages"].Seconds()*1000, phases["ide_automation"].Seconds()*1000)
					t.Logf("CACHE workload=%s round=%d variant=%s hits=%d misses=%d evictions=%d pending=%d", workload, round, variant, stats.CacheHits, stats.CacheMisses, stats.CacheEvictions, stats.PendingPeak)
					t.Logf("STAT workload=%s round=%d variant=%s calls=%d", workload, round, variant, stats.StatCalls)
				}
			}
		})
	}
}

func runFilesystemPipeline(ctx context.Context, root, outputPath, variant string) (int, map[string]time.Duration, filesystemMetrics, error) {
	phases := make(map[string]time.Duration)
	var stats filesystemMetrics
	var phaseMu sync.Mutex
	measure := func(name string, started time.Time) {
		phaseMu.Lock()
		phases[name] += time.Since(started)
		phaseMu.Unlock()
	}
	var modules []registry.Module
	for _, name := range []string{"git_hooks", "ide_automation", "npm_packages"} {
		module, ok := registry.Get(name)
		if !ok {
			return 0, phases, stats, fmt.Errorf("module %s not registered", name)
		}
		modules = append(modules, module)
	}
	var source *filesystemSource
	providers := defaultResourceProviders()
	providers.filesystem = func(ctx context.Context, request filesystemRequest) (liveSource, collection.RunOption, error) {
		walk := func(ctx context.Context, path string, fn fs.WalkDirFunc) error {
			defer measure("walk", time.Now())
			if path == "/" {
				return nil
			}
			switch variant {
			case "current":
				return getattrlistbulkWalkDir(path, fn)
			case "v1":
				_, err := prototypeQueuedWalk(ctx, path, 4, fn)
				return err
			case "cached1", "cached2", "cached8", "integrated", "uncached4", "smallcache4", "capacity4", "capacity8":
				workers := map[string]int{"cached1": 1, "cached2": 2, "cached8": 8, "integrated": filesystemDirectoryWorkers, "uncached4": 4, "smallcache4": 4, "capacity4": 4, "capacity8": 4}[variant]
				capacity := filesystemDirectoryCacheCapacity
				if variant == "uncached4" {
					capacity = 0
				}
				if variant == "smallcache4" {
					capacity = 1
				}
				if variant == "capacity4" {
					capacity = 4
				}
				if variant == "capacity8" {
					capacity = 8
				}
				var err error
				stats, err = filesystemWalkWithCache(ctx, path, workers, capacity, fn, bulkattr.Getattrlistbulk)
				return err
			default:
				return parallelFilesystemWalkDir(ctx, path, fn)
			}
		}
		var handles map[string]collection.FilesystemHandle
		var err error
		source, handles, err = newFilesystemSource(ctx, request, func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil }, walk, filesystemQueueCapacity, filesystemIssueLimit)
		if err != nil {
			return nil, nil, err
		}
		option, err := collection.WithFilesystemHandles(handles)
		if err != nil {
			return nil, nil, errors.Join(err, source.Close())
		}
		return source, option, nil
	}
	plan, err := build(modules, 3, providers, nil)
	if err != nil {
		return 0, phases, stats, err
	}
	writer, err := output.NewWriter(output.Config{
		OutPath:       outputPath,
		NoCompression: true,
	})
	if err != nil {
		return 0, phases, stats, err
	}
	// Match the CLI's one writer and bounded 1024-record channel. Direct writes
	// from module goroutines benchmark a different contention pattern.
	records := make(chan types.Record, 1024)
	written := make(chan error, 1)
	go func() {
		var writeErr error
		for record := range records {
			if err := writer.Write(ctx, record); err != nil {
				writeErr = errors.Join(writeErr, err)
			}
		}
		written <- errors.Join(writeErr, writer.Close())
	}()
	emit := func(record types.Record) error {
		select {
		case records <- record:
			return nil
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
	runner := func(ctx context.Context, module registry.Module, stream func(context.Context) error) error {
		defer measure(module.Name(), time.Now())
		return stream(ctx)
	}
	err = plan.Execute(ctx, collection.NewSnapshot("walk-benchmark", time.Unix(0, 0).UTC(), "fixture-host"), emit, runner)
	close(records)
	err = errors.Join(err, <-written)
	pressure := 0
	if source != nil {
		for _, consumer := range source.consumers {
			pressure += consumer.stats.backpressureEvents
		}
	}
	return pressure, phases, stats, err
}

func normalizedFilesystemRecords(t *testing.T, data []byte) (map[[32]byte]int, int) {
	t.Helper()
	result := make(map[[32]byte]int)
	count := 0
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte{'\n'}) {
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatal(err)
		}
		delete(record, "collected")
		fields := record["data"].(map[string]any)
		if fields["record_kind"] == "collection_status" {
			delete(record, "event_time")
		}
		stripFilesystemTiming(record)
		normalized, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		result[sha256.Sum256(normalized)]++
		count++
	}
	return result, count
}

func stripFilesystemTiming(value any) {
	switch value := value.(type) {
	case map[string]any:
		for key, child := range value {
			switch key {
			case "accessed_time", "accessed_time_raw", "atime_sec", "atime_nsec", "backpressure_events", "backpressure_duration_ms":
				delete(value, key)
			default:
				stripFilesystemTiming(child)
			}
		}
	case []any:
		for _, child := range value {
			stripFilesystemTiming(child)
		}
	}
}

func equalFilesystemDigests(a, b map[[32]byte]int) bool {
	if len(a) != len(b) {
		return false
	}
	for key, count := range a {
		if b[key] != count {
			return false
		}
	}
	return true
}
