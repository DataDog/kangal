// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin && kangal_walk_prototype

package orchestration

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/sys/unix"
)

// Only this tagged test executable accepts fixture arguments. The collector
// has no runtime path override. Each child measures one fire-and-forget run.
func TestFilesystemFreshProcessChild(t *testing.T) {
	args := flag.Args()
	if len(args) != 4 || args[0] != "filesystem-benchmark" {
		t.Skip("child test requires parent fixture arguments")
	}
	zerolog.SetGlobalLevel(zerolog.ErrorLevel)
	var before, after runtime.MemStats
	var cpuBefore, cpuAfter unix.Rusage
	runtime.ReadMemStats(&before)
	if err := unix.Getrusage(unix.RUSAGE_SELF, &cpuBefore); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	pressure, phases, stats, err := runFilesystemPipeline(t.Context(), args[1], args[2], args[3])
	elapsed := time.Since(started)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Getrusage(unix.RUSAGE_SELF, &cpuAfter); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	cpu := float64(cpuAfter.Utime.Nano()+cpuAfter.Stime.Nano()-cpuBefore.Utime.Nano()-cpuBefore.Stime.Nano()) / 1e6
	t.Logf("FRESH variant=%s wall_ms=%.3f cpu_ms=%.3f alloc_mb=%.3f backpressure=%d hits=%d misses=%d stat_calls=%d", args[3], elapsed.Seconds()*1000, cpu, float64(after.TotalAlloc-before.TotalAlloc)/(1<<20), pressure, stats.CacheHits, stats.CacheMisses, stats.StatCalls)
	t.Logf("PHASE variant=%s walk_ms=%.3f git_ms=%.3f npm_ms=%.3f ide_ms=%.3f", args[3], phases["walk"].Seconds()*1000, phases["git_hooks"].Seconds()*1000, phases["npm_packages"].Seconds()*1000, phases["ide_automation"].Seconds()*1000)
}

func TestFilesystemFinalComparisonPerformance(t *testing.T) {
	filesystemFreshProcessPerformance(t, []string{"current", "v1", "integrated"}, 6)
}

func TestFilesystemFreshProcessPerformance(t *testing.T) {
	filesystemFreshProcessPerformance(t, []string{"current", "v1", "cached1", "cached2", "integrated", "cached8"}, 4)
}

func TestFilesystemCacheIsolationPerformance(t *testing.T) {
	filesystemFreshProcessPerformance(t, []string{"v1", "uncached4", "smallcache4", "capacity4", "capacity8", "integrated"}, 3)
}

func filesystemFreshProcessPerformance(t *testing.T, variants []string, rounds int) {
	t.Helper()
	if testing.Short() {
		t.Skip("performance experiment")
	}
	root := prototypePipelineFixture(t, 256)
	dir := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var reference map[[sha256.Size]byte]int
	for round := range rounds {
		order := append(slices.Clone(variants[round%len(variants):]), variants[:round%len(variants)]...)
		for _, variant := range order {
			path := filepath.Join(dir, fmt.Sprintf("%s-%d.jsonl", variant, round))
			cmd := exec.CommandContext(t.Context(), executable, "-test.run=^TestFilesystemFreshProcessChild$", "-test.v", "--", "filesystem-benchmark", root, path, variant)
			data, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s: %v\n%s", variant, err, data)
			}
			t.Logf("round=%d %s", round, data)
			data, err = os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			digests, records := normalizedFilesystemRecords(t, data)
			if reference == nil {
				reference = digests
			} else if !equalFilesystemDigests(reference, digests) {
				t.Fatalf("%s round %d: %d normalized records differ", variant, round, records)
			}
		}
	}
}
