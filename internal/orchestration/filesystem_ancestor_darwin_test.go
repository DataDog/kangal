// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"testing"
)

func TestParallelFilesystemStatsIgnoreReopenedAncestors(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	writeFilesystemTestFile(t, filepath.Join(root, "outer", "parent", "leaf", "evidence"))
	for _, capacity := range []int{0, 16} {
		t.Run(fmt.Sprint(capacity), func(t *testing.T) {
			files := 0
			metrics, err := parallelTestWalk(t.Context(), root, 1, capacity, func(_ string, entry fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if !entry.IsDir() {
					files++
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			// Four enumeration handles, including the root. By design, cache
			// misses do not add identity queries for reopened ancestors.
			if files != 1 || metrics.StatCalls != 4 {
				t.Fatalf("files=%d stat_calls=%d, want 1 and 4", files, metrics.StatCalls)
			}
		})
	}
}
