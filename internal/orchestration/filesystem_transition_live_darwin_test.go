// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin && filesystem_live

package orchestration

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/bulkattr"
)

// Local read-only review probe. Enumerate immediate children only.
func TestFilesystemLiveDirectoryTransitions(t *testing.T) {
	for _, target := range []string{"/bin", "/Applications", "/Library", "/private", "/usr/local", "/System/Volumes/Data", "/System/Volumes/Data/Applications", "/System/Volumes/Data/Library"} {
		t.Run(target, func(t *testing.T) {
			scan := func(walk func(context.Context, string, fs.WalkDirFunc) error) ([]string, []string) {
				t.Helper()
				var children, issues []string
				err := walk(t.Context(), "/", func(path string, entry fs.DirEntry, err error) error {
					if err != nil {
						issues = append(issues, path+": "+err.Error())
						if entry != nil && entry.IsDir() {
							return fs.SkipDir
						}
						return nil
					}
					if filepath.Dir(path) == target && path != target {
						children = append(children, filepath.Base(path))
					}
					if entry.IsDir() && path != "/" && path != target && !strings.HasPrefix(target, path+"/") {
						return fs.SkipDir
					}
					return nil
				})
				if err != nil {
					t.Fatalf("probe walk failed: %v", err)
				}
				sort.Strings(children)
				return children, issues
			}
			original, originalIssues := scan(func(_ context.Context, root string, fn fs.WalkDirFunc) error { return getattrlistbulkWalkDir(root, fn) })
			for _, capacity := range []int{16, 0} {
				t.Run(fmt.Sprintf("cache%d", capacity), func(t *testing.T) {
					parallel, issues := scan(func(ctx context.Context, root string, fn fs.WalkDirFunc) error {
						_, err := filesystemWalkWithOptions(ctx, root, filesystemDirectoryWorkers, capacity, fn, bulkattr.Getattrlistbulk, filesystemWalkOptions{
							admitTransition: func(path string) bool {
								return path == target || strings.HasPrefix(target, path+"/")
							},
						})
						return err
					})
					t.Logf("target=%s cache=%d original_children=%d parallel_children=%d original_issues=%v parallel_issues=%v", target, capacity, len(original), len(parallel), originalIssues, issues)
					if len(originalIssues) != 0 || len(issues) != 0 {
						t.Errorf("unexpected coverage errors: original=%v parallel=%v", originalIssues, issues)
					}
					if !reflect.DeepEqual(original, parallel) {
						t.Errorf("immediate child inventory differs: original=%d parallel=%d", len(original), len(parallel))
					}
				})
			}
		})
	}
}
