// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/bulkattr"
	"github.com/DataDog/kangal/internal/collection"
	_ "github.com/DataDog/kangal/internal/modules/apps/ide"
	_ "github.com/DataDog/kangal/internal/modules/filesystem"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

// Run the actual timeline module and shared source on private fixtures. The
// synthetic broad root is empty: this test must never scan the host disk.
func TestParallelFilesystemActualTimelineParity(t *testing.T) {
	for _, classificationFailure := range []bool{false, true} {
		name := "complete"
		if classificationFailure {
			name = "classification_failure"
		}
		t.Run(name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			writeFilesystemTestFile(t, filepath.Join(root, "project", "fixture.txt"))
			// Populate access times before comparing two metadata observations.
			// Use a non-artifact file so the IDE consumer does not read its bytes
			// between the two scans and change the source under this parity check.
			if err := getattrlistbulkWalkDir(root, func(_ string, _ fs.DirEntry, err error) error { return err }); err != nil {
				t.Fatal(err)
			}
			wantEntries := 3
			wantCoverage := 0
			if classificationFailure {
				wantEntries, wantCoverage = 2, 1
			}
			var reference map[string]map[string]any
			for _, parallel := range []bool{false, true} {
				var reads atomic.Int32
				read := bulkattr.Getattrlistbulk
				if classificationFailure {
					record := filesystemBulkTestRecord(t, "missing", 99)
					read = func(_ int, _, _, _ uint32, buffer []byte, _ uint64) (int, error) {
						if reads.Add(1) > 1 {
							return 0, nil
						}
						copy(buffer, record)
						return 1, nil
					}
				}
				providers := defaultResourceProviders()
				providers.filesystem = func(ctx context.Context, request filesystemRequest) (liveSource, collection.RunOption, error) {
					walk := func(ctx context.Context, path string, fn fs.WalkDirFunc) error {
						if path == "/" {
							return nil
						}
						if path != root {
							t.Errorf("unexpected fixture partition %q", path)
							return errors.New("outside fixture")
						}
						if !parallel {
							return getattrlistbulkWalkDirWithReader(path, fn, read)
						}
						_, err := filesystemWalkWithCache(ctx, path, 4, 16, fn, read)
						return err
					}
					source, handles, err := newFilesystemSource(ctx, request,
						func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
						walk, 1, filesystemIssueLimit)
					if err != nil {
						return nil, nil, err
					}
					source.discoverTimelineScope = func(context.Context) (filesystemTimelineScope, []collection.FilesystemIssue) {
						return filesystemTimelineScope{}, nil
					}
					option, err := collection.WithFilesystemHandles(handles)
					if err != nil {
						return nil, nil, errors.Join(err, source.Close())
					}
					return source, option, nil
				}
				var modules []registry.Module
				for _, moduleName := range []string{"filesystem_timeline", "ide_automation"} {
					module, ok := registry.Get(moduleName)
					if !ok {
						t.Fatalf("module %s is not registered", moduleName)
					}
					modules = append(modules, module)
				}
				plan, err := build(modules, len(modules), providers, nil)
				if err != nil {
					t.Fatal(err)
				}
				entries := make(map[string]map[string]any)
				coverage, statuses := 0, 0
				err = plan.Execute(t.Context(), collection.NewSnapshot("fixture", time.Unix(0, 0), "fixture"), func(record types.Record) error {
					if record.Module != "filesystem_timeline" {
						return nil
					}
					switch record.Data["record_kind"] {
					case "filesystem_entry":
						if _, duplicate := entries[record.SourcePath]; duplicate {
							t.Errorf("parallel=%v: duplicate entry %q", parallel, record.SourcePath)
						}
						entries[record.SourcePath] = record.Data
					case "coverage_error":
						coverage++
					case "collection_status":
						statuses++
					}
					return nil
				}, nil)
				if err != nil {
					t.Fatal(err)
				}
				if len(entries) != wantEntries || coverage != wantCoverage || statuses != 1 {
					t.Fatalf("parallel=%v: entries=%d coverage=%d statuses=%d, want %d/%d/1", parallel, len(entries), coverage, statuses, wantEntries, wantCoverage)
				}
				if reference == nil {
					reference = entries
				} else if !reflect.DeepEqual(entries, reference) {
					t.Fatalf("parallel timeline evidence differs: got %#v, want %#v", entries, reference)
				}
			}
		})
	}
}
