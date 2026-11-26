// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/modules/browser"
	"github.com/DataDog/kangal/internal/modules/browser/browsertest"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

// writeSQLiteFixture creates a SQLite database at path from statements.
func writeSQLiteFixture(t *testing.T, path string, statements ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer db.Close()
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("execute fixture statement %q: %v", statement, err)
		}
	}
}

func TestForEachProfileStopsAtFirstError(t *testing.T) {
	sentinel := errors.New("stop")
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	root := t.TempDir()
	alice := filepath.Join(root, "alice")
	writeChromeProfile(t, alice, "Default", nil)
	writeChromeProfile(t, alice, "Profile 1", nil)
	bob := filepath.Join(root, "bob")
	writeChromeProfile(t, bob, "Default", nil)
	iter := browser.UserIterator{Homes: []string{alice, bob}, Hostname: "host"}

	tests := []struct {
		name    string
		ctx     context.Context
		fail    bool
		wantErr error
		want    int
	}{
		{name: "visits every profile", ctx: t.Context(), want: 3},
		{name: "stops at first error within a home", ctx: t.Context(), fail: true, wantErr: sentinel, want: 1},
		{name: "stops when context is canceled", ctx: canceled, wantErr: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			visited := 0
			err := forEachProfileReport(tt.ctx, iter, nil, func(info profileInfo) error {
				visited++
				if info.hostname != "host" {
					t.Errorf("profile hostname = %q, want %q", info.hostname, "host")
				}
				if tt.fail {
					return sentinel
				}
				return nil
			})
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("forEachProfileReport() error = %v, want %v", err, tt.wantErr)
			}
			if visited != tt.want {
				t.Errorf("forEachProfileReport() visited %d profiles, want %d", visited, tt.want)
			}
		})
	}
}

// TestStreamStopsAtFirstCallbackError verifies that a database with an
// unsupported schema is skipped and reported as an issue, while a callback failure stops collection across cookie
// databases and profiles instead of reaching fn again.
func TestStreamStopsAtFirstCallbackError(t *testing.T) {
	root := t.TempDir()
	alice := filepath.Join(root, "alice")
	broken := writeChromeProfile(t, alice, "Default", nil)
	for _, name := range []string{"Cookies", "History"} {
		writeSQLiteFixture(t, filepath.Join(broken, name), `CREATE TABLE unrelated(id INTEGER)`)
	}
	bob := filepath.Join(root, "bob")
	for _, profile := range []string{"Default", "Profile 1"} {
		path := writeChromeProfile(t, bob, profile, nil)
		for _, name := range []string{"Cookies", "Extension Cookies"} {
			writeSQLiteFixture(t, filepath.Join(path, name),
				`CREATE TABLE cookies(creation_utc INTEGER, host_key TEXT, name TEXT, value TEXT)`,
				`INSERT INTO cookies VALUES(13217451500000000, '.example.com', 'sid', 'secret')`)
		}
		writeSQLiteFixture(t, filepath.Join(path, "History"),
			`CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, last_visit_time INTEGER)`,
			`CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER)`,
			`INSERT INTO urls VALUES(1, 'https://example.com', 13217451500000000)`,
			`INSERT INTO visits VALUES(1, 1, 13217451500000000, 1)`)
	}
	old := chromeHomesOverride
	chromeHomesOverride = alice + "," + bob
	t.Cleanup(func() { chromeHomesOverride = old })

	sentinel := errors.New("sink failed")
	tests := []struct {
		module registry.Module
		want   int // records from bob's two profiles
	}{
		{module: cookiesModule{}, want: 4},
		{module: module{}, want: 2},
	}
	for _, tt := range tests {
		t.Run(tt.module.Name(), func(t *testing.T) {
			records, err := collectDataRecords(t, t.Context(), tt.module)
			if err != nil {
				t.Errorf("Stream() error = %v, want nil after skipping unreadable databases", err)
			}
			if len(records) != tt.want {
				t.Errorf("Stream() emitted %d records, want %d", len(records), tt.want)
			}
			status := collectStatus(t, tt.module)
			issues, _ := status["source_issues"].([]map[string]any)
			if status["partial"] != true || len(issues) != 1 || issues[0]["kind"] != "unsupported_schema" {
				t.Errorf("status = %v, want partial with one unsupported_schema issue", status)
			}

			calls := 0
			err = tt.module.Stream(t.Context(), newTestCollectionRun(t, tt.module), func(types.Record) error {
				calls++
				return sentinel
			})
			if !errors.Is(err, sentinel) {
				t.Errorf("Stream() with failing callback error = %v, want %v", err, sentinel)
			}
			if calls != 1 {
				t.Errorf("Stream() with failing callback called fn %d times, want 1", calls)
			}
		})
	}
}

// useEmptyChromeHomes points home discovery at one empty home for the test.
func useEmptyChromeHomes(t *testing.T) {
	t.Helper()
	useChromeHomes(t, t.TempDir())
}

// useChromeHomes points home discovery at homes for the test.
func useChromeHomes(t *testing.T, homes string) {
	t.Helper()
	old := chromeHomesOverride
	chromeHomesOverride = homes
	t.Cleanup(func() { chromeHomesOverride = old })
}

// writeFile writes data to path and creates the parent directories.
func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

// errorRecords returns the collection_error records of module.
func errorRecords(t *testing.T, module registry.Module) []types.Record {
	t.Helper()
	records, err := collectDataRecords(t, t.Context(), module)
	if err != nil {
		t.Fatalf("%s: Stream = %v", module.Name(), err)
	}
	var out []types.Record
	for _, rec := range records {
		if rec.Data["record_kind"] == collection.ErrorRecordKind {
			out = append(out, rec)
		}
	}
	return out
}

// sourceErrorFor returns the source_errors text for path.
func sourceErrorFor(status map[string]any, path string) string {
	errs, _ := status["source_errors"].(map[string]string)
	return errs[path]
}

// requireExcludedLink checks that recs have one excluded_entry record for
// the symbolic link path with the target target, and no collection_error
// record for path. A symbolic link at an artifact path is excluded by
// design (R6, R18). It returns the excluded_entry data.
func requireExcludedLink(t *testing.T, recs []types.Record, path, target string) map[string]any {
	t.Helper()
	var found []map[string]any
	for _, rec := range recs {
		if rec.SourcePath != path {
			continue
		}
		switch rec.Data["record_kind"] {
		case collection.ErrorRecordKind:
			t.Errorf("collection_error record for %s: %v, want an excluded_entry record", path, rec.Data)
		case collection.ExcludedRecordKind:
			found = append(found, rec.Data)
		}
	}
	if len(found) != 1 || found[0]["path"] != path || found[0]["reason"] != "symlink not followed" {
		t.Fatalf("excluded_entry records for %s = %v, want one", path, found)
	}
	if file := browsertest.RequireFileObject(t, found[0]["file"], path, "", "symlink"); file["symlink_target"] != target {
		t.Fatalf("excluded_entry file = %v, want symlink_target %s", file, target)
	}
	browsertest.RequireNoKeys(t, found[0], "symlink_target", "link_mode", "link_mod_time", "link_size_bytes")
	return found[0]
}

// requireExcludedStatus checks that the status of a run with n excluded
// symbolic links and no other failure counts them in symlinks_excluded, and
// is not partial.
func requireExcludedStatus(t *testing.T, status map[string]any, n int) {
	t.Helper()
	if status["symlinks_excluded"] != n || status["partial"] != false || status["source_errors"] != nil {
		t.Errorf("status = %v, want symlinks_excluded %d, partial false and no source_errors", status, n)
	}
}
