// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/DataDog/kangal/internal/types"
)

// writeSafariHistory creates a one-visit Safari History.db under home.
func writeSafariHistory(t *testing.T, home string) {
	t.Helper()
	safariDir := filepath.Join(home, "Library", "Safari")
	if err := os.MkdirAll(safariDir, 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(safariDir, "History.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, statement := range []string{
		`CREATE TABLE history_items(id INTEGER PRIMARY KEY, url TEXT, title TEXT);`,
		`CREATE TABLE history_visits(id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL);`,
		`INSERT INTO history_items(id,url,title) VALUES(1,'https://example.com','Example');`,
		`INSERT INTO history_visits(id,history_item,visit_time) VALUES(1,1,1.0);`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSafariFixture(t *testing.T) {
	dir := t.TempDir()
	writeSafariHistory(t, dir)

	old := safariHomesOverride
	safariHomesOverride = dir
	t.Cleanup(func() { safariHomesOverride = old })

	recs, err := collectTestRecords(t, t.Context(), module{})
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}
	if got, want := recs[0].Module, (module{}).Name(); got != want {
		t.Errorf("module = %q, want registered name %q", got, want)
	}
}

// TestSafariHistoryStreamStopsOnCallbackError verifies that an unreadable
// History.db is skipped, while a callback failure is returned instead of being
// treated as a per-user query failure.
func TestSafariHistoryStreamStopsOnCallbackError(t *testing.T) {
	root := t.TempDir()
	homes := []string{filepath.Join(root, "alice"), filepath.Join(root, "bob"), filepath.Join(root, "carol")}
	brokenDir := filepath.Join(homes[0], "Library", "Safari")
	if err := os.MkdirAll(brokenDir, 0o755); err != nil {
		t.Fatal(err)
	}
	broken, err := sql.Open("sqlite", filepath.Join(brokenDir, "History.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := broken.Exec(`CREATE TABLE unrelated(id INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if err := broken.Close(); err != nil {
		t.Fatal(err)
	}
	for _, home := range homes[1:] {
		writeSafariHistory(t, home)
	}
	old := safariHomesOverride
	safariHomesOverride = strings.Join(homes, ",")
	t.Cleanup(func() { safariHomesOverride = old })

	mod := module{}
	records, err := collectTestRecords(t, t.Context(), mod)
	if err != nil {
		t.Errorf("Stream() error = %v, want nil after skipping the unreadable History.db", err)
	}
	if len(records) != 2 {
		t.Errorf("Stream() emitted %d records, want 2", len(records))
	}

	sentinel := errors.New("sink failed")
	calls := 0
	err = mod.Stream(t.Context(), newTestCollectionRun(t, mod), func(types.Record) error {
		calls++
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Errorf("Stream() with failing callback error = %v, want %v", err, sentinel)
	}
	if calls != 1 {
		t.Errorf("Stream() with failing callback called fn %d times, want 1", calls)
	}
}
