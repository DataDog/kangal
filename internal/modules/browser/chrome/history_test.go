// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/DataDog/kangal/internal/types"
)

func TestRecordModule(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "History"))
	if err != nil {
		t.Fatalf("open history database: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close history database: %v", err)
		}
	})

	for _, statement := range []string{
		`CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, last_visit_time INTEGER)`,
		`CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER)`,
		`INSERT INTO urls(id, url, last_visit_time) VALUES(1, 'https://example.com', 13217451500000000)`,
		`INSERT INTO visits(id, url, visit_time, transition) VALUES(1, 1, 13217451500000000, 1)`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("execute fixture statement %q: %v", statement, err)
		}
	}

	info := profileInfo{
		hostname:    "test-host",
		username:    "alice",
		profileName: "Default",
		browserName: "Chrome",
	}
	var records []types.Record
	count, err := streamQueryAllColumns(t.Context(), db, info, "/test/History", func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	if err != nil {
		t.Fatalf("stream history: %v", err)
	}
	if count != 1 || len(records) != 1 {
		t.Fatalf("record count = %d (%d captured), want 1", count, len(records))
	}
	if got, want := records[0].Module, (module{}).Name(); got != want {
		t.Errorf("module = %q, want registered name %q", got, want)
	}
}
