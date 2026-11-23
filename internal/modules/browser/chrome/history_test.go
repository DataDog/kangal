// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/registry"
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
	count, _, err := streamHistoryRows(t.Context(), db, info, "/test/History", func(record types.Record) error {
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

// oddColumn is a column name with a space and a double quote. Kangal must
// quote it and keep its values.
const oddColumn = `odd "col" name`

// TestStreamHistoryRowsKeepsUnusualColumnNames checks that a column name
// that is not a plain identifier is quoted and kept, and that the table
// is not rejected.
func TestStreamHistoryRowsKeepsUnusualColumnNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "History")
	writeSQLiteFixture(t, path,
		`CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, "odd ""col"" name" TEXT)`,
		`CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, "odd ""col"" name" TEXT)`,
		`INSERT INTO urls VALUES(1, 'https://example.com', 'url-odd')`,
		`INSERT INTO visits VALUES(1, 1, 13217451500000000, 'visit-odd')`)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open history database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	var records []types.Record
	_, _, err = streamHistoryRows(t.Context(), db, profileInfo{username: "alice", profileName: "Default"}, path, func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	if err != nil {
		t.Fatalf("stream history: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1", len(records))
	}
	data := records[0].Data
	if data["u_"+oddColumn] != "url-odd" || data["v_"+oddColumn] != "visit-odd" {
		t.Errorf("record = %v, want the values of the unusual columns", data)
	}
}

// TestStreamCookieRowsKeepsUnusualColumnNames checks that a cookies column
// name that is not a plain identifier is quoted and kept.
func TestStreamCookieRowsKeepsUnusualColumnNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Cookies")
	writeSQLiteFixture(t, path,
		`CREATE TABLE cookies(creation_utc INTEGER, host_key TEXT, name TEXT, "odd ""col"" name" TEXT)`,
		`INSERT INTO cookies VALUES(13217451500000000, '.example.com', 'sid', 'cookie-odd')`)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open cookies database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	var records []types.Record
	_, _, err = streamCookieRows(t.Context(), db, profileInfo{username: "alice", profileName: "Default"}, path, func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	if err != nil {
		t.Fatalf("stream cookies: %v", err)
	}
	if len(records) != 1 || records[0].Data[oddColumn] != "cookie-odd" {
		t.Fatalf("records = %v, want one record with the unusual column value", records)
	}
}

func TestChromeCookiesStatusContract(t *testing.T) {
	useEmptyChromeHomes(t)
	m := cookiesModule{}
	statustest.Completed(t, "chrome_cookies", m, newTestCollectionRun(t, m))
	statustest.SinkFailure(t, m, newTestCollectionRun(t, m), 1)
}

func TestChromeCookiesStatusSourceFailure(t *testing.T) {
	home := t.TempDir()
	profile := writeChromeProfile(t, home, "Default", map[string]any{})
	broken := filepath.Join(profile, "Cookies")
	writeFile(t, broken, "not a database")
	useChromeHomes(t, home)

	failures := errorRecords(t, cookiesModule{})
	if len(failures) != 1 || failures[0].SourcePath != broken || failures[0].Data["source"] != broken || !strings.HasPrefix(failures[0].Data["error"].(string), "query: ") {
		t.Fatalf("collection_error records = %v, want one query failure for %s", failures, broken)
	}
	status := collectStatus(t, cookiesModule{})
	if status["partial"] != true || sourceErrorFor(status, broken) == "" {
		t.Errorf("status = %v, want partial with a source_errors entry for %s", status, broken)
	}
	// Extension Cookies and Safe Browsing Cookies are absent.
	if status["artifacts_excluded"] != 2 || status["profiles_excluded"] != 0 || status["profiles_count"] != 1 || status["cookies_emitted"] != 0 {
		t.Errorf("status counters = %v", status)
	}
}

func TestChromeCookiesSidecarCopyFailureIsRecorded(t *testing.T) {
	home := t.TempDir()
	profile := writeChromeProfile(t, home, "Default", map[string]any{})
	cookies := filepath.Join(profile, "Cookies")
	writeFile(t, cookies, "not a database")
	if err := unix.Mkfifo(cookies+"-wal", 0o600); err != nil {
		t.Fatal(err)
	}
	useChromeHomes(t, home)

	status := collectStatus(t, cookiesModule{})
	issues, _ := status["source_issues"].([]map[string]any)
	var found bool
	for _, issue := range issues {
		found = found || (issue["kind"] == "sidecar_copy" && issue["path"] == cookies+"-wal")
	}
	if status["sidecar_copy_errors"] != 1 || status["partial"] != true || !found {
		t.Errorf("status = %v, want sidecar_copy_errors 1, partial and a sidecar_copy issue", status)
	}
}

func TestChromeHistoryStatusContract(t *testing.T) {
	useEmptyChromeHomes(t)
	m := module{}
	statustest.Completed(t, "chrome_history", m, newTestCollectionRun(t, m))
	statustest.SinkFailure(t, m, newTestCollectionRun(t, m), 1)
}

func TestChromeHistoryStatusSourceFailure(t *testing.T) {
	home := t.TempDir()
	broken := filepath.Join(writeChromeProfile(t, home, "Default", map[string]any{}), "History")
	writeFile(t, broken, "not a database")
	writeChromeProfile(t, home, "Profile 1", map[string]any{})
	useChromeHomes(t, home)

	failures := errorRecords(t, module{})
	if len(failures) != 1 || failures[0].SourcePath != broken || failures[0].Data["source"] != broken || !strings.HasPrefix(failures[0].Data["error"].(string), "query: ") {
		t.Fatalf("collection_error records = %v, want one query failure for %s", failures, broken)
	}
	status := collectStatus(t, module{})
	if status["partial"] != true || sourceErrorFor(status, broken) == "" {
		t.Errorf("status = %v, want partial with a source_errors entry for %s", status, broken)
	}
	if status["artifacts_excluded"] != 1 || status["profiles_count"] != 2 || status["visits_emitted"] != 0 {
		t.Errorf("status counters = %v", status)
	}
}

func TestChromeHistorySidecarCopyFailureIsRecorded(t *testing.T) {
	home := t.TempDir()
	profile := writeChromeProfile(t, home, "Default", map[string]any{})
	history := filepath.Join(profile, "History")
	writeFile(t, history, "not a database")
	if err := unix.Mkfifo(history+"-journal", 0o600); err != nil {
		t.Fatal(err)
	}
	useChromeHomes(t, home)

	status := collectStatus(t, module{})
	issues, _ := status["source_issues"].([]map[string]any)
	var found bool
	for _, issue := range issues {
		found = found || (issue["kind"] == "sidecar_copy" && issue["path"] == history+"-journal")
	}
	if status["sidecar_copy_errors"] != 1 || status["partial"] != true || !found {
		t.Errorf("status = %v, want sidecar_copy_errors 1, partial and a sidecar_copy issue", status)
	}
}

// TestChromeSQLiteSymlinksAreExcluded checks chrome_history and
// chrome_cookies: a symbolic link at the database or at a sidecar is
// excluded by design (R6, R18). Kangal does not read the link target. A
// sidecar link does not stop the read of the database: the row of the
// database is still written, and the run is not partial.
func TestChromeSQLiteSymlinksAreExcluded(t *testing.T) {
	const secret = "LINK-TARGET-SECRET-9d01"
	historySchema := []string{
		`CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, last_visit_time INTEGER)`,
		`CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER)`,
		`INSERT INTO urls(id, url, last_visit_time) VALUES(1, 'https://example.com', 13217451500000000)`,
		`INSERT INTO visits(id, url, visit_time, transition) VALUES(1, 1, 13217451500000000, 1)`,
	}
	cookiesSchema := []string{
		`CREATE TABLE cookies(creation_utc INTEGER, host_key TEXT, name TEXT, value TEXT)`,
		`INSERT INTO cookies VALUES(13217451500000000, 'example.com', 'n', 'v')`,
	}
	for _, tc := range []struct {
		name, db, suffix string
		mod              registry.Module
		// schema fills the database for a sidecar case. emitted is the
		// counter of the database rows.
		schema   []string
		emitted  string
		dangling bool
		// absent is the count of the other databases of the module, which
		// do not exist in the fixture.
		absent int
	}{
		{name: "history database", db: "History", mod: module{}, emitted: "visits_emitted"},
		{name: "history wal", db: "History", suffix: "-wal", mod: module{}, schema: historySchema, emitted: "visits_emitted"},
		{name: "history dangling", db: "History", mod: module{}, emitted: "visits_emitted", dangling: true},
		{name: "cookies database", db: "Cookies", mod: cookiesModule{}, emitted: "cookies_emitted", absent: 2},
		{name: "cookies journal", db: "Cookies", suffix: "-journal", mod: cookiesModule{}, schema: cookiesSchema, emitted: "cookies_emitted", absent: 2},
		{name: "cookies dangling", db: "Cookies", mod: cookiesModule{}, emitted: "cookies_emitted", dangling: true, absent: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			profile := writeChromeProfile(t, home, "Default", map[string]any{})
			db := filepath.Join(profile, tc.db)
			target := filepath.Join(home, "elsewhere")
			if !tc.dangling {
				writeFile(t, target, secret)
			}
			if tc.suffix != "" {
				writeSQLiteFixture(t, db, tc.schema...)
			}
			if err := os.Symlink(target, db+tc.suffix); err != nil {
				t.Fatal(err)
			}
			useChromeHomes(t, home)

			recs, err := collectTestRecords(t, t.Context(), tc.mod)
			if err != nil {
				t.Fatal(err)
			}
			if text := recordsJSON(t, recs); strings.Contains(text, secret) {
				t.Fatalf("the output has the bytes of the link target: %s", text)
			}
			requireExcludedLink(t, recs, db+tc.suffix, target)
			status := recs[len(recs)-1].Data
			if status["sidecar_copy_errors"] != 0 || status["artifacts_excluded"] != tc.absent {
				t.Errorf("status = %v, want no sidecar_copy_errors and artifacts_excluded %d", status, tc.absent)
			}
			requireExcludedStatus(t, status, 1)
			wantRows := 0
			if tc.suffix != "" {
				wantRows = 1
			}
			if status[tc.emitted] != wantRows {
				t.Errorf("%s = %v, want %d", tc.emitted, status[tc.emitted], wantRows)
			}
		})
	}
}
