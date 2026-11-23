// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
	"crypto/sha1"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

// writeSafariFile writes content to ~/Library/<rel> under home.
func writeSafariFile(t *testing.T, home, rel, content string) string {
	t.Helper()
	path := filepath.Join(home, "Library", rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// collectValid runs mod and checks the records against the standard status
// record. It returns the data records and the status data.
func collectValid(t *testing.T, mod registry.Module) ([]types.Record, map[string]any) {
	t.Helper()
	recs, err := collectTestRecords(t, t.Context(), mod)
	if err != nil {
		t.Fatalf("Stream() = %v, want nil", err)
	}
	if err := statustest.Validate(recs); err != nil {
		t.Fatalf("status record: %v", err)
	}
	return recs[:len(recs)-1], recs[len(recs)-1].Data
}

// errorRecords returns the collection_error records.
func errorRecords(recs []types.Record) []types.Record {
	var out []types.Record
	for _, rec := range recs {
		if rec.Data["record_kind"] == collection.ErrorRecordKind {
			out = append(out, rec)
		}
	}
	return out
}

// checkFailedSource checks that path is a failed source (R1): one
// collection_error record with the source path and the error text
// "<stage>: <err>", a source_errors entry with the same text and partial
// true.
func checkFailedSource(t *testing.T, recs []types.Record, status map[string]any, path, stage string) {
	t.Helper()
	errs := errorRecords(recs)
	if len(errs) != 1 {
		t.Fatalf("collection_error records = %v, want one for %s", errs, path)
	}
	rec := errs[0]
	text, _ := rec.Data["error"].(string)
	if rec.Data["source"] != path || rec.Data["path"] != path || rec.SourcePath != path || !strings.HasPrefix(text, stage+": ") {
		t.Errorf("collection_error = %v (source path %q), want source and path %s and an error that starts with %q", rec.Data, rec.SourcePath, path, stage+": ")
	}
	if _, ok := rec.Data["stage"]; ok {
		t.Errorf("collection_error has a stage key: %v", rec.Data)
	}
	if rec.EventTimeDesc != collection.ErrorEventTimeDesc {
		t.Errorf("collection_error event_time_desc = %q, want %q", rec.EventTimeDesc, collection.ErrorEventTimeDesc)
	}
	sourceErrors, _ := status["source_errors"].(map[string]string)
	if sourceErrors[path] != text {
		t.Errorf("source_errors = %v, want %q for %s", status["source_errors"], text, path)
	}
	if status["partial"] != true || status["termination"] != collection.TerminationCompleted {
		t.Errorf("partial = %v, termination = %v, want true and completed", status["partial"], status["termination"])
	}
}

// checkKeptPlistBytes checks that rec keeps the raw bytes of a plist that
// did not decode (R16), and that the status counts it as unparsed and not
// as a failed source (R4).
func checkKeptPlistBytes(t *testing.T, recs []types.Record, status map[string]any, path, content string) {
	t.Helper()
	if errs := errorRecords(recs); len(errs) != 0 {
		t.Errorf("collection_error records = %v, want none", errs)
	}
	var rec map[string]any
	for _, r := range recs {
		if r.SourcePath == path && r.Data["plist_base64"] != nil {
			rec = r.Data
		}
	}
	sum := sha1.Sum([]byte(content))
	if rec == nil || rec["plist_base64"] != base64.StdEncoding.EncodeToString([]byte(content)) ||
		rec["plist_sha1"] != hex.EncodeToString(sum[:]) || rec["plist_original_length"] != len(content) || rec["parse_error"] == nil {
		t.Fatalf("records = %v, want a record for %s that keeps the plist bytes", recs, path)
	}
	if status["plist_unparsed_count"] != 1 || status["partial"] != false || status["source_errors"] != nil {
		t.Errorf("status = %v, want plist_unparsed_count 1, not partial and no source_errors", status)
	}
}

func TestSafariDownloadsDecodeFailureKeepsBytes(t *testing.T) {
	home := t.TempDir()
	content := "not a plist \x00\x01"
	path := writeSafariFile(t, home, "Safari/Downloads.plist", content)
	withSafariHomes(t, home)

	recs, status := collectValid(t, downloadsModule{})
	checkKeptPlistBytes(t, recs, status, path, content)
	if status["metadata_emitted"] != 1 || len(recs) != 1 {
		t.Errorf("metadata_emitted = %v with %d data records, want 1 metadata record", status["metadata_emitted"], len(recs))
	}
}

func TestSafariDownloadsSymlinkedPlistIsNotFollowed(t *testing.T) {
	home := t.TempDir()
	target := writeSafariFile(t, home, "elsewhere.plist", `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array><dict><key>a</key><string>b</string></dict></array></plist>`)
	path := filepath.Join(home, "Library", "Safari", "Downloads.plist")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	withSafariHomes(t, home)

	recs, status := collectValid(t, downloadsModule{})
	if status["downloads_emitted"] != 0 {
		t.Errorf("downloads_emitted = %v, want 0: the module followed the symbolic link", status["downloads_emitted"])
	}
	checkFailedSource(t, recs, status, path, "open")
}

func TestSafariDownloadsContainerNotArrayKeepsDictionary(t *testing.T) {
	home := t.TempDir()
	writeSafariFile(t, home, "Safari/Downloads.plist", `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>DownloadHistory</key><string>odd</string></dict></plist>`)
	withSafariHomes(t, home)

	recs, status := collectValid(t, downloadsModule{})
	if len(recs) != 1 || recs[0].Data["DownloadHistory"] != "odd" {
		t.Fatalf("data records = %v, want one flat record that keeps DownloadHistory", recs)
	}
	issues, _ := status["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "unsupported_schema" || status["partial"] != true {
		t.Errorf("source_issues = %v, partial = %v, want one unsupported_schema issue and partial", status["source_issues"], status["partial"])
	}
}

func TestSafariExtensionsDecodeFailureKeepsBytes(t *testing.T) {
	home := t.TempDir()
	content := "not a plist \x00\x01"
	path := writeSafariFile(t, home, "Safari/Extensions/Extensions.plist", content)
	withSafariHomes(t, home)

	recs, status := collectValid(t, extensionsModule{})
	// The directory listing still shows Extensions.plist.
	if status["directory_entries_emitted"] != 1 {
		t.Errorf("directory_entries_emitted = %v, want 1", status["directory_entries_emitted"])
	}
	checkKeptPlistBytes(t, recs, status, path, content)
	if status["metadata_emitted"] != 1 {
		t.Errorf("metadata_emitted = %v, want 1", status["metadata_emitted"])
	}
}

func TestSafariNotificationsDecodeFailureKeepsBytes(t *testing.T) {
	home := t.TempDir()
	content := "not a plist \x00\x01"
	path := writeSafariFile(t, home, "Safari/PushNotifications.plist", content)
	withSafariHomes(t, home)

	recs, status := collectValid(t, notificationsModule{})
	checkKeptPlistBytes(t, recs, status, path, content)
}

func TestSafariNotificationsQueryFailureIsFailedSource(t *testing.T) {
	home := t.TempDir()
	path := writeSafariFile(t, home, "Safari/PerSitePreferences.db", "this is not a SQLite database, and it is long enough to fail the header check")
	withSafariHomes(t, home)

	recs, status := collectValid(t, notificationsModule{})
	checkFailedSource(t, recs, status, path, "query")
}

// writeSafariDB creates a SQLite database at ~/Library/<rel> under home and
// runs statements in it.
func writeSafariDB(t *testing.T, home, rel string, statements ...string) string {
	t.Helper()
	path := filepath.Join(home, "Library", rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestSafariNotificationsTableErrorDoesNotStopLaterTables(t *testing.T) {
	home := t.TempDir()
	// PRAGMA table_info fails for a virtual table whose module SQLite does
	// not know. The table comes first in sqlite_master.
	path := writeSafariDB(t, home, "Safari/PerSitePreferences.db",
		`PRAGMA writable_schema = ON;`,
		`INSERT INTO sqlite_master(type, name, tbl_name, rootpage, sql) VALUES('table', 'bad name', 'bad name', 0, 'CREATE VIRTUAL TABLE "bad name" USING kangal_no_such_module(preference, value, domain)');`,
		`PRAGMA writable_schema = OFF;`,
		`CREATE TABLE preference_values(preference TEXT, value TEXT, domain TEXT);`,
		`INSERT INTO preference_values VALUES('PushNotifications', 'allow', 'example.com');`,
	)
	withSafariHomes(t, home)

	recs, status := collectValid(t, notificationsModule{})
	if status["preferences_emitted"] != 1 || len(recs) != 1 || recs[0].Data["domain"] != "example.com" {
		t.Fatalf("records = %v, preferences_emitted = %v, want the row of the later table", recs, status["preferences_emitted"])
	}
	sourceErrors, _ := status["source_errors"].(map[string]string)
	if !strings.HasPrefix(sourceErrors[path], "table bad name: ") || status["table_errors"] != 1 || status["partial"] != true {
		t.Errorf("status = %v, want table_errors 1, partial and a source_errors entry for the table", status)
	}
}

func TestSafariNotificationsSidecarCopyFailureIsRecorded(t *testing.T) {
	home := t.TempDir()
	path := writeSafariDB(t, home, "Safari/PerSitePreferences.db",
		`CREATE TABLE preference_values(preference TEXT, value TEXT, domain TEXT);`,
		`INSERT INTO preference_values VALUES('PushNotifications', 'allow', 'example.com');`,
	)
	target := writeSafariFile(t, home, "elsewhere", "shm")
	if err := os.Symlink(target, path+"-shm"); err != nil {
		t.Fatal(err)
	}
	withSafariHomes(t, home)

	_, status := collectValid(t, notificationsModule{})
	issues, _ := status["source_issues"].([]map[string]any)
	if status["sidecar_copy_errors"] != 1 || status["partial"] != true || len(issues) != 1 ||
		issues[0]["kind"] != "sidecar_copy" || issues[0]["path"] != path+"-shm" {
		t.Errorf("status = %v, want sidecar_copy_errors 1, partial and one sidecar_copy issue", status)
	}
}

func TestSafariHistorySidecarCopyFailureIsRecorded(t *testing.T) {
	home := t.TempDir()
	writeSafariHistory(t, home)
	path := filepath.Join(home, "Library", "Safari", "History.db")
	target := writeSafariFile(t, home, "elsewhere", "wal")
	if err := os.Symlink(target, path+"-wal"); err != nil {
		t.Fatal(err)
	}
	withSafariHomes(t, home)

	_, status := collectValid(t, module{})
	issues, _ := status["source_issues"].([]map[string]any)
	if status["sidecar_copy_errors"] != 1 || status["partial"] != true || len(issues) != 1 ||
		issues[0]["kind"] != "sidecar_copy" || issues[0]["path"] != path+"-wal" {
		t.Errorf("status = %v, want sidecar_copy_errors 1, partial and one sidecar_copy issue", status)
	}
}

func TestSafariHistoryStageFailureIsFailedSource(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a file with mode 0")
	}
	home := t.TempDir()
	path := writeSafariFile(t, home, "Safari/History.db", "x")
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	withSafariHomes(t, home)

	recs, status := collectValid(t, module{})
	checkFailedSource(t, recs, status, path, "stage")
}

// TestStatusContractDownloads runs safari_downloads on a home without Safari files.
// The module must end with one valid completed status record and must stop
// after a sink failure.
func TestStatusContractDownloads(t *testing.T) {
	withSafariHomes(t, t.TempDir())
	mod := downloadsModule{}
	rec := statustest.Completed(t, "safari_downloads", mod, newTestCollectionRun(t, mod))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false for a home without Safari files (status %#v)", rec.Data["partial"], rec.Data)
	}
	statustest.SinkFailure(t, mod, newTestCollectionRun(t, mod), 1)
}

// TestStatusContractExtensions runs safari_extensions on a home without Safari files.
// The module must end with one valid completed status record and must stop
// after a sink failure.
func TestStatusContractExtensions(t *testing.T) {
	withSafariHomes(t, t.TempDir())
	mod := extensionsModule{}
	rec := statustest.Completed(t, "safari_extensions", mod, newTestCollectionRun(t, mod))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false for a home without Safari files (status %#v)", rec.Data["partial"], rec.Data)
	}
	statustest.SinkFailure(t, mod, newTestCollectionRun(t, mod), 1)
}

// TestStatusContractNotifications runs safari_notifications on a home without Safari files.
// The module must end with one valid completed status record and must stop
// after a sink failure.
func TestStatusContractNotifications(t *testing.T) {
	withSafariHomes(t, t.TempDir())
	mod := notificationsModule{}
	rec := statustest.Completed(t, "safari_notifications", mod, newTestCollectionRun(t, mod))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false for a home without Safari files (status %#v)", rec.Data["partial"], rec.Data)
	}
	statustest.SinkFailure(t, mod, newTestCollectionRun(t, mod), 1)
}
