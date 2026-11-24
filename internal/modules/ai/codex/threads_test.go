// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package codex

import (
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

func openTestDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func mustExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

const threadsSchema = `CREATE TABLE threads (
	id TEXT PRIMARY KEY, rollout_path TEXT, created_at INTEGER, updated_at INTEGER,
	created_at_ms INTEGER, updated_at_ms INTEGER, archived INTEGER, archived_at INTEGER,
	title TEXT, first_user_message TEXT, unexpected_future_column TEXT)`

// writeThreadsDB writes a closed database with the threads table and rows.
func writeThreadsDB(t *testing.T, path string) {
	t.Helper()
	db := openTestDB(t, path)
	mustExec(t, db, threadsSchema)
	mustExec(t, db, `INSERT INTO threads VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		testThreadID, "/rollouts/a.jsonl", 1763888000, 1763888100, 1763888000123, 1763888100456, 0, nil, "Fix the build", "run the tests", "extra-1")
	mustExec(t, db, `INSERT INTO threads VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		testRolloutID, "/rollouts/b.jsonl", 1763889000, 1763889100, nil, nil, 1, 1763889200, "Archived", nil, nil)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

// isolateTemp makes the module stage into a directory that the test owns.
func isolateTemp(t *testing.T) string {
	t.Helper()
	dir := evalTempDir(t)
	t.Setenv("TMPDIR", dir)
	return dir
}

func assertNoStagingLeft(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("staging directory is not removed: %v", entries)
	}
}

func threadRecords(recs []types.Record) []types.Record { return byKind(recs, "thread") }

func TestTranscriptsThreadsEmitsEveryRowAndColumn(t *testing.T) {
	tmp := isolateTemp(t)
	home := newFixtureHome(t)
	db := filepath.Join(home, ".codex", "state_5.sqlite")
	writeThreadsDB(t, db)
	before := shasum(t, db)

	recs := collectAll(t)
	rows := threadRecords(recs)
	if len(rows) != 2 {
		t.Fatalf("got %d thread records, want 2", len(rows))
	}
	first := rows[0]
	if first.SourcePath != db || first.Username != testAccount || first.Data["source_type"] != "state_database" {
		t.Errorf("envelope = %q %q %v", first.SourcePath, first.Username, first.Data["source_type"])
	}
	thread := first.Data["thread"].(map[string]any)
	if len(thread) != 11 {
		t.Errorf("thread has %d columns, want all 11 (also the unexpected one): %v", len(thread), thread)
	}
	if thread["id"] != testThreadID || thread["unexpected_future_column"] != "extra-1" || thread["title"] != "Fix the build" {
		t.Errorf("thread = %v", thread)
	}
	if fmt.Sprint(thread["updated_at_ms"]) != "1763888100456" {
		t.Errorf("updated_at_ms = %v", thread["updated_at_ms"])
	}
	if v, ok := rows[1].Data["thread"].(map[string]any)["first_user_message"]; !ok || v != nil {
		t.Errorf("a NULL column is not kept as null: %v, %v", v, ok)
	}
	// The row time comes from updated_at_ms, then updated_at.
	if want := time.UnixMilli(1763888100456).UTC(); !first.EventTime.Equal(want) || !strings.HasPrefix(first.EventTimeDesc, "threads table updated_at_ms") {
		t.Errorf("event_time = %v, %q", first.EventTime, first.EventTimeDesc)
	}
	if first.Data["updated_at_ms_time"] != "2025-11-23T08:55:00.456Z" || fmt.Sprint(first.Data["updated_at_ms_raw"]) != "1763888100456" {
		t.Errorf("updated_at_ms_time, raw = %v, %v", first.Data["updated_at_ms_time"], first.Data["updated_at_ms_raw"])
	}
	if first.Data["created_at_time"] != "2025-11-23T08:53:20Z" || first.Data["updated_at_time"] != "2025-11-23T08:55:00Z" {
		t.Errorf("created_at_time, updated_at_time = %v, %v", first.Data["created_at_time"], first.Data["updated_at_time"])
	}
	if _, ok := first.Data["archived_at_time"]; ok {
		t.Error("a NULL archived_at has archived_at_time")
	}
	if rows[1].Data["archived_at_time"] != "2025-11-23T09:13:20Z" {
		t.Errorf("archived_at_time = %v", rows[1].Data["archived_at_time"])
	}
	if !strings.HasPrefix(rows[1].EventTimeDesc, "threads table updated_at") || !rows[1].EventTime.Equal(time.Unix(1763889100, 0).UTC()) {
		t.Errorf("row without ms columns: event_time = %v, %q", rows[1].EventTime, rows[1].EventTimeDesc)
	}
	// The staged copy has the SHA-1 and length of the source bytes.
	info, err := os.Stat(db)
	if err != nil {
		t.Fatal(err)
	}
	if first.Data["database_sha1"] != before || first.Data["database_original_length"] != int(info.Size()) {
		t.Errorf("database_sha1, length = %v, %v", first.Data["database_sha1"], first.Data["database_original_length"])
	}
	for _, key := range []string{"wal_sha1", "shm_sha1", "journal_sha1"} {
		if _, ok := first.Data[key]; ok {
			t.Errorf("a missing sidecar has %s", key)
		}
	}
	if after := shasum(t, db); after != before {
		t.Error("the source database changed")
	}
	status := statusData(t, recs)
	wantCounter(t, status, "threads_emitted", 2)
	wantCounter(t, status, "state_databases_count", 1)
	if isPartial(status) {
		t.Errorf("a clean database read is partial: %#v", status)
	}
	if got := byKind(recs, collection.ExcludedRecordKind); len(got) != 0 {
		t.Errorf("excluded entries = %v", got)
	}
	assertNoStagingLeft(t, tmp)
}

func TestTranscriptsThreadsKeepsValuesJSONCannotCarry(t *testing.T) {
	isolateTemp(t)
	home := newFixtureHome(t)
	db := openTestDB(t, filepath.Join(home, ".codex", "state_5.sqlite"))
	mustExec(t, db, `CREATE TABLE threads (id TEXT, blob_col BLOB, real_col REAL, text_col TEXT, updated_at INTEGER)`)
	mustExec(t, db, `INSERT INTO threads VALUES ('a', x'00ff10', 9e999, CAST(x'fffe' AS TEXT), 99999999999999)`)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	recs := collectAll(t)
	rows := threadRecords(recs)
	if len(rows) != 1 {
		t.Fatalf("got %d thread records", len(rows))
	}
	d := rows[0].Data
	thread := d["thread"].(map[string]any)
	values := d["thread_values"].(map[string]any)
	if thread["blob_col"] != "AP8Q" {
		t.Errorf("blob_col = %v, want base64 AP8Q", thread["blob_col"])
	}
	blob := values["/blob_col"].(map[string]any)
	blobSum := sha1.Sum([]byte{0x00, 0xff, 0x10})
	if blob["value_type"] != "bytes" || blob["original_length"] != 3 || blob["sha1"] != hex.EncodeToString(blobSum[:]) {
		t.Errorf("blob_col stand-in = %v", blob)
	}
	if thread["real_col"] != "+Inf" || values["/real_col"].(map[string]any)["error"] != "out of range" {
		t.Errorf("real_col = %v, %v", thread["real_col"], values["/real_col"])
	}
	if thread["text_col"] != "//4=" || values["/text_col"].(map[string]any)["value_type"] != "bytes" {
		t.Errorf("text_col = %v, %v", thread["text_col"], values["/text_col"])
	}
	// A time outside years 0 to 9999 keeps its raw value and gets an error.
	if d["updated_at_error"] != "out of range" || fmt.Sprint(d["updated_at_raw"]) != "99999999999999" {
		t.Errorf("updated_at_error, raw = %v, %v", d["updated_at_error"], d["updated_at_raw"])
	}
	if _, ok := d["updated_at_time"]; ok {
		t.Error("an out-of-range time has updated_at_time")
	}
	if rows[0].EventTimeDesc != "collection_time (threads row has no usable time)" || !rows[0].EventTime.Equal(rows[0].Collected) {
		t.Errorf("event_time = %v, %q", rows[0].EventTime, rows[0].EventTimeDesc)
	}
	if _, err := rows[0].JSONLine(); err != nil {
		t.Errorf("the record does not encode: %v", err)
	}
}

func TestTranscriptsThreadsKeepsLargeCellsWhole(t *testing.T) {
	isolateTemp(t)
	home := newFixtureHome(t)
	db := openTestDB(t, filepath.Join(home, ".codex", "state_5.sqlite"))
	mustExec(t, db, `CREATE TABLE threads (id TEXT, first_user_message TEXT)`)
	big := strings.Repeat("p", 3<<20)
	mustExec(t, db, `INSERT INTO threads VALUES ('a', ?)`, big)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	rows := threadRecords(collectAll(t))
	if len(rows) != 1 || rows[0].Data["thread"].(map[string]any)["first_user_message"] != big {
		t.Fatal("a large cell is not kept whole")
	}
}

func TestTranscriptsThreadsReadsRowsThatAreOnlyInTheWal(t *testing.T) {
	isolateTemp(t)
	home := newFixtureHome(t)
	path := filepath.Join(home, ".codex", "state_5.sqlite")
	db := openTestDB(t, path)
	mustExec(t, db, `PRAGMA journal_mode=WAL`)
	mustExec(t, db, `CREATE TABLE threads (id TEXT, title TEXT)`)
	mustExec(t, db, `INSERT INTO threads VALUES ('wal-only', 'in the log')`)
	wal := path + "-wal"
	if info, err := os.Stat(wal); err != nil || info.Size() == 0 {
		t.Fatalf("the fixture has no WAL data: %v", err)
	}
	walSum := shasum(t, wal)

	recs := collectAll(t)
	rows := threadRecords(recs)
	if len(rows) != 1 || rows[0].Data["thread"].(map[string]any)["id"] != "wal-only" {
		t.Fatalf("rows = %v", rows)
	}
	if rows[0].Data["wal_sha1"] != walSum {
		t.Errorf("wal_sha1 = %v, want %s", rows[0].Data["wal_sha1"], walSum)
	}
	if _, ok := rows[0].Data["wal_original_length"]; !ok {
		t.Error("no wal_original_length")
	}
	if _, ok := rows[0].Data["shm_sha1"]; !ok {
		t.Error("no shm_sha1 for an existing -shm file")
	}
	dbs := byKind(recs, "state_database")
	if len(dbs) != 1 || dbs[0].Data["wal_sha1"] != walSum || dbs[0].Data["row_count"] != 1 || dbs[0].Data["shm_sha1"] == nil {
		t.Errorf("state_database = %v, want the wal and shm keys and row_count 1", dbs)
	}
	// The sidecars belong to the database: they have no excluded_entry.
	if got := byKind(recs, collection.ExcludedRecordKind); len(got) != 0 {
		t.Errorf("excluded entries = %v", got)
	}
	if shasum(t, wal) != walSum {
		t.Error("the source WAL changed")
	}
}

func TestTranscriptsThreadsReadsEveryStateVersion(t *testing.T) {
	isolateTemp(t)
	home := newFixtureHome(t)
	writeThreadsDB(t, filepath.Join(home, ".codex", "state_4.sqlite"))
	writeThreadsDB(t, filepath.Join(home, ".codex", "state_5.sqlite"))
	writeFile(t, filepath.Join(home, ".codex", "state_x.sqlite"), []byte("not a state database"))

	recs := collectAll(t)
	if got := len(threadRecords(recs)); got != 4 {
		t.Errorf("got %d thread records, want 4", got)
	}
	status := statusData(t, recs)
	wantCounter(t, status, "state_databases_count", 2)
	wantCounter(t, status, "entries_excluded", 1)
}

// A database that Kangal copied and could not read gets a state_database
// record with the read error. The rows are lost, so the record and the run are
// partial. The run continues with the other sources.
func TestTranscriptsThreadsDatabaseWithoutThreadsTableHasAPartialRecord(t *testing.T) {
	tmp := isolateTemp(t)
	home := newFixtureHome(t)
	path := filepath.Join(home, ".codex", "state_5.sqlite")
	db := openTestDB(t, path)
	mustExec(t, db, `CREATE TABLE other (id TEXT)`)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	writeLines(t, filepath.Join(home, ".codex", "history.jsonl"), `{"ts":1,"text":"x"}`)

	recs := collectAll(t)
	rec := wantReadFailedDatabase(t, recs, path)
	if text, _ := rec.Data["read_error"].(string); !strings.Contains(text, "no threads table") {
		t.Errorf("read_error = %q, want the missing table", text)
	}
	if len(byKind(recs, "history_entry")) != 1 {
		t.Error("history is not collected after a failed database")
	}
	assertNoStagingLeft(t, tmp)
}

func TestTranscriptsThreadsCorruptDatabaseHasAPartialRecord(t *testing.T) {
	isolateTemp(t)
	home := newFixtureHome(t)
	path := filepath.Join(home, ".codex", "state_5.sqlite")
	writeFile(t, path, []byte(strings.Repeat("this is not a database ", 200)))

	wantReadFailedDatabase(t, collectAll(t), path)
}

// wantReadFailedDatabase checks the state_database record of a database that
// Kangal copied and could not read: it has the read error, the SHA-1 and the
// length of the copy and no row_count, and it sets partial.
func wantReadFailedDatabase(t *testing.T, recs []types.Record, path string) types.Record {
	t.Helper()
	dbs := byKind(recs, "state_database")
	if len(dbs) != 1 {
		t.Fatalf("got %d state_database records, want 1", len(dbs))
	}
	rec := dbs[0]
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if rec.SourcePath != path || rec.Data["database_path"] != path || rec.Username != testAccount {
		t.Errorf("source_path, database_path, username = %q, %v, %q", rec.SourcePath, rec.Data["database_path"], rec.Username)
	}
	if rec.Data["read_error"] == nil || rec.Data["evidence_partial"] != true {
		t.Errorf("read_error, evidence_partial = %v, %v", rec.Data["read_error"], rec.Data["evidence_partial"])
	}
	if rec.Data["database_sha1"] != shasum(t, path) || rec.Data["database_original_length"] != int(info.Size()) {
		t.Errorf("database_sha1, database_original_length = %v, %v", rec.Data["database_sha1"], rec.Data["database_original_length"])
	}
	if _, ok := rec.Data["row_count"]; ok {
		t.Errorf("a database that was not read has row_count %v", rec.Data["row_count"])
	}
	if errs := byKind(recs, collection.ErrorRecordKind); len(errs) != 0 {
		t.Errorf("collection_error records = %v, want the error on the state_database record", errs)
	}
	status := statusData(t, recs)
	wantCounter(t, status, "read_errors", 1)
	wantCounter(t, status, "state_databases_emitted", 1)
	wantCounter(t, status, "state_databases_count", 0)
	if !isPartial(status) {
		t.Error("a database that Kangal could not read is not partial")
	}
	return rec
}

// A database with an empty threads table still gets a state_database record:
// an empty table with a recent modification time can show wiped threads.
func TestTranscriptsStateDatabaseRecordForAnEmptyThreadsTable(t *testing.T) {
	isolateTemp(t)
	home := newFixtureHome(t)
	path := filepath.Join(home, ".codex", "state_5.sqlite")
	db := openTestDB(t, path)
	mustExec(t, db, threadsSchema)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	mtime := time.Date(2026, 11, 22, 7, 8, 9, 0, time.UTC)
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}

	recs := collectAll(t)
	if got := threadRecords(recs); len(got) != 0 {
		t.Fatalf("thread records = %v", got)
	}
	rec := wantStateDatabase(t, recs, path, 0)
	if !rec.EventTime.Equal(mtime) || rec.EventTimeDesc != "state database file modification time; last write to the database file, not to its -wal file" {
		t.Errorf("event_time = %v, %q", rec.EventTime, rec.EventTimeDesc)
	}
	if got := rec.Data["file"].(map[string]any)["modified_time"]; got != "2026-11-22T07:08:09Z" {
		t.Errorf("file.modified_time = %v", got)
	}
}

// wantStateDatabase checks the one state_database record of a database that
// Kangal read in full.
func wantStateDatabase(t *testing.T, recs []types.Record, path string, rows int) types.Record {
	t.Helper()
	dbs := byKind(recs, "state_database")
	if len(dbs) != 1 {
		t.Fatalf("got %d state_database records, want 1", len(dbs))
	}
	rec := dbs[0]
	if recs[len(recs)-2].Data["record_kind"] != "state_database" {
		t.Error("the state_database record is not after the thread records")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	d := rec.Data
	if rec.SourcePath != path || d["database_path"] != path || d["source_type"] != "state_database" || rec.Username != testAccount {
		t.Errorf("envelope = %q %v %v %q", rec.SourcePath, d["database_path"], d["source_type"], rec.Username)
	}
	if d["row_count"] != rows {
		t.Errorf("row_count = %v, want %d", d["row_count"], rows)
	}
	file := codexFileObject(t, d, path, collection.FileSourceFstat)
	if d["database_sha1"] != shasum(t, path) || d["database_original_length"] != int(info.Size()) || file["logical_size"] != info.Size() {
		t.Errorf("database_sha1, database_original_length, file.logical_size = %v, %v, %v", d["database_sha1"], d["database_original_length"], file["logical_size"])
	}
	if file["sha1"] != d["database_sha1"] {
		t.Errorf("file.sha1 = %v, want database_sha1 %v", file["sha1"], d["database_sha1"])
	}
	if file["mode"] != uint32(st.Mode) || file["uid"] != st.Uid || file["inode"] != st.Ino || file["device"] != uint64(st.Dev) {
		t.Errorf("file.mode, file.uid, file.inode, file.device = %v, %v, %v, %v", file["mode"], file["uid"], file["inode"], file["device"])
	}
	for _, key := range []string{"file_mode", "file_uid", "file_gid", "file_inode", "file_device", "file_original_length", "file_modified_time", "file_modified_raw", "file_changed_time", "file_birth_time"} {
		if _, ok := d[key]; ok {
			t.Errorf("state_database has %s outside the file object", key)
		}
	}
	for _, key := range []string{"read_error", "evidence_partial"} {
		if _, ok := d[key]; ok {
			t.Errorf("a database read in full has %s", key)
		}
	}
	status := statusData(t, recs)
	wantCounter(t, status, "state_databases_emitted", 1)
	if isPartial(status) {
		t.Errorf("a clean database read is partial: %#v", status)
	}
	return rec
}

func TestTranscriptsStateDatabaseRecordCountsTheRows(t *testing.T) {
	isolateTemp(t)
	home := newFixtureHome(t)
	path := filepath.Join(home, ".codex", "state_5.sqlite")
	writeThreadsDB(t, path)

	recs := collectAll(t)
	wantStateDatabase(t, recs, path, 2)
	if got := len(threadRecords(recs)); got != 2 {
		t.Errorf("got %d thread records, want 2", got)
	}
}

func TestTranscriptsThreadsSymlinkedDatabaseIsExcluded(t *testing.T) {
	isolateTemp(t)
	home := newFixtureHome(t)
	target := filepath.Join(evalTempDir(t), "outside.sqlite")
	writeThreadsDB(t, target)
	link := filepath.Join(home, ".codex", "state_5.sqlite")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	recs := collectAll(t)
	assertSymlinkExcluded(t, recs, link, target)
	if len(threadRecords(recs)) != 0 {
		t.Error("the module read a symlinked database")
	}
}

// A symbolic link in place of a sidecar is an excluded_entry with its target.
// Kangal does not follow it, and reads the database without that sidecar.
func TestTranscriptsThreadsSymlinkedSidecarIsExcludedAndNotUsed(t *testing.T) {
	isolateTemp(t)
	home := newFixtureHome(t)
	path := filepath.Join(home, ".codex", "state_5.sqlite")
	writeThreadsDB(t, path)
	target := filepath.Join(evalTempDir(t), "wal")
	writeFile(t, target, []byte(testSentinel))
	if err := os.Symlink(target, path+"-wal"); err != nil {
		t.Fatal(err)
	}

	recs := collectAll(t)
	assertSymlinkExcluded(t, recs, path+"-wal", target)
	threads := threadRecords(recs)
	if len(threads) != 2 {
		t.Fatalf("got %d thread records, want 2", len(threads))
	}
	for _, rec := range threads {
		if !reflect.DeepEqual(rec.Data["sidecars_not_used"], []string{"wal"}) {
			t.Errorf("sidecars_not_used = %#v, want [wal]", rec.Data["sidecars_not_used"])
		}
		if _, ok := rec.Data["wal_sha1"]; ok {
			t.Error("a thread record has wal_sha1 for a sidecar that Kangal did not copy")
		}
	}
	dbs := byKind(recs, "state_database")
	if len(dbs) != 1 || !reflect.DeepEqual(dbs[0].Data["sidecars_not_used"], []string{"wal"}) {
		t.Errorf("state_database = %v, want sidecars_not_used [wal]", dbs)
	}
	for _, rec := range byKind(recs, collection.ErrorRecordKind) {
		t.Errorf("collection_error %v, want none", rec.Data)
	}
	if strings.Contains(encodedRecords(t, recs), testSentinel) {
		t.Error("the sidecar link was followed")
	}
}

func TestTranscriptsThreadsStopsAfterCallbackRejection(t *testing.T) {
	tmp := isolateTemp(t)
	home := newFixtureHome(t)
	db := openTestDB(t, filepath.Join(home, ".codex", "state_5.sqlite"))
	mustExec(t, db, `CREATE TABLE threads (id TEXT)`)
	for i := 0; i < 5; i++ {
		mustExec(t, db, `INSERT INTO threads VALUES (?)`, fmt.Sprint(i))
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	stop := errors.New("sink rejected the row")
	calls := 0
	err := transcriptsModule{}.Stream(t.Context(), newTestRun(t), func(types.Record) error {
		calls++
		if calls == 2 {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || calls != 2 {
		t.Errorf("Stream = %v after %d calls, want the sink error after 2", err, calls)
	}
	assertNoStagingLeft(t, tmp)
}

// A time column that holds a value that is not an integer keeps the value in
// _raw and gets an _error. The row uses the collection time.
func TestTranscriptsThreadsTimeColumnThatIsNotAnIntegerHasAnError(t *testing.T) {
	isolateTemp(t)
	home := newFixtureHome(t)
	path := filepath.Join(home, ".codex", "state_5.sqlite")
	db := openTestDB(t, path)
	mustExec(t, db, `CREATE TABLE threads (id TEXT, created_at, created_at_ms, updated_at, updated_at_ms, archived_at)`)
	mustExec(t, db, `INSERT INTO threads VALUES (?,?,?,?,?,9e999)`, testThreadID, "2025-11-23", 1763888000123.5, []byte{0xff, 0x00}, nil)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	recs := collectAll(t)
	rows := threadRecords(recs)
	if len(rows) != 1 {
		t.Fatalf("got %d thread records, want 1", len(rows))
	}
	data := rows[0].Data
	for column, wantErr := range map[string]string{
		"created_at":    "the value is not an integer",
		"created_at_ms": "the value is not an integer",
		"updated_at":    "the value is not an integer",
		"archived_at":   outOfRangeText,
	} {
		if data[column+"_error"] != wantErr {
			t.Errorf("%s_error = %v, want %q", column, data[column+"_error"], wantErr)
		}
		thread := data["thread"].(map[string]any)
		if !reflect.DeepEqual(data[column+"_raw"], thread[column]) {
			t.Errorf("%s_raw = %#v, want the column value %#v", column, data[column+"_raw"], thread[column])
		}
		if _, ok := data[column+"_time"]; ok {
			t.Errorf("%s has %s_time", column, column)
		}
	}
	for _, key := range []string{"updated_at_ms_raw", "updated_at_ms_error", "updated_at_ms_time"} {
		if _, ok := data[key]; ok {
			t.Errorf("a NULL column has %s", key)
		}
	}
	if !strings.HasPrefix(rows[0].EventTimeDesc, "collection_time") {
		t.Errorf("event_time_desc = %q, want collection_time", rows[0].EventTimeDesc)
	}
	if isPartial(statusData(t, recs)) {
		t.Error("a time value that is not an integer is partial")
	}
}

// A sidecar that cannot be copied fails the database. The failure record
// keeps the SHA-1 and the length of each file that Kangal copied, and a
// symlinked sidecar after the failed one is still excluded.
func TestTranscriptsThreadsFailedSidecarCopyKeepsTheOtherFiles(t *testing.T) {
	skipAsRoot(t)
	tmp := isolateTemp(t)
	home := newFixtureHome(t)
	path := filepath.Join(home, ".codex", "state_5.sqlite")
	writeThreadsDB(t, path)
	writeFile(t, path+"-wal", []byte("wal bytes"))
	if err := os.Chmod(path+"-wal", 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path+"-wal", 0o600) })
	target := filepath.Join(evalTempDir(t), "shm")
	writeFile(t, target, []byte(testSentinel))
	if err := os.Symlink(target, path+"-shm"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, path+"-journal", []byte("journal bytes"))

	recs := collectAll(t)
	errs := byKind(recs, collection.ErrorRecordKind)
	if len(errs) != 1 || errs[0].Data["source"] != path {
		t.Fatalf("collection_error records = %v", errs)
	}
	failure := errs[0].Data
	if failure["database_sha1"] != shasum(t, path) {
		t.Errorf("database_sha1 = %v, want the SHA-1 of the database", failure["database_sha1"])
	}
	if failure["journal_sha1"] != shasum(t, path+"-journal") || failure["journal_original_length"] != len("journal bytes") {
		t.Errorf("journal_sha1, length = %v, %v", failure["journal_sha1"], failure["journal_original_length"])
	}
	if _, ok := failure["wal_sha1"]; ok {
		t.Error("the failed sidecar has wal_sha1")
	}
	if text, _ := failure["error"].(string); !strings.Contains(text, "state_5.sqlite-wal") {
		t.Errorf("error = %q, want the name of the failed sidecar", text)
	}
	if !reflect.DeepEqual(failure["sidecars_not_used"], []string{"shm"}) {
		t.Errorf("sidecars_not_used = %#v, want [shm]", failure["sidecars_not_used"])
	}
	var excluded []types.Record
	for _, rec := range byKind(recs, collection.ExcludedRecordKind) {
		if rec.Data["path"] == path+"-shm" {
			excluded = append(excluded, rec)
		}
	}
	if len(excluded) != 1 || excluded[0].Data["symlink_target"] != target {
		t.Errorf("excluded_entry for the shm link = %v, want one with symlink_target %s", excluded, target)
	}
	if len(threadRecords(recs)) != 0 || len(byKind(recs, "state_database")) != 0 {
		t.Error("a database with a failed sidecar copy gives thread or state_database records")
	}
	assertNoStagingLeft(t, tmp)
}
