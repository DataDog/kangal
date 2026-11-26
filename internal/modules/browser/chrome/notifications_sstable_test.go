// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/modules/browser/browsertest"
	"github.com/DataDog/kangal/internal/types"
)

// writePlatformTable writes an SSTable into the profile's "Platform
// Notifications" directory and returns its path.
func writePlatformTable(t *testing.T, profilePath, name string, data []byte) string {
	t.Helper()
	writePlatformLog(t, profilePath, name, data)
	return filepath.Join(profilePath, "Platform Notifications", name)
}

func platformRecords(recs []types.Record, path string) []types.Record {
	var out []types.Record
	for _, rec := range recs {
		if rec.SourcePath == path && rec.Data["source"] == "platform_notifications" {
			out = append(out, rec)
		}
	}
	return out
}

func TestNotificationsSSTableRecords(t *testing.T) {
	for _, compress := range []bool{false, true} {
		home := filepath.Join(t.TempDir(), "Users", "john.doe")
		profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
		live := notificationKey("DATA", "https_a.example.com_0", "https://a.example.com/n#1")
		gone := notificationKey("DATA", "https_a.example.com_0", "https://a.example.com/n#2")
		table := buildTable([][]tableKV{{
			{key: live, seq: 11, kind: 1, value: notificationValue("Table title", "", "body", "tag", "https://a.example.com/i.png")},
			{key: gone, seq: 12, kind: 0},
		}}, compress)
		path := writePlatformTable(t, profilePath, "000005.ldb", table.data)

		recs := platformRecords(collectNotifications(t, home), path)
		if len(recs) != 2 {
			t.Fatalf("compress %v: SSTable records = %v, want a notification and a tombstone", compress, recs)
		}
		write, del := recs[0].Data, recs[1].Data
		if write["record_kind"] != "DATA" || write["ldb_op"] != "write" || write["ldb_seq"] != uint64(11) || write["title"] != "Table title" {
			t.Errorf("compress %v: notification record = %v", compress, write)
		}
		if del["record_kind"] != "DATA" || del["ldb_op"] != "delete" || del["ldb_seq"] != uint64(12) || del["notification_url"] != "https://a.example.com/n#2" {
			t.Errorf("compress %v: tombstone record = %v", compress, del)
		}
		if _, ok := del["raw_value"]; ok {
			t.Errorf("compress %v: tombstone has raw_value: %v", compress, del)
		}
		for _, d := range []map[string]any{write, del} {
			if d["source_format"] != "sstable" || d["block_offset"] != int64(table.blockOffsets[0]) || d["evidence_partial"] != nil {
				t.Errorf("compress %v: source fields = %v", compress, d)
			}
		}
		if recs[0].EventTimeDesc == "" {
			t.Errorf("compress %v: event_time_desc is empty", compress)
		}
	}
}

func TestNotificationsHealthySSTableIsNotPartial(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
	key := notificationKey("DATA", "https_a.example.com_0", "https://a.example.com/n#1")
	writePlatformTable(t, profilePath, "000005.ldb", buildTable([][]tableKV{{{key: key, seq: 1, kind: 1, value: notificationValue("t", "", "b", "g", "")}}}, true).data)
	useChromeHomes(t, home)

	status := collectStatus(t, notificationsModule{})
	if status["partial"] != false || status["evidence_partial_emitted"] != 0 || status["read_errors"] != 0 {
		t.Errorf("status = %v, want not partial", status)
	}
}

func TestNotificationsSSTableCorruptBlockKeepsPrefix(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
	k1 := notificationKey("DATA", "https_a.example.com_0", "https://a.example.com/n#1")
	k2 := notificationKey("DATA", "https_a.example.com_0", "https://a.example.com/n#2")
	table := buildTable([][]tableKV{
		{{key: k1, seq: 1, kind: 1, value: notificationValue("first", "", "b", "g", "")}},
		{{key: k2, seq: 2, kind: 1, value: notificationValue("second", "", "b", "g", "")}},
	}, true)
	table.data[table.blockOffsets[1]+1] ^= 0xff
	path := writePlatformTable(t, profilePath, "000005.ldb", table.data)

	recs := platformRecords(collectNotifications(t, home), path)
	if len(recs) != 2 || recs[0].Data["title"] != "first" {
		t.Fatalf("records = %v, want the first notification and a diagnostic", recs)
	}
	diag := recs[1].Data
	// The record keeps all raw bytes of the bad block, so it is not partial
	// (R4, raw kept), as a WAL crc_mismatch record.
	if diag["record_kind"] != "parser_diagnostic" || diag["status"] != "block_checksum_mismatch" || diag["evidence_partial"] != nil ||
		diag["source_format"] != "sstable" || diag["block_offset"] != int64(table.blockOffsets[1]) || diag["raw"] == nil {
		t.Errorf("diagnostic = %v", diag)
	}
	status := collectStatus(t, notificationsModule{})
	if status["partial"] != false || status["evidence_partial_emitted"] != 0 {
		t.Errorf("status = %v, want not partial and evidence_partial_emitted 0", status)
	}
}

func TestNotificationsKeyInLogAndSSTableKeepsBoth(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
	key := notificationKey("DATA", "https_a.example.com_0", "https://a.example.com/n#1")
	tablePath := writePlatformTable(t, profilePath, "000005.ldb", buildTable([][]tableKV{{{key: key, seq: 3, kind: 1, value: notificationValue("old", "", "b", "g", "")}}}, true).data)
	writePlatformLog(t, profilePath, "000006.log", frameRecord(ldbRecordFull, buildWriteBatch(9, putDeletion(key), 1)))
	logPath := filepath.Join(profilePath, "Platform Notifications", "000006.log")

	recs := collectNotifications(t, home)
	fromTable, fromLog := platformRecords(recs, tablePath), platformRecords(recs, logPath)
	if len(fromTable) != 1 || len(fromLog) != 1 {
		t.Fatalf("table records = %v, log records = %v, want one each", fromTable, fromLog)
	}
	if d := fromTable[0].Data; d["ldb_op"] != "write" || d["ldb_seq"] != uint64(3) || d["source_format"] != "sstable" || d["title"] != "old" {
		t.Errorf("table record = %v", d)
	}
	if d := fromLog[0].Data; d["ldb_op"] != "delete" || d["ldb_seq"] != uint64(9) || d["source_format"] != "wal" {
		t.Errorf("log record = %v", d)
	}
}

func TestNotificationsUnreadableSSTableFailsSource(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
	path := writePlatformTable(t, profilePath, "000004.ldb", []byte("sstable bytes"))

	recs := collectNotifications(t, home)
	requireSourceFailure(t, recs, path, "sstable: sstable_unreadable: ")
	rec := findSourceFailure(recs, path)
	file := browsertest.RequireFileObject(t, rec.Data["file"], path, collection.FileSourceFstat, "regular")
	if file["logical_size"] != int64(len("sstable bytes")) || rec.Data["status"] != "sstable_unreadable" {
		t.Errorf("collection_error = %v", rec.Data)
	}
	raw, _ := rec.Data["raw_table"].(map[string]any)
	if raw["base64"] != base64.StdEncoding.EncodeToString([]byte("sstable bytes")) || raw["length"] != len("sstable bytes") {
		t.Errorf("raw_table = %v, want the %d file bytes", rec.Data["raw_table"], len("sstable bytes"))
	}
	useChromeHomes(t, home)
	status := collectStatus(t, notificationsModule{})
	if status["partial"] != true || status["read_errors"] != 1 {
		t.Errorf("status = %v, want partial and read_errors 1", status)
	}
	if text := sourceErrorFor(status, path); text == "" {
		t.Errorf("source_errors has no entry for %s: %v", path, status["source_errors"])
	}
}

// A table that has no footer (for example, a truncated copy) keeps all of
// its bytes in the collection_error record.
func TestNotificationsTruncatedSSTableKeepsRawBytes(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
	key := notificationKey("DATA", "https_a.example.com_0", "https://a.example.com/n#1")
	full := buildTable([][]tableKV{{{key: key, seq: 1, kind: 1, value: notificationValue("lost", "", "b", "g", "")}}}, true).data
	truncated := full[:len(full)-10]
	path := writePlatformTable(t, profilePath, "000007.ldb", truncated)

	recs := collectNotifications(t, home)
	requireSourceFailure(t, recs, path, "sstable: sstable_unreadable: ")
	raw, _ := findSourceFailure(recs, path).Data["raw_table"].(map[string]any)
	if raw["base64"] != base64.StdEncoding.EncodeToString(truncated) || raw["length"] != len(truncated) {
		t.Errorf("raw_table = %v, want the %d file bytes", raw, len(truncated))
	}
}

// sstableAbortModule returns a module whose SSTable parser gives the
// entries and then fails with a read error.
func sstableAbortModule(entries []ldbEntry, readErr error) notificationsModule {
	return notificationsModule{tableParser: func(_ context.Context, _ io.ReaderAt, _ int64, _ string, fn func(ldbEntry) error) error {
		for _, e := range entries {
			if err := fn(e); err != nil {
				return err
			}
		}
		return readErr
	}}
}

func TestNotificationsSSTableParseAbortedAfterRecords(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
	key := notificationKey("DATA", "https_a.example.com_0", "https://a.example.com/n#1")
	path := writePlatformTable(t, profilePath, "000005.ldb", []byte("table bytes"))
	readErr := errors.New("synthetic read error")
	mod := sstableAbortModule([]ldbEntry{{seq: 1, opType: "write", key: key, value: notificationValue("kept", "", "b", "g", "")}}, readErr)

	recs := platformRecords(collectNotificationsWithModule(t, home, mod), path)
	if len(recs) != 2 || recs[0].Data["title"] != "kept" {
		t.Fatalf("records = %v, want the notification and a parser_diagnostic", recs)
	}
	diag := recs[1].Data
	if diag["record_kind"] != "parser_diagnostic" || diag["status"] != "sstable_parse_aborted" || diag["records_emitted_before_error"] != 1 ||
		diag["evidence_partial"] != true || diag["source_format"] != "sstable" {
		t.Errorf("diagnostic = %v, want status sstable_parse_aborted, records_emitted_before_error 1, evidence_partial true, source_format sstable", diag)
	}
	if got := recs[1].EventTimeDesc; got != "platform notification SSTable mtime" {
		t.Errorf("event_time_desc = %q, want %q", got, "platform notification SSTable mtime")
	}
	useChromeHomes(t, home)
	status := collectStatus(t, mod)
	if status["partial"] != true || status["read_errors"] != 1 {
		t.Errorf("status = %v, want partial true and read_errors 1", status)
	}
	if text := sourceErrorFor(status, path); !strings.HasPrefix(text, "sstable: sstable_parse_aborted: ") || !strings.Contains(text, readErr.Error()) {
		t.Errorf("source_errors[%s] = %q, want prefix %q and the read error", path, text, "sstable: sstable_parse_aborted: ")
	}
}

func TestNotificationsSSTableParseAbortedAtFirstBlockFailsSource(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
	path := writePlatformTable(t, profilePath, "000005.ldb", []byte("table bytes"))
	mod := sstableAbortModule(nil, errors.New("synthetic read error"))

	recs := collectNotificationsWithModule(t, home, mod)
	requireSourceFailure(t, recs, path, "sstable: sstable_parse_aborted: ")
	if rec := findSourceFailure(recs, path); rec.Data["records_emitted_before_error"] != 0 || rec.Data["raw_table"] != nil {
		t.Errorf("collection_error = %v, want records_emitted_before_error 0 and no raw_table", rec.Data)
	}
}
