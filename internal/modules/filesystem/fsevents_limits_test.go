// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package filesystem

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

func TestRejectedJournalDates(t *testing.T) {
	for _, test := range []struct {
		name  string
		stage string
	}{
		{name: "replaced before open", stage: "journal_integrity"},
		{name: "removed before open", stage: "journal_open"},
		{name: "changed during read", stage: "journal_changed_during_read"},
		{name: "symlink during inspection", stage: "journal_type"},
		{name: "removed before inspection", stage: "journal_lstat"},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := createTestStore(t)
			names := []string{"000000000000000a", "000000000000001e", "0000000000000032"}
			firstDate := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
			for i, name := range names {
				path := filepath.Join(store, name)
				raw := gzipForTest(t, makeTestPage("1SLD", appendTestEvent(nil, "file", uint64(5+i*20))))
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
				stamp := firstDate.AddDate(0, 0, i)
				if err := os.Chtimes(path, stamp, stamp); err != nil {
					t.Fatal(err)
				}
			}
			changed := false
			if test.stage == "journal_type" {
				path := filepath.Join(store, names[1])
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(names[0], path); err != nil {
					t.Fatal(err)
				}
				changed = true
			}
			if test.stage == "journal_lstat" {
				// This entry emits before the journal metadata checks but after
				// the directory listing, giving a deterministic removal boundary.
				if err := os.WriteFile(filepath.Join(store, "!trigger"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			m := fseventsModule{storesResolver: func(context.Context) ([]string, error) { return []string{store}, nil }}
			var records []types.Record
			err := m.Stream(t.Context(), newTestRun(t), func(record types.Record) error {
				records = append(records, record)
				path := filepath.Join(store, names[1])
				if test.stage == "journal_lstat" && record.Data["entry_kind"] == "unrecognized_entry" {
					changed = true
					return os.Remove(path)
				}
				if record.Data["entry_kind"] == "store_summary" {
					switch test.stage {
					case "journal_integrity":
						if err := os.Rename(path, path+".original"); err != nil {
							return err
						}
						changed = true
						return os.WriteFile(path, []byte("replacement"), 0o600)
					case "journal_open":
						changed = true
						return os.Remove(path)
					}
				}
				if test.stage == "journal_changed_during_read" && record.Data["record_kind"] == "fsevent" && filepath.Base(record.SourcePath) == names[1] {
					changed = true
					stamp := firstDate.AddDate(0, 0, 10)
					return os.Chtimes(path, stamp, stamp)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			status, kinds := splitModuleRecords(t, records)
			if !changed || len(kinds["collection_error"]) != 1 || errorStage(kinds["collection_error"][0]) != test.stage {
				t.Fatalf("changed/errors = %t/%#v, want one %s rejection", changed, kinds["collection_error"], test.stage)
			}
			if status.Data["journal_errors"] != 1 {
				t.Errorf("journal_errors = %v, want 1", status.Data["journal_errors"])
			}
			wantCandidates, wantEvents := 3, 2
			if test.stage == "journal_type" || test.stage == "journal_lstat" {
				wantCandidates = 2
			}
			if test.stage == "journal_changed_during_read" {
				wantEvents = 3
			}
			if status.Data["journals_found_count"] != wantCandidates || status.Data["journals_opened_count"] != wantEvents {
				t.Errorf("found/opened = %v/%v, want %d/%d", status.Data["journals_found_count"], status.Data["journals_opened_count"], wantCandidates, wantEvents)
			}
			for _, record := range kinds["volume_store"] {
				if record.Data["entry_kind"] == "store_summary" && record.Data["journal_candidates"] != wantCandidates {
					t.Errorf("journal_candidates = %v, want %d", record.Data["journal_candidates"], wantCandidates)
				}
			}
			events := kinds["fsevent"]
			if len(events) != wantEvents || filepath.Base(events[len(events)-1].SourcePath) != names[2] {
				t.Fatalf("events = %#v, want collection to continue to final journal", events)
			}
			estimate := events[len(events)-1].Data["approximate_time"].(map[string]any)
			wantDate := firstDate.AddDate(0, 0, 2).Format(time.DateOnly)
			if estimate["start_date"] != wantDate || estimate["end_date"] != wantDate || estimate["method"] != "current_journal_mtime" {
				t.Errorf("next estimate = %#v, want only current journal date %s after rejection", estimate, wantDate)
			}
		})
	}
}

// TestLargeUUIDKeepsWholeFile proves that a UUID file of any size is read
// whole: no read error, and the record keeps the length, hash and bytes of the
// whole file.
func TestLargeUUIDKeepsWholeFile(t *testing.T) {
	store := createTestStore(t)
	raw := bytes.Repeat([]byte("x"), 1<<20)
	if err := os.WriteFile(filepath.Join(store, fseventsUUIDName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	records, err := collectModule(t, fseventsModule{storesResolver: func(context.Context) ([]string, error) { return []string{store}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	status, kinds := splitModuleRecords(t, records)
	if status.Data["store_errors"] != 0 || len(kinds["collection_error"]) != 0 || status.Data["uuid_unparsed_count"] != 1 {
		t.Fatalf("status/errors = %#v/%#v, want no read failure and one unparsed UUID", status.Data, kinds["collection_error"])
	}
	found := false
	for _, record := range kinds["volume_store"] {
		if record.Data["volume_uuid"] != "" {
			t.Errorf("volume_uuid = %v, want no accepted UUID", record.Data["volume_uuid"])
		}
		if record.Data["entry_kind"] != "fseventsd_uuid" {
			continue
		}
		found = true
		sum := sha256.Sum256(raw)
		if record.Data["valid"] != false || record.Data["raw_length"] != len(raw) || record.Data["raw_sha256"] != hex.EncodeToString(sum[:]) ||
			record.Data["raw_b64"] != base64.StdEncoding.EncodeToString(raw) || record.Data["read_error"] != nil || record.Data["evidence_partial"] != nil {
			t.Errorf("UUID record raw_length/read_error/evidence_partial = %v/%v/%v, want the whole file", record.Data["raw_length"], record.Data["read_error"], record.Data["evidence_partial"])
		}
	}
	if !found {
		t.Fatal("missing UUID metadata record")
	}
}

// uuidTestFile is an open UUID file whose reads go to reader.
type uuidTestFile struct {
	*os.File
	reader io.ReaderAt
}

func (f uuidTestFile) ReadAt(p []byte, offset int64) (int, error) {
	return f.reader.ReadAt(p, offset)
}

type readAtFunc func(p []byte, offset int64) (int, error)

func (f readAtFunc) ReadAt(p []byte, offset int64) (int, error) { return f(p, offset) }

// openUUIDTestFile writes raw as the UUID file of a new store and opens it.
func openUUIDTestFile(t *testing.T, raw []byte) (storeInfo, string, *os.File, fileMeta) {
	t.Helper()
	store := createTestStore(t)
	path := filepath.Join(store, fseventsUUIDName)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return storeInfo{Path: store, VolumeRoot: "/"}, path, file, buildFileMeta(path, collection.FileSourceFstat, info)
}

// TestUUIDReadFailure proves that a failed UUID read keeps the bytes that the
// read got, marks the record partial and records a uuid_read source failure.
func TestUUIDReadFailure(t *testing.T) {
	raw := []byte("01234567-89AB-CDEF-0123-456789ABCDEF\n")
	store, path, file, meta := openUUIDTestFile(t, raw)
	var records []types.Record
	c := newCollector(newTestRun(t).Snapshot(), func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	uuid, err := c.readUUID(t.Context(), store, path, meta, uuidTestFile{File: file, reader: tailFailReader{source: file, limit: 8}})
	if err != nil || uuid != "" {
		t.Fatalf("readUUID() = %q, %v, want no UUID and no error", uuid, err)
	}
	if err := c.finish(t.Context(), []string{store.Path}, nil); err != nil {
		t.Fatalf("finish() error = %v", err)
	}
	status, kinds := splitModuleRecords(t, records)
	if len(kinds["volume_store"]) != 1 {
		t.Fatalf("volume_store records = %d, want 1", len(kinds["volume_store"]))
	}
	record := kinds["volume_store"][0]
	sum := sha256.Sum256(raw[:8])
	if record.Data["entry_kind"] != "fseventsd_uuid" || record.Data["valid"] != false || record.Data["uuid"] != nil ||
		record.Data["read_error"] == nil || record.Data["evidence_partial"] != true || record.Data["parse_error"] != nil ||
		record.Data["raw_length"] != 8 || record.Data["raw_sha256"] != hex.EncodeToString(sum[:]) ||
		record.Data["raw_b64"] != base64.StdEncoding.EncodeToString(raw[:8]) {
		t.Errorf("UUID record = %#v, want the 8 bytes read, read_error and evidence_partial", record.Data)
	}
	if len(kinds["collection_error"]) != 1 || errorStage(kinds["collection_error"][0]) != "uuid_read" {
		t.Fatalf("collection_error records = %#v, want one uuid_read failure", kinds["collection_error"])
	}
	if status.Data["store_errors"] != 1 || status.Data["uuid_unparsed_count"] != 0 || status.Data["partial"] != true {
		t.Errorf("status = %#v, want store_errors 1, uuid_unparsed_count 0 and partial", status.Data)
	}
}

// TestUUIDReadCancellation proves that a context canceled during the UUID read
// stops the read with the context error and emits no record.
func TestUUIDReadCancellation(t *testing.T) {
	store, path, file, meta := openUUIDTestFile(t, []byte("01234567-89AB-CDEF-0123-456789ABCDEF\n"))
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	reader := readAtFunc(func(p []byte, offset int64) (int, error) {
		cancel()
		return file.ReadAt(p, offset)
	})
	emitted := 0
	c := newCollector(newTestRun(t).Snapshot(), func(types.Record) error {
		emitted++
		return nil
	})
	uuid, err := c.readUUID(ctx, store, path, meta, uuidTestFile{File: file, reader: reader})
	if !errors.Is(err, context.Canceled) || uuid != "" {
		t.Fatalf("readUUID() = %q, %v, want context.Canceled", uuid, err)
	}
	if emitted != 0 {
		t.Errorf("emitted records = %d, want 0", emitted)
	}
}
