// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package filesystem

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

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

func TestUUIDReadLimit(t *testing.T) {
	tests := []struct {
		name string
		size int
	}{
		{name: "empty"},
		{name: "uuid_length", size: 36},
		{name: "exact_limit", size: fseventsUUIDLimit},
		{name: "one_over_limit", size: fseventsUUIDLimit + 1},
		{name: "large", size: 1 << 20},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			size := test.size
			raw := bytes.Repeat([]byte("x"), size)
			reader := bytes.NewReader(raw)
			content, evidence, err := readBoundedEvidence(t.Context(), reader, fseventsUUIDLimit)
			if size > fseventsUUIDLimit {
				if !errors.Is(err, errContentLimit) {
					t.Fatalf("error = %v, want content limit error", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			captured := min(size, fseventsUUIDLimit+1)
			if reader.Len() != size-captured || evidence.totalLength != int64(captured) {
				t.Errorf("remaining/captured = %d/%d, want %d/%d", reader.Len(), evidence.totalLength, size-captured, captured)
			}
			sum := sha256.Sum256(raw[:captured])
			if evidence.sha256 != hex.EncodeToString(sum[:]) || !bytes.Equal(content, raw[:min(size, fseventsUUIDLimit)]) || !bytes.Equal(evidence.preview, content) {
				t.Errorf("evidence/content = %+v/%d bytes, want bounded prefix and hash of captured bytes", evidence, len(content))
			}
		})
	}
}

func TestUUIDReadFailure(t *testing.T) {
	readErr := errors.New("read failed")
	for _, test := range []struct {
		name string
		err  error
		size int
	}{
		{name: "EOF", err: io.EOF, size: 3},
		{name: "read error", err: readErr, size: 3},
		{name: "limit with EOF", err: io.EOF, size: fseventsUUIDLimit + 1},
		{name: "limit with read error", err: readErr, size: fseventsUUIDLimit + 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := bytes.Repeat([]byte("x"), test.size)
			reader := endingReader{Reader: bytes.NewReader(raw), err: test.err}
			content, evidence, err := readBoundedEvidence(t.Context(), reader, fseventsUUIDLimit)
			if test.size > fseventsUUIDLimit {
				if !errors.Is(err, errContentLimit) {
					t.Errorf("error = %v, want content limit error", err)
				}
			} else if errors.Is(test.err, io.EOF) && err != nil {
				t.Errorf("error = %v, want nil", err)
			}
			if errors.Is(test.err, readErr) && !errors.Is(err, readErr) {
				t.Errorf("error = %v, want preserved read error", err)
			}
			sum := sha256.Sum256(raw)
			if !bytes.Equal(content, raw[:min(test.size, fseventsUUIDLimit)]) || evidence.totalLength != int64(test.size) || evidence.sha256 != hex.EncodeToString(sum[:]) {
				t.Errorf("evidence/content length = %+v/%d, want captured-prefix evidence", evidence, len(content))
			}
		})
	}
}

func TestUUIDReadCancellation(t *testing.T) {
	for _, test := range []struct {
		name   string
		before bool
	}{
		{name: "canceled before read", before: true},
		{name: "canceled after first read"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			raw := []byte("abc")
			if test.before {
				cancel()
				raw = nil
			}
			reader := cancelingReader{r: bytes.NewReader([]byte("abc")), cancel: cancel}
			content, evidence, err := readBoundedEvidence(ctx, reader, fseventsUUIDLimit)
			sum := sha256.Sum256(raw)
			if !errors.Is(err, context.Canceled) || !bytes.Equal(content, raw) || evidence.totalLength != int64(len(raw)) || evidence.sha256 != hex.EncodeToString(sum[:]) {
				t.Errorf("evidence/content length/error = %+v/%d/%v, want captured prefix and cancellation", evidence, len(content), err)
			}
		})
	}
}

func TestOversizedUUID(t *testing.T) {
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
	if status.Data["store_errors"] != 1 || len(kinds["collection_error"]) != 1 || errorStage(kinds["collection_error"][0]) != "uuid_read" {
		t.Fatalf("status/errors = %#v/%#v, want one uuid_read failure", status.Data, kinds["collection_error"])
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
		meta, ok := record.Data["file"].(map[string]any)
		if !ok || meta["logical_size"] != int64(len(raw)) {
			t.Errorf("file metadata = %#v, want original size %d", record.Data["file"], len(raw))
		}
		sum := sha256.Sum256(raw[:fseventsUUIDLimit+1])
		if record.Data["valid"] != false || record.Data["raw_length"] != int64(fseventsUUIDLimit+1) || record.Data["raw_sha256"] != hex.EncodeToString(sum[:]) || record.Data["read_error"] == nil {
			t.Errorf("UUID record = %#v, want invalid UUID with bounded captured-prefix evidence", record.Data)
		}
	}
	if !found {
		t.Fatal("missing UUID metadata record")
	}
}
