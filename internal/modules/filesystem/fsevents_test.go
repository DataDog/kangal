// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package filesystem

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func TestDefaultStores(t *testing.T) {
	paths, err := defaultStorePaths(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/.fseventsd", "/System/Volumes/Data/.fseventsd"} {
		if !slices.Contains(paths, path) {
			t.Errorf("default store paths = %v, want %q", paths, path)
		}
	}
	if !slices.IsSorted(paths) {
		t.Errorf("default store paths = %v, want sorted paths", paths)
	}
}

// transientReader fails only the first read, without changing source metadata.
type transientReader struct {
	source io.ReaderAt
	calls  int
}

func (r *transientReader) ReadAt(p []byte, offset int64) (int, error) {
	r.calls++
	if r.calls == 1 {
		n, _ := r.source.ReadAt(p[:min(8, len(p))], offset)
		return n, errors.New("transient journal read failure")
	}
	return r.source.ReadAt(p, offset)
}

func TestAnchorFailure(t *testing.T) {
	content, err := os.ReadFile(filepath.Join("testdata", "fsevents", "dls1_single.gz"))
	if err != nil {
		t.Fatal(err)
	}
	for _, outcome := range []string{"continue", "reject callback", "cancel context"} {
		t.Run(outcome, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			sentinel := errors.New("sink closed")
			source := &transientReader{source: bytes.NewReader(content)}
			var records []types.Record
			c := newCollector(newTestRun(t).Snapshot(), func(record types.Record) error {
				records = append(records, record)
				if outcome == "reject callback" {
					return sentinel
				}
				if outcome == "cancel context" {
					cancel()
				}
				return nil
			})
			journal := journalInfo{Path: "journal", Meta: testJournalMeta(t, int64(len(content)))}
			store := storeInfo{}
			_, err := c.parseJournal(ctx, &store, &journal, nil, source)
			if outcome != "continue" {
				want := sentinel
				if outcome == "cancel context" {
					want = context.Canceled
				}
				// The second read keeps the whole journal on the diagnostic.
				if !errors.Is(err, want) || source.calls != 2 || len(records) != 1 {
					t.Fatalf("error/reads/records = %v/%d/%d, want %v/2/1", err, source.calls, len(records), want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := c.finish(t.Context(), nil, nil); err != nil {
				t.Fatal(err)
			}
			status, byKind := splitModuleRecords(t, records)
			if len(byKind["malformed_record"]) != 1 || len(byKind["fsevent"]) != 2 || len(byKind["journal_page"]) != 1 {
				t.Fatalf("record counts = %d/%d/%d, want one diagnostic, two events, one page", len(byKind["malformed_record"]), len(byKind["fsevent"]), len(byKind["journal_page"]))
			}
			diagnostic := byKind["malformed_record"][0].Data
			sum := sha256.Sum256(content)
			if diagnostic["parser_pass"] != "anchor_discovery" || diagnostic["raw_length"] != int64(len(content)) ||
				diagnostic["raw_b64"] != base64.StdEncoding.EncodeToString(content) || diagnostic["raw_sha256"] != hex.EncodeToString(sum[:]) {
				t.Errorf("diagnostic = %#v, want first-pass evidence of the whole journal", diagnostic)
			}
			for key, want := range map[string]int{"malformed_emitted": 1, "pages_emitted": 1, "events_emitted": 2} {
				if status.Data[key] != want {
					t.Errorf("status %s = %v, want %d", key, status.Data[key], want)
				}
			}
		})
	}
}

func TestSymlinkFailure(t *testing.T) {
	for _, method := range []string{"path metadata", "descriptor metadata"} {
		t.Run(method, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "link")
			if err := os.Symlink("unopened-target", path); err != nil {
				t.Fatal(err)
			}
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			var meta fileMeta
			if method == "path metadata" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				meta = buildFileMeta(path, collection.FileSourceLstat, info)
			} else {
				dir, err := os.Open(root)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { closeTestFile(t, dir) })
				meta, _, err = readEntryMeta(int(dir.Fd()), "link", path, func(fd int, name string, _ []byte) (int, error) {
					if fd != int(dir.Fd()) || name != "link" {
						t.Errorf("readlink arguments = %d/%q, want pinned descriptor and link name", fd, name)
					}
					return 0, errors.New("target text unavailable")
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			if meta.Mode&os.ModeSymlink == 0 || meta.SymlinkError == "" {
				t.Fatalf("metadata = %+v, want symlink mode and read error", meta)
			}
			var records []types.Record
			c := newCollector(newTestRun(t).Snapshot(), func(record types.Record) error {
				records = append(records, record)
				return nil
			})
			if err := c.emitStoreEntry(path, storeInfo{}, "no_log", &meta, nil); err != nil {
				t.Fatal(err)
			}
			if err := c.finish(t.Context(), nil, nil); err != nil {
				t.Fatal(err)
			}
			status, byKind := splitModuleRecords(t, records)
			if len(byKind["volume_store"]) != 1 || status.Data["store_errors"] != 1 {
				t.Fatalf("records/status = %#v/%#v, want one entry and one store error", byKind, status.Data)
			}
			data := byKind["volume_store"][0].Data
			file := data["file"].(map[string]any)
			if file["symlink_target_error"] != meta.SymlinkError || data["read_error"] != "symbolic link target not followed" {
				t.Errorf("entry = %#v, want durable read error and no-follow evidence", data)
			}
			if target, exists := file["symlink_target"]; !exists || target != nil {
				t.Errorf("symlink_target = %#v (present %v), want null after failed read", target, exists)
			}
		})
	}
}

func TestModulePlan(t *testing.T) {
	got := (fseventsModule{}).Plan()
	if len(got.Filesystem) != 0 || len(got.UnifiedLog) != 0 || len(got.Lazy) != 0 {
		t.Fatalf("Plan() = %#v, want zero plan", got)
	}
}

func TestHexPadded(t *testing.T) {
	tests := []struct {
		name  string
		got   string
		value string
	}{
		{name: "uint32 zero", got: hexPadded32(0), value: "0x00000000"},
		{name: "uint32 maximum", got: hexPadded32(^uint32(0)), value: "0xFFFFFFFF"},
		{name: "uint64 zero", got: hexPadded64(0), value: "0x0000000000000000"},
		{name: "uint64 mixed", got: hexPadded64(0xfedcba9876543210), value: "0xFEDCBA9876543210"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.got != test.value {
				t.Errorf("encoded value = %q, want %q", test.got, test.value)
			}
		})
	}
}

func TestEmptyJournals(t *testing.T) {
	tests := []struct {
		name      string
		payload   []byte
		wantPages int
	}{
		{name: "empty gzip member"},
		{
			name:      "header-only DLS3 page",
			payload:   []byte{'3', 'S', 'L', 'D', 0, 0, 0, 0, 12, 0, 0, 0},
			wantPages: 1,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := createTestStore(t)
			path := filepath.Join(store, "0000000000000001")
			if err := os.WriteFile(path, gzipForTest(t, test.payload), 0o600); err != nil {
				t.Fatal(err)
			}
			records, err := collectModule(t, fseventsModule{
				storesResolver: func(context.Context) ([]string, error) {
					return []string{store}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			status, byKind := splitModuleRecords(t, records)
			for key, want := range map[string]int{
				"journals_found_count": 1, "journals_opened_count": 1, "pages_emitted": test.wantPages,
				"events_emitted": 0, "discovery_errors": 0, "store_errors": 0, "journal_errors": 0,
				"malformed_emitted": 0, "unsupported_pages_emitted": 0, "gzip_members_emitted": 1,
			} {
				if got := status.Data[key]; got != want {
					t.Errorf("status %s = %v, want %d", key, got, want)
				}
			}
			for kind, want := range map[string]int{
				"gzip_member": 1, "journal_page": test.wantPages, "fsevent": 0,
				"collection_error": 0, "malformed_record": 0, "unsupported_page": 0,
			} {
				if got := len(byKind[kind]); got != want {
					t.Errorf("%s records = %d, want %d", kind, got, want)
				}
			}
			if note, ok := status.Data["note"]; ok {
				t.Errorf("note = %v, want absent for a valid empty journal", note)
			}
		})
	}
}

func TestMultiMemberJournalRecords(t *testing.T) {
	store := createTestStore(t)
	journalPath := filepath.Join(store, "0000000000000001")
	copyFixture(t, "multi_member.gz", journalPath)
	records, err := collectModule(t, fseventsModule{
		storesResolver: func(context.Context) ([]string, error) {
			return []string{store}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, byKind := splitModuleRecords(t, records)
	members := byKind["gzip_member"]
	if len(members) != 2 {
		t.Fatalf("gzip members = %d, want one per source member and no anchor-pass duplicates", len(members))
	}
	for index, want := range []struct {
		compressedOffset, compressedLength     int64
		decompressedOffset, decompressedLength int64
	}{
		{compressedOffset: 0, compressedLength: 49, decompressedOffset: 0, decompressedLength: 35},
		{compressedOffset: 49, compressedLength: 54, decompressedOffset: 35, decompressedLength: 47},
	} {
		data := members[index].Data
		if members[index].SourcePath != journalPath ||
			data["member_index"] != index ||
			data["compressed_offset"] != want.compressedOffset ||
			data["compressed_length"] != want.compressedLength ||
			data["decompressed_offset"] != want.decompressedOffset ||
			data["decompressed_length"] != want.decompressedLength ||
			data["complete"] != true {
			t.Errorf("member %d = %#v, want source and exact source-member boundaries", index, data)
		}
	}
	if status.Data["gzip_members_emitted"] != len(members) || len(byKind["journal_page"]) != 2 || len(byKind["fsevent"]) != 2 {
		t.Errorf("status/pages/events = %#v/%d/%d, want two members, pages, and events",
			status.Data, len(byKind["journal_page"]), len(byKind["fsevent"]))
	}
	// The journal path is a string, so its key does not end in _file.
	for _, page := range byKind["journal_page"] {
		file, _ := page.Data["file"].(map[string]any)
		if _, old := page.Data["journal_file"]; old || page.Data["journal_path"] != file["path"] {
			t.Errorf("journal_page journal_path, journal_file = %v, %v; want journal_path %v and no journal_file", page.Data["journal_path"], page.Data["journal_file"], file["path"])
		}
	}
}

func TestJournalLogs(t *testing.T) {
	// This test changes the global logger and must not run in parallel.
	var output bytes.Buffer
	previousLogger, previousLevel := log.Logger, zerolog.GlobalLevel()
	t.Cleanup(func() {
		log.Logger = previousLogger
		zerolog.SetGlobalLevel(previousLevel)
	})
	log.Logger = zerolog.New(&output).Level(zerolog.DebugLevel)
	zerolog.SetGlobalLevel(zerolog.DebugLevel)

	store := createTestStore(t)
	first := filepath.Join(store, "0000000000000001")
	second := filepath.Join(store, "0000000000000002")
	copyFixture(t, "dls1_single.gz", first)
	copyFixture(t, "dls3_single.gz", second)
	_, err := collectModule(t, fseventsModule{
		storesResolver: func(context.Context) ([]string, error) {
			return []string{store}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var completed []string
	openedStores := 0
	for _, line := range bytes.Split(bytes.TrimSpace(output.Bytes()), []byte{'\n'}) {
		var entry struct {
			Level       string `json:"level"`
			Message     string `json:"message"`
			Store       string `json:"store"`
			VolumeRoot  string `json:"volume_root"`
			Journal     string `json:"journal"`
			Pages       *int   `json:"pages"`
			Events      *int   `json:"events"`
			GZIPMembers *int   `json:"gzip_members"`
			Malformed   *int   `json:"malformed_records"`
			Unsupported *int   `json:"unsupported_pages"`
		}
		if err := json.Unmarshal(line, &entry); err != nil {
			t.Fatalf("decode log entry: %v", err)
		}
		if entry.Message == "fsevents: opened store directory" {
			openedStores++
			if entry.Level != "debug" || entry.Store != store || entry.VolumeRoot != storeVolumeRoot(store) {
				t.Errorf("store-open log = %s, want Debug with store and volume root", line)
			}
			continue
		}
		if entry.Message != "fsevents: finished processing journal" {
			continue
		}
		completed = append(completed, entry.Journal)
		wantEvents := 1
		if entry.Journal == first {
			wantEvents = 2
		}
		if entry.Level != "debug" || entry.Pages == nil || *entry.Pages != 1 ||
			entry.Events == nil || *entry.Events != wantEvents ||
			entry.GZIPMembers == nil || *entry.GZIPMembers != 1 ||
			entry.Malformed == nil || *entry.Malformed != 0 ||
			entry.Unsupported == nil || *entry.Unsupported != 0 {
			t.Errorf("completion log = %s, want Debug with pages=1, events=%d, gzip_members=1, malformed_records=0, unsupported_pages=0", line, wantEvents)
		}
	}
	if !slices.Equal(completed, []string{first, second}) {
		t.Errorf("completed journals = %v, want [%s %s]", completed, first, second)
	}
	if openedStores != 1 {
		t.Errorf("opened-store logs = %d, want 1", openedStores)
	}
}

func TestStoreMetadata(t *testing.T) {
	store := createTestStore(t)
	copyFixture(t, "dls3_single.gz", filepath.Join(store, "fedcba9876543210"))
	if err := os.WriteFile(filepath.Join(store, fseventsUUIDName), []byte("12345678-1234-1234-1234-123456789abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, noLogName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	mtime := time.Date(2026, 9, 8, 9, 30, 0, 0, time.UTC)
	journalPath := filepath.Join(store, "fedcba9876543210")
	if err := os.Chtimes(journalPath, mtime, mtime); err != nil {
		t.Fatal(err)
	}

	records, err := collectModule(t, fseventsModule{
		storesResolver: func(context.Context) ([]string, error) {
			return []string{store}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, byKind := splitModuleRecords(t, records)
	if got := len(byKind["fsevent"]); got != 1 {
		t.Fatalf("fsevent records = %d, want 1", got)
	}
	if got := len(byKind["journal_page"]); got != 1 {
		t.Fatalf("journal_page records = %d, want 1", got)
	}
	if got := len(byKind["gzip_member"]); got != 1 {
		t.Fatalf("gzip_member records = %d, want 1", got)
	}
	if got := len(byKind["volume_store"]); got < 3 {
		t.Fatalf("volume_store records = %d, want at least 3", got)
	}
	if len(byKind["collection_error"]) != 0 || len(byKind["malformed_record"]) != 0 {
		t.Fatalf("diagnostics errors/malformed = %d/%d, want 0/0", len(byKind["collection_error"]), len(byKind["malformed_record"]))
	}

	event := byKind["fsevent"][0]
	verifyEventRecord(t, event)
	if !event.EventTime.Equal(mtime) {
		t.Errorf("EventTime = %v, want journal mtime %v", event.EventTime, mtime)
	}
	if event.EventTimeDesc != "source journal modification time (not FSEvent occurrence time)" {
		t.Errorf("EventTimeDesc = %q, want journal-mtime caveat", event.EventTimeDesc)
	}
	if got := event.Data["event_id_hex"]; got != "0xFEDCBA9876543210" {
		t.Errorf("event_id_hex = %v, want 0xFEDCBA9876543210", got)
	}
	for _, key := range []string{
		"journal_file", "journal_path", "journal_name", "source_modified_time", "filename",
		"source_type", "event_id", "event_id_decimal",
	} {
		if _, exists := event.Data[key]; exists {
			t.Errorf("fsevent contains removed key %q", key)
		}
	}
	if got := event.Data["node_id"]; got != int64(0x0102030405060708) {
		t.Errorf("node_id = %#v, want %#v", got, int64(0x0102030405060708))
	}
	if got := event.Data["dls3_trailing"]; got != uint32(501) {
		t.Errorf("dls3_trailing = %#v, want uint32(501)", got)
	}
	flags := event.Data["event_flags"].(map[string]any)
	for _, key := range []string{"hex", "unknown_hex"} {
		if _, exists := flags[key]; exists {
			t.Errorf("event_flags contains removed key %q", key)
		}
	}
	if !slices.Equal(flags["reasons"].([]string), []string{"created", "modified"}) {
		t.Errorf("flag reasons = %#v, want [created modified]", flags["reasons"])
	}
	if !slices.Equal(flags["object_types"].([]string), []string{"file"}) {
		t.Errorf("flag object_types = %#v, want [file]", flags["object_types"])
	}
	approx := event.Data["approximate_time"].(map[string]any)
	if approx["start_date"] != "2026-09-08" || approx["end_date"] != "2026-09-08" || approx["exact"] != false {
		t.Errorf("approximate_time = %#v, want same-day inexact 2026-09-08 bounds", approx)
	}
	if status.Data["events_emitted"] != 1 || status.Data["journals_opened_count"] != 1 || status.Data["stores_found_count"] != 1 {
		t.Errorf("status counters = %#v, want events/journals_opened/stores_found = 1/1/1", status.Data)
	}
	member := byKind["gzip_member"][0]
	if member.SourcePath != journalPath || !member.EventTime.Equal(mtime) {
		t.Errorf("gzip member provenance = %q/%v, want %q/%v", member.SourcePath, member.EventTime, journalPath, mtime)
	}
	if member.Data["member_index"] != 0 ||
		member.Data["compressed_offset"] != int64(0) ||
		member.Data["compressed_length"] != member.Data["file"].(map[string]any)["logical_size"] ||
		member.Data["decompressed_offset"] != int64(0) ||
		member.Data["decompressed_length"] != int64(56) ||
		member.Data["complete"] != true {
		t.Errorf("gzip member boundaries = %#v, want one complete whole-journal member", member.Data)
	}
	header := member.Data["header"].(map[string]any)
	if header["flags"] != byte(0) || header["mtime"] != uint32(0) ||
		header["extra_flags"] != byte(2) || header["os"] != byte(19) {
		t.Errorf("gzip member header = %#v, want fixed fixture metadata", header)
	}
	for _, key := range []string{"source_type", "journal_file", "journal_path", "journal_name", "source_modified_time"} {
		if _, exists := member.Data[key]; exists {
			t.Errorf("gzip_member contains duplicate provenance key %q", key)
		}
	}
	if status.Data["gzip_members_emitted"] != len(byKind["gzip_member"]) {
		t.Errorf("status gzip_members = %v, want emitted count %d", status.Data["gzip_members_emitted"], len(byKind["gzip_member"]))
	}
	if event.Data["no_log"] != true {
		t.Errorf("no_log = %v, want true", event.Data["no_log"])
	}
}

// TestUnknownEntry covers a stray file in the
// store directory that is neither a standard companion nor a journal name.
func TestUnknownEntry(t *testing.T) {
	store := createTestStore(t)
	if err := os.WriteFile(filepath.Join(store, "stray.txt"), []byte("not fsevents"), 0o600); err != nil {
		t.Fatal(err)
	}

	records, err := collectModule(t, fseventsModule{
		storesResolver: func(context.Context) ([]string, error) {
			return []string{store}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, byKind := splitModuleRecords(t, records)
	var found bool
	for _, record := range byKind["volume_store"] {
		if record.Data["entry_kind"] == "unrecognized_entry" {
			found = true
			if record.Data["file"].(map[string]any)["path"] != filepath.Join(store, "stray.txt") {
				t.Errorf("unrecognized entry file = %#v, want path of stray.txt", record.Data["file"])
			}
		}
	}
	if !found {
		t.Fatal("want a volume_store record with entry_kind=unrecognized_entry")
	}
	if status.Data["store_unknown_entries_count"] != 1 {
		t.Errorf("store_unknown_entries = %v, want 1", status.Data["store_unknown_entries_count"])
	}
}

// errorStage returns the stage of a collection_error record: the error text
// before the first ": ".
func errorStage(record types.Record) string {
	text, _ := record.Data["error"].(string)
	stage, _, _ := strings.Cut(text, ": ")
	return stage
}

func TestMissingStore(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing", ".fseventsd")
	records, err := collectModule(t, fseventsModule{
		storesResolver: func(context.Context) ([]string, error) {
			return []string{missing}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, byKind := splitModuleRecords(t, records)
	if len(records) != 2 || len(byKind[collection.ExcludedRecordKind]) != 1 || byKind[collection.ExcludedRecordKind][0].Data["path"] != missing {
		t.Fatalf("records = %#v, want one excluded_entry for the missing store and the status", records)
	}
	if status.Data["partial"] != false {
		t.Errorf("partial = %v, want false for an absent store", status.Data["partial"])
	}
	if status.Data["stores_absent_excluded"] != 1 || len(byKind["fsevent"]) != 0 {
		t.Fatalf("status = %#v, fsevents = %d, want stores_absent=1 and fsevents=0", status.Data, len(byKind["fsevent"]))
	}
}

func TestDiscoveryError(t *testing.T) {
	sentinel := errors.New("mount snapshot incomplete")
	records, err := collectModule(t, fseventsModule{
		storesResolver: func(context.Context) ([]string, error) {
			return nil, sentinel
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, byKind := splitModuleRecords(t, records)
	if len(byKind["collection_error"]) != 1 {
		t.Fatalf("collection_error records = %d, want 1", len(byKind["collection_error"]))
	}
	if got := errorStage(byKind["collection_error"][0]); got != "getfsstat" {
		t.Errorf("stage = %v, want getfsstat", got)
	}
	if got := byKind["collection_error"][0].Data["source"]; got != "mount_enumeration" {
		t.Errorf("source = %v, want mount_enumeration", got)
	}
	if status.Data["events_emitted"] != 0 {
		t.Errorf("status events = %v, want 0", status.Data["events_emitted"])
	}
	if got := status.Data["discovery_errors"]; got != 1 {
		t.Errorf("discovery_errors = %v, want 1", got)
	}
	if note, ok := status.Data["note"].(string); !ok || note == "" {
		t.Errorf("note = %v, want a nonempty note for incomplete discovery", status.Data["note"])
	}
	if errs, _ := status.Data["source_errors"].(map[string]string); errs["mount_enumeration"] == "" || status.Data["partial"] != true {
		t.Errorf("source_errors/partial = %v/%v, want a mount_enumeration error and partial", status.Data["source_errors"], status.Data["partial"])
	}
}

func TestPartialDiscovery(t *testing.T) {
	store := createTestStore(t)
	copyFixture(t, "dls3_single.gz", filepath.Join(store, "0000000000000001"))
	sentinel := errors.New("mount snapshot incomplete")
	records, err := collectModule(t, fseventsModule{
		storesResolver: func(context.Context) ([]string, error) {
			return []string{store}, sentinel
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, byKind := splitModuleRecords(t, records)
	if len(byKind["collection_error"]) != 1 {
		t.Fatalf("collection_error records = %d, want 1", len(byKind["collection_error"]))
	}
	if status.Data["store_candidates_count"] != 1 || status.Data["stores_found_count"] != 1 {
		t.Fatalf("status candidates/found = %v/%v, want 1/1", status.Data["store_candidates_count"], status.Data["stores_found_count"])
	}
	if got := status.Data["discovery_errors"]; got != 1 {
		t.Errorf("discovery_errors = %v, want 1", got)
	}
	if status.Data["events_emitted"] != 1 || len(byKind["fsevent"]) != 1 {
		t.Errorf("events/records = %v/%d, want 1/1 despite incomplete discovery", status.Data["events_emitted"], len(byKind["fsevent"]))
	}
	if note, ok := status.Data["note"]; ok {
		t.Errorf("note = %v, want no zero-event note when events were collected", note)
	}
}

func TestInvalidUUID(t *testing.T) {
	store := createTestStore(t)
	if err := os.WriteFile(filepath.Join(store, fseventsUUIDName), []byte("not-a-uuid"), 0o600); err != nil {
		t.Fatal(err)
	}
	records, err := collectModule(t, fseventsModule{
		storesResolver: func(context.Context) ([]string, error) {
			return []string{store}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, byKind := splitModuleRecords(t, records)
	if len(byKind["collection_error"]) != 0 {
		t.Fatalf("collection_error records = %d, want 0: the raw bytes are kept", len(byKind["collection_error"]))
	}
	var uuidRecord types.Record
	for _, record := range byKind["volume_store"] {
		if record.Data["entry_kind"] == "fseventsd_uuid" {
			uuidRecord = record
		}
		if record.Data["entry_kind"] == "store_summary" && record.Data["volume_uuid"] != "" {
			t.Errorf("store summary = %#v, want empty volume_uuid for malformed UUID", record.Data)
		}
	}
	digest, hasDigest := uuidRecord.Data["raw_sha256"].(string)
	if uuidRecord.Data["valid"] != false || !hasDigest || digest == "" {
		t.Fatalf("UUID record = %#v, want invalid record with raw SHA-256", uuidRecord.Data)
	}
	if uuidRecord.Data["parse_error"] == nil || uuidRecord.Data["raw_preview_b64"] == nil || uuidRecord.Data["evidence_partial"] != nil {
		t.Errorf("UUID record = %#v, want parse_error and raw_preview_b64 without evidence_partial", uuidRecord.Data)
	}
	if status.Data["store_errors"] != 0 || status.Data["uuid_unparsed_count"] != 1 || status.Data["partial"] != false {
		t.Errorf("status = %#v, want store_errors 0, uuid_unparsed_count 1 and partial false", status.Data)
	}
}

func TestStoreSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, ".fseventsd")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	records, err := collectModule(t, fseventsModule{
		storesResolver: func(context.Context) ([]string, error) {
			return []string{link}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, byKind := splitModuleRecords(t, records)
	if len(byKind["collection_error"]) != 1 {
		t.Fatalf("collection_error records = %d, want 1", len(byKind["collection_error"]))
	}
	if errorStage(byKind["collection_error"][0]) != "store_symlink" {
		t.Errorf("diagnostic = %#v, want store_symlink stage", byKind["collection_error"][0].Data)
	}
	if status.Data["store_errors"] != 1 {
		t.Errorf("store_errors = %v, want 1", status.Data["store_errors"])
	}
}

func TestUnreadableStore(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission behavior is not meaningful as root")
	}
	store := createTestStore(t)
	if err := os.Chmod(store, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(store, 0o700) })

	records, err := collectModule(t, fseventsModule{
		storesResolver: func(context.Context) ([]string, error) {
			return []string{store}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, byKind := splitModuleRecords(t, records)
	if len(byKind["collection_error"]) != 1 {
		t.Fatalf("collection_error records = %d, want 1", len(byKind["collection_error"]))
	}
	if errorStage(byKind["collection_error"][0]) != "store_open" {
		t.Errorf("diagnostic = %#v, want store_open stage", byKind["collection_error"][0].Data)
	}
	if len(byKind["volume_store"]) != 1 || byKind["volume_store"][0].Data["entry_kind"] != "store_open_error" {
		t.Errorf("volume_store records = %#v, want one store_open_error record", byKind["volume_store"])
	} else if _, present := byKind["volume_store"][0].Data["volume_uuid"]; present {
		t.Errorf("store_open_error volume_uuid is present, want absent before directory access")
	}
	if status.Data["store_errors"] != 1 || status.Data["events_emitted"] != 0 {
		t.Errorf("status = %#v, want store_errors=1 and events=0", status.Data)
	}
}

func TestJournalSymlink(t *testing.T) {
	store := createTestStore(t)
	target := filepath.Join(t.TempDir(), "target.gz")
	copyFixture(t, "dls1_single.gz", target)
	if err := os.Symlink(target, filepath.Join(store, "0000000000000001")); err != nil {
		t.Fatal(err)
	}
	records, err := collectModule(t, fseventsModule{
		storesResolver: func(context.Context) ([]string, error) {
			return []string{store}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, byKind := splitModuleRecords(t, records)
	if len(byKind["fsevent"]) != 0 || len(byKind["collection_error"]) != 1 {
		t.Fatalf("fsevents/errors = %d/%d, want 0/1", len(byKind["fsevent"]), len(byKind["collection_error"]))
	}
	if errorStage(byKind["collection_error"][0]) != "journal_type" {
		t.Errorf("diagnostic = %#v, want journal_type stage", byKind["collection_error"][0].Data)
	}
	if status.Data["journal_errors"] != 1 {
		t.Errorf("journal_errors = %v, want 1", status.Data["journal_errors"])
	}
}

func TestUnsupportedPage(t *testing.T) {
	store := createTestStore(t)
	compressed := gzipForTest(t, makeTestPage("4SLD", []byte("future data")))
	if err := os.WriteFile(filepath.Join(store, "0000000000000001"), compressed, 0o600); err != nil {
		t.Fatal(err)
	}
	records, err := collectModule(t, fseventsModule{
		storesResolver: func(context.Context) ([]string, error) {
			return []string{store}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, byKind := splitModuleRecords(t, records)
	if len(byKind["unsupported_page"]) != 2 || len(byKind["journal_page"]) != 1 {
		t.Fatalf("unsupported/page = %d/%d, want 2/1", len(byKind["unsupported_page"]), len(byKind["journal_page"]))
	}
	for i, pass := range []string{"anchor_discovery", "event_collection"} {
		if got := byKind["unsupported_page"][i].Data["parser_pass"]; got != pass {
			t.Errorf("issue %d parser_pass = %v, want %s", i, got, pass)
		}
	}
	if status.Data["unsupported_pages_emitted"] != 2 {
		t.Errorf("unsupported_pages = %v, want 2", status.Data["unsupported_pages_emitted"])
	}
	if got := byKind["journal_page"][0].Data["malformed_records"]; got != 0 {
		t.Errorf("journal_page malformed_records = %v, want 0 (already counted as unsupported_pages)", got)
	}
	if status.Data["malformed_emitted"] != 0 {
		t.Errorf("status malformed_records = %v, want 0", status.Data["malformed_emitted"])
	}
}

func TestTruncatedJournal(t *testing.T) {
	store := createTestStore(t)
	copyFixture(t, "truncated.gz", filepath.Join(store, "00000000000000c8"))
	records, err := collectModule(t, fseventsModule{
		storesResolver: func(context.Context) ([]string, error) {
			return []string{store}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, byKind := splitModuleRecords(t, records)
	if len(byKind["fsevent"]) != 1 || len(byKind["malformed_record"]) == 0 {
		t.Fatalf("fsevents/malformed = %d/%d, want 1/at least 1", len(byKind["fsevent"]), len(byKind["malformed_record"]))
	}
	if count, ok := status.Data["malformed_emitted"].(int); !ok || count != len(byKind["malformed_record"]) {
		t.Errorf("status malformed_records = %v, want integer %d", status.Data["malformed_emitted"], len(byKind["malformed_record"]))
	}
	if len(byKind["gzip_member"]) != 1 || byKind["gzip_member"][0].Data["complete"] != false {
		t.Errorf("gzip members = %#v, want one incomplete member", byKind["gzip_member"])
	}
	if status.Data["gzip_members_emitted"] != len(byKind["gzip_member"]) {
		t.Errorf("status gzip_members = %v, want emitted count %d", status.Data["gzip_members_emitted"], len(byKind["gzip_member"]))
	}
}

func TestStoreDeduplication(t *testing.T) {
	root := t.TempDir()
	realParent := filepath.Join(root, "real")
	store := filepath.Join(realParent, ".fseventsd")
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatal(err)
	}
	aliasParent := filepath.Join(root, "alias")
	if err := os.Symlink(realParent, aliasParent); err != nil {
		t.Fatal(err)
	}
	aliasStore := filepath.Join(aliasParent, ".fseventsd")

	records, err := collectModule(t, fseventsModule{
		storesResolver: func(context.Context) ([]string, error) {
			return []string{store, aliasStore}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, _ := splitModuleRecords(t, records)
	if status.Data["stores_found_count"] != 1 || status.Data["stores_deduplicated_excluded"] != 1 {
		t.Errorf("status = %#v, want stores_found=1 and stores_deduplicated=1", status.Data)
	}
}

// TestIncompleteDeduplication covers deduplicating
// against a store identity whose directory listing failed partway: the skip
// must be durable, not just a debug log, since journals may be incomplete.
func TestIncompleteDeduplication(t *testing.T) {
	root := t.TempDir()
	realParent := filepath.Join(root, "real")
	store := filepath.Join(realParent, ".fseventsd")
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatal(err)
	}
	aliasParent := filepath.Join(root, "alias")
	if err := os.Symlink(realParent, aliasParent); err != nil {
		t.Fatal(err)
	}
	aliasStore := filepath.Join(aliasParent, ".fseventsd")

	info, err := os.Lstat(store)
	if err != nil {
		t.Fatal(err)
	}
	meta := buildFileMeta(store, collection.FileSourceLstat, info)
	id := fileID{dev: meta.Dev, ino: meta.Ino}

	var records []types.Record
	c := newCollector(newTestRun(t).Snapshot(), func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	c.seenStores[id] = seenStore{path: store, incomplete: true}
	if err := c.collectStore(t.Context(), aliasStore); err != nil {
		t.Fatalf("collectStore() error = %v", err)
	}

	if err := c.finish(t.Context(), []string{aliasStore}, nil); err != nil {
		t.Fatalf("finish() error = %v", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	var excluded int
	for _, record := range records {
		if record.Data["record_kind"] == collection.ExcludedRecordKind && record.Data["path"] == aliasStore {
			excluded++
		}
	}
	if excluded != 1 {
		t.Fatalf("excluded_entry records for the alias = %d, want 1", excluded)
	}
	status := records[len(records)-1]
	issues, _ := status.Data["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "store_deduplicated_incomplete" || issues[0]["path"] != aliasStore {
		t.Fatalf("source_issues = %#v, want one store_deduplicated_incomplete issue for the alias", status.Data["source_issues"])
	}
	if status.Data["stores_deduplicated_excluded"] != 1 || status.Data["partial"] != true {
		t.Errorf("status = %#v, want stores_deduplicated_excluded 1 and partial", status.Data)
	}
}

// TestAliasRetry covers a failed-open alias: its
// identity must not be marked seen, or a later working alias of the same
// store gets wrongly deduplicated away and its journals are lost.
func TestAliasRetry(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission behavior is not meaningful as root")
	}
	root := t.TempDir()
	realParent := filepath.Join(root, "real")
	store := filepath.Join(realParent, ".fseventsd")
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatal(err)
	}
	copyFixture(t, "dls1_single.gz", filepath.Join(store, "0000000000000001"))

	aliasParent := filepath.Join(root, "alias")
	if err := os.Symlink(realParent, aliasParent); err != nil {
		t.Fatal(err)
	}
	aliasStore := filepath.Join(aliasParent, ".fseventsd")

	if err := os.Chmod(store, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(store, 0o700) })

	var records []types.Record
	c := newCollector(newTestRun(t).Snapshot(), func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	if err := c.collectStore(t.Context(), store); err != nil {
		t.Fatalf("collectStore(store) error = %v", err)
	}

	if err := os.Chmod(store, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := c.collectStore(t.Context(), aliasStore); err != nil {
		t.Fatalf("collectStore(aliasStore) error = %v", err)
	}

	var fsevents int
	for _, record := range records {
		if record.Data["record_kind"] == "fsevent" {
			fsevents++
		}
	}
	if fsevents == 0 {
		t.Error("want the alias's journal collected after the first path's failed open, got none")
	}
	if c.stats.storesFound != 1 {
		t.Errorf("storesFound = %d, want 1 (only the alias that actually opened)", c.stats.storesFound)
	}
	for _, record := range records {
		if record.Data["record_kind"] == collection.ExcludedRecordKind {
			t.Errorf("excluded_entry %#v, want none (the failed alias never succeeded, so there was nothing to deduplicate against)", record.Data)
		}
	}
}

func TestJournalOrder(t *testing.T) {
	store := createTestStore(t)
	first := filepath.Join(store, "000000000000000a")
	second := filepath.Join(store, "000000000000000B")
	copyFixture(t, "dls1_single.gz", first)
	copyFixture(t, "dls1_single.gz", second)
	records, err := collectModule(t, fseventsModule{
		storesResolver: func(context.Context) ([]string, error) {
			return []string{store}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, byKind := splitModuleRecords(t, records)
	events := byKind["fsevent"]
	if len(events) != 4 {
		t.Fatalf("fsevent records = %d, want 4", len(events))
	}
	for index, wantSource := range []string{first, first, second, second} {
		if events[index].SourcePath != wantSource {
			t.Errorf("events[%d].SourcePath = %q, want %q", index, events[index].SourcePath, wantSource)
		}
	}
}

func TestStreamRejection(t *testing.T) {
	store := createTestStore(t)
	copyFixture(t, "dls1_single.gz", filepath.Join(store, "0102030405060709"))
	sentinel := errors.New("sink closed")
	calls := 0
	m := fseventsModule{storesResolver: func(context.Context) ([]string, error) {
		return []string{store}, nil
	}}
	err := m.Stream(t.Context(), newTestRun(t), func(types.Record) error {
		calls++
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("error = %v, want sentinel", err)
	}
	if calls != 1 {
		t.Fatalf("callback calls = %d, want 1", calls)
	}
}

func TestStreamCancellation(t *testing.T) {
	store := createTestStore(t)
	copyFixture(t, "dls3_single.gz", filepath.Join(store, "0000000000000001"))
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	m := fseventsModule{storesResolver: func(context.Context) ([]string, error) {
		return []string{store}, nil
	}}
	events, afterCancel := 0, 0
	var last types.Record
	err := m.Stream(ctx, newTestRun(t), func(record types.Record) error {
		last = record
		if ctx.Err() != nil && record.Data["record_kind"] != collection.StatusRecordKind {
			afterCancel++
		}
		if record.Data["record_kind"] == "fsevent" {
			events++
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
	if events != 1 || afterCancel != 0 {
		t.Errorf("events/data callbacks after cancellation = %d/%d, want 1/0", events, afterCancel)
	}
	if last.Data["record_kind"] != collection.StatusRecordKind || last.Data["termination"] != collection.TerminationCancelled {
		t.Errorf("last record = %#v, want a cancelled collection_status", last.Data)
	}
}

func TestStreamCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	resolverCalls := 0
	callbackCalls := 0
	m := fseventsModule{storesResolver: func(context.Context) ([]string, error) {
		resolverCalls++
		return nil, nil
	}}
	err := m.Stream(ctx, newTestRun(t), func(types.Record) error {
		callbackCalls++
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if resolverCalls != 0 || callbackCalls != 1 {
		t.Fatalf("resolver/callback calls = %d/%d, want 0/1 (the status record only)", resolverCalls, callbackCalls)
	}
}

func TestUnknownFlags(t *testing.T) {
	got := decodeEventFlags(flagCreated | flagFile | 0x80000000)
	if got["value"] != uint32(0x80800001) {
		t.Errorf("value = %#v, want 0x80800001", got["value"])
	}
	if !slices.Equal(got["reasons"].([]string), []string{"created"}) {
		t.Errorf("reasons = %#v, want [created]", got["reasons"])
	}
	if !slices.Equal(got["object_types"].([]string), []string{"file"}) {
		t.Errorf("object_types = %#v, want [file]", got["object_types"])
	}
	if got["unknown_value"] != uint32(0x80000000) {
		t.Errorf("unknown_value = %#v, want 0x80000000", got["unknown_value"])
	}
	for _, key := range []string{"hex", "unknown_hex"} {
		if _, exists := got[key]; exists {
			t.Errorf("decodeEventFlags contains removed key %q", key)
		}
	}
	empty := decodeEventFlags(0)
	if reasons := empty["reasons"].([]string); reasons == nil || len(reasons) != 0 {
		t.Errorf("empty reasons = %#v, want non-nil empty slice", reasons)
	}
	if objectTypes := empty["object_types"].([]string); objectTypes == nil || len(objectTypes) != 0 {
		t.Errorf("empty object_types = %#v, want non-nil empty slice", objectTypes)
	}
}

func TestJournalDates(t *testing.T) {
	original := time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)
	last := original.AddDate(0, 0, 5)
	for _, days := range []int{0, -2, 2} {
		accepted := original.AddDate(0, 0, days)
		t.Run(accepted.Format(time.DateOnly), func(t *testing.T) {
			store := createTestStore(t)
			names := []string{"000000000000000a", "000000000000001e"}
			for i, name := range names {
				payload := appendTestEvent(nil, "file", uint64(10+i*10))
				path := filepath.Join(store, name)
				if err := os.WriteFile(path, gzipForTest(t, makeTestPage("1SLD", payload)), 0o600); err != nil {
					t.Fatal(err)
				}
				mtime := original
				if i == 1 {
					mtime = last
				}
				if err := os.Chtimes(path, mtime, mtime); err != nil {
					t.Fatal(err)
				}
			}
			m := fseventsModule{storesResolver: func(context.Context) ([]string, error) { return []string{store}, nil }}
			var records []types.Record
			summaries := 0
			err := m.Stream(t.Context(), newTestRun(t), func(record types.Record) error {
				records = append(records, record)
				if record.Data["entry_kind"] == "store_summary" {
					summaries++
					// Enumeration is complete, but neither journal has been opened.
					// Change only mtime; the queued identity and size remain valid.
					return os.Chtimes(filepath.Join(store, names[0]), accepted, accepted)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			status, byKind := splitModuleRecords(t, records)
			events := byKind["fsevent"]
			if summaries != 1 || len(events) != 2 {
				t.Fatalf("summaries/events = %d/%d, want 1/2", summaries, len(events))
			}
			if filepath.Base(events[0].SourcePath) != names[0] || filepath.Base(events[1].SourcePath) != names[1] {
				t.Fatalf("journal order = %v/%v, want %s/%s", events[0].SourcePath, events[1].SourcePath, names[0], names[1])
			}
			if got := events[0].EventTime; !got.Equal(accepted) {
				t.Errorf("first journal mtime = %v, want %s", got, accepted.Format(time.RFC3339Nano))
			}
			estimate := events[1].Data["approximate_time"].(map[string]any)
			if estimate["start_date"] != accepted.Format(time.DateOnly) || estimate["end_date"] != last.Format(time.DateOnly) ||
				estimate["method"] != "previous_journal_mtime_to_current_journal_mtime" {
				t.Errorf("next journal estimate = %#v, want accepted previous date %s through %s", estimate, accepted.Format(time.DateOnly), last.Format(time.DateOnly))
			}
			for key, want := range map[string]int{
				"journals_opened_count": 2, "events_emitted": 2, "journal_errors": 0, "journal_changes_count": 0,
				"malformed_emitted": 0, "unsupported_pages_emitted": 0,
			} {
				if got := status.Data[key]; got != want {
					t.Errorf("status %s = %v, want %d", key, got, want)
				}
			}
		})
	}
}

func TestDatedEvents(t *testing.T) {
	for _, test := range []struct {
		name      string
		paths     []string
		wantEnd   string
		wantDays  int
		conflicts bool
	}{
		{
			name:    "conflicting dates",
			paths:   []string{"private/var/log/asl/2026.09.07.a.asl", "private/var/log/asl/2026.09.12.b.asl"},
			wantEnd: "2026-09-12", wantDays: 6, conflicts: true,
		},
		{
			name:    "reversed dates",
			paths:   []string{"private/var/log/asl/2026.09.12.b.asl", "private/var/log/asl/2026.09.07.a.asl"},
			wantEnd: "2026-09-12", wantDays: 6, conflicts: true,
		},
		{
			name:    "matching dates",
			paths:   []string{"private/var/log/asl/2026.09.07.a.asl", "private/var/log/asl/2026.09.07.b.asl"},
			wantEnd: "2026-09-07", wantDays: 1,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := createTestStore(t)
			var payload []byte
			for _, path := range test.paths {
				payload = appendTestEvent(payload, path, 10)
			}
			payload = appendTestEvent(payload, "file", 15)
			journal := filepath.Join(store, "0000000000000014")
			if err := os.WriteFile(journal, gzipForTest(t, makeTestPage("1SLD", payload)), 0o600); err != nil {
				t.Fatal(err)
			}
			mtime := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
			if err := os.Chtimes(journal, mtime, mtime); err != nil {
				t.Fatal(err)
			}
			records, err := collectModule(t, fseventsModule{storesResolver: func(context.Context) ([]string, error) { return []string{store}, nil }})
			if err != nil {
				t.Fatal(err)
			}
			status, byKind := splitModuleRecords(t, records)
			events := byKind["fsevent"]
			if len(events) != 3 || status.Data["date_anchors_count"] != 2 || status.Data["events_emitted"] != 3 {
				t.Fatalf("events/anchors = %d/%v, want 3/2; status = %#v", len(events), status.Data["date_anchors_count"], status.Data)
			}
			for i, event := range events {
				wantPath, wantID := "file", uint64(15)
				end, days := test.wantEnd, test.wantDays
				method := "embedded_dated_path"
				if i < 2 {
					wantPath, wantID = test.paths[i], 10
				} else {
					method += "_to_current_journal_mtime"
					if !test.conflicts {
						end, days = "2026-09-10", 4
					}
				}
				if event.Data["path"] != wantPath || event.Data["event_id_hex"] != hexPadded64(wantID) {
					t.Errorf("event %d = %#v, want retained path %s and ID %d", i, event.Data, wantPath, wantID)
				}
				estimate := event.Data["approximate_time"].(map[string]any)
				confidence := "medium"
				if test.conflicts {
					confidence = "low"
				}
				if estimate["start_date"] != "2026-09-07" || estimate["end_date"] != end || estimate["uncertainty_days"] != days ||
					estimate["confidence"] != confidence || estimate["method"] != method || estimate["exact"] != false {
					t.Errorf("event %d estimate = %#v, want 2026-09-07 through %s, %d days, %s confidence, method %s", i, estimate, end, days, confidence, method)
				}
				conflicts, exists := estimate["conflicting_dates"]
				if test.conflicts && conflicts != true || !test.conflicts && exists {
					t.Errorf("event %d conflict flag = %v (present %v), want present only for conflicts (%v)", i, conflicts, exists, test.conflicts)
				}
			}
		})
	}
}

func TestEmbeddedAnchor(t *testing.T) {
	date, ok := embeddedPathDate("private/var/log/asl/2026.09.07.test.asl")
	if !ok || date.Format(time.DateOnly) != "2026-09-07" {
		t.Fatalf("date = %v, ok = %v, want 2026-09-07/true", date, ok)
	}
	anchors := normalizeDateAnchors([]dateAnchor{
		{EventID: 10, Date: time.Date(2026, 9, 6, 0, 0, 0, 0, time.UTC), Method: "previous_journal_mtime"},
		{EventID: 20, Date: date, Method: "embedded_dated_path"},
		{EventID: 30, Date: time.Date(2026, 9, 8, 0, 0, 0, 0, time.UTC), Method: "current_journal_mtime"},
	})
	got := approximateTime(25, anchors, time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC))
	if got["start_date"] != "2026-09-07" || got["end_date"] != "2026-09-08" {
		t.Errorf("approximateTime = %#v, want 2026-09-07 through 2026-09-08", got)
	}
	if got["confidence"] != "medium" || got["exact"] != false {
		t.Errorf("approximateTime = %#v, want medium confidence and exact=false", got)
	}
	if got["uncertainty_days"] != 2 {
		t.Errorf("uncertainty_days = %v, want 2", got["uncertainty_days"])
	}
}

func TestAuditDate(t *testing.T) {
	// Audit filenames pack date+time with no "T" separator, e.g. "not_terminated" logs.
	date, ok := embeddedPathDate("private/var/audit/20260907112233.not_terminated")
	if !ok || date.Format(time.DateOnly) != "2026-09-07" {
		t.Fatalf("date = %v, ok = %v, want 2026-09-07/true", date, ok)
	}
}

// TestDatePrefixes exercises every recognized
// prefix, including ones no other test touches, so a routing or regex
// regression on any single prefix doesn't go unnoticed.
func TestDatePrefixes(t *testing.T) {
	for _, tt := range []struct {
		name string
		path string
	}{
		{"asl", "private/var/log/asl/2026.09.07.test.asl"},
		{"diagnostic_messages", "private/var/log/DiagnosticMessages/2026.09.07.asl"},
		{"clouddocs_asl", "private/var/log/com.apple.clouddocs.asl/2026.09.07.asl"},
		{"powermanagement", "private/var/log/powermanagement/2026.09.07.asl"},
		{"audit", "private/var/audit/20260907112233.not_terminated"},
		{"crash_diagnostic_logs", "mobile/Library/Logs/CrashReporter/DiagnosticLogs/20260907112233.ips"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			date, ok := embeddedPathDate(tt.path)
			if !ok || date.Format(time.DateOnly) != "2026-09-07" {
				t.Fatalf("embeddedPathDate(%q) = %v, %v, want 2026-09-07/true", tt.path, date, ok)
			}
		})
	}
}

func TestAnchorWindow(t *testing.T) {
	anchors := []dateAnchor{
		{EventID: 10, Date: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Method: "previous_journal_mtime"},
		{EventID: 30, Date: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC), Method: "current_journal_mtime"},
	}
	got := approximateTime(20, anchors, anchors[1].Date)
	if got["uncertainty_days"] != 32 {
		t.Errorf("uncertainty_days = %v, want 32 inclusive calendar days", got["uncertainty_days"])
	}
}

func TestAnchorConflicts(t *testing.T) {
	date := func(day int) time.Time { return time.Date(2026, 9, day, 0, 0, 0, 0, time.UTC) }
	input := []dateAnchor{
		{EventID: 10, Date: date(8), Method: "previous_journal_mtime"},
		{EventID: 20, Date: date(12), Method: "embedded_dated_path"},
		{EventID: 20, Date: date(7), Method: "embedded_dated_path"},
		{EventID: 20, Date: date(10), Method: "embedded_dated_path"},
		{EventID: 20, Date: date(1), Method: "current_journal_mtime"},
		{EventID: 20, Date: date(30), Method: "previous_journal_mtime"},
		{EventID: 30, Date: date(10), Method: "current_journal_mtime"},
	}
	anchors := normalizeDateAnchors(slices.Clone(input))
	if len(anchors) != 3 {
		t.Fatalf("anchors = %+v, want one range per ID", anchors)
	}
	equal := func(a, b dateAnchor) bool {
		return a.EventID == b.EventID && a.Method == b.Method && a.Date.Equal(b.Date) && a.EndDate.Equal(b.EndDate)
	}
	slices.Reverse(input)
	if got := normalizeDateAnchors(input); !slices.EqualFunc(got, anchors, equal) {
		t.Errorf("reversed normalization = %+v, want %+v", got, anchors)
	}
	if got := normalizeDateAnchors(slices.Clone(anchors)); !slices.EqualFunc(got, anchors, equal) {
		t.Errorf("repeated normalization = %+v, want %+v", got, anchors)
	}
	for _, test := range []struct {
		name      string
		anchors   []dateAnchor
		id        uint64
		start     string
		end       string
		conflicts bool
	}{
		{"unrelated lower", anchors, 10, "2026-09-08", "2026-09-08", false},
		{"upper conflict", anchors, 15, "2026-09-07", "2026-09-12", true},
		{"exact conflict", anchors, 20, "2026-09-07", "2026-09-12", true},
		{"lower conflict", anchors, 25, "2026-09-07", "2026-09-12", true},
		{"unrelated upper", anchors, 30, "2026-09-10", "2026-09-10", false},
		{"before conflict", anchors[1:2], 5, "2026-09-07", "2026-09-12", true},
		{"after conflict", anchors[1:2], 35, "2026-09-07", "2026-09-12", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := approximateTime(test.id, test.anchors, date(15))
			if got["start_date"] != test.start || got["end_date"] != test.end || got["confidence"] != "low" || got["exact"] != false {
				t.Errorf("approximateTime(%d) = %#v, want %s through %s with low confidence and exact=false", test.id, got, test.start, test.end)
			}
			conflicts, exists := got["conflicting_dates"]
			if test.conflicts && conflicts != true || !test.conflicts && exists {
				t.Errorf("approximateTime(%d) conflict flag = %v (present %v), want present only for conflicts (%v)", test.id, conflicts, exists, test.conflicts)
			}
		})
	}
}

func TestAnchorBounds(t *testing.T) {
	anchors := normalizeDateAnchors([]dateAnchor{
		{EventID: 10, Date: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Method: "previous_journal_mtime"},
		{EventID: 20, Date: time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC), Method: "embedded_dated_path"},
		{EventID: 30, Date: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC), Method: "current_journal_mtime"},
	})
	fallback := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	for _, tt := range []struct {
		name               string
		anchors            []dateAnchor
		eventID            uint64
		wantSameBounds     bool
		wantStart, wantEnd string
	}{
		{
			name:      "empty anchors falls back to journal mtime",
			anchors:   nil,
			eventID:   42,
			wantStart: fallback.Format(time.DateOnly), wantEnd: fallback.Format(time.DateOnly),
			wantSameBounds: true,
		},
		{
			name:      "exact match on lowest anchor",
			anchors:   anchors,
			eventID:   10,
			wantStart: "2026-01-01", wantEnd: "2026-01-01",
			wantSameBounds: true,
		},
		{
			name:      "exact match on highest anchor",
			anchors:   anchors,
			eventID:   30,
			wantStart: "2026-02-01", wantEnd: "2026-02-01",
			wantSameBounds: true,
		},
		{
			name:      "eventID below smallest anchor",
			anchors:   anchors,
			eventID:   1,
			wantStart: "2026-01-01", wantEnd: "2026-01-01",
			wantSameBounds: true,
		},
		{
			name:      "eventID above largest anchor",
			anchors:   anchors,
			eventID:   100,
			wantStart: "2026-02-01", wantEnd: "2026-02-01",
			wantSameBounds: true,
		},
		{
			name:      "eventID strictly between two anchors",
			anchors:   anchors,
			eventID:   15,
			wantStart: "2026-01-01", wantEnd: "2026-01-11",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := approximateTime(tt.eventID, tt.anchors, fallback)
			if got["start_date"] != tt.wantStart || got["end_date"] != tt.wantEnd {
				t.Errorf("approximateTime(%d) = start %v end %v, want start %s end %s", tt.eventID, got["start_date"], got["end_date"], tt.wantStart, tt.wantEnd)
			}
			if tt.wantSameBounds && got["uncertainty_days"] != 1 {
				t.Errorf("approximateTime(%d) uncertainty_days = %v, want 1 for a single-bound result", tt.eventID, got["uncertainty_days"])
			}
		})
	}
}

func BenchmarkDenseAnchors(b *testing.B) {
	anchors := make([]dateAnchor, 0, 100000)
	base := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range 100000 {
		anchors = append(anchors, dateAnchor{
			EventID: uint64(i * 2),
			Date:    base.AddDate(0, 0, i),
			Method:  "embedded_dated_path",
		})
	}
	anchors = normalizeDateAnchors(anchors)
	fallback := base.AddDate(0, 0, 100000)

	i := 0
	for b.Loop() {
		approximateTime(uint64(i%200000), anchors, fallback)
		i++
	}
}

// TestRejectSymlink verifies the descriptor-relative open does not follow links.
func TestRejectSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.WriteFile(target, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	const name = "link"
	path := filepath.Join(root, name)
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTestFile(t, dir) })
	dirFD := int(dir.Fd())

	_, identity, err := lstatAtMeta(dirFD, name, path)
	if err != nil {
		t.Fatal(err)
	}
	file, _, _, err := openRegularAt(dirFD, name, path, identity)
	closeTestFile(t, file)
	if err == nil {
		t.Fatal("openRegularAt() error = nil, want symlink rejection")
	}
}

func TestDirectorySubstitution(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, ".fseventsd")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	oldInfo, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, _, issues, err := openPinnedDirectory(path, oldInfo)
	closeTestFile(t, dir)
	if err == nil {
		t.Fatal("openPinnedDirectory() error = nil, want identity rejection")
	}
	if !slices.Contains(issues, "inode_changed") {
		t.Fatalf("issues = %v, want inode_changed", issues)
	}
}

func TestEntryMetadata(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "regular"), []byte("hello"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("regular", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTestFile(t, dir) })
	dirFD := int(dir.Fd())

	for _, name := range []string{"regular", "link"} {
		path := filepath.Join(root, name)
		wantInfo, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		want := buildFileMeta(path, collection.FileSourceLstat, wantInfo)

		got, identity, err := lstatAtMeta(dirFD, name, path)
		if err != nil {
			t.Fatalf("lstatAtMeta(%s) error = %v", name, err)
		}
		if got.Mode != want.Mode || got.Size != want.Size || got.Dev != want.Dev || got.Ino != want.Ino ||
			got.Metadata.Identity() != want.Metadata.Identity() || got.Symlink != want.Symlink ||
			!got.ModTime.Equal(want.ModTime) || got.Source != collection.FileSourceFstatat {
			t.Errorf("lstatAtMeta(%s) = %+v, want %+v", name, got, want)
		}
		if identity.dev != want.Dev || identity.ino != want.Ino || identity.size != want.Size {
			t.Errorf("lstatAtMeta(%s) identity = %+v, want dev/ino/size %d/%d/%d", name, identity, want.Dev, want.Ino, want.Size)
		}
	}
}

func TestFileSubstitution(t *testing.T) {
	root := t.TempDir()
	name := "journal"
	path := filepath.Join(root, name)
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTestFile(t, dir) })
	dirFD := int(dir.Fd())

	_, identity, err := lstatAtMeta(dirFD, name, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}

	file, _, issues, err := openRegularAt(dirFD, name, path, identity)
	closeTestFile(t, file)
	if err == nil {
		t.Fatal("openRegularAt() error = nil, want identity rejection")
	}
	if !slices.Contains(issues, "inode_changed") {
		t.Fatalf("issues = %v, want inode_changed", issues)
	}
}

// TestJournalSubstitution swaps the journal
// between inspectJournal's stat and collectJournal's open, so the issues
// must win the stage classification, not the generic journal_open.
func TestJournalSubstitution(t *testing.T) {
	root := t.TempDir()
	storePath := filepath.Join(root, ".fseventsd")
	if err := os.Mkdir(storePath, 0o700); err != nil {
		t.Fatal(err)
	}
	const journalName = "0000000000000001"
	journalPath := filepath.Join(storePath, journalName)
	if err := os.WriteFile(journalPath, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	info, err := os.Lstat(storePath)
	if err != nil {
		t.Fatal(err)
	}
	dir, openedInfo, _, err := openPinnedDirectory(storePath, info)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTestFile(t, dir) })
	store := storeInfo{
		Path: storePath,
		Meta: buildFileMeta(storePath, collection.FileSourceFstat, openedInfo),
		Dir:  dir,
	}

	var records []types.Record
	c := newCollector(newTestRun(t).Snapshot(), func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	journal, ok, err := c.inspectJournal(&store, journalName)
	if err != nil || !ok {
		t.Fatalf("inspectJournal() = %+v, %v, %v, want a valid queued journal", journal, ok, err)
	}

	if err := os.Rename(journalPath, journalPath+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(journalPath, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}

	if anchorOK, err := c.collectJournal(t.Context(), &store, &journal, nil); err != nil || anchorOK {
		t.Fatalf("collectJournal() = %t, %v, want false, nil", anchorOK, err)
	}

	var errs []types.Record
	for _, record := range records {
		if record.Data["record_kind"] == "collection_error" {
			errs = append(errs, record)
		}
	}
	if len(errs) != 1 {
		t.Fatalf("collection_error records = %d, want 1: %+v", len(errs), records)
	}
	if got := errorStage(errs[0]); got != "journal_integrity" {
		t.Errorf("stage = %v, want journal_integrity", got)
	}
	if got, _ := errs[0].Data["error"].(string); !strings.Contains(got, "inode_changed") {
		t.Errorf("error = %q, want it to mention inode_changed", got)
	}
}

// TestJournalPinning swaps a store ancestor
// for a symlink after the directory is pinned by descriptor. A pathname
// re-lookup would follow the swap; a dirfd-relative one must not.
func TestJournalPinning(t *testing.T) {
	root := t.TempDir()
	realParent := filepath.Join(root, "real")
	if err := os.Mkdir(realParent, 0o700); err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(realParent, ".fseventsd")
	if err := os.Mkdir(storePath, 0o700); err != nil {
		t.Fatal(err)
	}
	const journalName = "0000000000000001"
	copyFixture(t, "dls1_single.gz", filepath.Join(storePath, journalName))

	info, err := os.Lstat(storePath)
	if err != nil {
		t.Fatal(err)
	}
	dir, openedInfo, _, err := openPinnedDirectory(storePath, info)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTestFile(t, dir) })
	store := storeInfo{
		Path: storePath,
		Meta: buildFileMeta(storePath, collection.FileSourceFstat, openedInfo),
		Dir:  dir,
	}

	prepareAncestorSwap(t, root, realParent, journalName, "dls3_single.gz")

	var records []types.Record
	c := newCollector(newTestRun(t).Snapshot(), func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	journal, ok, err := c.inspectJournal(&store, journalName)
	if err != nil || !ok {
		t.Fatalf("inspectJournal() = %+v, %v, %v, want a valid journal read through the pinned directory", journal, ok, err)
	}
	if anchorOK, err := c.collectJournal(t.Context(), &store, &journal, nil); err != nil || !anchorOK {
		t.Fatalf("collectJournal() = %t, %v, want true, nil", anchorOK, err)
	}

	var paths []string
	for _, record := range records {
		if record.Data["record_kind"] != "fsevent" {
			continue
		}
		paths = append(paths, record.Data["path"].(string))
		if _, hasTrailing := record.Data["dls3_trailing"]; hasTrailing {
			t.Errorf("fsevent record has dls3_trailing, want the original DLS1 journal (attacker swap must not be followed)")
		}
	}
	wantPaths := []string{"Users/alice/report.txt", "private/var/log/asl/2026.09.07.test.asl"}
	if !slices.Equal(paths, wantPaths) {
		t.Fatalf("fsevent paths = %v, want %v (the original journal content, not the attacker swap)", paths, wantPaths)
	}
}

// TestUUIDPinning is the same ancestor-swap
// scenario, but for the fseventsd-uuid entry.
func TestUUIDPinning(t *testing.T) {
	root := t.TempDir()
	realParent := filepath.Join(root, "real")
	if err := os.Mkdir(realParent, 0o700); err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(realParent, ".fseventsd")
	if err := os.Mkdir(storePath, 0o700); err != nil {
		t.Fatal(err)
	}
	const realUUID = "12345678-1234-1234-1234-123456789abc"
	if err := os.WriteFile(filepath.Join(storePath, fseventsUUIDName), []byte(realUUID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	info, err := os.Lstat(storePath)
	if err != nil {
		t.Fatal(err)
	}
	dir, openedInfo, _, err := openPinnedDirectory(storePath, info)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTestFile(t, dir) })
	store := storeInfo{
		Path: storePath,
		Meta: buildFileMeta(storePath, collection.FileSourceFstat, openedInfo),
		Dir:  dir,
	}

	attackerParent := filepath.Join(root, "attacker")
	attackerStore := filepath.Join(attackerParent, ".fseventsd")
	if err := os.MkdirAll(attackerStore, 0o700); err != nil {
		t.Fatal(err)
	}
	const attackerUUID = "ffffffff-ffff-ffff-ffff-ffffffffffff"
	if err := os.WriteFile(filepath.Join(attackerStore, fseventsUUIDName), []byte(attackerUUID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	replaceAncestor(t, realParent, attackerParent, storePath, attackerStore)

	c := newCollector(newTestRun(t).Snapshot(), func(types.Record) error { return nil })
	got, err := c.collectUUID(t.Context(), store, fseventsUUIDName)
	if err != nil {
		t.Fatalf("collectUUID() error = %v", err)
	}
	if got != realUUID {
		t.Fatalf("collectUUID() = %q, want %q (the original file through the pinned directory, not the attacker swap)", got, realUUID)
	}
}

// prepareAncestorSwap builds an attacker directory containing
// entryName (from fixtureName), then replaces realParent with a symlink to it.
func prepareAncestorSwap(t *testing.T, root, realParent, entryName, fixtureName string) {
	t.Helper()
	attackerParent := filepath.Join(root, "attacker")
	attackerStore := filepath.Join(attackerParent, ".fseventsd")
	if err := os.MkdirAll(attackerStore, 0o700); err != nil {
		t.Fatal(err)
	}
	copyFixture(t, fixtureName, filepath.Join(attackerStore, entryName))
	replaceAncestor(t, realParent, attackerParent, filepath.Join(realParent, ".fseventsd"), attackerStore)
}

// replaceAncestor replaces realParent with a symlink to
// attackerParent, then confirms storePath now resolves into attackerStore.
func replaceAncestor(t *testing.T, realParent, attackerParent, storePath, attackerStore string) {
	t.Helper()
	if err := os.Rename(realParent, realParent+".displaced"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(attackerParent, realParent); err != nil {
		t.Fatal(err)
	}
	// t.TempDir() paths live under /var/folders on macOS, itself a symlink to
	// /private/var/folders, so resolve both sides before comparing rather
	// than requiring an exact string match.
	wantResolved, err := filepath.EvalSymlinks(attackerStore)
	if err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(storePath); err != nil || resolved != wantResolved {
		t.Fatalf("ancestor swap sanity check: EvalSymlinks(%s) = %q, %v, want %s", storePath, resolved, err, wantResolved)
	}
}

func collectModule(t testing.TB, m fseventsModule) ([]types.Record, error) {
	t.Helper()
	var records []types.Record
	err := m.Stream(t.Context(), newTestRun(t), func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	return records, err
}

func newTestRun(t testing.TB) *collection.Run {
	t.Helper()
	snapshot := collection.NewSnapshot(
		"test-collection",
		time.Date(2026, 9, 8, 8, 0, 0, 0, time.UTC),
		"test-host",
	)
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{
		fseventsModuleName: (fseventsModule{}).Plan(),
	})
	if err != nil {
		t.Fatalf("WithModulePlans() error = %v", err)
	}
	return collection.NewRun(snapshot, plans)
}

func splitModuleRecords(t *testing.T, records []types.Record) (types.Record, map[string][]types.Record) {
	t.Helper()
	byKind := make(map[string][]types.Record)
	var status types.Record
	statusCount := 0
	for _, record := range records {
		kind, _ := record.Data["record_kind"].(string)
		byKind[kind] = append(byKind[kind], record)
		if kind == "collection_status" {
			status = record
			statusCount++
		}
	}
	if statusCount != 1 {
		t.Fatalf("collection_status count = %d, want 1; kinds = %#v", statusCount, byKind)
	}
	return status, byKind
}

func verifyEventRecord(t *testing.T, record types.Record) {
	t.Helper()
	if record.Module != fseventsModuleName || record.Category != fseventsCategory {
		t.Errorf("module/category = %q/%q, want %q/%q", record.Module, record.Category, fseventsModuleName, fseventsCategory)
	}
	if record.CollectionID != "test-collection" || record.Hostname != "test-host" {
		t.Errorf("collection/host = %q/%q, want test-collection/test-host", record.CollectionID, record.Hostname)
	}
	if record.Collected.IsZero() || record.EventTime.IsZero() || record.EventTime.Location() != time.UTC {
		t.Errorf("times = collected %v, event %v, want non-zero UTC values", record.Collected, record.EventTime)
	}
	if record.Tool != "kangal" || record.Data == nil || record.SourcePath == "" {
		t.Errorf("record structure = %#v, want kangal tool, non-nil data, and source path", record)
	}
}

func createTestStore(t *testing.T) string {
	t.Helper()
	store := filepath.Join(t.TempDir(), ".fseventsd")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	return store
}

// appendTestEvent encodes one created-file DLS1 event for collection tests.
func appendTestEvent(payload []byte, path string, id uint64) []byte {
	payload = append(payload, path...)
	payload = append(payload, 0)
	payload = binary.LittleEndian.AppendUint64(payload, id)
	return binary.LittleEndian.AppendUint32(payload, 0x00800001)
}

func copyFixture(t *testing.T, name, destination string) {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("testdata", "fsevents", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func closeTestFile(t *testing.T, file *os.File) {
	t.Helper()
	if file == nil {
		return
	}
	if err := file.Close(); err != nil {
		t.Errorf("close %s: %v", file.Name(), err)
	}
}

// TestParseIssueRawKeptOrCut checks R4: a malformed record that keeps all of
// its raw bytes is a neutral count, and a record whose raw bytes are cut is
// partial evidence.
func TestParseIssueRawKeptOrCut(t *testing.T) {
	var records []types.Record
	c := newCollector(newTestRun(t).Snapshot(), func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	store := &storeInfo{Path: "/Volumes/X/.fseventsd", VolumeRoot: "/Volumes/X"}
	journal := &journalInfo{Path: "/Volumes/X/.fseventsd/0000000000000001", Name: "0000000000000001"}
	kept := parseIssue{RecordKind: "malformed_record", Stage: "record", Message: "bad record", Raw: []byte("abc"), RawTotalLength: 3}
	cut := parseIssue{RecordKind: "malformed_record", Stage: "record", Message: "bad record", Raw: []byte("abc"), RawTotalLength: 9000, RawTruncated: true}
	for _, issue := range []parseIssue{kept, cut} {
		if err := c.recordParseIssue(store, journal, issue, "event_collection", nil); err != nil {
			t.Fatalf("recordParseIssue() error = %v", err)
		}
	}
	if err := c.finish(t.Context(), []string{store.Path}, nil); err != nil {
		t.Fatalf("finish() error = %v", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if records[0].Data["evidence_partial"] != nil || records[0].Data["raw_b64"] == nil {
		t.Errorf("kept record = %#v, want raw_b64 and no evidence_partial", records[0].Data)
	}
	if records[1].Data["evidence_partial"] != true {
		t.Errorf("cut record = %#v, want evidence_partial", records[1].Data)
	}
	status := records[len(records)-1]
	if status.Data["malformed_emitted"] != 1 || status.Data["malformed_truncated_skipped"] != 1 ||
		status.Data["evidence_partial_emitted"] != 1 || status.Data["partial"] != true {
		t.Errorf("status = %#v, want malformed_emitted 1, malformed_truncated_skipped 1, evidence_partial_emitted 1 and partial", status.Data)
	}
}

// emptyFSEventsModule finds no store, so the run emits only its status.
func emptyFSEventsModule() fseventsModule {
	return fseventsModule{storesResolver: func(context.Context) ([]string, error) { return nil, nil }}
}

func TestStatusContractFSEvents(t *testing.T) {
	rec := statustest.Completed(t, "fsevents", emptyFSEventsModule(), newTestRun(t))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false for a run without stores", rec.Data["partial"])
	}
}

func TestStatusContractFSEventsSinkFailure(t *testing.T) {
	statustest.SinkFailure(t, emptyFSEventsModule(), newTestRun(t), 1)
}

// tailFailReader serves bytes before limit and fails any read past it.
type tailFailReader struct {
	source io.ReaderAt
	limit  int64
}

func (r tailFailReader) ReadAt(p []byte, offset int64) (int, error) {
	if offset+int64(len(p)) <= r.limit {
		return r.source.ReadAt(p, offset)
	}
	n := 0
	if offset < r.limit {
		n, _ = r.source.ReadAt(p[:r.limit-offset], offset)
	}
	return n, errors.New("tail read failure")
}

// gzipFailureJournals returns journals of more than minSize bytes that fail
// at gzip_header and at gzip_stream.
func gzipFailureJournals(t *testing.T, minSize int) map[string][]byte {
	t.Helper()
	line := []byte("not a gzip journal ")
	invalidHeader := bytes.Repeat(line, minSize/len(line)+1)
	var payload []byte
	var truncatedStream []byte
	for i := 0; len(truncatedStream) <= minSize; i++ {
		for j := range 400 {
			sum := sha256.Sum256(binary.LittleEndian.AppendUint64(nil, uint64(i*400+j)))
			payload = appendTestEvent(payload, "/private/tmp/"+hex.EncodeToString(sum[:]), uint64(i*400+j+1))
		}
		compressed := gzipForTest(t, makeTestPage("1SLD", payload))
		// Remove the gzip trailer. All pages decode, then the stream ends early.
		truncatedStream = compressed[:len(compressed)-8]
	}
	return map[string][]byte{"gzip_header": invalidHeader, "gzip_stream": truncatedStream}
}

// largeGZIPFailureJournals returns journals larger than the parser's first
// buffered read and smaller than the raw diagnostic excerpt limit.
func largeGZIPFailureJournals(t *testing.T) map[string][]byte {
	t.Helper()
	journals := gzipFailureJournals(t, 2*fseventsPreviewLimit)
	for name, content := range journals {
		if len(content) >= fseventsRawExcerptLimit {
			t.Fatalf("%s journal is %d bytes, want less than %d", name, len(content), fseventsRawExcerptLimit)
		}
	}
	return journals
}

// collectGZIPFailure parses one journal and returns the status and the
// diagnostics of stage.
func collectGZIPFailure(t *testing.T, stage string, size int64, source io.ReaderAt) (types.Record, []types.Record) {
	t.Helper()
	var records []types.Record
	c := newCollector(newTestRun(t).Snapshot(), func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	journal := journalInfo{Path: "journal", Meta: testJournalMeta(t, size)}
	store := storeInfo{}
	if _, err := c.parseJournal(t.Context(), &store, &journal, nil, source); err != nil {
		t.Fatal(err)
	}
	if err := c.finish(t.Context(), nil, nil); err != nil {
		t.Fatal(err)
	}
	status, byKind := splitModuleRecords(t, records)
	var diagnostics []types.Record
	for _, record := range byKind["malformed_record"] {
		if record.Data["stage"] == stage {
			diagnostics = append(diagnostics, record)
		}
	}
	if len(diagnostics) != 2 {
		t.Fatalf("%s diagnostics = %d, want one per pass", stage, len(diagnostics))
	}
	return status, diagnostics
}

// TestGZIPFailureKeepsWholeJournal checks that a gzip_header or gzip_stream
// diagnostic keeps every byte of a journal larger than the first parser read
// and within the raw diagnostic excerpt limit, so the record is complete
// evidence and partial stays false (R4).
func TestGZIPFailureKeepsWholeJournal(t *testing.T) {
	for stage, content := range largeGZIPFailureJournals(t) {
		t.Run(stage, func(t *testing.T) {
			status, diagnostics := collectGZIPFailure(t, stage, int64(len(content)), bytes.NewReader(content))
			sum := sha256.Sum256(content)
			for _, record := range diagnostics {
				data := record.Data
				if data["raw_length"] != int64(len(content)) || data["raw_sha256"] != hex.EncodeToString(sum[:]) ||
					data["raw_b64"] != base64.StdEncoding.EncodeToString(content) {
					t.Errorf("diagnostic raw_length = %v, want journal size %d with whole-journal raw_b64 and raw_sha256", data["raw_length"], len(content))
				}
				if data["raw_preview_length"] != fseventsPreviewLimit || data["raw_preview_truncated"] != true {
					t.Errorf("preview length/truncated = %v/%v, want %d/true", data["raw_preview_length"], data["raw_preview_truncated"], fseventsPreviewLimit)
				}
				if data["evidence_partial"] != nil {
					t.Errorf("evidence_partial = %v, want absent", data["evidence_partial"])
				}
			}
			if status.Data["partial"] != false || status.Data["malformed_truncated_skipped"] != 0 {
				t.Errorf("partial/malformed_truncated_skipped = %v/%v, want false/0", status.Data["partial"], status.Data["malformed_truncated_skipped"])
			}
		})
	}
}

// TestGZIPFailureKeepsBoundedExcerpt checks that a gzip_header or gzip_stream
// diagnostic of a journal larger than the raw diagnostic excerpt limit keeps
// the first fseventsRawExcerptLimit bytes and is partial, with an issue that
// names the unread byte count.
func TestGZIPFailureKeepsBoundedExcerpt(t *testing.T) {
	for stage, content := range gzipFailureJournals(t, fseventsRawExcerptLimit+1000) {
		t.Run(stage, func(t *testing.T) {
			status, diagnostics := collectGZIPFailure(t, stage, int64(len(content)), bytes.NewReader(content))
			excerpt := content[:fseventsRawExcerptLimit]
			sum := sha256.Sum256(excerpt)
			for _, record := range diagnostics {
				data := record.Data
				if data["raw_length"] != int64(fseventsRawExcerptLimit) || data["raw_sha256"] != hex.EncodeToString(sum[:]) ||
					data["raw_b64"] != base64.StdEncoding.EncodeToString(excerpt) || data["file"].(map[string]any)["logical_size"] != int64(len(content)) {
					t.Errorf("diagnostic raw_length/file.logical_size = %v/%v, want the first %d bytes of %d", data["raw_length"], data["file"], fseventsRawExcerptLimit, len(content))
				}
				if data["evidence_partial"] != true || data["raw_preview_truncated"] != true {
					t.Errorf("evidence_partial/raw_preview_truncated = %v/%v, want true/true", data["evidence_partial"], data["raw_preview_truncated"])
				}
			}
			if status.Data["partial"] != true || status.Data["malformed_truncated_skipped"] != 2 {
				t.Errorf("partial/malformed_truncated_skipped = %v/%v, want true/2", status.Data["partial"], status.Data["malformed_truncated_skipped"])
			}
			unread := fmt.Sprintf("%d bytes are not read", len(content)-fseventsRawExcerptLimit)
			if issues := fmt.Sprint(status.Data["source_issues"]); !strings.Contains(issues, unread) || !strings.Contains(issues, "malformed_record_raw_truncated") {
				t.Errorf("source_issues = %v, want malformed_record_raw_truncated with %q", issues, unread)
			}
		})
	}
}

// TestGZIPFailureExcerptReadIsBounded checks that the diagnostic of a large
// journal never reads past the raw diagnostic excerpt limit: the source fails
// any read past it, and the record still keeps the excerpt without that error.
func TestGZIPFailureExcerptReadIsBounded(t *testing.T) {
	content := bytes.Repeat([]byte("not a gzip journal "), 4*fseventsRawExcerptLimit/19)
	source := tailFailReader{source: bytes.NewReader(content), limit: fseventsRawExcerptLimit}
	status, diagnostics := collectGZIPFailure(t, "gzip_header", int64(len(content)), source)
	for _, record := range diagnostics {
		if record.Data["raw_length"] != int64(fseventsRawExcerptLimit) || record.Data["evidence_partial"] != true {
			t.Errorf("raw_length/evidence_partial = %v/%v, want %d/true", record.Data["raw_length"], record.Data["evidence_partial"], fseventsRawExcerptLimit)
		}
	}
	if issues := fmt.Sprint(status.Data["source_issues"]); strings.Contains(issues, "tail read failure") {
		t.Errorf("source_issues = %v, want no read past the excerpt limit", issues)
	}
}

// TestGZIPFailureTailReadError checks that a failed read of the rest of the
// journal is lost evidence: the diagnostic is partial and so is the status.
func TestGZIPFailureTailReadError(t *testing.T) {
	content := largeGZIPFailureJournals(t)["gzip_header"]
	var records []types.Record
	c := newCollector(newTestRun(t).Snapshot(), func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	journal := journalInfo{Path: "journal", Meta: testJournalMeta(t, int64(len(content)))}
	store := storeInfo{}
	source := tailFailReader{source: bytes.NewReader(content), limit: fseventsPreviewLimit}
	if _, err := c.parseJournal(t.Context(), &store, &journal, nil, source); err != nil {
		t.Fatal(err)
	}
	if err := c.finish(t.Context(), nil, nil); err != nil {
		t.Fatal(err)
	}
	status, byKind := splitModuleRecords(t, records)
	if len(byKind["malformed_record"]) != 2 {
		t.Fatalf("malformed records = %d, want one per pass", len(byKind["malformed_record"]))
	}
	for _, record := range byKind["malformed_record"] {
		if record.Data["evidence_partial"] != true || record.Data["raw_b64"] != nil {
			t.Errorf("evidence_partial/raw_b64 present = %v/%t, want true/false", record.Data["evidence_partial"], record.Data["raw_b64"] != nil)
		}
	}
	if status.Data["partial"] != true || status.Data["malformed_truncated_skipped"] != 2 {
		t.Errorf("partial/malformed_truncated_skipped = %v/%v, want true/2", status.Data["partial"], status.Data["malformed_truncated_skipped"])
	}
	if !strings.Contains(fmt.Sprint(status.Data["source_issues"]), "tail read failure") {
		t.Errorf("source_issues = %v, want the tail read error", status.Data["source_issues"])
	}
}

// fileObjectKeys is the key set of the shared file metadata object.
var fileObjectKeys = []string{
	"path", "source", "object_type", "mode", "access_mask", "uid", "gid",
	"owner_user", "owner_group", "device", "inode", "link_count", "logical_size",
	"flags", "stat_generation", "write_generation",
	"modified_time", "modified_time_raw", "changed_time", "changed_time_raw",
	"accessed_time", "accessed_time_raw", "birth_time", "birth_time_raw",
}

// TestFileObjectShape checks that every store and journal record keeps its
// stat facts in the shared file object and writes no flat stat keys.
func TestFileObjectShape(t *testing.T) {
	store := createTestStore(t)
	journalPath := filepath.Join(store, "fedcba9876543210")
	copyFixture(t, "dls3_single.gz", journalPath)
	if err := os.WriteFile(filepath.Join(store, fseventsUUIDName), []byte("12345678-1234-1234-1234-123456789abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, noLogName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, "stray.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	mtime := time.Date(2026, 9, 8, 9, 30, 0, 123456789, time.UTC)
	if err := os.Chtimes(journalPath, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	journalInfo, err := os.Stat(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	records, err := collectModule(t, fseventsModule{
		storesResolver: func(context.Context) ([]string, error) { return []string{store}, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	_, byKind := splitModuleRecords(t, records)

	checkKeys := func(kind string, file map[string]any) {
		t.Helper()
		for _, key := range fileObjectKeys {
			if _, ok := file[key]; !ok {
				t.Errorf("%s file object has no %q: %#v", kind, key, file)
			}
		}
		if len(file) != len(fileObjectKeys) {
			t.Errorf("%s file object has %d keys, want %d: %#v", kind, len(file), len(fileObjectKeys), file)
		}
		for _, key := range []string{"name", "links", "mode_perm", "size", "mod_time", "symlink_read_error"} {
			if _, ok := file[key]; ok {
				t.Errorf("%s file object has old key %q", kind, key)
			}
		}
	}

	wantSource := map[string]string{
		"store_summary":      collection.FileSourceFstat,
		"fseventsd_uuid":     collection.FileSourceFstat,
		"no_log":             collection.FileSourceFstatat,
		"unrecognized_entry": collection.FileSourceFstatat,
	}
	seen := map[string]bool{}
	for _, record := range byKind["volume_store"] {
		entryKind := record.Data["entry_kind"].(string)
		file, ok := record.Data["file"].(map[string]any)
		if !ok {
			t.Fatalf("%s file = %#v, want a file object", entryKind, record.Data["file"])
		}
		checkKeys(entryKind, file)
		if want, ok := wantSource[entryKind]; ok {
			seen[entryKind] = true
			if file["source"] != want {
				t.Errorf("%s source = %v, want %s", entryKind, file["source"], want)
			}
		}
		if file["path"] != record.SourcePath {
			t.Errorf("%s path = %v, want %s", entryKind, file["path"], record.SourcePath)
		}
	}
	for kind := range wantSource {
		if !seen[kind] {
			t.Errorf("no volume_store record with entry_kind %s", kind)
		}
	}

	// fsevent records do not repeat the journal file object: one journal
	// holds thousands of events with the same journal facts. They keep the
	// journal in source_path and its modification time in event_time.
	for _, kind := range []string{"fsevent", "journal_page", "gzip_member"} {
		if len(byKind[kind]) == 0 {
			t.Fatalf("no %s records", kind)
		}
		for _, record := range byKind[kind] {
			for _, key := range []string{"journal_size", "source_modified_time"} {
				if _, ok := record.Data[key]; ok {
					t.Errorf("%s has flat stat key %q", kind, key)
				}
			}
			if kind == "fsevent" {
				if _, ok := record.Data["file"]; ok {
					t.Errorf("fsevent has a journal file object; want it only on journal_page and gzip_member records")
				}
				if record.SourcePath != journalPath || !record.EventTime.Equal(mtime) {
					t.Errorf("fsevent source_path/event_time = %q/%v, want %q/%v", record.SourcePath, record.EventTime, journalPath, mtime)
				}
				continue
			}
			file, ok := record.Data["file"].(map[string]any)
			if !ok {
				t.Fatalf("%s file = %#v, want the journal file object", kind, record.Data["file"])
			}
			checkKeys(kind, file)
			if file["path"] != journalPath || file["source"] != collection.FileSourceFstat ||
				file["object_type"] != "regular" || file["logical_size"] != journalInfo.Size() ||
				file["modified_time"] != "2026-09-08T09:30:00.123456789Z" ||
				file["modified_time_raw"] != fmt.Sprintf("%d.123456789", mtime.Unix()) {
				t.Errorf("%s journal file object = %#v", kind, file)
			}
			if !record.EventTime.Equal(mtime) {
				t.Errorf("%s EventTime = %v, want journal mtime %v", kind, record.EventTime, mtime)
			}
		}
	}
}

// testJournalMeta returns the metadata of a journal of size bytes that has
// no file on disk.
func testJournalMeta(t testing.TB, size int64) fileMeta {
	t.Helper()
	metadata, err := collection.NewFilesystemMetadata(collection.FileSourceFstat,
		collection.FileIdentity{Size: size}, 0, 0, collection.FilesystemMetadataLogicalSize)
	if err != nil {
		t.Fatal(err)
	}
	return fileMeta{Path: "journal", Size: size, Source: collection.FileSourceFstat, Metadata: metadata}
}
