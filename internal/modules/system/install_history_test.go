// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

const installHistoryTestHeader = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
`

// installHistoryFixture is a temporary tree with the three sources. The
// history file and the receipt files do not exist until a test writes them.
type installHistoryFixture struct {
	root    string
	history string
	storeA  string // var_db_receipts
	storeB  string // library_apple_receipts
}

// newInstallHistoryFixture points the seams at a fresh tree. The tree is
// under filepath.EvalSymlinks(t.TempDir()): /var is a symlink, and the
// module refuses symlinked ancestors.
func newInstallHistoryFixture(t *testing.T) *installHistoryFixture {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fx := &installHistoryFixture{root: root, history: filepath.Join(root, "InstallHistory.plist"), storeA: filepath.Join(root, "a"), storeB: filepath.Join(root, "b")}
	for _, dir := range []string{fx.storeA, fx.storeB} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fx.useSeams(t)
	return fx
}

func (fx *installHistoryFixture) useSeams(t *testing.T) {
	t.Helper()
	oldPath, oldDirs, oldRead := installHistoryPath, installHistoryReceiptDirs, installHistoryReadAt
	t.Cleanup(func() {
		installHistoryPath, installHistoryReceiptDirs, installHistoryReadAt = oldPath, oldDirs, oldRead
	})
	installHistoryPath = fx.history
	installHistoryReceiptDirs = []installHistoryReceiptDir{{Path: fx.storeA, SourceType: "var_db_receipts"}, {Path: fx.storeB, SourceType: "library_apple_receipts"}}
}

func installHistoryTestFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	// Chmod makes the mode independent of the process umask.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
}

// installHistoryTestdata reads a synthetic fixture from testdata.
func installHistoryTestdata(t *testing.T, parts ...string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(append([]string{"testdata", "install_history"}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// installHistoryXML wraps a plist body in the XML header.
func installHistoryXML(body string) []byte {
	return []byte(installHistoryTestHeader + body + "</plist>\n")
}

func installHistoryTestRun(t *testing.T) *collection.Run {
	t.Helper()
	m := installHistoryModule{}
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{m.Name(): m.Plan()})
	if err != nil {
		t.Fatalf("WithModulePlans: %v", err)
	}
	return collection.NewRun(collection.NewSnapshot("test", time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC), "test-host"), plans)
}

// installHistoryStream runs the module and checks the status contract of
// the records.
func installHistoryStream(t *testing.T) []types.Record {
	t.Helper()
	var records []types.Record
	err := installHistoryModule{}.Stream(t.Context(), installHistoryTestRun(t), func(rec types.Record) error {
		records = append(records, rec)
		return nil
	})
	if err != nil {
		t.Fatalf("Stream = %v, want nil", err)
	}
	if err := statustest.Validate(records); err != nil {
		t.Fatalf("status contract: %v", err)
	}
	return records
}

func installHistoryKind(records []types.Record, kind string) []types.Record {
	var out []types.Record
	for _, rec := range records {
		if rec.Data["record_kind"] == kind {
			out = append(out, rec)
		}
	}
	return out
}

func installHistoryStatus(records []types.Record) map[string]any {
	return records[len(records)-1].Data
}

func installHistoryWantCounters(t *testing.T, status map[string]any, want map[string]int) {
	t.Helper()
	// A literal list, so a renamed or dropped counter fails the test.
	for _, name := range []string{
		"history_files_emitted", "history_entries_emitted", "package_receipts_emitted",
		"history_unparsed_count", "receipts_unparsed_count", "receipt_errors",
		"receipt_entry_errors", "receipt_entries_excluded", "artifacts_excluded",
	} {
		if got := status[name]; got != want[name] {
			t.Errorf("status %s = %v, want %d", name, got, want[name])
		}
	}
}

func installHistoryWantPartial(t *testing.T, status map[string]any, want bool) {
	t.Helper()
	if status["partial"] != want {
		t.Errorf("status partial = %v, want %v (status %#v)", status["partial"], want, status)
	}
}

func TestInstallHistoryPlan(t *testing.T) {
	m := installHistoryModule{}
	if got := m.Plan(); !reflect.DeepEqual(got, collection.ModulePlan{}) {
		t.Errorf("Plan() = %+v, want an empty plan", got)
	}
	if m.Name() != "install_history" || m.Category() != "system" {
		t.Errorf("Name, Category = %q, %q, want install_history, system", m.Name(), m.Category())
	}
}

func TestInstallHistoryEntries(t *testing.T) {
	fx := newInstallHistoryFixture(t)
	raw := installHistoryTestdata(t, "InstallHistory.xml")
	installHistoryTestFile(t, fx.history, raw)
	if err := os.Chmod(fx.history, 0o664); err != nil {
		t.Fatal(err)
	}
	modified := time.Date(2026, 11, 20, 23, 26, 1, 123456789, time.UTC)
	if err := os.Chtimes(fx.history, modified, modified); err != nil {
		t.Fatal(err)
	}

	records := installHistoryStream(t)
	files := installHistoryKind(records, "install_history_file")
	if len(files) != 1 {
		t.Fatalf("install_history_file records = %d, want 1", len(files))
	}
	file := files[0]
	object := installHistoryTestObject(t, file.Data, "file")
	for key, want := range map[string]any{
		"path": fx.history, "source": "fstat", "object_type": "regular", "mode": uint32(0o100664), "access_mask": uint32(0o664),
		"uid": uint32(os.Getuid()), "gid": uint32(os.Getgid()), "logical_size": int64(len(raw)),
		"modified_time": "2026-11-20T23:26:01.123456789Z", "modified_time_raw": "1795217161.123456789",
		"sha1": sha1Sum(raw),
	} {
		if object[key] != want {
			t.Errorf("file[%q] = %#v, want %#v", key, object[key], want)
		}
	}
	want := map[string]any{
		"record_kind":                     "install_history_file",
		"install_history_sha1":            sha1Sum(raw),
		"install_history_original_length": len(raw),
		"file":                            object,
		"entry_count":                     3,
	}
	if !reflect.DeepEqual(file.Data, want) {
		t.Errorf("file record data = %#v, want %#v", file.Data, want)
	}
	if !file.EventTime.Equal(modified) || file.EventTimeDesc != "InstallHistory.plist modification time; usually the last recorded install, not proven" {
		t.Errorf("file event time = %v %q", file.EventTime, file.EventTimeDesc)
	}
	if file.SourcePath != fx.history {
		t.Errorf("file source path = %q, want %q", file.SourcePath, fx.history)
	}

	entries := installHistoryKind(records, "install_history_entry")
	if len(entries) != 3 {
		t.Fatalf("install_history_entry records = %d, want 3", len(entries))
	}
	wantEntries := []map[string]any{
		{"date": "2024-07-01T21:17:33Z", "displayName": "Example OS 1.0", "displayVersion": "1.0", "processName": "exampleupdated"},
		{"contentType": "config-data", "date": "2025-01-02T03:04:05Z", "displayName": "Example Security Data", "displayVersion": "12", "packageIdentifiers": []any{"com.example.first", "com.example.second"}, "processName": "exampleupdated"},
		{"date": "2025-03-04T05:06:07Z", "displayName": "Example Tool", "displayVersion": "3.4", "exampleUnknownKey": "kept as it is", "packageIdentifiers": []any{"com.example.tool"}, "processName": "Example Installer", "unknownCount": uint64(7)},
	}
	wantDates := []string{"2024-07-01T21:17:33Z", "2025-01-02T03:04:05Z", "2025-03-04T05:06:07Z"}
	for i, rec := range entries {
		if rec.Data["entry_index"] != i || rec.Data["record_kind"] != "install_history_entry" {
			t.Errorf("entry %d: record_kind, entry_index = %v, %v", i, rec.Data["record_kind"], rec.Data["entry_index"])
		}
		if !reflect.DeepEqual(rec.Data["entry"], wantEntries[i]) {
			t.Errorf("entry %d = %#v, want %#v", i, rec.Data["entry"], wantEntries[i])
		}
		if rec.Data["date_time"] != wantDates[i] || rec.Data["date_raw"] != wantDates[i] {
			t.Errorf("entry %d date_time, date_raw = %v, %v, want %s", i, rec.Data["date_time"], rec.Data["date_raw"], wantDates[i])
		}
		wantTime, _ := time.Parse(time.RFC3339, wantDates[i])
		if !rec.EventTime.Equal(wantTime) || rec.EventTimeDesc != "InstallHistory entry date: when macOS recorded this install (UTC)" {
			t.Errorf("entry %d event time = %v %q", i, rec.EventTime, rec.EventTimeDesc)
		}
		if _, present := rec.Data["entry_values"]; present {
			t.Errorf("entry %d has entry_values, want none", i)
		}
	}

	status := installHistoryStatus(records)
	installHistoryWantCounters(t, status, map[string]int{"history_files_emitted": 1, "history_entries_emitted": 3})
	installHistoryWantPartial(t, status, false)
	for _, rec := range records {
		if rec.Hostname != "test-host" || rec.Module != "install_history" || rec.Category != "system" || rec.Username != "" {
			t.Errorf("envelope = %q %q %q %q", rec.Hostname, rec.Module, rec.Category, rec.Username)
		}
	}
}

func TestInstallHistoryBinaryFormat(t *testing.T) {
	fx := newInstallHistoryFixture(t)
	date := time.Date(2025, 6, 7, 8, 9, 10, 0, time.UTC)
	raw, err := plist.Marshal([]any{map[string]any{"date": date, "displayName": "Binary Example", "packageIdentifiers": []string{"com.example.binary"}}}, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(raw), "bplist00") {
		t.Fatal("fixture is not a binary plist")
	}
	installHistoryTestFile(t, fx.history, raw)
	// A local zone that is not UTC must not change the result.
	oldLocal := time.Local
	time.Local = time.FixedZone("test-zone", -8*60*60)
	t.Cleanup(func() { time.Local = oldLocal })

	records := installHistoryStream(t)
	entries := installHistoryKind(records, "install_history_entry")
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	data := entries[0].Data
	if data["date_time"] != "2025-06-07T08:09:10Z" || data["date_raw"] != "2025-06-07T08:09:10Z" {
		t.Errorf("date_time, date_raw = %v, %v, want 2025-06-07T08:09:10Z", data["date_time"], data["date_raw"])
	}
	if entry := data["entry"].(map[string]any); entry["date"] != "2025-06-07T08:09:10Z" || !reflect.DeepEqual(entry["packageIdentifiers"], []any{"com.example.binary"}) {
		t.Errorf("entry = %#v", entry)
	}
	if !entries[0].EventTime.Equal(date) || entries[0].EventTime.Location() != time.UTC {
		t.Errorf("event time = %v, want %v in UTC", entries[0].EventTime, date)
	}
	if file := installHistoryKind(records, "install_history_file")[0]; file.Data["install_history_sha1"] != sha1Sum(raw) {
		t.Errorf("install_history_sha1 = %v, want %s", file.Data["install_history_sha1"], sha1Sum(raw))
	}
}

// installHistoryCraftBinaryDate marshals a binary plist with a placeholder
// date and replaces the Cocoa seconds of that date. The encoder of the plist
// library cannot write a date outside years 0-9999, but its decoder reads
// one.
func installHistoryCraftBinaryDate(t *testing.T, root any, placeholder time.Time, cocoaSeconds float64) []byte {
	t.Helper()
	raw, err := plist.Marshal(root, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(seconds float64) []byte {
		out := []byte{0x33, 0, 0, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint64(out[1:], math.Float64bits(seconds))
		return out
	}
	old := encode(float64(placeholder.UnixNano())/float64(time.Second) - 978307200)
	at := bytes.Index(raw, old)
	if at < 0 || bytes.LastIndex(raw, old) != at {
		t.Fatalf("placeholder date found at %d, want exactly one place", at)
	}
	copy(raw[at:], encode(cocoaSeconds))
	return raw
}

func TestInstallHistoryStandIns(t *testing.T) {
	t.Run("binary float32 non-finite real", func(t *testing.T) {
		fx := newInstallHistoryFixture(t)
		raw, err := plist.Marshal([]any{map[string]any{"real": float32(1.5)}}, plist.BinaryFormat)
		if err != nil {
			t.Fatal(err)
		}
		old := []byte{0x22, 0x3f, 0xc0, 0, 0}
		at := bytes.Index(raw, old)
		if at < 0 {
			t.Fatal("float32 marker not found in the binary plist")
		}
		binary.BigEndian.PutUint32(raw[at+1:], math.Float32bits(float32(math.NaN())))
		installHistoryTestFile(t, fx.history, raw)
		records := installHistoryStream(t)
		rec := installHistoryKind(records, "install_history_entry")[0]
		if _, err := rec.JSONLine(); err != nil {
			t.Fatalf("the record does not encode: %v", err)
		}
		if !reflect.DeepEqual(rec.Data["entry"], map[string]any{"real": "NaN"}) {
			t.Errorf("entry = %#v", rec.Data["entry"])
		}
		installHistoryWantPartial(t, installHistoryStatus(records), false)
	})
	t.Run("data and non-finite reals", func(t *testing.T) {
		fx := newInstallHistoryFixture(t)
		installHistoryTestFile(t, fx.history, installHistoryXML(`<array><dict>
<key>date</key><date>2024-01-02T03:04:05Z</date>
<key>blob</key><data>AQID</data>
<key>real</key><real>nan</real>
<key>nested</key><dict><key>a/b~c</key><data>CQ==</data><key>list</key><array><real>-inf</real><real>+inf</real></array></dict>
</dict></array>`))
		records := installHistoryStream(t)
		rec := installHistoryKind(records, "install_history_entry")[0]
		if _, err := rec.JSONLine(); err != nil {
			t.Fatalf("the record does not encode: %v", err)
		}
		wantEntry := map[string]any{
			"date": "2024-01-02T03:04:05Z", "blob": "AQID", "real": "NaN",
			"nested": map[string]any{"a/b~c": "CQ==", "list": []any{"-Inf", "+Inf"}},
		}
		if !reflect.DeepEqual(rec.Data["entry"], wantEntry) {
			t.Errorf("entry = %#v, want %#v", rec.Data["entry"], wantEntry)
		}
		wantValues := map[string]any{
			"/blob":           map[string]any{"value_type": "bytes", "sha1": sha1Sum([]byte{1, 2, 3}), "original_length": 3},
			"/real":           map[string]any{"value_type": "float", "error": "out of range"},
			"/nested/a~1b~0c": map[string]any{"value_type": "bytes", "sha1": sha1Sum([]byte{9}), "original_length": 1},
			"/nested/list/0":  map[string]any{"value_type": "float", "error": "out of range"},
			"/nested/list/1":  map[string]any{"value_type": "float", "error": "out of range"},
		}
		if !reflect.DeepEqual(rec.Data["entry_values"], wantValues) {
			t.Errorf("entry_values = %#v, want %#v", rec.Data["entry_values"], wantValues)
		}
		if rec.Data["date_time"] != "2024-01-02T03:04:05Z" {
			t.Errorf("date_time = %v", rec.Data["date_time"])
		}
		installHistoryWantPartial(t, installHistoryStatus(records), false)
	})
	t.Run("binary date in year 10000", func(t *testing.T) {
		fx := newInstallHistoryFixture(t)
		placeholder := time.Date(2002, 3, 4, 5, 6, 7, 0, time.UTC)
		root := []any{map[string]any{"date": placeholder, "blob": []byte{1, 2, 3}, "nested": []any{"x", math.Inf(1)}}}
		// 10000-01-01T00:00:00Z is Unix second 253402300800.
		installHistoryTestFile(t, fx.history, installHistoryCraftBinaryDate(t, root, placeholder, 253402300800-978307200))
		records := installHistoryStream(t)
		rec := installHistoryKind(records, "install_history_entry")[0]
		if _, err := rec.JSONLine(); err != nil {
			t.Fatalf("the record does not encode: %v", err)
		}
		entry := rec.Data["entry"].(map[string]any)
		if entry["date"] != "10000-01-01T00:00:00Z" || entry["blob"] != "AQID" || !reflect.DeepEqual(entry["nested"], []any{"x", "+Inf"}) {
			t.Errorf("entry = %#v", entry)
		}
		wantValues := map[string]any{
			"/date":     map[string]any{"value_type": "date", "error": "out of range"},
			"/blob":     map[string]any{"value_type": "bytes", "sha1": sha1Sum([]byte{1, 2, 3}), "original_length": 3},
			"/nested/1": map[string]any{"value_type": "float", "error": "out of range"},
		}
		if !reflect.DeepEqual(rec.Data["entry_values"], wantValues) {
			t.Errorf("entry_values = %#v, want %#v", rec.Data["entry_values"], wantValues)
		}
		if _, present := rec.Data["date_time"]; present {
			t.Error("date_time is present for a year-10000 date")
		}
		if rec.Data["date_raw"] != "10000-01-01T00:00:00Z" || rec.Data["date_error"] != "out of range" {
			t.Errorf("date_raw, date_error = %v, %v", rec.Data["date_raw"], rec.Data["date_error"])
		}
		if !rec.EventTime.Equal(rec.Collected) || rec.EventTimeDesc != "collection_time (InstallHistory entry has no valid date)" {
			t.Errorf("event time = %v %q, want the collection time", rec.EventTime, rec.EventTimeDesc)
		}
		// An out-of-range value keeps the evidence: not partial.
		installHistoryWantPartial(t, installHistoryStatus(records), false)
	})
}

func TestInstallHistoryMalformed(t *testing.T) {
	fx := newInstallHistoryFixture(t)
	raw := installHistoryXML("<array><dict><key>date</key><date>2024-07-01T21:17:33Z</date><key>displayName</key>")
	installHistoryTestFile(t, fx.history, raw)

	records := installHistoryStream(t)
	files := installHistoryKind(records, "install_history_file")
	if len(files) != 1 {
		t.Fatalf("file records = %d, want 1", len(files))
	}
	data := files[0].Data
	if _, present := data["parse_error"].(string); !present {
		t.Errorf("parse_error = %v, want a string", data["parse_error"])
	}
	got, err := base64.StdEncoding.DecodeString(data["install_history_base64"].(string))
	if err != nil || string(got) != string(raw) {
		t.Errorf("install_history_base64 decodes to %q (err %v), want the input", got, err)
	}
	if data["install_history_sha1"] != sha1Sum(raw) || data["install_history_original_length"] != len(raw) {
		t.Errorf("sha1, length = %v, %v", data["install_history_sha1"], data["install_history_original_length"])
	}
	if _, present := data["entry_count"]; present {
		t.Error("entry_count is present for an undecoded file")
	}
	if len(installHistoryKind(records, "install_history_entry")) != 0 {
		t.Error("entry records for an undecoded file")
	}
	status := installHistoryStatus(records)
	installHistoryWantCounters(t, status, map[string]int{"history_files_emitted": 1, "history_unparsed_count": 1})
	installHistoryWantPartial(t, status, false)
}

func TestInstallHistoryRootNotArray(t *testing.T) {
	t.Run("dictionary root", func(t *testing.T) {
		fx := newInstallHistoryFixture(t)
		raw := installHistoryXML("<dict><key>a</key><string>b</string></dict>")
		installHistoryTestFile(t, fx.history, raw)
		records := installHistoryStream(t)
		data := installHistoryKind(records, "install_history_file")[0].Data
		if data["parse_error"] != "root is map[string]interface {}, not an array" {
			t.Errorf("parse_error = %v", data["parse_error"])
		}
		got, _ := base64.StdEncoding.DecodeString(data["install_history_base64"].(string))
		if string(got) != string(raw) {
			t.Errorf("install_history_base64 decodes to %q, want the input", got)
		}
		status := installHistoryStatus(records)
		if status["history_unparsed_count"] != 1 || len(installHistoryKind(records, "install_history_entry")) != 0 {
			t.Errorf("history_unparsed_count = %v, entries = %d", status["history_unparsed_count"], len(installHistoryKind(records, "install_history_entry")))
		}
		installHistoryWantPartial(t, status, false)
	})
	t.Run("elements that are not dictionaries", func(t *testing.T) {
		fx := newInstallHistoryFixture(t)
		installHistoryTestFile(t, fx.history, installHistoryXML(`<array>
<dict><key>date</key><date>2024-01-02T03:04:05Z</date></dict>
<string>not a dictionary</string>
<integer>5</integer>
<dict><key>date</key><date>2024-02-03T04:05:06Z</date></dict>
<dict><key>date</key><string>not a date</string></dict>
</array>`))
		records := installHistoryStream(t)
		entries := installHistoryKind(records, "install_history_entry")
		if len(entries) != 5 {
			t.Fatalf("entries = %d, want 5", len(entries))
		}
		if entries[1].Data["entry"] != "not a dictionary" || entries[2].Data["entry"] != uint64(5) {
			t.Errorf("non-dictionary entries = %#v, %#v", entries[1].Data["entry"], entries[2].Data["entry"])
		}
		for _, i := range []int{1, 2, 4} {
			for _, key := range []string{"date_time", "date_raw", "date_error"} {
				if _, present := entries[i].Data[key]; present {
					t.Errorf("entry %d has %s", i, key)
				}
			}
			if !entries[i].EventTime.Equal(entries[i].Collected) {
				t.Errorf("entry %d event time %v, want the collection time", i, entries[i].EventTime)
			}
		}
		if entries[3].Data["entry_index"] != 3 || entries[3].Data["date_time"] != "2024-02-03T04:05:06Z" {
			t.Errorf("the entry after the non-dictionary elements = %#v", entries[3].Data)
		}
		if installHistoryStatus(records)["history_unparsed_count"] != 0 {
			t.Error("history_unparsed_count is not 0")
		}
	})
}

func TestInstallHistoryRelaxedHeader(t *testing.T) {
	fx := newInstallHistoryFixture(t)
	raw := []byte(`<?xml version=1.0 encoding=UTF-8?>
<!DOCTYPE plist PUBLIC -//Apple//DTD PLIST 1.0//EN http://www.apple.com/DTDs/PropertyList-1.0.dtd>
<plist version=1.0>
<array><dict><key>date</key><date>2024-01-02T03:04:05Z</date></dict></array>
</plist>
`)
	installHistoryTestFile(t, fx.history, raw)
	records := installHistoryStream(t)
	data := installHistoryKind(records, "install_history_file")[0].Data
	got, err := base64.StdEncoding.DecodeString(data["install_history_base64"].(string))
	if data["plist_normalized"] != true || err != nil || string(got) != string(raw) {
		t.Errorf("plist_normalized = %v, install_history_base64 = %q (err %v), want true and the input", data["plist_normalized"], got, err)
	}
	if _, present := data["parse_error"]; present || data["entry_count"] != 1 {
		t.Errorf("parse_error present = %v, entry_count = %v", present, data["entry_count"])
	}
	if len(installHistoryKind(records, "install_history_entry")) != 1 {
		t.Error("the relaxed file has no entry record")
	}
	status := installHistoryStatus(records)
	installHistoryWantCounters(t, status, map[string]int{"history_files_emitted": 1, "history_entries_emitted": 1})
}

func TestInstallHistoryMissingSources(t *testing.T) {
	newInstallHistoryFixture(t)
	for _, dir := range installHistoryReceiptDirs {
		if err := os.Remove(dir.Path); err != nil {
			t.Fatal(err)
		}
	}
	records := installHistoryStream(t)
	if len(records) != 1 {
		t.Errorf("records = %d, want only the status record", len(records))
	}
	status := installHistoryStatus(records)
	installHistoryWantCounters(t, status, map[string]int{"artifacts_excluded": 3})
	installHistoryWantPartial(t, status, false)
	if status["termination"] != collection.TerminationCompleted {
		t.Errorf("termination = %v, want completed", status["termination"])
	}
}

func TestInstallHistorySymlinkSource(t *testing.T) {
	t.Run("history file is a symlink", func(t *testing.T) {
		fx := newInstallHistoryFixture(t)
		realFile := filepath.Join(fx.root, "real.plist")
		installHistoryTestFile(t, realFile, installHistoryXML("<array/>"))
		if err := os.Symlink(realFile, fx.history); err != nil {
			t.Fatal(err)
		}
		records := installHistoryStream(t)
		errs := installHistoryKind(records, "collection_error")
		if len(errs) != 1 || errs[0].Data["symlink_target"] != realFile || errs[0].Data["source"] != fx.history {
			t.Fatalf("collection_error records = %#v, want one with symlink_target %s", errs, realFile)
		}
		if len(installHistoryKind(records, "install_history_file")) != 0 {
			t.Error("a file record for a symlinked source")
		}
		status := installHistoryStatus(records)
		installHistoryWantPartial(t, status, true)
		if _, ok := status["source_errors"].(map[string]string)[fx.history]; !ok {
			t.Errorf("source_errors = %v, want an entry for the history file", status["source_errors"])
		}
	})
	t.Run("ancestor is a symlink", func(t *testing.T) {
		fx := newInstallHistoryFixture(t)
		realDir := filepath.Join(fx.root, "realdir")
		if err := os.Mkdir(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		installHistoryTestFile(t, filepath.Join(realDir, "InstallHistory.plist"), installHistoryXML("<array/>"))
		linkDir := filepath.Join(fx.root, "linkdir")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		installHistoryPath = filepath.Join(linkDir, "InstallHistory.plist")
		records := installHistoryStream(t)
		errs := installHistoryKind(records, "collection_error")
		if len(errs) != 1 || errs[0].Data["symlink_target"] != realDir {
			t.Fatalf("collection_error records = %#v, want one with symlink_target %s", errs, realDir)
		}
		installHistoryWantPartial(t, installHistoryStatus(records), true)
	})
	t.Run("receipt directory is a symlink", func(t *testing.T) {
		fx := newInstallHistoryFixture(t)
		realDir := filepath.Join(fx.root, "realstore")
		if err := os.Mkdir(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(fx.storeA); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDir, fx.storeA); err != nil {
			t.Fatal(err)
		}
		installHistoryTestFile(t, filepath.Join(fx.storeB, "com.example.b.plist"), installHistoryTestdata(t, "receipts", "com.example.nodate.plist"))
		records := installHistoryStream(t)
		errs := installHistoryKind(records, "collection_error")
		if len(errs) != 1 || errs[0].Data["symlink_target"] != realDir || errs[0].Data["source"] != fx.storeA {
			t.Fatalf("collection_error records = %#v", errs)
		}
		// The other store is still collected.
		if got := installHistoryKind(records, "package_receipt"); len(got) != 1 || got[0].Data["source_type"] != "library_apple_receipts" {
			t.Errorf("package_receipt records = %#v, want the one of the second store", got)
		}
		installHistoryWantPartial(t, installHistoryStatus(records), true)
	})
	t.Run("history file is not a regular file", func(t *testing.T) {
		fx := newInstallHistoryFixture(t)
		if err := syscall.Mkfifo(fx.history, 0o644); err != nil {
			t.Fatal(err)
		}
		records := installHistoryStream(t)
		if len(installHistoryKind(records, "collection_error")) != 1 {
			t.Errorf("collection_error records = %d, want 1", len(installHistoryKind(records, "collection_error")))
		}
		installHistoryWantPartial(t, installHistoryStatus(records), true)
	})
}

func TestInstallHistoryReceipts(t *testing.T) {
	fx := newInstallHistoryFixture(t)
	toolPlist := installHistoryTestdata(t, "receipts", "com.example.tool.plist")
	noDatePlist := installHistoryTestdata(t, "receipts", "com.example.nodate.plist")
	installHistoryTestFile(t, filepath.Join(fx.storeA, "com.example.tool.plist"), toolPlist)
	installHistoryTestFile(t, filepath.Join(fx.storeA, "com.example.tool.bom"), []byte("BOMStore-example"))
	installHistoryTestFile(t, filepath.Join(fx.storeA, "com.example.nodate.plist"), noDatePlist)
	installHistoryTestFile(t, filepath.Join(fx.storeA, "orphan.bom"), []byte("BOMStore-orphan"))
	installHistoryTestFile(t, filepath.Join(fx.storeA, "shared.id.plist"), toolPlist)
	installHistoryTestFile(t, filepath.Join(fx.storeB, "shared.id.plist"), toolPlist)
	bomTime := time.Date(2023, 4, 5, 6, 7, 8, 9, time.UTC)
	for _, path := range []string{filepath.Join(fx.storeA, "orphan.bom"), filepath.Join(fx.storeA, "com.example.tool.bom")} {
		if err := os.Chtimes(path, bomTime, bomTime); err != nil {
			t.Fatal(err)
		}
	}
	plistTime := time.Date(2022, 3, 4, 5, 6, 7, 800, time.UTC)
	if err := os.Chtimes(filepath.Join(fx.storeA, "com.example.tool.plist"), plistTime, plistTime); err != nil {
		t.Fatal(err)
	}

	records := installHistoryStream(t)
	receipts := installHistoryKind(records, "package_receipt")
	type key struct{ source, stem string }
	var order []key
	byKey := map[key]types.Record{}
	for _, rec := range receipts {
		k := key{rec.Data["source_type"].(string), rec.Data["receipt_stem"].(string)}
		order = append(order, k)
		byKey[k] = rec
	}
	wantOrder := []key{{"var_db_receipts", "com.example.nodate"}, {"var_db_receipts", "com.example.tool"}, {"var_db_receipts", "orphan"}, {"var_db_receipts", "shared.id"}, {"library_apple_receipts", "shared.id"}}
	if !reflect.DeepEqual(order, wantOrder) {
		t.Fatalf("receipt order = %v, want %v", order, wantOrder)
	}

	pair := byKey[key{"var_db_receipts", "com.example.tool"}]
	toolPath := filepath.Join(fx.storeA, "com.example.tool.plist")
	wantReceipt := map[string]any{
		"InstallDate": "2024-05-06T07:08:09Z", "InstallPrefixPath": "/", "InstallProcessName": "installer", "PackageFileName": "ExampleTool.pkg",
		"PackageIdentifier": "com.example.tool", "PackageVersion": "3.4",
		"PathACLs": map[string]any{"Applications/Example.app": "!#acl 1 group:AAAAAAAA-AAAA-AAAA-AAAA-000000000050:everyone:12:deny:delete"},
	}
	if !reflect.DeepEqual(pair.Data["receipt"], wantReceipt) {
		t.Errorf("receipt = %#v, want %#v", pair.Data["receipt"], wantReceipt)
	}
	checks := map[string]any{
		"receipt_sha1": sha1Sum(toolPlist), "receipt_original_length": len(toolPlist),
		"install_date_time": "2024-05-06T07:08:09Z", "install_date_raw": "2024-05-06T07:08:09Z",
	}
	for name, want := range checks {
		if got := pair.Data[name]; got != want {
			t.Errorf("pair %s = %#v, want %#v", name, got, want)
		}
	}
	receiptFile := installHistoryTestObject(t, pair.Data, "receipt_file")
	for key, want := range map[string]any{
		"path": toolPath, "source": "fstat", "object_type": "regular", "access_mask": uint32(0o644), "uid": uint32(os.Getuid()), "sha1": sha1Sum(toolPlist),
		"logical_size": int64(len(toolPlist)), "modified_time": "2022-03-04T05:06:07.0000008Z", "modified_time_raw": "1646370367.000000800",
	} {
		if receiptFile[key] != want {
			t.Errorf("pair receipt_file[%q] = %#v, want %#v", key, receiptFile[key], want)
		}
	}
	bomFile := installHistoryTestObject(t, pair.Data, "bom_file")
	for key, want := range map[string]any{
		"path": filepath.Join(fx.storeA, "com.example.tool.bom"), "source": "fstatat", "object_type": "regular", "logical_size": int64(len("BOMStore-example")),
		"modified_time": "2023-04-05T06:07:08.000000009Z", "modified_time_raw": "1680674828.000000009",
	} {
		if bomFile[key] != want {
			t.Errorf("pair bom_file[%q] = %#v, want %#v", key, bomFile[key], want)
		}
	}
	for _, old := range []string{"receipt_path", "receipt_mode", "receipt_uid", "receipt_gid", "receipt_modified_time", "receipt_modified_raw", "bom_path", "bom_original_length", "bom_modified_time", "bom_modified_raw"} {
		if _, present := pair.Data[old]; present {
			t.Errorf("pair has the old key %s", old)
		}
	}
	installTime := time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)
	if !pair.EventTime.Equal(installTime) || pair.EventTimeDesc != "receipt InstallDate: when the installer wrote this package receipt (UTC)" || pair.SourcePath != toolPath {
		t.Errorf("pair event time = %v %q, source %q", pair.EventTime, pair.EventTimeDesc, pair.SourcePath)
	}

	orphan := byKey[key{"var_db_receipts", "orphan"}]
	for _, name := range []string{"receipt_file", "receipt", "receipt_sha1", "install_date_time"} {
		if _, present := orphan.Data[name]; present {
			t.Errorf("orphan BOM has %s", name)
		}
	}
	if installHistoryTestObject(t, orphan.Data, "bom_file")["path"] != filepath.Join(fx.storeA, "orphan.bom") || !orphan.EventTime.Equal(bomTime) || orphan.EventTimeDesc != "BOM modification time; receipt plist absent; not proven install time" {
		t.Errorf("orphan = %#v, event time %v %q", orphan.Data, orphan.EventTime, orphan.EventTimeDesc)
	}

	lonely := byKey[key{"var_db_receipts", "com.example.nodate"}]
	if _, present := lonely.Data["bom_file"]; present {
		t.Error("a receipt with no BOM has bom_file")
	}
	lonelyModified := installHistoryTestObject(t, lonely.Data, "receipt_file")["modified_time"]
	if _, present := lonely.Data["install_date_time"]; present || lonely.EventTime.Format(time.RFC3339Nano) != lonelyModified || lonely.EventTimeDesc != "receipt plist modification time; receipt has no valid InstallDate; not proven install time" {
		t.Errorf("receipt without InstallDate: event time %v %q", lonely.EventTime, lonely.EventTimeDesc)
	}

	a, b := byKey[key{"var_db_receipts", "shared.id"}], byKey[key{"library_apple_receipts", "shared.id"}]
	aPath, bPath := installHistoryTestObject(t, a.Data, "receipt_file")["path"], installHistoryTestObject(t, b.Data, "receipt_file")["path"]
	if aPath == bPath || a.Data["receipt_sha1"] != b.Data["receipt_sha1"] {
		t.Errorf("same ID in two stores: paths %v, %v", aPath, bPath)
	}

	status := installHistoryStatus(records)
	installHistoryWantCounters(t, status, map[string]int{"package_receipts_emitted": 5, "artifacts_excluded": 1})
	installHistoryWantPartial(t, status, false)
}

func TestInstallHistoryReceiptExclusions(t *testing.T) {
	fx := newInstallHistoryFixture(t)
	if err := os.Symlink("/nonexistent/receipt-target", filepath.Join(fx.storeA, "x.plist")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(fx.storeA, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(fx.storeA, "pipe.plist"), 0o644); err != nil {
		t.Fatal(err)
	}
	installHistoryTestFile(t, filepath.Join(fx.storeA, "readme.txt"), []byte("text"))

	records := installHistoryStream(t)
	excluded := map[string]types.Record{}
	for _, rec := range installHistoryKind(records, "excluded_entry") {
		excluded[filepath.Base(rec.Data["path"].(string))] = rec
	}
	wantReasons := map[string]string{
		"x.plist":    "symbolic link; not followed",
		"subdir":     "not a regular file",
		"pipe.plist": "not a regular file",
		"readme.txt": "not a .plist or .bom receipt file",
	}
	if len(excluded) != 4 {
		t.Fatalf("excluded_entry records = %d, want 4", len(excluded))
	}
	for name, reason := range wantReasons {
		if got := excluded[name].Data["reason"]; got != reason {
			t.Errorf("%s reason = %v, want %q", name, got, reason)
		}
	}
	if got := excluded["x.plist"].Data["symlink_target"]; got != "/nonexistent/receipt-target" {
		t.Errorf("symlink_target = %v", got)
	}
	if len(installHistoryKind(records, "package_receipt")) != 0 {
		t.Error("package_receipt records for excluded entries")
	}
	status := installHistoryStatus(records)
	installHistoryWantCounters(t, status, map[string]int{"receipt_entries_excluded": 4, "artifacts_excluded": 1})
	installHistoryWantPartial(t, status, false)
}

func TestInstallHistoryReceiptUnparsed(t *testing.T) {
	fx := newInstallHistoryFixture(t)
	raw := []byte("this is not a plist \x00\xff")
	installHistoryTestFile(t, filepath.Join(fx.storeA, "broken.plist"), raw)
	records := installHistoryStream(t)
	receipts := installHistoryKind(records, "package_receipt")
	if len(receipts) != 1 {
		t.Fatalf("package_receipt records = %d, want 1", len(receipts))
	}
	data := receipts[0].Data
	got, err := base64.StdEncoding.DecodeString(data["receipt_base64"].(string))
	if err != nil || string(got) != string(raw) || data["receipt_sha1"] != sha1Sum(raw) || data["receipt_original_length"] != len(raw) {
		t.Errorf("raw receipt evidence: %q (err %v), sha1 %v, length %v", got, err, data["receipt_sha1"], data["receipt_original_length"])
	}
	if _, ok := data["parse_error"].(string); !ok {
		t.Errorf("parse_error = %v, want a string", data["parse_error"])
	}
	if _, present := data["evidence_partial"]; present {
		t.Error("evidence_partial is set for raw bytes that the record keeps")
	}
	status := installHistoryStatus(records)
	installHistoryWantCounters(t, status, map[string]int{"package_receipts_emitted": 1, "receipts_unparsed_count": 1, "artifacts_excluded": 1})
	installHistoryWantPartial(t, status, false)
}

func TestInstallHistoryReceiptRelaxedHeader(t *testing.T) {
	fx := newInstallHistoryFixture(t)
	raw := []byte("<?xml version=1.0 encoding=UTF-8?>\n<!DOCTYPE plist PUBLIC -//Apple//DTD PLIST 1.0//EN http://www.apple.com/DTDs/PropertyList-1.0.dtd>\n<plist version=1.0>\n<dict><key>PackageIdentifier</key><string>com.example.relaxed</string></dict>\n</plist>\n")
	installHistoryTestFile(t, filepath.Join(fx.storeB, "relaxed.plist"), raw)
	data := installHistoryKind(installHistoryStream(t), "package_receipt")[0].Data
	got, _ := base64.StdEncoding.DecodeString(data["receipt_base64"].(string))
	if data["plist_normalized"] != true || string(got) != string(raw) || !reflect.DeepEqual(data["receipt"], map[string]any{"PackageIdentifier": "com.example.relaxed"}) {
		t.Errorf("plist_normalized = %v, receipt_base64 = %q, receipt = %#v", data["plist_normalized"], got, data["receipt"])
	}
}

func TestInstallHistoryReceiptReadError(t *testing.T) {
	fx := newInstallHistoryFixture(t)
	installHistoryTestFile(t, filepath.Join(fx.storeA, "denied.plist"), []byte("x"))
	installHistoryTestFile(t, filepath.Join(fx.storeA, "denied.bom"), []byte("BOM"))
	installHistoryTestFile(t, filepath.Join(fx.storeA, "fine.plist"), installHistoryTestdata(t, "receipts", "com.example.nodate.plist"))
	readErr := errors.New("read denied")
	installHistoryReadAt = func(dir *os.File, name string, baseline fs.FileInfo, limit int64) ([]byte, os.FileInfo, error) {
		if name == "denied.plist" {
			return nil, nil, readErr
		}
		return safefile.ReadRegularAt(dir, name, baseline, limit)
	}

	records := installHistoryStream(t)
	receipts := installHistoryKind(records, "package_receipt")
	if len(receipts) != 2 {
		t.Fatalf("package_receipt records = %d, want 2", len(receipts))
	}
	denied := receipts[0].Data
	if denied["receipt_stem"] != "denied" || denied["read_error"] != "read denied" || denied["evidence_partial"] != true {
		t.Errorf("denied record = %#v", denied)
	}
	if _, present := denied["bom_file"]; !present {
		t.Error("the BOM metadata is missing from the record with a read error")
	}
	// The read failed, so the receipt object comes from the lstat of the
	// directory entry.
	if receiptFile := installHistoryTestObject(t, denied, "receipt_file"); receiptFile["source"] != "fstatat" || receiptFile["inode"] == nil {
		t.Errorf("denied receipt_file = %#v, want the fstatat object of the entry", receiptFile)
	}
	if _, present := receipts[1].Data["evidence_partial"]; present {
		t.Error("the readable receipt has evidence_partial")
	}
	status := installHistoryStatus(records)
	installHistoryWantCounters(t, status, map[string]int{"package_receipts_emitted": 2, "receipt_errors": 1, "artifacts_excluded": 1})
	installHistoryWantPartial(t, status, true)
	issues := status["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "read" || issues[0]["path"] != filepath.Join(fx.storeA, "denied.plist") {
		t.Errorf("source_issues = %v", issues)
	}
}

func TestInstallHistoryReceiptReplaced(t *testing.T) {
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, []byte("other"), 0o644); err != nil {
		t.Fatal(err)
	}
	otherInfo, err := os.Lstat(other)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		read func(dir *os.File, name string, baseline fs.FileInfo, limit int64) ([]byte, os.FileInfo, error)
	}{
		{"file changed", func(*os.File, string, fs.FileInfo, int64) ([]byte, os.FileInfo, error) {
			return nil, nil, safefile.ErrFileChanged
		}},
		{"link changed", func(*os.File, string, fs.FileInfo, int64) ([]byte, os.FileInfo, error) {
			return nil, nil, safefile.ErrLinkChanged
		}},
		{"another file was read", func(*os.File, string, fs.FileInfo, int64) ([]byte, os.FileInfo, error) {
			return []byte("<plist/>"), otherInfo, nil
		}},
		{"file grew while read", func(*os.File, string, fs.FileInfo, int64) ([]byte, os.FileInfo, error) {
			return []byte("x"), nil, &safefile.TruncatedError{Path: "grew.plist", Raw: []byte("x"), Size: 9, Limit: 1}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newInstallHistoryFixture(t)
			installHistoryTestFile(t, filepath.Join(fx.storeA, "swapped.plist"), []byte("x"))
			installHistoryReadAt = tc.read
			records := installHistoryStream(t)
			data := installHistoryKind(records, "package_receipt")[0].Data
			if _, ok := data["read_error"].(string); !ok || data["evidence_partial"] != true {
				t.Errorf("record = %#v, want read_error and evidence_partial", data)
			}
			status := installHistoryStatus(records)
			issues := status["source_issues"].([]map[string]any)
			if status["receipt_errors"] != 1 || len(issues) != 1 || issues[0]["kind"] != "integrity" {
				t.Errorf("receipt_errors = %v, issues = %v, want 1 and one integrity issue", status["receipt_errors"], issues)
			}
			installHistoryWantPartial(t, status, true)
		})
	}
}

// TestInstallHistoryReceiptStatError uses a closed directory descriptor, so
// that LstatAt fails for a listed name. The entry has no record, because its
// type is unknown.
func TestInstallHistoryReceiptStatError(t *testing.T) {
	fx := newInstallHistoryFixture(t)
	dir, err := os.Open(fx.storeA)
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.Close(); err != nil {
		t.Fatal(err)
	}
	var records []types.Record
	st := collection.NewStatus(collection.StatusEnvelope{Module: "install_history", Category: "system"}, func(rec types.Record) error {
		records = append(records, rec)
		return nil
	})
	r := &installHistoryRun{st: st, collectedAt: time.Now()}
	stems := map[string]*installHistoryStem{}
	if err := r.classifyReceiptFile(dir, installHistoryReceiptDirs[0], "gone.plist", stems); err != nil {
		t.Fatal(err)
	}
	if err := st.Finish(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	status := installHistoryStatus(records)
	issues := status["source_issues"].([]map[string]any)
	if len(stems) != 0 || len(records) != 1 || status["receipt_entry_errors"] != 1 || len(issues) != 1 || issues[0]["kind"] != "stat" {
		t.Errorf("stems = %v, records = %d, receipt_entry_errors = %v, issues = %v", stems, len(records), status["receipt_entry_errors"], issues)
	}
	installHistoryWantPartial(t, status, true)
}

func installHistoryFullFixture(t *testing.T) *installHistoryFixture {
	t.Helper()
	fx := newInstallHistoryFixture(t)
	installHistoryTestFile(t, fx.history, installHistoryTestdata(t, "InstallHistory.xml"))
	installHistoryTestFile(t, filepath.Join(fx.storeA, "com.example.tool.plist"), installHistoryTestdata(t, "receipts", "com.example.tool.plist"))
	installHistoryTestFile(t, filepath.Join(fx.storeA, "orphan.bom"), []byte("BOM"))
	installHistoryTestFile(t, filepath.Join(fx.storeB, "com.example.nodate.plist"), installHistoryTestdata(t, "receipts", "com.example.nodate.plist"))
	return fx
}

// TestInstallHistoryCallbackRejection fails the callback at the first record,
// in the middle of the entries, and in the middle of the receipts. The fixture
// emits 1 file, 3 entry, 3 receipt and 1 status record.
func TestInstallHistoryCallbackRejection(t *testing.T) {
	installHistoryFullFixture(t)
	for _, at := range []int{1, 2, 3, 5, 7, 8} {
		statustest.SinkFailure(t, installHistoryModule{}, installHistoryTestRun(t), at)
	}
}

func TestInstallHistoryCancellation(t *testing.T) {
	installHistoryFullFixture(t)
	m := installHistoryModule{}
	statustest.Cancelled(t, m, installHistoryTestRun(t))
	statustest.RejectAfterCancel(t, m, installHistoryTestRun(t))

	t.Run("custom cause before the run", func(t *testing.T) {
		stopErr := errors.New("stop the install history run")
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(stopErr)
		err := m.Stream(ctx, installHistoryTestRun(t), func(types.Record) error { return nil })
		if !errors.Is(err, stopErr) {
			t.Errorf("Stream = %v, want the cancel cause", err)
		}
	})
	for _, stage := range []struct {
		name string
		at   int // the record after which the context is cancelled
	}{{"in the entries", 3}, {"in the receipts", 6}} {
		t.Run("custom cause "+stage.name, func(t *testing.T) {
			stopErr := errors.New("stop the install history run")
			ctx, cancel := context.WithCancelCause(t.Context())
			var records []types.Record
			err := m.Stream(ctx, installHistoryTestRun(t), func(rec types.Record) error {
				records = append(records, rec)
				if len(records) == stage.at {
					cancel(stopErr)
				}
				return nil
			})
			if !errors.Is(err, stopErr) {
				t.Errorf("Stream = %v, want the cancel cause", err)
			}
			if err := statustest.Validate(records); err != nil {
				t.Errorf("status contract: %v", err)
			}
			// The run stops at the next check: the status record follows.
			if len(records) != stage.at+1 || installHistoryStatus(records)["termination"] != collection.TerminationCancelled {
				t.Errorf("records = %d, want %d and a cancelled status", len(records), stage.at+1)
			}
		})
	}
}

func TestInstallHistoryStatusContract(t *testing.T) {
	newInstallHistoryFixture(t)
	status := statustest.Completed(t, "install_history", installHistoryModule{}, installHistoryTestRun(t))
	installHistoryWantCounters(t, status.Data, map[string]int{"artifacts_excluded": 1})
	installHistoryWantPartial(t, status.Data, false)
	statustest.SinkFailure(t, installHistoryModule{}, installHistoryTestRun(t), 1)
}

// A .bom file whose .plist is an excluded entry names the exclusion, not an
// absent plist.
func TestInstallHistoryReceiptExcludedPlistBOM(t *testing.T) {
	fx := newInstallHistoryFixture(t)
	if err := os.Symlink("/nonexistent/receipt-target", filepath.Join(fx.storeA, "linked.plist")); err != nil {
		t.Fatal(err)
	}
	installHistoryTestFile(t, filepath.Join(fx.storeA, "linked.bom"), []byte("BOMStore-linked"))
	if err := syscall.Mkfifo(filepath.Join(fx.storeA, "pipe.plist"), 0o644); err != nil {
		t.Fatal(err)
	}
	installHistoryTestFile(t, filepath.Join(fx.storeA, "pipe.bom"), []byte("BOMStore-pipe"))

	records := installHistoryStream(t)
	got := map[string]string{}
	for _, rec := range installHistoryKind(records, "package_receipt") {
		got[rec.Data["receipt_stem"].(string)] = rec.EventTimeDesc
	}
	want := map[string]string{
		"linked": "BOM modification time; receipt plist not collected (symbolic link; not followed); not proven install time",
		"pipe":   "BOM modification time; receipt plist not collected (not a regular file); not proven install time",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("event_time_desc by stem = %#v, want %#v", got, want)
	}
	installHistoryWantCounters(t, installHistoryStatus(records), map[string]int{"package_receipts_emitted": 2, "receipt_entries_excluded": 2, "artifacts_excluded": 1})
}

// A receipt plist whose .bom is an excluded entry names the exclusion in
// bom_excluded, so the record does not look like a receipt with no BOM.
func TestInstallHistoryReceiptExcludedBOM(t *testing.T) {
	fx := newInstallHistoryFixture(t)
	receipt := installHistoryXML("<dict><key>PackageIdentifier</key><string>x</string></dict>")
	installHistoryTestFile(t, filepath.Join(fx.storeA, "linked.plist"), receipt)
	if err := os.Symlink("/nonexistent/bom-target", filepath.Join(fx.storeA, "linked.bom")); err != nil {
		t.Fatal(err)
	}
	installHistoryTestFile(t, filepath.Join(fx.storeA, "pipe.plist"), receipt)
	if err := syscall.Mkfifo(filepath.Join(fx.storeA, "pipe.bom"), 0o644); err != nil {
		t.Fatal(err)
	}
	installHistoryTestFile(t, filepath.Join(fx.storeA, "plain.plist"), receipt)

	records := installHistoryStream(t)
	got := map[string]any{}
	for _, rec := range installHistoryKind(records, "package_receipt") {
		if _, ok := rec.Data["bom_file"]; ok {
			t.Errorf("%s: bom_file = %v, want absent for an excluded .bom", rec.Data["receipt_stem"], rec.Data["bom_file"])
		}
		got[rec.Data["receipt_stem"].(string)] = rec.Data["bom_excluded"]
	}
	want := map[string]any{"linked": "symbolic link; not followed", "pipe": "not a regular file", "plain": nil}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("bom_excluded by stem = %#v, want %#v", got, want)
	}
	installHistoryWantCounters(t, installHistoryStatus(records), map[string]int{"package_receipts_emitted": 3, "receipt_entries_excluded": 2, "artifacts_excluded": 1})
	installHistoryWantPartial(t, installHistoryStatus(records), false)
}

// A receipt with no usable InstallDate takes event_time from the BOM
// modification time when a regular .bom exists, and else from the receipt
// plist modification time. The record has a regular .plist or .bom, so a file
// time is always available.
func TestInstallHistoryReceiptNoInstallDateFallback(t *testing.T) {
	const (
		bomDesc   = "BOM modification time; receipt has no valid InstallDate; not proven install time"
		plistDesc = "receipt plist modification time; receipt has no valid InstallDate; not proven install time"
	)
	placeholder := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	outOfRange := installHistoryCraftBinaryDate(t, map[string]any{"InstallDate": placeholder}, placeholder, 1e12)
	noDate := installHistoryXML("<dict><key>PackageIdentifier</key><string>x</string></dict>")
	tests := []struct {
		name     string
		plist    []byte
		bom      string // "file", "symlink" or "" for no .bom
		readFail bool
		wantDesc string
	}{
		{"no InstallDate key, BOM", noDate, "file", false, bomDesc},
		{"no InstallDate key, no BOM", noDate, "", false, plistDesc},
		{"no InstallDate key, excluded BOM", noDate, "symlink", false, plistDesc},
		{"InstallDate not a date, BOM", installHistoryXML("<dict><key>InstallDate</key><string>yesterday</string></dict>"), "file", false, bomDesc},
		{"InstallDate out of range, BOM", outOfRange, "file", false, bomDesc},
		{"InstallDate out of range, no BOM", outOfRange, "", false, plistDesc},
		{"plist not decoded, BOM", []byte("not a plist \x00"), "file", false, bomDesc},
		{"plist not decoded, no BOM", []byte("not a plist \x00"), "", false, plistDesc},
		{"plist not read, BOM", noDate, "file", true, bomDesc},
		{"plist not read, no BOM", noDate, "", true, plistDesc},
	}
	bomTime := time.Date(2023, 4, 5, 6, 7, 8, 9, time.UTC)
	plistTime := time.Date(2022, 3, 4, 5, 6, 7, 800, time.UTC)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newInstallHistoryFixture(t)
			plistPath, bomPath := filepath.Join(fx.storeA, "r.plist"), filepath.Join(fx.storeA, "r.bom")
			installHistoryTestFile(t, plistPath, tc.plist)
			if err := os.Chtimes(plistPath, plistTime, plistTime); err != nil {
				t.Fatal(err)
			}
			switch tc.bom {
			case "file":
				installHistoryTestFile(t, bomPath, []byte("BOMStore"))
				if err := os.Chtimes(bomPath, bomTime, bomTime); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink("/nonexistent/bom-target", bomPath); err != nil {
					t.Fatal(err)
				}
			}
			if tc.readFail {
				installHistoryReadAt = func(*os.File, string, fs.FileInfo, int64) ([]byte, os.FileInfo, error) {
					return nil, nil, errors.New("read denied")
				}
			}
			rec := installHistoryKind(installHistoryStream(t), "package_receipt")[0]
			wantTime := plistTime
			if tc.wantDesc == bomDesc {
				wantTime = bomTime
			}
			if _, present := rec.Data["install_date_time"]; present || !rec.EventTime.Equal(wantTime) || rec.EventTimeDesc != tc.wantDesc || rec.SourcePath != plistPath {
				t.Errorf("event time = %v %q, source %q, install_date_time %v; want %v %q", rec.EventTime, rec.EventTimeDesc, rec.SourcePath, rec.Data["install_date_time"], wantTime, tc.wantDesc)
			}
		})
	}
}

// installHistoryTestObject returns the file object under key and checks its
// key set.
func installHistoryTestObject(t *testing.T, data map[string]any, key string) map[string]any {
	t.Helper()
	object, ok := data[key].(map[string]any)
	if !ok {
		t.Fatalf("%s = %#v, want a file object", key, data[key])
	}
	// sha1 is in an object whose file the module read whole.
	var extra []string
	if _, ok := object["sha1"]; ok {
		extra = append(extra, "sha1")
	}
	assertSystemFileObjectKeys(t, key, object, extra...)
	return object
}

// TestInstallHistoryDecodesLargeFiles checks that Kangal reads and decodes
// the whole history file and the whole receipt, with no size cap: a 9 MiB
// valid plist is decoded and is not partial.
func TestInstallHistoryDecodesLargeFiles(t *testing.T) {
	fx := newInstallHistoryFixture(t)
	padding := strings.Repeat("p", 9<<20)
	history := installHistoryXML("<array><dict><key>displayName</key><string>" + padding + "</string></dict></array>")
	receipt := installHistoryXML("<dict><key>PackageIdentifier</key><string>com.example.large</string><key>Padding</key><string>" + padding + "</string></dict>")
	installHistoryTestFile(t, fx.history, history)
	installHistoryTestFile(t, filepath.Join(fx.storeA, "com.example.large.plist"), receipt)
	records := installHistoryStream(t)

	file := installHistoryKind(records, "install_history_file")[0].Data
	if file["install_history_sha1"] != sha1Sum(history) || file["install_history_original_length"] != len(history) || file["entry_count"] != 1 {
		t.Errorf("history sha1/length/entry_count = %v/%v/%v, want the whole file and 1 entry", file["install_history_sha1"], file["install_history_original_length"], file["entry_count"])
	}
	entries := installHistoryKind(records, "install_history_entry")
	if len(entries) != 1 {
		t.Fatalf("entry records = %d, want 1", len(entries))
	}
	if entry, _ := entries[0].Data["entry"].(map[string]any); entry["displayName"] != padding {
		got, _ := entry["displayName"].(string)
		t.Errorf("entry displayName has %d bytes, want %d", len(got), len(padding))
	}

	receipts := installHistoryKind(records, "package_receipt")
	if len(receipts) != 1 {
		t.Fatalf("receipt records = %d, want 1", len(receipts))
	}
	data := receipts[0].Data
	if data["receipt_sha1"] != sha1Sum(receipt) || data["receipt_original_length"] != len(receipt) {
		t.Errorf("receipt sha1/length = %v/%v, want the whole file", data["receipt_sha1"], data["receipt_original_length"])
	}
	if fields, _ := data["receipt"].(map[string]any); fields["Padding"] != padding {
		got, _ := fields["Padding"].(string)
		t.Errorf("receipt Padding has %d bytes, want %d", len(got), len(padding))
	}
	for _, rec := range []map[string]any{file, data} {
		for _, key := range []string{"parse_error", "read_error", "evidence_partial", "install_history_truncated", "receipt_truncated"} {
			if value, present := rec[key]; present {
				t.Errorf("%s %s = %v, want no value", rec["record_kind"], key, value)
			}
		}
	}
	installHistoryWantPartial(t, installHistoryStatus(records), false)
}
