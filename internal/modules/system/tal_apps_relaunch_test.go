// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
	"howett.net/plist"
)

// talUUID is the fixture hardware UUID used across all TAL tests.
const talUUID = "AABBCCDD-1234-5678-ABCD-AABBCCDDEE00"

// writeTALPlist creates a ByHost loginwindow plist for the given UUID inside
// home and returns its path.
func writeTALPlist(t *testing.T, home, uuid string, data map[string]any) string {
	t.Helper()
	dir := filepath.Join(home, "Library", "Preferences", "ByHost")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	name := "com.apple.loginwindow." + uuid + ".plist"
	path := filepath.Join(dir, name)
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create plist: %v", err)
	}
	if err := plist.NewEncoder(f).Encode(data); err != nil {
		f.Close()
		t.Fatalf("encode plist: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close plist: %v", err)
	}
	return path
}

func talFixtureData(key string, entries []map[string]any) map[string]any {
	items := make([]any, len(entries))
	for i, e := range entries {
		items[i] = e
	}
	return map[string]any{key: items}
}

// setTALHomes points resolveTALHomes at the given home dirs for the duration of
// the test via the unexported testHomeDirs seam, restoring nil (production
// behavior) on cleanup. The module has no env knob.
func setTALHomes(t *testing.T, homes ...string) {
	t.Helper()
	testHomeDirs = homes
	t.Cleanup(func() { testHomeDirs = nil })
}

// collectTAL runs the module, checks its status record and returns the
// records before the status record.
func collectTAL(t *testing.T) []types.Record {
	t.Helper()
	recs, _ := collectTALWithStatus(t)
	return recs
}

// collectTALWithStatus runs the module, checks its status record and
// returns the records before the status record and the status record.
func collectTALWithStatus(t *testing.T) ([]types.Record, types.Record) {
	t.Helper()
	recs, err := collectSystemTestModule(t.Context(), talModule{}, nil)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if err := statustest.Validate(recs); err != nil {
		t.Fatalf("status record: %v", err)
	}
	return recs[:len(recs)-1], recs[len(recs)-1]
}

func TestTALAppsRelaunchHappyPath(t *testing.T) {
	home := t.TempDir()
	writeTALPlist(t, home, talUUID, talFixtureData(talKey, []map[string]any{
		{
			"BundleID":        "com.apple.finder",
			"Path":            "/System/Library/CoreServices/Finder.app",
			"Hide":            false,
			"BackgroundState": 2,
		},
		{
			"BundleID":        "com.example.backdoor",
			"Path":            "/tmp/evil.app",
			"Hide":            false,
			"BackgroundState": 2,
		},
	}))
	setTALHomes(t, home)

	recs := collectTAL(t)

	// 1 file record + 2 entry records.
	if len(recs) != 3 {
		t.Fatalf("expected 3 records (1 file + 2 entries), got %d", len(recs))
	}

	fileRec := recs[0]
	if fileRec.Data["record_kind"] != talKindFile {
		t.Errorf("first record kind = %q, want %q", fileRec.Data["record_kind"], talKindFile)
	}
	if fileRec.Data["uuid"] != talUUID {
		t.Errorf("uuid = %q, want %q", fileRec.Data["uuid"], talUUID)
	}
	if fileRec.Data["key_name"] != talKey {
		t.Errorf("key_name = %q, want %q", fileRec.Data["key_name"], talKey)
	}
	if fileRec.Data["entry_count"] != 2 {
		t.Errorf("entry_count = %v, want 2", fileRec.Data["entry_count"])
	}

	entry0 := recs[1]
	if entry0.Data["record_kind"] != talKindEntry {
		t.Errorf("entry record_kind = %q, want %q", entry0.Data["record_kind"], talKindEntry)
	}
	if got, want := entry0.Data["bundle_identifier"], "com.apple.finder"; got != want {
		t.Errorf("bundle_identifier = %v, want %q", got, want)
	}
	if got, want := entry0.Data["path"], "/System/Library/CoreServices/Finder.app"; got != want {
		t.Errorf("path = %v, want %q", got, want)
	}
	if got, want := entry0.Data["entry_index"], 0; got != want {
		t.Errorf("entry_index = %v, want %d", got, want)
	}

	entry1 := recs[2]
	if got, want := entry1.Data["bundle_identifier"], "com.example.backdoor"; got != want {
		t.Errorf("bundle_identifier = %v, want %q", got, want)
	}
	if got, want := entry1.Data["entry_index"], 1; got != want {
		t.Errorf("entry_index = %v, want %d", got, want)
	}
}

// TestTALAppsRelaunchPromotedFields verifies that the BundleID/Path/Hide/
// BackgroundState entry keys macOS actually writes are promoted to top-level
// data fields. These are the real key names — not the NSApplication* keys used
// by the separate Saved Application State artifact.
func TestTALAppsRelaunchPromotedFields(t *testing.T) {
	home := t.TempDir()
	writeTALPlist(t, home, talUUID, talFixtureData(talKey, []map[string]any{
		{
			"BundleID":        "com.example.agent",
			"Path":            "/Applications/Agent.app",
			"Hide":            true,
			"BackgroundState": 3,
		},
	}))
	setTALHomes(t, home)

	recs := collectTAL(t)
	if len(recs) != 2 {
		t.Fatalf("expected 2 records (1 file + 1 entry), got %d", len(recs))
	}
	entry := recs[1]
	if entry.Data["bundle_identifier"] != "com.example.agent" {
		t.Errorf("bundle_identifier = %v, want com.example.agent", entry.Data["bundle_identifier"])
	}
	if entry.Data["path"] != "/Applications/Agent.app" {
		t.Errorf("path = %v, want /Applications/Agent.app", entry.Data["path"])
	}
	if got, ok := entry.Data["hide"].(bool); !ok || !got {
		t.Errorf("hide = %v (%T), want true bool", entry.Data["hide"], entry.Data["hide"])
	}
	// BackgroundState is an integer, but its semantics are undocumented. Assert
	// that an observed value of 3 is preserved raw rather than interpreted.
	if _, ok := entry.Data["background_state"]; !ok {
		t.Error("expected background_state to be promoted")
	}
	if got := toInt64(entry.Data["background_state"]); got != 3 {
		t.Errorf("background_state = %v, want 3", entry.Data["background_state"])
	}
}

func TestTALAppsRelaunchTypedPromotions(t *testing.T) {
	home := t.TempDir()
	writeTALPlist(t, home, talUUID, talFixtureData(talKey, []map[string]any{
		{
			"BundleID":        "com.example.valid",
			"Hide":            false,
			"BackgroundState": 3,
		},
		{
			"BundleID":        "com.example.invalid",
			"Hide":            1,
			"BackgroundState": "3",
		},
	}))
	setTALHomes(t, home)

	recs := collectTAL(t)
	if len(recs) != 3 {
		t.Fatalf("expected 3 records (1 file + 2 entries), got %d", len(recs))
	}

	valid := recs[1]
	if got, ok := valid.Data["hide"].(bool); !ok || got {
		t.Errorf("valid hide = %v (%T), want false bool", valid.Data["hide"], valid.Data["hide"])
	}
	if got := toInt64(valid.Data["background_state"]); got != 3 {
		t.Errorf("valid background_state = %v, want 3", valid.Data["background_state"])
	}
	if _, present := valid.Data["hide_parse_error"]; present {
		t.Errorf("valid hide_parse_error present = %v, want absent", valid.Data["hide_parse_error"])
	}
	if _, present := valid.Data["background_state_parse_error"]; present {
		t.Errorf("valid background_state_parse_error present = %v, want absent", valid.Data["background_state_parse_error"])
	}

	invalid := recs[2]
	if _, present := invalid.Data["hide"]; present {
		t.Errorf("invalid hide promoted = %v, want absent for non-bool Hide", invalid.Data["hide"])
	}
	if _, present := invalid.Data["background_state"]; present {
		t.Errorf("invalid background_state promoted = %v, want absent for non-integer BackgroundState", invalid.Data["background_state"])
	}
	if errMsg, ok := invalid.Data["hide_parse_error"].(string); !ok || errMsg == "" {
		t.Errorf("hide_parse_error = %v, want non-empty string", invalid.Data["hide_parse_error"])
	}
	if errMsg, ok := invalid.Data["background_state_parse_error"].(string); !ok || errMsg == "" {
		t.Errorf("background_state_parse_error = %v, want non-empty string", invalid.Data["background_state_parse_error"])
	}
	rawEntry, ok := invalid.Data["entry"].(map[string]any)
	if !ok {
		t.Fatal("expected raw entry map on invalid entry record")
	}
	if got := toInt64(rawEntry["Hide"]); got != 1 {
		t.Errorf("raw entry Hide = %v, want preserved integer 1", rawEntry["Hide"])
	}
	if got, want := rawEntry["BackgroundState"], "3"; got != want {
		t.Errorf("raw entry BackgroundState = %v, want %q", got, want)
	}
}

// TestTALAppsRelaunchPreservesOtherTopLevelKeys verifies that top-level keys in
// the ByHost loginwindow domain other than TALAppsToRelaunchAtLogin are surfaced
// on the file record under other_top_level (completeness — no decoded key is
// silently dropped), and that the exploded TAL array is excluded from that map.
func TestTALAppsRelaunchPreservesOtherTopLevelKeys(t *testing.T) {
	home := t.TempDir()
	// Plist containing the TAL array AND an unrelated top-level key.
	writeTALPlist(t, home, talUUID, map[string]any{
		talKey: []any{
			map[string]any{"BundleID": "com.test.app"},
		},
		"SomeOtherTopLevelKey": "preserved",
	})
	setTALHomes(t, home)

	recs := collectTAL(t)
	if len(recs) != 2 {
		t.Fatalf("expected 2 records (1 file + 1 entry), got %d", len(recs))
	}
	extras, ok := recs[0].Data["other_top_level"].(map[string]any)
	if !ok {
		t.Fatalf("other_top_level = %v, want map", recs[0].Data["other_top_level"])
	}
	if extras["SomeOtherTopLevelKey"] != "preserved" {
		t.Errorf("other_top_level[SomeOtherTopLevelKey] = %v, want %q", extras["SomeOtherTopLevelKey"], "preserved")
	}
	if _, present := extras[talKey]; present {
		t.Errorf("other_top_level should not contain the exploded TAL array key %q", talKey)
	}
}

// TestTALAppsRelaunchNoOtherTopLevelKeys verifies that a TAL-only plist (no
// extra top-level keys) does not set other_top_level, matching the len(extras)>0
// guard in processTALPlist.
func TestTALAppsRelaunchNoOtherTopLevelKeys(t *testing.T) {
	home := t.TempDir()
	writeTALPlist(t, home, talUUID, talFixtureData(talKey, []map[string]any{
		{"BundleID": "com.test.app"},
	}))
	setTALHomes(t, home)

	recs := collectTAL(t)
	// 1 file record + 1 entry record.
	if len(recs) != 2 {
		t.Fatalf("expected 2 records (1 file + 1 entry), got %d", len(recs))
	}
	if _, present := recs[0].Data["other_top_level"]; present {
		t.Errorf("other_top_level present = %v, want absent for TAL-only plist", recs[0].Data["other_top_level"])
	}
}

// A home with no ByHost directory is excluded by design (R6): one
// excluded_entry record and no file record.
func TestTALAppsRelaunchMissingArtifact(t *testing.T) {
	home := t.TempDir()
	setTALHomes(t, home)

	recs := collectTAL(t)
	byHost := filepath.Join(home, talByHostDir)
	if len(recs) != 1 || recs[0].Data["record_kind"] != "excluded_entry" || recs[0].Data["path"] != byHost {
		t.Fatalf("records = %v, want one excluded_entry for %s", recs, byHost)
	}
}

func TestTALAppsRelaunchEmptyPlist(t *testing.T) {
	home := t.TempDir()
	// Plist with no TAL key at all.
	writeTALPlist(t, home, talUUID, map[string]any{"SomeOtherKey": "value"})
	setTALHomes(t, home)

	recs := collectTAL(t)
	// One file record, zero entry records.
	if len(recs) != 1 {
		t.Fatalf("expected 1 file record for empty plist, got %d", len(recs))
	}
	if recs[0].Data["record_kind"] != talKindFile {
		t.Errorf("record_kind = %q, want %q", recs[0].Data["record_kind"], talKindFile)
	}
	if recs[0].Data["entry_count"] != 0 {
		t.Errorf("entry_count = %v, want 0", recs[0].Data["entry_count"])
	}
}

func TestTALAppsRelaunchInvalidEntryArrayType(t *testing.T) {
	home := t.TempDir()
	// TALAppsToRelaunchAtLogin is a string instead of an array — exercises the
	// anySlice error path and ensures the error surfaces in plist_error.
	writeTALPlist(t, home, talUUID, map[string]any{
		talKey: "not-an-array",
	})
	setTALHomes(t, home)

	recs := collectTAL(t)
	// One file record with plist_error set; no entry records.
	if len(recs) != 1 {
		t.Fatalf("expected 1 file record, got %d", len(recs))
	}
	if recs[0].Data["plist_error"] == nil {
		t.Error("expected plist_error set for invalid entry array type")
	}
	if recs[0].Data["entry_count"] != 0 {
		t.Errorf("entry_count = %v, want 0", recs[0].Data["entry_count"])
	}
}

func TestTALAppsRelaunchMalformedPlist(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "Library", "Preferences", "ByHost")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "com.apple.loginwindow."+talUUID+".plist")
	if err := os.WriteFile(path, []byte("not a valid plist >>>"), 0o644); err != nil {
		t.Fatal(err)
	}
	setTALHomes(t, home)

	recs := collectTAL(t)
	// Should still emit a file record with plist_error set.
	if len(recs) != 1 {
		t.Fatalf("expected 1 error record, got %d", len(recs))
	}
	if recs[0].Data["plist_error"] == nil {
		t.Error("expected plist_error in data for malformed plist")
	}
}

func TestTALAppsRelaunchOversizedPlist(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "Library", "Preferences", "ByHost")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "com.apple.loginwindow."+talUUID+".plist")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	// Truncate to talMaxPlistBytes+1 to trigger the size pre-check without
	// writing real data (sparse file — no disk I/O beyond metadata).
	head := []byte("bplist00 oversize prefix")
	if _, err := f.Write(head); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Truncate(talMaxPlistBytes + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close oversized plist: %v", err)
	}
	setTALHomes(t, home)

	recs, status := collectTALWithStatus(t)
	// Should emit exactly one file record with plist_error set; no entry records.
	if len(recs) != 1 {
		t.Fatalf("expected 1 file record, got %d", len(recs))
	}
	data := recs[0].Data
	if data["plist_error"] == nil {
		t.Error("expected plist_error set for oversized plist")
	}
	if data["entry_count"] != 0 {
		t.Errorf("entry_count = %v, want 0", data["entry_count"])
	}
	// The record keeps the bytes read up to the limit (never drop data), as
	// btm_login_items does, and marks the missing tail (R11).
	encoded, _ := data["plist_raw_base64"].(string)
	prefix, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(prefix) != talMaxPlistBytes || !bytes.HasPrefix(prefix, head) {
		t.Fatalf("plist_raw_base64 = %d bytes (%v), want the first %d bytes of the file", len(prefix), err, talMaxPlistBytes)
	}
	if data["plist_raw_truncated"] != true || data["plist_raw_file_size"] != int64(talMaxPlistBytes+1) || data["evidence_partial"] != true {
		t.Errorf("record = %v, want plist_raw_truncated, plist_raw_file_size %d and evidence_partial", data, talMaxPlistBytes+1)
	}
	if status.Data["partial"] != true || status.Data["plist_errors"] != 1 || status.Data["plist_unparsed_count"] != 0 {
		t.Errorf("status = %v, want partial, plist_errors 1 and plist_unparsed_count 0", status.Data)
	}
	// The record keeps a prefix, so data.file has no SHA-1 of the file.
	assertNoSHA1(t, recs[0])
}

// TestTALAppsRelaunchSymlinkNotFollowed verifies that a ByHost path which is a
// symlink is reported as an integrity issue and its content is not read: a file
// record with integrity_issues=["symbolic_link"] and plist_error set, and no
// entry records. Mirrors TestLoginHooksSourceSymlinkIntegrityFields.
func TestTALAppsRelaunchSymlinkNotFollowed(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "Library", "Preferences", "ByHost")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Real plist with valid TAL entries lives outside the ByHost dir; the
	// globbed path is a symlink pointing at it. If the symlink were followed,
	// entry records would be emitted.
	real := writeTALPlist(t, t.TempDir(), talUUID, talFixtureData(talKey, []map[string]any{
		{"BundleID": "com.example.followed"},
	}))
	link := filepath.Join(dir, "com.apple.loginwindow."+talUUID+".plist")
	if err := os.Symlink(real, link); err != nil {
		t.Fatalf("Symlink %q -> %q: %v", link, real, err)
	}
	setTALHomes(t, home)

	recs, status := collectTALWithStatus(t)
	if len(recs) != 1 {
		t.Fatalf("expected 1 file record (symlink not followed), got %d", len(recs))
	}
	// A symlink is excluded by design: a counter, not an issue, and no partial.
	if status.Data["symlinks_excluded"] != 1 || status.Data["source_issue_count"] != 0 || status.Data["partial"] != false {
		t.Errorf("status = %#v, want symlinks_excluded 1, no issue, partial false", status.Data)
	}
	file := recs[0]
	if file.Data["record_kind"] != talKindFile {
		t.Errorf("record_kind = %q, want %q", file.Data["record_kind"], talKindFile)
	}
	issues, _ := file.Data["integrity_issues"].([]string)
	if !slices.Contains(issues, "symbolic_link") {
		t.Fatalf("integrity_issues = %v, want containing %q", issues, "symbolic_link")
	}
	if file.Data["plist_error"] == nil {
		t.Error("expected plist_error set for symlink")
	}
	if file.Data["entry_count"] != 0 {
		t.Errorf("entry_count = %v, want 0", file.Data["entry_count"])
	}
	// No bytes were read, so the source artifact is not hashed.
	assertNoSHA1(t, file)
}

// assertNoSHA1 asserts that the file record's metadata carries no sha1 key —
// the source is hashed only on a real content read, never on the integrity-gated
// (symlink/non-regular) or oversize paths.
func assertNoSHA1(t *testing.T, rec types.Record) {
	t.Helper()
	fileMeta, ok := rec.Data["file"].(map[string]any)
	if !ok {
		t.Fatal("file metadata should be present on file record")
	}
	if _, present := fileMeta["sha1"]; present {
		t.Errorf("data.file[sha1] present = %v, want absent (no content read)", fileMeta["sha1"])
	}
}

// TestTALAppsRelaunchNonRegularFileNotRead verifies that a ByHost path which is
// a FIFO (non-regular file) is reported as an integrity issue and never read
// (which would otherwise block in os.ReadFile). Mirrors the FIFO handling in
// login_hooks_test.go.
func TestTALAppsRelaunchNonRegularFileNotRead(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "Library", "Preferences", "ByHost")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "com.apple.loginwindow."+talUUID+".plist")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	setTALHomes(t, home)

	recs := collectTAL(t)
	if len(recs) != 1 {
		t.Fatalf("expected 1 file record for FIFO, got %d", len(recs))
	}
	file := recs[0]
	issues, _ := file.Data["integrity_issues"].([]string)
	if !slices.Contains(issues, "non_regular_file") {
		t.Fatalf("integrity_issues = %v, want containing %q", issues, "non_regular_file")
	}
	if file.Data["plist_error"] == nil {
		t.Error("expected plist_error set for non-regular file")
	}
	if file.Data["entry_count"] != 0 {
		t.Errorf("entry_count = %v, want 0", file.Data["entry_count"])
	}
	// No bytes were read, so the source artifact is not hashed.
	assertNoSHA1(t, file)
}

func TestTALAppsRelaunchIntegrityAnomaliesEmit(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		home := t.TempDir()
		dir := filepath.Join(home, "Library", "Preferences", "ByHost")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		real := writeTALPlist(t, t.TempDir(), talUUID, talFixtureData(talKey, []map[string]any{
			{"BundleID": "com.example.followed"},
		}))
		link := filepath.Join(dir, "com.apple.loginwindow."+talUUID+".plist")
		if err := os.Symlink(real, link); err != nil {
			t.Fatalf("Symlink %q -> %q: %v", link, real, err)
		}
		setTALHomes(t, home)

		recs := collectTAL(t)
		if len(recs) != 1 {
			t.Fatalf("expected 1 symlink anomaly record, got %d", len(recs))
		}
		issues, _ := recs[0].Data["integrity_issues"].([]string)
		if !slices.Contains(issues, "symbolic_link") {
			t.Fatalf("integrity_issues = %v, want containing %q", issues, "symbolic_link")
		}
		assertNoSHA1(t, recs[0])
	})

	t.Run("fifo", func(t *testing.T) {
		home := t.TempDir()
		dir := filepath.Join(home, "Library", "Preferences", "ByHost")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		fifo := filepath.Join(dir, "com.apple.loginwindow."+talUUID+".plist")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatalf("Mkfifo: %v", err)
		}
		setTALHomes(t, home)

		recs := collectTAL(t)
		if len(recs) != 1 {
			t.Fatalf("expected 1 FIFO anomaly record, got %d", len(recs))
		}
		issues, _ := recs[0].Data["integrity_issues"].([]string)
		if !slices.Contains(issues, "non_regular_file") {
			t.Fatalf("integrity_issues = %v, want containing %q", issues, "non_regular_file")
		}
		assertNoSHA1(t, recs[0])
	})

	t.Run("oversize", func(t *testing.T) {
		home := t.TempDir()
		dir := filepath.Join(home, "Library", "Preferences", "ByHost")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "com.apple.loginwindow."+talUUID+".plist")
		f, err := os.Create(path)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if err := f.Truncate(talMaxPlistBytes + 1); err != nil {
			f.Close()
			t.Fatalf("Truncate: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		setTALHomes(t, home)

		recs := collectTAL(t)
		if len(recs) != 1 {
			t.Fatalf("expected 1 oversize anomaly record, got %d", len(recs))
		}
		if recs[0].Data["plist_error"] == nil {
			t.Fatal("expected plist_error set for oversized plist")
		}
		assertNoSHA1(t, recs[0])
	})
}

// TestTALAppsRelaunchLstatFailureEmitsPlaceholder verifies that when a path is
// returned by filepath.Glob but os.Lstat on it then fails (TOCTOU/permission/IO
// anomaly), the module does NOT silently skip: it emits exactly one file record
// carrying a non-empty plist_error and zero entry records, folding the anomaly
// into the same family as the symlink/non-regular/oversize read-failure paths.
//
// The lstat failure is forced by stripping the execute (search) bit from the
// ByHost directory: glob can still list the entry name (needs only read), but
// os.Lstat on the entry needs search on the parent and fails with EACCES. This
// only holds for a non-root user, so the test skips when running as root (the
// production binary runs elevated, but this seam needs the permission check to
// actually fire).
func TestTALAppsRelaunchLstatFailureEmitsPlaceholder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root bypasses the directory search-permission check; lstat would not fail")
	}
	home := t.TempDir()
	dir := filepath.Join(home, "Library", "Preferences", "ByHost")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "com.apple.loginwindow."+talUUID+".plist")
	if err := os.WriteFile(path, []byte("placeholder"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Read but no execute: glob lists the name, lstat on the entry is denied.
	if err := os.Chmod(dir, 0o600); err != nil {
		t.Fatalf("chmod ByHost dir: %v", err)
	}
	// Restore so t.TempDir cleanup can remove the tree.
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	setHomeDiscoveryFixture(t, []userHome{{Home: home, UID: 501, Username: "alice"}}, nil, nil)

	recs := collectTAL(t)
	if len(recs) != 1 {
		t.Fatalf("expected 1 file record for lstat failure, got %d", len(recs))
	}
	rec := recs[0]
	if rec.Username != "alice" {
		t.Errorf("Username = %q, want the home's account alice", rec.Username)
	}
	if rec.Data["record_kind"] != talKindFile {
		t.Errorf("record_kind = %q, want %q", rec.Data["record_kind"], talKindFile)
	}
	if pe, ok := rec.Data["plist_error"].(string); !ok || pe == "" {
		t.Errorf("plist_error = %v, want non-empty string", rec.Data["plist_error"])
	}
	if rec.Data["entry_count"] != 0 {
		t.Errorf("entry_count = %v, want 0", rec.Data["entry_count"])
	}
	if !rec.EventTime.IsZero() {
		t.Errorf("event_time = %v, want zero (no stat available)", rec.EventTime)
	}
	if rec.EventTimeDesc != "unknown (lstat failed)" {
		t.Errorf("event_time_desc = %q, want %q", rec.EventTimeDesc, "unknown (lstat failed)")
	}
	if rec.Data["uuid"] != talUUID {
		t.Errorf("uuid = %q, want %q", rec.Data["uuid"], talUUID)
	}
}

func TestTALAppsRelaunchRecordStructure(t *testing.T) {
	home := t.TempDir()
	path := writeTALPlist(t, home, talUUID, talFixtureData(talKey, []map[string]any{
		{"BundleID": "com.test.app", "Path": "/Applications/Test.app"},
	}))
	setTALHomes(t, home)

	// event_time is the fixture's mtime (the logout-rewrite time for this
	// artifact), not its birth time. Stat the fixture to compare exactly.
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat fixture: %v", err)
	}
	wantMod := fi.ModTime().UTC()

	recs := collectTAL(t)

	// The file record (recs[0]) carries the SHA-1 of the source plist and the
	// mtime-based event_time.
	fileRec := recs[0]
	fileMeta, ok := fileRec.Data["file"].(map[string]any)
	if !ok {
		t.Fatal("file metadata should be present on file record")
	}
	if sha1, ok := fileMeta["sha1"].(string); !ok || sha1 == "" {
		t.Errorf("data.file[sha1] = %v, want non-empty string", fileMeta["sha1"])
	}
	if fileRec.EventTimeDesc != "file modification time" {
		t.Errorf("event_time_desc = %q, want %q", fileRec.EventTimeDesc, "file modification time")
	}
	if !fileRec.EventTime.Equal(wantMod) {
		t.Errorf("event_time = %v, want %v (fixture mtime)", fileRec.EventTime, wantMod)
	}

	for _, rec := range recs {
		if rec.Module != talModuleName {
			t.Errorf("module = %q, want %q", rec.Module, talModuleName)
		}
		if rec.Category != talCategory {
			t.Errorf("category = %q, want %q", rec.Category, talCategory)
		}
		if rec.Tool != talTool {
			t.Errorf("tool = %q, want %q", rec.Tool, talTool)
		}
		if rec.Collected.IsZero() {
			t.Error("collected time should not be zero")
		}
		// Every record — file AND entry — inherits the fixture's mtime as its
		// event_time. Assert equality (not just non-zero) to lock that entry
		// records carry the mtime event_time.
		if !rec.EventTime.Equal(wantMod) {
			t.Errorf("event_time = %v, want %v (fixture mtime)", rec.EventTime, wantMod)
		}
		if rec.Data == nil {
			t.Error("data should not be nil")
		}
		if rec.Data["source_type"] != talSourceType {
			t.Errorf("source_type = %q, want %q", rec.Data["source_type"], talSourceType)
		}
		if _, ok := rec.Data["file"].(map[string]any); !ok {
			t.Error("file metadata should be present in data")
		}
	}
}

func TestTALAppsRelaunchEmitsRecords(t *testing.T) {
	home := t.TempDir()
	writeTALPlist(t, home, talUUID, talFixtureData(talKey, []map[string]any{
		{"BundleID": "com.test.app"},
	}))
	setTALHomes(t, home)

	recs := collectTAL(t)
	if len(recs) == 0 {
		t.Fatal("expected records")
	}
}

func TestTALAppsRelaunchStreamStopsOnError(t *testing.T) {
	home := t.TempDir()
	writeTALPlist(t, home, talUUID, talFixtureData(talKey, []map[string]any{
		{"BundleID": "com.test.app"},
	}))
	setTALHomes(t, home)

	sentinel := errors.New("stop")
	err := talModule{}.Stream(t.Context(), newTestCollectionRun(talModule{}), func(types.Record) error {
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got: %v", err)
	}
}

func TestTALAppsRelaunchContextCancellation(t *testing.T) {
	home := t.TempDir()
	writeTALPlist(t, home, talUUID, talFixtureData(talKey, []map[string]any{
		{"BundleID": "com.test.app"},
	}))
	setTALHomes(t, home)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := collectSystemTestModule(ctx, talModule{}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got: %v", err)
	}
}

func TestTALAppsRelaunchEntryRawFields(t *testing.T) {
	home := t.TempDir()
	writeTALPlist(t, home, talUUID, talFixtureData(talKey, []map[string]any{
		{
			"BundleID":       "com.test.app",
			"Path":           "/Applications/Test.app",
			"SomeExtraField": "preserved",
		},
	}))
	setTALHomes(t, home)

	recs := collectTAL(t)
	// recs[0] is file, recs[1] is entry.
	if len(recs) != 2 {
		t.Fatalf("expected 2 records (1 file + 1 entry), got %d", len(recs))
	}
	entry := recs[1]
	rawEntry, ok := entry.Data["entry"].(map[string]any)
	if !ok {
		t.Fatal("expected entry map in data")
	}
	if rawEntry["SomeExtraField"] != "preserved" {
		t.Errorf("SomeExtraField = %v, want %q", rawEntry["SomeExtraField"], "preserved")
	}
}

// TestTALAppsRelaunchUnexpectedEntryTypePlaceholder verifies that a TAL array
// containing a non-dict element does not silently drop it: the valid dict entry
// is emitted normally, and the bad element produces a placeholder entry record
// carrying entry_parse_error and entry_raw. entry_count must still equal the
// number of emitted entry records.
func TestTALAppsRelaunchUnexpectedEntryTypePlaceholder(t *testing.T) {
	home := t.TempDir()
	// TAL array with one valid dict entry and one bare string element.
	writeTALPlist(t, home, talUUID, map[string]any{
		talKey: []any{
			map[string]any{"BundleID": "com.test.valid", "Path": "/Applications/Valid.app"},
			"not-a-dict",
		},
	})
	setTALHomes(t, home)

	recs := collectTAL(t)
	// 1 file record + 2 entry records (1 valid + 1 placeholder).
	if len(recs) != 3 {
		t.Fatalf("expected 3 records (1 file + 2 entries), got %d", len(recs))
	}

	fileRec := recs[0]
	if fileRec.Data["record_kind"] != talKindFile {
		t.Errorf("first record kind = %q, want %q", fileRec.Data["record_kind"], talKindFile)
	}

	// Collect the entry records and identify the valid one and the placeholder.
	var valid, placeholder types.Record
	var entryCount int
	for _, rec := range recs[1:] {
		if rec.Data["record_kind"] != talKindEntry {
			t.Fatalf("record_kind = %q, want %q", rec.Data["record_kind"], talKindEntry)
		}
		entryCount++
		if _, bad := rec.Data["entry_parse_error"]; bad {
			placeholder = rec
		} else {
			valid = rec
		}
	}

	// entry_count counts all array elements and must equal the emitted entry records.
	if got, want := fileRec.Data["entry_count"], entryCount; got != want {
		t.Errorf("entry_count = %v, want %d (emitted entry records)", got, want)
	}

	// The valid entry is emitted normally with its promoted fields.
	if got, want := valid.Data["bundle_identifier"], "com.test.valid"; got != want {
		t.Errorf("valid bundle_identifier = %v, want %q", got, want)
	}
	if got, want := valid.Data["entry_index"], 0; got != want {
		t.Errorf("valid entry_index = %v, want %d", got, want)
	}

	// The placeholder carries the parse error and the raw bad element.
	if placeholder.Data == nil {
		t.Fatal("expected a placeholder entry record for the non-dict element")
	}
	if placeholder.Data["entry_parse_error"] == nil {
		t.Error("expected entry_parse_error set on placeholder record")
	}
	if got, want := placeholder.Data["entry_raw"], "not-a-dict"; got != want {
		t.Errorf("entry_raw = %v, want %q", got, want)
	}
	if got, want := placeholder.Data["entry_index"], 1; got != want {
		t.Errorf("placeholder entry_index = %v, want %d", got, want)
	}
}

func TestTALAppsRelaunchMultiplePlists(t *testing.T) {
	home := t.TempDir()
	for _, uuid := range []string{
		"11111111-1111-1111-1111-111111111111",
		"22222222-2222-2222-2222-222222222222",
	} {
		writeTALPlist(t, home, uuid, talFixtureData(talKey, []map[string]any{
			{"BundleID": "com.example." + uuid[:8]},
		}))
	}

	setTALHomes(t, home)
	recs := collectTAL(t)

	// 2 file records + 2 entry records.
	if len(recs) != 4 {
		t.Fatalf("expected 4 records (2 file + 2 entry), got %d", len(recs))
	}
}

func TestTALUUIDFromPath(t *testing.T) {
	tests := []struct {
		name string
		path string
		want string
	}{
		{
			name: "valid UUID",
			path: "/Users/alice/Library/Preferences/ByHost/com.apple.loginwindow.AABBCCDD-1234-5678-ABCD-AABBCCDDEE00.plist",
			want: "AABBCCDD-1234-5678-ABCD-AABBCCDDEE00",
		},
		{
			// prefix present but empty UUID suffix — returns empty string
			name: "prefix only no UUID",
			path: "com.apple.loginwindow..plist",
			want: "",
		},
		{
			name: "no prefix suffix",
			path: "com.apple.loginwindow.plist",
			want: "",
		},
		{
			name: "unrelated file",
			path: "/some/other/file.plist",
			want: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := talUUIDFromPath(tc.path)
			if got != tc.want {
				t.Errorf("talUUIDFromPath(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}

// A dscl failure is a failed source: one collection_error record (OUT-7)
// and source_errors["dscl"] in the status record.
func TestTALSurfacesDsclFailure(t *testing.T) {
	setHomeDiscoveryFixture(t, nil, []dsclDiscoveryIssue{{Reason: "dscl_exec_failed", ParseError: "exit status 1"}}, nil)
	recs, status := collectTALWithStatus(t)
	if len(recs) != 1 || recs[0].Data["record_kind"] != "collection_error" || recs[0].Data["source"] != "dscl" || recs[0].Data["error"] != "exec: exit status 1" {
		t.Fatalf("records = %+v, want one dscl collection_error", recs)
	}
	if got := status.Data["source_errors"]; !reflect.DeepEqual(got, map[string]string{"dscl": "exec: exit status 1"}) || status.Data["partial"] != true {
		t.Errorf("status source_errors = %v, partial = %v; want the dscl error and partial", got, status.Data["partial"])
	}
}

// A ByHost relaunch list names its home's directory-service account, "" for
// a home with no account (ACQ-6): never the account that owns the file's
// UID today. Each failed discovery source is one collection_error record,
// and a cancelled run returns its cause, never a dscl failure.
func TestTALHomeAttributionAndDiscoveryFailures(t *testing.T) {
	base := t.TempDir()
	listed, departed := filepath.Join(base, "alice"), filepath.Join(base, "departed")
	entries := talFixtureData("TALAppsToRelaunchAtLogin", []map[string]any{{"BundleID": "com.example.app"}})
	listedPath := writeTALPlist(t, listed, "11111111-1111-1111-1111-111111111111", entries)
	departedPath := writeTALPlist(t, departed, "22222222-2222-2222-2222-222222222222", entries)
	setHomeDiscoveryFixture(t, []userHome{{Home: listed, UID: 501, Username: "alice"}}, nil, func() []userHome {
		return []userHome{{Home: departed, UID: 502}}
	})
	failUsersDirListing(t, errors.New("permission denied"))
	recs := collectTAL(t)
	got := map[string]string{}
	var errs []map[string]any
	for _, rec := range recs {
		if rec.Data["record_kind"] == "collection_error" {
			errs = append(errs, rec.Data)
			continue
		}
		if rec.Data["record_kind"] == talKindFile {
			got[rec.SourcePath] = rec.Username
		}
	}
	if want := []map[string]any{{"record_kind": "collection_error", "source": "/Users", "path": "/Users", "error": "list: permission denied"}}; !reflect.DeepEqual(errs, want) {
		t.Errorf("collection_error records = %v, want %v", errs, want)
	}
	if want := map[string]string{listedPath: "alice", departedPath: ""}; !reflect.DeepEqual(got, want) {
		t.Errorf("file record usernames = %v, want %v", got, want)
	}

	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("fixture cancellation cause")
	homeDiscoveryDscl = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
		cancel(cause) // cancelled while dscl runs
		return nil, []dsclDiscoveryIssue{{Reason: "dscl_exec_failed", ParseError: "signal: killed"}}
	}
	recs, err := collectSystemTestModule(ctx, talModule{}, nil)
	if !errors.Is(err, cause) || len(recs) != 1 || recs[0].Data["termination"] != "cancelled" {
		t.Fatalf("cancelled collect = %+v, %v; want only the cancelled status record and the cause", recs, err)
	}
}

// An empty home gives one completed status record. A sink failure on the
// status record stops the run with that error.
func TestStatusContractTALAppsRelaunch(t *testing.T) {
	setTALHomes(t, t.TempDir())
	statustest.Completed(t, "tal_apps_relaunch", talModule{}, newSystemTestRun(talModule{}, nil))
	statustest.SinkFailure(t, talModule{}, newSystemTestRun(talModule{}, nil), 1)
}

// The status record counts the files and entries. A plist that does not
// decode keeps its raw bytes in the file record (R8), so it counts in
// plist_unparsed_count and does not set partial (R4). A malformed entry
// keeps its raw value, so it does not set partial. A TAL key that is not an
// array loses its entries: the file record has evidence_partial, the record
// counts in plist_errors, adds an issue and sets partial.
func TestTALAppsRelaunchStatusCounters(t *testing.T) {
	good, bad, lost := t.TempDir(), t.TempDir(), t.TempDir()
	writeTALPlist(t, good, talUUID, map[string]any{
		talKey: []any{map[string]any{"BundleID": "com.test.valid"}, "not-a-dict"},
	})
	dir := filepath.Join(bad, "Library", "Preferences", "ByHost")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(dir, "com.apple.loginwindow."+talUUID+".plist")
	badBytes := []byte("not a valid plist >>>")
	if err := os.WriteFile(badPath, badBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	lostPath := writeTALPlist(t, lost, talUUID, map[string]any{talKey: "not-an-array"})

	setTALHomes(t, good)
	_, status := collectTALWithStatus(t)
	want := map[string]any{"homes_count": 1, "byhost_directories_excluded": 0, "files_emitted": 1, "entries_emitted": 2, "malformed_entries_emitted": 1, "plist_errors": 0, "plist_unparsed_count": 0, "partial": false}
	for key, value := range want {
		if status.Data[key] != value {
			t.Errorf("good home: status %s = %#v, want %#v", key, status.Data[key], value)
		}
	}

	setTALHomes(t, good, bad)
	recs, status := collectTALWithStatus(t)
	if status.Data["plist_unparsed_count"] != 1 || status.Data["plist_errors"] != 0 || status.Data["files_emitted"] != 2 || status.Data["partial"] != false {
		t.Errorf("bad home: status = %v, want plist_unparsed_count 1, plist_errors 0, files_emitted 2, not partial", status.Data)
	}
	if _, present := status.Data["source_issues"]; present {
		t.Errorf("bad home: source_issues = %v, want none", status.Data["source_issues"])
	}
	var badRec map[string]any
	for _, rec := range recs {
		if rec.SourcePath == badPath && rec.Data["record_kind"] == talKindFile {
			badRec = rec.Data
		}
	}
	if badRec == nil || badRec["plist_raw_base64"] != base64.StdEncoding.EncodeToString(badBytes) || badRec["plist_error"] == nil || badRec["evidence_partial"] != nil {
		t.Errorf("bad home: file record = %v, want plist_error, the raw bytes in plist_raw_base64 and no evidence_partial", badRec)
	}

	setTALHomes(t, lost)
	recs, status = collectTALWithStatus(t)
	if status.Data["plist_errors"] != 1 || status.Data["evidence_partial_emitted"] != 1 || status.Data["partial"] != true {
		t.Errorf("lost home: status = %v, want plist_errors 1, evidence_partial_emitted 1, partial", status.Data)
	}
	issues, _ := status.Data["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "plist" || issues[0]["path"] != lostPath {
		t.Errorf("lost home: source_issues = %v, want one plist issue for %s", issues, lostPath)
	}
	if len(recs) != 1 || recs[0].Data["evidence_partial"] != true {
		t.Errorf("lost home: records = %v, want one file record with evidence_partial", recs)
	}
}

// A home without a ByHost directory is excluded. A ByHost directory that
// cannot be listed is a failed source (OUT-7): a source_errors entry and a
// collection_error record.
func TestTALAppsRelaunchByHostDirectoryFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can list a directory with mode 0000")
	}
	empty, locked := t.TempDir(), t.TempDir()
	dir := filepath.Join(locked, "Library", "Preferences", "ByHost")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	setTALHomes(t, empty, locked)
	recs, status := collectTALWithStatus(t)
	if status.Data["byhost_directories_excluded"] != 1 || status.Data["partial"] != true {
		t.Errorf("status = %v, want byhost_directories_excluded 1 and partial", status.Data)
	}
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if len(sourceErrors) != 1 || !strings.Contains(sourceErrors[dir], "permission denied") {
		t.Errorf("status source_errors = %v, want the permission error of %s", sourceErrors, dir)
	}
	emptyByHost := filepath.Join(empty, talByHostDir)
	if len(recs) != 2 || recs[0].Data["record_kind"] != "excluded_entry" || recs[0].Data["path"] != emptyByHost ||
		recs[1].Data["record_kind"] != "collection_error" || recs[1].Data["path"] != dir || !strings.HasPrefix(recs[1].Data["error"].(string), "list: ") {
		t.Errorf("records = %v, want the excluded_entry of %s, then one collection_error for %s", recs, emptyByHost, dir)
	}
}

// A plist that becomes a symbolic link after the caller's Lstat is not a
// link by design. It gives opened_file_mismatch, which keeps
// evidence_partial (R18).
func TestClassifyTALReadSymlinkAfterLstatIsMismatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "com.apple.loginwindow."+talUUID+".plist")
	target := filepath.Join(dir, "target.plist")
	for _, p := range []string{path, target} {
		if err := os.WriteFile(p, []byte("bplist00"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	got := classifyTALRead(path, fi, safefile.ReadRegularSame)
	if !slices.Equal(got.integrityIssues, []string{"opened_file_mismatch"}) || got.err == nil || got.raw != nil {
		t.Fatalf("classifyTALRead() = %+v, want opened_file_mismatch with no bytes", got)
	}
}

// A plist that loginwindow removes after the caller's Lstat, for example
// to rename a new file over it, is not absent: it gives
// opened_file_mismatch with no bytes (R18).
func TestClassifyTALReadRemovedAfterLstatIsMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "com.apple.loginwindow."+talUUID+".plist")
	if err := os.WriteFile(path, []byte("bplist00"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	got := classifyTALRead(path, fi, safefile.ReadRegularSame)
	if !slices.Equal(got.integrityIssues, []string{"opened_file_mismatch"}) || got.err == nil || got.raw != nil || got.readFailed {
		t.Fatalf("classifyTALRead() = %+v, want opened_file_mismatch with no bytes", got)
	}
}

// A read error after some bytes keeps those bytes on the file record, with
// evidence_partial (R16).
func TestClassifyTALReadKeepsPrefixOnReadError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "com.apple.loginwindow."+talUUID+".plist")
	if err := os.WriteFile(path, []byte("bplist00"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	prefix := []byte("bplist")
	got := classifyTALRead(path, fi, func(string, os.FileInfo, int64) ([]byte, os.FileInfo, error) {
		return prefix, fi, &os.PathError{Op: "read", Path: path, Err: syscall.EIO}
	})
	if !got.readFailed || !bytes.Equal(got.raw, prefix) || !errors.Is(got.err, syscall.EIO) {
		t.Fatalf("classifyTALRead() = %+v, want a read failure that keeps the prefix", got)
	}
	data := map[string]any{}
	addTALReadFailurePrefix(data, got.raw)
	if data["plist_raw_base64"] != base64.StdEncoding.EncodeToString(prefix) || data["plist_raw_original_length"] != len(prefix) {
		t.Fatalf("plist_raw fields = %v", data)
	}
	if data["plist_raw_truncated"] != true || data["evidence_partial"] != true {
		t.Fatalf("plist_raw_truncated = %v, evidence_partial = %v, want true", data["plist_raw_truncated"], data["evidence_partial"])
	}
}

// A symbolic link plist that another link replaces after the Lstat is not
// excluded as a link: it is opened_file_mismatch.
func TestClassifyTALReadReplacedSymlinkIsMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "com.apple.loginwindow."+talUUID+".plist")
	if err := os.Symlink("first", path); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("second", path); err != nil {
		t.Fatal(err)
	}
	got := classifyTALRead(path, fi, safefile.ReadRegularSame)
	if !slices.Equal(got.integrityIssues, []string{"opened_file_mismatch"}) || got.raw != nil {
		t.Fatalf("classifyTALRead() = %+v, want opened_file_mismatch", got)
	}
}

// A read that failed on a file that is not the file of the baseline keeps
// no prefix, and a link that changed during the Readlink is
// opened_file_mismatch.
func TestClassifyTALReadMismatchOnFailedRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "com.apple.loginwindow."+talUUID+".plist")
	other := filepath.Join(dir, "other.plist")
	for _, p := range []string{path, other} {
		if err := os.WriteFile(p, []byte("bplist00"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	otherFi, err := os.Lstat(other)
	if err != nil {
		t.Fatal(err)
	}
	for name, read := range map[string]talReadFunc{
		"read error on another file": func(string, os.FileInfo, int64) ([]byte, os.FileInfo, error) {
			return []byte("bplist"), otherFi, &os.PathError{Op: "read", Path: path, Err: syscall.EIO}
		},
		"link changed": func(string, os.FileInfo, int64) ([]byte, os.FileInfo, error) {
			return nil, nil, &os.PathError{Op: "readlink", Path: path, Err: safefile.ErrLinkChanged}
		},
	} {
		got := classifyTALRead(path, fi, read)
		if !slices.Equal(got.integrityIssues, []string{"opened_file_mismatch"}) || got.raw != nil || got.readFailed {
			t.Errorf("%s: classifyTALRead() = %+v, want opened_file_mismatch with no bytes", name, got)
		}
	}
}
