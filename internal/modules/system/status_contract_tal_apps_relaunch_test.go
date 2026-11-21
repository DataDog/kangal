// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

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
