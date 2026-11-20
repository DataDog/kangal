// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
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
// decode counts in plist_errors, adds an issue and sets partial. A
// malformed entry keeps its raw value, so it does not set partial.
func TestTALAppsRelaunchStatusCounters(t *testing.T) {
	good, bad := t.TempDir(), t.TempDir()
	writeTALPlist(t, good, talUUID, map[string]any{
		talKey: []any{map[string]any{"BundleID": "com.test.valid"}, "not-a-dict"},
	})
	dir := filepath.Join(bad, "Library", "Preferences", "ByHost")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(dir, "com.apple.loginwindow."+talUUID+".plist")
	if err := os.WriteFile(badPath, []byte("not a valid plist >>>"), 0o644); err != nil {
		t.Fatal(err)
	}

	setTALHomes(t, good)
	_, status := collectTALWithStatus(t)
	want := map[string]any{"homes_count": 1, "byhost_directories_excluded": 0, "files_emitted": 1, "entries_emitted": 2, "malformed_entries_emitted": 1, "plist_errors": 0, "partial": false}
	for key, value := range want {
		if status.Data[key] != value {
			t.Errorf("good home: status %s = %#v, want %#v", key, status.Data[key], value)
		}
	}

	setTALHomes(t, good, bad)
	_, status = collectTALWithStatus(t)
	if status.Data["plist_errors"] != 1 || status.Data["files_emitted"] != 2 || status.Data["partial"] != true {
		t.Errorf("bad home: status = %v, want plist_errors 1, files_emitted 2, partial", status.Data)
	}
	issues, _ := status.Data["source_issues"].([]map[string]any)
	if len(issues) != 1 || issues[0]["kind"] != "plist" || issues[0]["path"] != badPath {
		t.Errorf("bad home: source_issues = %v, want one plist issue for %s", issues, badPath)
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
	if len(recs) != 1 || recs[0].Data["record_kind"] != "collection_error" || recs[0].Data["path"] != dir {
		t.Errorf("records = %v, want one collection_error for %s", recs, dir)
	}
}
