// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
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

func TestSafariDownloadsDecodeFailureIsFailedSource(t *testing.T) {
	home := t.TempDir()
	path := writeSafariFile(t, home, "Safari/Downloads.plist", "not a plist \x00\x01")
	withSafariHomes(t, home)

	recs, status := collectValid(t, downloadsModule{})
	checkFailedSource(t, recs, status, path, "decode")
	if status["metadata_emitted"] != 1 || len(recs) != 2 {
		t.Errorf("metadata_emitted = %v with %d data records, want 1 metadata record and 1 collection_error", status["metadata_emitted"], len(recs))
	}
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

func TestSafariExtensionsDecodeFailureIsFailedSource(t *testing.T) {
	home := t.TempDir()
	path := writeSafariFile(t, home, "Safari/Extensions/Extensions.plist", "not a plist \x00\x01")
	withSafariHomes(t, home)

	recs, status := collectValid(t, extensionsModule{})
	// The directory listing still shows Extensions.plist.
	if status["directory_entries_emitted"] != 1 {
		t.Errorf("directory_entries_emitted = %v, want 1", status["directory_entries_emitted"])
	}
	checkFailedSource(t, recs, status, path, "decode")
}

func TestSafariNotificationsQueryFailureIsFailedSource(t *testing.T) {
	home := t.TempDir()
	path := writeSafariFile(t, home, "Safari/PerSitePreferences.db", "this is not a SQLite database, and it is long enough to fail the header check")
	withSafariHomes(t, home)

	recs, status := collectValid(t, notificationsModule{})
	checkFailedSource(t, recs, status, path, "query")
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
