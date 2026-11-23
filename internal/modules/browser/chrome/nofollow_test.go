// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/modules/browser"
	"github.com/DataDog/kangal/internal/types"
)

// secretMarker is in the files that the symbolic links point to. It must
// not appear in any record.
const secretMarker = "ROOT-ONLY-SECRET-7f3a"

// chromeProfileDir returns the Default profile directory under home.
func chromeProfileDir(home string) string {
	return filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default")
}

// recordsJSON returns the JSON text of recs.
func recordsJSON(t *testing.T, recs []types.Record) string {
	t.Helper()
	raw, err := json.Marshal(recs)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestChromeExtensionsSymlinkedFilesAreNotRead checks that Kangal does not
// follow a symbolic link at Preferences or at manifest.json (R18). The
// bytes of the link targets must not be in the output, also not through
// the profile metadata of the records.
func TestChromeExtensionsSymlinkedFilesAreNotRead(t *testing.T) {
	home := t.TempDir()
	profile := chromeProfileDir(home)
	secretPrefs := filepath.Join(home, "secret-prefs.json")
	writeFile(t, secretPrefs, `{"profile":{"name":"`+secretMarker+`"},"account_info":[{"email":"`+secretMarker+`@example.com"}],"extensions":{"settings":{}}}`)
	secretManifest := filepath.Join(home, "secret-manifest.json")
	writeFile(t, secretManifest, `{"name":"`+secretMarker+`","version":"1"}`)
	versionDir := filepath.Join(profile, "Extensions", validExtID, "1.0_0")
	if err := os.MkdirAll(versionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	prefsPath := filepath.Join(profile, "Preferences")
	manifestPath := filepath.Join(versionDir, "manifest.json")
	if err := os.Symlink(secretPrefs, prefsPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretManifest, manifestPath); err != nil {
		t.Fatal(err)
	}
	useChromeHomes(t, home)

	recs, err := collectTestRecords(t, t.Context(), extensionsModule{})
	if err != nil {
		t.Fatalf("Stream = %v", err)
	}
	if text := recordsJSON(t, recs); strings.Contains(text, secretMarker) {
		t.Fatalf("the output has the bytes of a symbolic link target: %s", text)
	}
	status := recs[len(recs)-1].Data
	if !strings.Contains(sourceErrorFor(status, prefsPath), "symbolic link") {
		t.Errorf("source_errors = %v, want an entry for %s that names the symbolic link", status["source_errors"], prefsPath)
	}
	var item map[string]any
	for _, rec := range recs {
		if rec.SourcePath == manifestPath {
			item = rec.Data
		}
	}
	manifestErr, _ := item["manifest_error"].(string)
	if item == nil || !strings.Contains(manifestErr, "symbolic link") || item["evidence_partial"] != true {
		t.Errorf("manifest record = %v, want manifest_error for the symbolic link and evidence_partial", item)
	}
}

// TestChromeExtensionsFIFOManifestDoesNotBlock checks that a FIFO at
// manifest.json is not read and does not block the module (R18).
func TestChromeExtensionsFIFOManifestDoesNotBlock(t *testing.T) {
	home := t.TempDir()
	profile := chromeProfileDir(home)
	writeFile(t, filepath.Join(profile, "Preferences"), `{"extensions":{"settings":{}}}`)
	versionDir := filepath.Join(profile, "Extensions", validExtID, "1.0_0")
	if err := os.MkdirAll(versionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(versionDir, "manifest.json")
	if err := unix.Mkfifo(manifestPath, 0o644); err != nil {
		t.Fatal(err)
	}
	useChromeHomes(t, home)

	// The goroutine must not call t.Fatal, so it sends the records and the
	// error back, and the test goroutine checks them.
	type result struct {
		recs []types.Record
		err  error
	}
	run := newTestCollectionRun(t, extensionsModule{})
	done := make(chan result, 1)
	go func() {
		var recs []types.Record
		err := extensionsModule{}.Stream(t.Context(), run, func(rec types.Record) error {
			recs = append(recs, rec)
			return nil
		})
		done <- result{recs: recs, err: err}
	}()
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("Stream = %v", res.err)
		}
		if verr := statustest.Validate(res.recs); verr != nil {
			t.Errorf("status record: %v", verr)
		}
		recs := res.recs
		if n := len(recs); n > 0 && recs[n-1].Data["record_kind"] == collection.StatusRecordKind {
			recs = recs[:n-1]
		}
		var manifestErr string
		if len(recs) == 1 {
			manifestErr, _ = recs[0].Data["manifest_error"].(string)
		}
		if len(recs) != 1 || !strings.Contains(manifestErr, "not a regular file") {
			t.Errorf("records = %v, want one record with a manifest_error for the FIFO", recs)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the module blocked on a FIFO manifest.json")
	}
}

// TestReadExtManifestKeepsPrefixOfLargeFile checks that readExtManifest
// reads at most maxManifestFileBytes and keeps the bytes it read.
func TestReadExtManifestKeepsPrefixOfLargeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manifest.json")
	writeFile(t, path, `{"name":"`+strings.Repeat("a", maxManifestFileBytes)+`"}`)
	_, mtime, err := readExtManifest(path)
	var truncated *browser.TruncatedError
	if !errors.As(err, &truncated) || len(truncated.Raw) != maxManifestFileBytes || truncated.Size != int64(maxManifestFileBytes+11) {
		t.Fatalf("readExtManifest error = %v, want a TruncatedError that keeps %d bytes", err, maxManifestFileBytes)
	}
	if mtime.IsZero() {
		t.Error("mtime is zero, want the file mtime")
	}
}

// TestChromeExtensionsLargePreferencesKeepsPrefix checks that a Preferences
// file larger than the read limit gives a preferences_file record that
// keeps the bytes read, with evidence_partial (R11, R16).
func TestChromeExtensionsLargePreferencesKeepsPrefix(t *testing.T) {
	home := t.TempDir()
	prefsPath := filepath.Join(chromeProfileDir(home), "Preferences")
	writeFile(t, prefsPath, `{"x":"`+strings.Repeat("a", maxPrefsFileSize)+`"}`)
	useChromeHomes(t, home)

	recs, err := collectTestRecords(t, t.Context(), extensionsModule{})
	if err != nil {
		t.Fatalf("Stream = %v", err)
	}
	var rec map[string]any
	for _, r := range recs {
		if r.Data["record_kind"] == "preferences_file" {
			rec = r.Data
		}
	}
	if rec == nil || rec["preferences_truncated"] != true || rec["preferences_original_length"] != maxPrefsFileSize ||
		rec["preferences_file_size"] != int64(maxPrefsFileSize+8) || rec["evidence_partial"] != true {
		t.Fatalf("preferences_file record = %v, want the kept prefix with preferences_truncated and evidence_partial", keysOf(rec))
	}
	if status := recs[len(recs)-1].Data; status["partial"] != true {
		t.Errorf("partial = %v, want true", status["partial"])
	}
}

// keysOf returns data without the base64 value, for short failure text.
func keysOf(data map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range data {
		if !strings.HasSuffix(k, "_base64") {
			out[k] = v
		}
	}
	return out
}
