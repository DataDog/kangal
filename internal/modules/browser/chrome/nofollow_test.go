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
	requireExcludedLink(t, recs, prefsPath, secretPrefs)
	var item map[string]any
	var excluded int
	for _, rec := range recs {
		switch {
		case rec.SourcePath == manifestPath && rec.Data["record_kind"] == collection.ExcludedRecordKind:
			excluded++
			if file, _ := rec.Data["file"].(map[string]any); file["symlink_target"] != secretManifest {
				t.Errorf("manifest excluded_entry = %v, want file.symlink_target %s", rec.Data, secretManifest)
			}
		case rec.SourcePath == manifestPath:
			item = rec.Data
			// The mtime of the link is not a manifest mtime, so it is not
			// the event_time.
			if !rec.EventTime.IsZero() || rec.EventTimeDesc != "unknown (manifest.json not read)" {
				t.Errorf("manifest record event_time = %v (%q), want no event_time for a manifest that is not read", rec.EventTime, rec.EventTimeDesc)
			}
		}
	}
	if excluded != 1 {
		t.Errorf("manifest excluded_entry records = %d, want 1", excluded)
	}
	if item == nil || item["manifest_excluded_reason"] != "symlink not followed" || item["evidence_partial"] != nil || item["extension_id"] != validExtID {
		t.Errorf("manifest record = %v, want the extension record with manifest_excluded_reason and no evidence_partial", item)
	}
	requireExcludedStatus(t, recs[len(recs)-1].Data, 2)
}

// TestChromeExtensionsSymlinkedDirectoriesAreNotRead checks that Kangal
// does not follow a symbolic link at the Extensions directory, at an
// extension directory or at a version directory (R18). Each link is
// excluded by design.
func TestChromeExtensionsSymlinkedDirectoriesAreNotRead(t *testing.T) {
	for _, level := range []string{"extensions", "extension", "not an extension ID", "version"} {
		t.Run(level, func(t *testing.T) {
			home := t.TempDir()
			profile := chromeProfileDir(home)
			writeFile(t, filepath.Join(profile, "Preferences"), `{"extensions":{"settings":{}}}`)
			targetDir := filepath.Join(home, "elsewhere")
			writeFile(t, filepath.Join(targetDir, validExtID, "1.0_0", "manifest.json"), `{"name":"`+secretMarker+`","version":"1"}`)
			writeFile(t, filepath.Join(targetDir, "1.0_0", "manifest.json"), `{"name":"`+secretMarker+`","version":"1"}`)
			writeFile(t, filepath.Join(targetDir, "manifest.json"), `{"name":"`+secretMarker+`","version":"1"}`)
			extDir := filepath.Join(profile, "Extensions")
			var link, target string
			switch level {
			case "extensions":
				link, target = extDir, targetDir
			case "extension":
				link, target = filepath.Join(extDir, validExtID), filepath.Join(targetDir, validExtID)
			case "not an extension ID":
				link, target = filepath.Join(extDir, "Temp"), filepath.Join(targetDir, validExtID)
			case "version":
				link, target = filepath.Join(extDir, validExtID, "1.0_0"), filepath.Join(targetDir, "1.0_0")
			}
			if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, link); err != nil {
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
			requireExcludedLink(t, recs, link, target)
			requireExcludedStatus(t, recs[len(recs)-1].Data, 1)
		})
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
	_, fi, err := readExtManifestPath(t, path)
	var truncated *browser.TruncatedError
	if !errors.As(err, &truncated) || len(truncated.Raw) != maxManifestFileBytes || truncated.Size != int64(maxManifestFileBytes+11) {
		t.Fatalf("readExtManifest error = %v, want a TruncatedError that keeps %d bytes", err, maxManifestFileBytes)
	}
	if fi == nil || fi.ModTime().IsZero() {
		t.Error("file info has no mtime, want the file mtime")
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

// TestChromeExtensionsDanglingPreferencesLink checks that a Preferences
// link whose target does not exist does not hide the profile. The link is
// excluded by design, and Kangal still collects the extensions on disk.
func TestChromeExtensionsDanglingPreferencesLink(t *testing.T) {
	home := t.TempDir()
	profile := chromeProfileDir(home)
	writeFile(t, filepath.Join(profile, "Extensions", validExtID, "1.0_0", "manifest.json"), `{"name":"OnDisk","version":"1"}`)
	prefsPath := filepath.Join(profile, "Preferences")
	missing := filepath.Join(home, "missing-prefs.json")
	if err := os.Symlink(missing, prefsPath); err != nil {
		t.Fatal(err)
	}
	useChromeHomes(t, home)

	recs, err := collectTestRecords(t, t.Context(), extensionsModule{})
	if err != nil {
		t.Fatalf("Stream = %v", err)
	}
	requireExcludedLink(t, recs, prefsPath, missing)
	var found bool
	for _, rec := range recs {
		if manifest, ok := rec.Data["manifest"].(map[string]any); ok && manifest["name"] == "OnDisk" {
			found = true
		}
	}
	if !found {
		t.Errorf("records = %v, want the on-disk extension of the profile", recs)
	}
	status := recs[len(recs)-1].Data
	requireExcludedStatus(t, status, 1)
	if status["profiles_count"] != 1 {
		t.Errorf("profiles_count = %v, want 1", status["profiles_count"])
	}
}

// TestChromeExtensionsDirectorySwappedAfterLstat checks that an Extensions,
// extension or version directory that a symbolic link replaces after the
// Lstat is not followed (R18). The replacement is a failed item or source
// with opened_file_mismatch, which sets partial, and no byte of the link
// target is in the output.
func TestChromeExtensionsDirectorySwappedAfterLstat(t *testing.T) {
	for _, level := range []string{"extensions", "extension", "version"} {
		t.Run(level, func(t *testing.T) {
			home := t.TempDir()
			profile := chromeProfileDir(home)
			writeFile(t, filepath.Join(profile, "Preferences"), `{"extensions":{"settings":{}}}`)
			extDir := filepath.Join(profile, "Extensions")
			writeFile(t, filepath.Join(extDir, validExtID, "1.0_0", "manifest.json"), `{"name":"Original","version":"1"}`)
			targetDir := filepath.Join(home, "elsewhere")
			writeFile(t, filepath.Join(targetDir, validExtID, "1.0_0", "manifest.json"), `{"name":"`+secretMarker+`","version":"1"}`)
			var swap, target string
			switch level {
			case "extensions":
				swap, target = extDir, targetDir
			case "extension":
				swap, target = filepath.Join(extDir, validExtID), filepath.Join(targetDir, validExtID)
			case "version":
				swap, target = filepath.Join(extDir, validExtID, "1.0_0"), filepath.Join(targetDir, validExtID, "1.0_0")
			}
			original := testAfterDirLstat
			t.Cleanup(func() { testAfterDirLstat = original })
			testAfterDirLstat = func(path string) {
				if path != swap {
					return
				}
				if err := os.Rename(swap, swap+".moved"); err != nil {
					t.Error(err)
				}
				if err := os.Symlink(target, swap); err != nil {
					t.Error(err)
				}
			}
			useChromeHomes(t, home)

			recs, err := collectTestRecords(t, t.Context(), extensionsModule{})
			if err != nil {
				t.Fatalf("Stream = %v", err)
			}
			if text := recordsJSON(t, recs); strings.Contains(text, secretMarker) {
				t.Fatalf("the output has the bytes of a swapped-in directory: %s", text)
			}
			if text := recordsJSON(t, recs); !strings.Contains(text, "opened_file_mismatch") {
				t.Errorf("records = %s, want an opened_file_mismatch failure", text)
			}
			if status := recs[len(recs)-1].Data; status["partial"] != true || status[browser.SymlinksExcludedCounter] != 0 {
				t.Errorf("status = %v, want partial true and no excluded link", status)
			}
		})
	}
}

// TestChromeExtensionsVerifiedContentsLinkIsNotFollowed checks that a
// symbolic link at _metadata or at _metadata/verified_contents.json is not
// followed (R18). A link must not give has_verified_contents true: the
// record has verified_contents_note "symbolic_link", and the link becomes
// an excluded_entry record.
func TestChromeExtensionsVerifiedContentsLinkIsNotFollowed(t *testing.T) {
	for _, level := range []string{"_metadata", "verified_contents.json"} {
		t.Run(level, func(t *testing.T) {
			prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"from_webstore":true}}}}`
			home, profile := setupProfile(t, prefs, false)
			versionDir := filepath.Join(profile, "Extensions", validExtID, "2.0_0")
			targetMeta := filepath.Join(home, "other-extension", "_metadata")
			writeFile(t, filepath.Join(targetMeta, "verified_contents.json"), `{}`)
			var link, target string
			switch level {
			case "_metadata":
				link, target = filepath.Join(versionDir, "_metadata"), targetMeta
			case "verified_contents.json":
				if err := os.MkdirAll(filepath.Join(versionDir, "_metadata"), 0o755); err != nil {
					t.Fatal(err)
				}
				link = filepath.Join(versionDir, "_metadata", "verified_contents.json")
				target = filepath.Join(targetMeta, "verified_contents.json")
			}
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			useChromeHomes(t, home)

			recs, err := collectTestRecords(t, t.Context(), extensionsModule{})
			if err != nil {
				t.Fatalf("Stream = %v", err)
			}
			requireExcludedLink(t, recs, link, target)
			var item map[string]any
			for _, rec := range recs {
				if rec.Data["extension_id"] == validExtID && rec.Data["record_kind"] == nil {
					item = rec.Data
				}
			}
			if item == nil {
				t.Fatalf("no extension record in %v", recs)
			}
			if item["has_verified_contents"] != false || item["verified_contents_note"] != "symbolic_link" {
				t.Errorf("extension record has_verified_contents = %v, verified_contents_note = %v, want false and %q", item["has_verified_contents"], item["verified_contents_note"], "symbolic_link")
			}
			requireExcludedStatus(t, recs[len(recs)-1].Data, 1)
		})
	}
}

// TestChromeExtensionsMetadataSwappedAfterLstat checks that a _metadata
// directory that a symbolic link replaces after the Lstat is a failed
// source with opened_file_mismatch, which sets partial. The extension
// record keeps the stat error.
func TestChromeExtensionsMetadataSwappedAfterLstat(t *testing.T) {
	prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"from_webstore":true}}}}`
	home, profile := setupProfile(t, prefs, true)
	metaDir := filepath.Join(profile, "Extensions", validExtID, "2.0_0", "_metadata")
	targetMeta := filepath.Join(home, "other-extension", "_metadata")
	writeFile(t, filepath.Join(targetMeta, "verified_contents.json"), `{}`)
	original := testAfterDirLstat
	t.Cleanup(func() { testAfterDirLstat = original })
	testAfterDirLstat = func(path string) {
		if path != metaDir {
			return
		}
		if err := os.Rename(metaDir, metaDir+".moved"); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(targetMeta, metaDir); err != nil {
			t.Error(err)
		}
	}
	useChromeHomes(t, home)

	recs, err := collectTestRecords(t, t.Context(), extensionsModule{})
	if err != nil {
		t.Fatalf("Stream = %v", err)
	}
	var item map[string]any
	for _, rec := range recs {
		if rec.Data["extension_id"] == validExtID && rec.Data["record_kind"] == nil {
			item = rec.Data
		}
	}
	if item == nil || item["has_verified_contents"] != false || item["verified_contents_note"] != "stat_error" {
		t.Errorf("extension record = %v, want has_verified_contents false and verified_contents_note stat_error", item)
	}
	if text := recordsJSON(t, recs); !strings.Contains(text, "opened_file_mismatch") {
		t.Errorf("records = %s, want an opened_file_mismatch failure", text)
	}
	if status := recs[len(recs)-1].Data; status["partial"] != true {
		t.Errorf("status = %v, want partial true", status)
	}
}

// TestChromeExtensionsLinkedDirectoryKeepsPreferences checks that an
// extension whose files are behind an excluded symbolic link still gives
// its Preferences record, and that the record does not claim that the
// extension has no on-disk files.
func TestChromeExtensionsLinkedDirectoryKeepsPreferences(t *testing.T) {
	for _, level := range []string{"extensions", "extension", "version"} {
		t.Run(level, func(t *testing.T) {
			home := t.TempDir()
			profile := chromeProfileDir(home)
			writeFile(t, filepath.Join(profile, "Preferences"), `{"extensions":{"settings":{"`+validExtID+`":{"state":1,"from_webstore":true}}}}`)
			targetDir := filepath.Join(home, "elsewhere")
			writeFile(t, filepath.Join(targetDir, validExtID, "1.0_0", "manifest.json"), `{"name":"x","version":"1"}`)
			extDir := filepath.Join(profile, "Extensions")
			var link, target string
			switch level {
			case "extensions":
				link, target = extDir, targetDir
			case "extension":
				link, target = filepath.Join(extDir, validExtID), filepath.Join(targetDir, validExtID)
			case "version":
				link, target = filepath.Join(extDir, validExtID, "1.0_0"), filepath.Join(targetDir, validExtID, "1.0_0")
			}
			if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			useChromeHomes(t, home)

			recs, err := collectTestRecords(t, t.Context(), extensionsModule{})
			if err != nil {
				t.Fatalf("Stream = %v", err)
			}
			var item map[string]any
			for _, rec := range recs {
				if rec.Data["extension_id"] == validExtID && rec.Data["record_kind"] == nil {
					item = rec.Data
				}
			}
			if item == nil || item["state"] != 1 {
				t.Fatalf("records = %v, want the Preferences record of the extension", recs)
			}
			if _, ok := item["has_on_disk_files"]; ok || item["manifest_excluded_reason"] != browser.SymlinkExcludedReason || item["verified_contents_note"] != "symbolic_link" {
				t.Errorf("extension record = %v, want no has_on_disk_files, manifest_excluded_reason %q and verified_contents_note symbolic_link", item, browser.SymlinkExcludedReason)
			}
			requireExcludedLink(t, recs, link, target)
		})
	}
}
