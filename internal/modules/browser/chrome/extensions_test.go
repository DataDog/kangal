// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/modules/browser"
	"github.com/DataDog/kangal/internal/types"
)

// validExtID is a known valid Chrome extension ID (Google Wallet, 32 chars, a–p only).
const validExtID = "nmmhkkegccagdldgiimedpiccmgmieda"

func TestIsExtensionID(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{"valid all-a", strings.Repeat("a", 32), true},
		{"valid all-p", strings.Repeat("p", 32), true},
		{"valid real ID", validExtID, true},
		{"too short", strings.Repeat("a", 31), false},
		{"too long", strings.Repeat("a", 33), false},
		{"empty", "", false},
		{"contains q", strings.Repeat("a", 31) + "q", false},
		{"contains uppercase", "A" + strings.Repeat("a", 31), false},
		{"contains digit", "1" + strings.Repeat("a", 31), false},
		{"contains space", " " + strings.Repeat("a", 31), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isExtensionID(tt.input); got != tt.want {
				t.Errorf("isExtensionID(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestChromeTimeToUTC(t *testing.T) {
	tests := []struct {
		name   string
		micros int64
		want   time.Time
	}{
		{
			name:   "chrome epoch",
			micros: 0,
			want:   time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC),
		},
		{
			name:   "unix epoch",
			micros: chromeToUnixEpochOffset * 1_000_000,
			want:   time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC),
		},
		{
			name:   "one microsecond past unix epoch",
			micros: chromeToUnixEpochOffset*1_000_000 + 1,
			want:   time.Date(1970, 1, 1, 0, 0, 0, 1_000, time.UTC), // 1000 ns = 1 µs
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := chromeTimeToUTC(tt.micros)
			if !got.Equal(tt.want) {
				t.Errorf("chromeTimeToUTC(%d) = %v, want %v", tt.micros, got, tt.want)
			}
			if got.Location() != time.UTC {
				t.Errorf("chromeTimeToUTC(%d) location = %v, want UTC", tt.micros, got.Location())
			}
		})
	}
}

func TestDecodeDisableReasons(t *testing.T) {
	tests := []struct {
		name string
		n    int
		want []string
	}{
		{"zero", 0, []string{}},
		{"user_action", 1, []string{"user_action"}},
		{"permissions_increase", 2, []string{"permissions_increase"}},
		{"multi", 3, []string{"user_action", "permissions_increase"}},
		{"not_verified", 1 << 8, []string{"not_verified"}},
		{"corrupted", 1 << 10, []string{"corrupted"}},
		{"blocked_by_policy", 1 << 16, []string{"blocked_by_policy"}},
		{"removed bit decoded by name", 1 << 17, []string{"blocked_mature_removed"}},
		{"unknown bit", 1 << 27, []string{"bit27"}},
		{"mixed known+unknown", (1 << 0) | (1 << 27), []string{"user_action", "bit27"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := decodeDisableReasons(tt.n)
			if len(got) != len(tt.want) {
				t.Fatalf("decodeDisableReasons(%d) = %v, want %v", tt.n, got, tt.want)
			}
			for i, w := range tt.want {
				if got[i] != w {
					t.Errorf("decodeDisableReasons(%d)[%d] = %q, want %q", tt.n, i, got[i], w)
				}
			}
		})
	}
}

func TestReadExtManifest(t *testing.T) {
	t.Run("valid manifest", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "manifest.json")
		if err := os.WriteFile(path, []byte(`{"name":"My Extension","version":"1.2.3","manifest_version":3}`), 0o644); err != nil {
			t.Fatal(err)
		}
		got, fi, err := readExtManifestPath(t, path)
		if err != nil {
			t.Fatalf("readExtManifest: %v", err)
		}
		if got["name"] != "My Extension" {
			t.Errorf("name = %v, want %q", got["name"], "My Extension")
		}
		if fi == nil || !fi.Mode().IsRegular() || fi.ModTime().IsZero() {
			t.Errorf("file info = %v, want the info of the regular manifest", fi)
		}
	})

	t.Run("file not found", func(t *testing.T) {
		_, _, err := readExtManifestPath(t, filepath.Join(t.TempDir(), "manifest.json"))
		if err == nil {
			t.Error("expected error, got nil")
		}
	})

	t.Run("invalid JSON", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "manifest.json")
		if err := os.WriteFile(path, []byte("{broken"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, _, err := readExtManifestPath(t, path)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !strings.Contains(err.Error(), "failed to parse manifest.json") {
			t.Errorf("error = %q, want to contain %q", err.Error(), "failed to parse manifest.json")
		}
		var unparsed *browser.UnparsedError
		if !errors.As(err, &unparsed) || string(unparsed.Raw) != "{broken" {
			t.Errorf("error = %#v, want an UnparsedError that keeps the bytes", err)
		}
	})
}

// TestReadPreferencesAndExtractSettings tests the two-step Preferences parse API.
func TestReadPreferencesAndExtractSettings(t *testing.T) {
	t.Run("valid settings", func(t *testing.T) {
		dir := t.TempDir()
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"install_time":"13375694621000000","state":1,"from_webstore":true}}}}`
		if err := os.WriteFile(filepath.Join(dir, "Preferences"), []byte(prefs), 0o644); err != nil {
			t.Fatal(err)
		}
		raw, _, err := readPreferences(dir)
		if err != nil || raw == nil {
			t.Fatalf("readPreferences = %v, %v; want a map and no error", raw, err)
		}
		got := extractExtensionSettings(raw)
		if got[validExtID] == nil {
			t.Fatalf("settings[%q] = nil, want non-nil", validExtID)
		}
		if got[validExtID]["state"] != float64(1) {
			t.Errorf("state = %v, want 1", got[validExtID]["state"])
		}
		if got[validExtID]["from_webstore"] != true {
			t.Errorf("from_webstore = %v, want true", got[validExtID]["from_webstore"])
		}
	})

	t.Run("file not found", func(t *testing.T) {
		raw, _, err := readPreferences(t.TempDir())
		if raw != nil {
			t.Errorf("readPreferences returned non-nil for missing file")
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("readPreferences error = %v, want os.ErrNotExist", err)
		}
		got := extractExtensionSettings(raw)
		if len(got) != 0 {
			t.Errorf("extractExtensionSettings(nil) returned %d entries, want 0", len(got))
		}
	})

	t.Run("malformed JSON", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "Preferences"), []byte("{broken"), 0o644); err != nil {
			t.Fatal(err)
		}
		raw, _, err := readPreferences(dir)
		if raw != nil {
			t.Errorf("readPreferences returned non-nil for malformed JSON")
		}
		var unparsed *browser.UnparsedError
		if !errors.As(err, &unparsed) || string(unparsed.Raw) != "{broken" {
			t.Errorf("readPreferences error = %#v, want an UnparsedError that keeps the bytes", err)
		}
		if got := extractExtensionSettings(raw); len(got) != 0 {
			t.Errorf("got %v, want empty", got)
		}
	})

	t.Run("no extensions key", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "Preferences"), []byte(`{"profile":{"name":"Default"}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		raw, _, _ := readPreferences(dir)
		if got := extractExtensionSettings(raw); len(got) != 0 {
			t.Errorf("got %d entries, want 0", len(got))
		}
	})

	t.Run("no settings key", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "Preferences"), []byte(`{"extensions":{}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		raw, _, _ := readPreferences(dir)
		if got := extractExtensionSettings(raw); len(got) != 0 {
			t.Errorf("got %d entries, want 0", len(got))
		}
	})
}

// setupProfile creates a minimal Chrome profile directory tree for testing.
// If withVerifiedContents is true, the _metadata/verified_contents.json file is created.
func setupProfile(t *testing.T, prefs string, withVerifiedContents bool) (homeDir string, profilePath string) {
	t.Helper()
	dir := t.TempDir()
	profilePath = filepath.Join(dir, "Library", "Application Support", "Google", "Chrome", "Default")
	versionDir := filepath.Join(profilePath, "Extensions", validExtID, "2.0_0")
	if err := os.MkdirAll(versionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if withVerifiedContents {
		metaDir := filepath.Join(versionDir, "_metadata")
		if err := os.MkdirAll(metaDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(metaDir, "verified_contents.json"), []byte(`{}`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(versionDir, "manifest.json"),
		[]byte(`{"name":"T","version":"2.0","manifest_version":3}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profilePath, "Preferences"), []byte(prefs), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, profilePath
}

func TestExtensionsFixture(t *testing.T) {
	dir := t.TempDir()
	profilePath := filepath.Join(dir, "Library", "Application Support", "Google", "Chrome", "Default")
	manifestDir := filepath.Join(profilePath, "Extensions", validExtID, "1.0_0")
	if err := os.MkdirAll(manifestDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(manifestDir, "manifest.json"),
		[]byte(`{"name":"Test Extension","version":"1.0","manifest_version":3}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profilePath, "Preferences"),
		[]byte(`{"extensions":{"settings":{"`+validExtID+`":{"state":1,"from_webstore":true}}}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	old := chromeHomesOverride
	chromeHomesOverride = dir
	t.Cleanup(func() { chromeHomesOverride = old })
	recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	data := recs[0].Data
	if data["extension_id"] != validExtID {
		t.Errorf("extension_id = %v, want %q", data["extension_id"], validExtID)
	}
	if data["from_webstore"] != true {
		t.Errorf("from_webstore = %v, want true", data["from_webstore"])
	}
	if data["state"] != 1 {
		t.Errorf("state = %v, want 1", data["state"])
	}
	if data["has_on_disk_files"] != true {
		t.Errorf("has_on_disk_files = %v, want true", data["has_on_disk_files"])
	}
	// event_time_reliable: no install_time in prefs, so falls back to mtime.
	if data["event_time_reliable"] != false {
		t.Errorf("event_time_reliable = %v, want false", data["event_time_reliable"])
	}
	// has_verified_contents: no _metadata dir in fixture.
	if data["has_verified_contents"] != false {
		t.Errorf("has_verified_contents = %v, want false", data["has_verified_contents"])
	}
}

func TestExtensionsNewFields(t *testing.T) {
	t.Run("disable_reasons present and decoded", func(t *testing.T) {
		// disable_reasons=3 → user_action (bit0) + permissions_increase (bit1)
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":0,"disable_reasons":3}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if recs[0].Data["disable_reasons"] != 3 {
			t.Errorf("disable_reasons = %v, want 3", recs[0].Data["disable_reasons"])
		}
		decoded, ok := recs[0].Data["disable_reasons_decoded"].([]string)
		if !ok || len(decoded) != 2 {
			t.Errorf("disable_reasons_decoded = %v, want [user_action permissions_increase]", recs[0].Data["disable_reasons_decoded"])
		}
	})

	t.Run("disable_reasons absent", func(t *testing.T) {
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if _, ok := recs[0].Data["disable_reasons"]; ok {
			t.Errorf("disable_reasons present but should be absent")
		}
		if _, ok := recs[0].Data["disable_reasons_decoded"]; ok {
			t.Errorf("disable_reasons_decoded present but should be absent")
		}
	})

	t.Run("location decoded to name", func(t *testing.T) {
		// location=4 → UNPACKED
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"location":4}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if recs[0].Data["location"] != 4 {
			t.Errorf("location = %v, want 4", recs[0].Data["location"])
		}
		if recs[0].Data["location_name"] != "UNPACKED" {
			t.Errorf("location_name = %v, want %q", recs[0].Data["location_name"], "UNPACKED")
		}
	})

	t.Run("last_update_time captured with value and formatted", func(t *testing.T) {
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"install_time":"13375694621000000","last_update_time":"13375694622000000"}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		data := recs[0].Data

		// install_time: structured {value, formatted}
		it, ok := data["install_time"].(map[string]any)
		if !ok {
			t.Fatalf("install_time not a map: %T", data["install_time"])
		}
		if it["value"] != "13375694621000000" {
			t.Errorf("install_time.value = %v, want %q", it["value"], "13375694621000000")
		}
		if it["formatted"] == "" {
			t.Error("install_time.formatted is empty")
		}

		// last_update_time: structured {value, formatted}
		lut, ok := data["last_update_time"].(map[string]any)
		if !ok {
			t.Fatalf("last_update_time not a map: %T", data["last_update_time"])
		}
		if lut["value"] != "13375694622000000" {
			t.Errorf("last_update_time.value = %v, want %q", lut["value"], "13375694622000000")
		}
		if lut["formatted"] == "" {
			t.Error("last_update_time.formatted is empty")
		}
		// The two formatted timestamps should differ.
		if it["formatted"] == lut["formatted"] {
			t.Errorf("install_time.formatted == last_update_time.formatted, want them to differ")
		}
	})

	t.Run("active_permissions captured", func(t *testing.T) {
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"active_permissions":{"api":["tabs","storage"],"manifest_permissions":[]}}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		ap, ok := recs[0].Data["active_permissions"].(map[string]any)
		if !ok {
			t.Fatalf("active_permissions not a map: %T", recs[0].Data["active_permissions"])
		}
		if ap["api"] == nil {
			t.Error("active_permissions.api is nil")
		}
	})

	t.Run("granted_permissions captured", func(t *testing.T) {
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"granted_permissions":{"api":["tabs"],"scriptable_host":["https://*.example.com/*"]}}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		gp, ok := recs[0].Data["granted_permissions"].(map[string]any)
		if !ok {
			t.Fatalf("granted_permissions not a map: %T", recs[0].Data["granted_permissions"])
		}
		if gp["scriptable_host"] == nil {
			t.Error("granted_permissions.scriptable_host is nil")
		}
	})

	t.Run("prefs_manifest present and matches on-disk", func(t *testing.T) {
		// Preferences manifest matches manifest.json exactly.
		onDiskManifest := `{"manifest_version":3,"name":"T","version":"2.0"}`
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"manifest":` + onDiskManifest + `}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if recs[0].Data["prefs_manifest"] == nil {
			t.Error("prefs_manifest absent, want non-nil")
		}
		if recs[0].Data["manifest_prefs_match"] != true {
			t.Errorf("manifest_prefs_match = %v, want true", recs[0].Data["manifest_prefs_match"])
		}
	})

	t.Run("prefs_manifest mismatch detected", func(t *testing.T) {
		// Preferences manifest differs from manifest.json (e.g., name field changed on disk).
		// setupProfile writes manifest.json with name="T"; Preferences stores name="Different".
		prefsManifest := `{"manifest_version":3,"name":"Different","version":"2.0"}`
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"manifest":` + prefsManifest + `}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if recs[0].Data["manifest_prefs_match"] != false {
			t.Errorf("manifest_prefs_match = %v, want false", recs[0].Data["manifest_prefs_match"])
		}
	})

	t.Run("prefs_manifest absent when no manifest in prefs", func(t *testing.T) {
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if _, ok := recs[0].Data["prefs_manifest"]; ok {
			t.Error("prefs_manifest present but should be absent")
		}
		if _, ok := recs[0].Data["manifest_prefs_match"]; ok {
			t.Error("manifest_prefs_match present but should be absent")
		}
	})

	t.Run("has_verified_contents true", func(t *testing.T) {
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"from_webstore":true}}}}`
		dir, _ := setupProfile(t, prefs, true)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		data := recs[0].Data
		if data["has_verified_contents"] != true {
			t.Errorf("has_verified_contents = %v, want true", data["has_verified_contents"])
		}
		if _, ok := data["verified_contents_note"]; ok {
			t.Errorf("verified_contents_note present but should be absent when has_verified_contents=true")
		}
	})

	t.Run("has_verified_contents false from_webstore → absent_suspicious", func(t *testing.T) {
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"from_webstore":true,"location":2}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		data := recs[0].Data
		if data["has_verified_contents"] != false {
			t.Errorf("has_verified_contents = %v, want false", data["has_verified_contents"])
		}
		if data["verified_contents_note"] != "absent_suspicious" {
			t.Errorf("verified_contents_note = %v, want %q", data["verified_contents_note"], "absent_suspicious")
		}
	})

	t.Run("has_verified_contents false location=4 → absent_expected", func(t *testing.T) {
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"from_webstore":false,"location":4}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		data := recs[0].Data
		if data["has_verified_contents"] != false {
			t.Errorf("has_verified_contents = %v, want false", data["has_verified_contents"])
		}
		if data["verified_contents_note"] != "absent_expected" {
			t.Errorf("verified_contents_note = %v, want %q", data["verified_contents_note"], "absent_expected")
		}
	})

	t.Run("has_verified_contents false location=8 → absent_expected", func(t *testing.T) {
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"location":8}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if recs[0].Data["verified_contents_note"] != "absent_expected" {
			t.Errorf("verified_contents_note = %v, want %q", recs[0].Data["verified_contents_note"], "absent_expected")
		}
	})

	t.Run("has_verified_contents false location=1 from_webstore=false → absent_suspicious", func(t *testing.T) {
		// loc=1 (INTERNAL) alone triggers absent_suspicious.
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"from_webstore":false,"location":1}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if recs[0].Data["verified_contents_note"] != "absent_suspicious" {
			t.Errorf("verified_contents_note = %v, want %q", recs[0].Data["verified_contents_note"], "absent_suspicious")
		}
	})

	t.Run("has_verified_contents false location=2 from_webstore=false → absent_expected", func(t *testing.T) {
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"from_webstore":false,"location":2}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if recs[0].Data["verified_contents_note"] != "absent_expected" {
			t.Errorf("verified_contents_note = %v, want %q", recs[0].Data["verified_contents_note"], "absent_expected")
		}
	})

	t.Run("has_verified_contents false location=7 from_webstore=true → absent_suspicious", func(t *testing.T) {
		// from_webstore=true takes priority over location for suspicion assessment.
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"from_webstore":true,"location":7}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if recs[0].Data["verified_contents_note"] != "absent_suspicious" {
			t.Errorf("verified_contents_note = %v, want %q", recs[0].Data["verified_contents_note"], "absent_suspicious")
		}
	})

	t.Run("has_verified_contents false no prefs context → absent", func(t *testing.T) {
		// Preferences exists (required for profile detection) but contains no extension
		// settings for this ID — simulates an extension not tracked in Preferences.
		dir := t.TempDir()
		profilePath := filepath.Join(dir, "Library", "Application Support", "Google", "Chrome", "Default")
		versionDir := filepath.Join(profilePath, "Extensions", validExtID, "2.0_0")
		if err := os.MkdirAll(versionDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(versionDir, "manifest.json"),
			[]byte(`{"name":"T","version":"2.0","manifest_version":3}`), 0o644); err != nil {
			t.Fatal(err)
		}
		// Empty Preferences — no extension entry, but file exists for profile detection.
		if err := os.WriteFile(filepath.Join(profilePath, "Preferences"), []byte(`{}`), 0o644); err != nil {
			t.Fatal(err)
		}
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if recs[0].Data["verified_contents_note"] != "absent" {
			t.Errorf("verified_contents_note = %v, want %q", recs[0].Data["verified_contents_note"], "absent")
		}
	})

	t.Run("event_time_reliable true when install_time present", func(t *testing.T) {
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"install_time":"13375694621000000"}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if recs[0].Data["event_time_reliable"] != true {
			t.Errorf("event_time_reliable = %v, want true", recs[0].Data["event_time_reliable"])
		}
	})

	t.Run("event_time_reliable false when no install_time", func(t *testing.T) {
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if recs[0].Data["event_time_reliable"] != false {
			t.Errorf("event_time_reliable = %v, want false", recs[0].Data["event_time_reliable"])
		}
	})

	t.Run("pref_path present", func(t *testing.T) {
		extPath := "/Users/tester/Library/Application Support/Google/Chrome/Default/Extensions/" + validExtID + "/2.0_0"
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"path":"` + extPath + `"}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if recs[0].Data["pref_path"] != extPath {
			t.Errorf("pref_path = %v, want %q", recs[0].Data["pref_path"], extPath)
		}
	})

	t.Run("pref_path absent", func(t *testing.T) {
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if _, ok := recs[0].Data["pref_path"]; ok {
			t.Errorf("pref_path present but should be absent")
		}
	})
}

// TestPhantomExtensions verifies that extensions present in Preferences but absent on disk
// are emitted as phantom records (C1 fix).
func TestPhantomExtensions(t *testing.T) {
	t.Run("phantom record emitted when extension dir deleted", func(t *testing.T) {
		dir := t.TempDir()
		profilePath := filepath.Join(dir, "Library", "Application Support", "Google", "Chrome", "Default")
		// Create the profile directory with Preferences but NO Extensions/<id> directory.
		if err := os.MkdirAll(profilePath, 0o755); err != nil {
			t.Fatal(err)
		}
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"from_webstore":true,"install_time":"13375694621000000","location":1}}}}`
		if err := os.WriteFile(filepath.Join(profilePath, "Preferences"), []byte(prefs), 0o644); err != nil {
			t.Fatal(err)
		}
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1 phantom record", len(recs))
		}
		data := recs[0].Data
		if data["extension_id"] != validExtID {
			t.Errorf("extension_id = %v, want %q", data["extension_id"], validExtID)
		}
		if data["has_on_disk_files"] != false {
			t.Errorf("has_on_disk_files = %v, want false", data["has_on_disk_files"])
		}
		if data["event_time_reliable"] != true {
			t.Errorf("event_time_reliable = %v, want true (install_time present)", data["event_time_reliable"])
		}
		// from_webstore=true + location=1 → absent_suspicious
		if data["has_verified_contents"] != false {
			t.Errorf("has_verified_contents = %v, want false", data["has_verified_contents"])
		}
		if data["verified_contents_note"] != "absent_suspicious" {
			t.Errorf("verified_contents_note = %v, want absent_suspicious", data["verified_contents_note"])
		}
		if data["from_webstore"] != true {
			t.Errorf("from_webstore = %v, want true", data["from_webstore"])
		}
		if data["state"] != 1 {
			t.Errorf("state = %v, want 1", data["state"])
		}
	})

	t.Run("phantom record always emitted when no timestamp", func(t *testing.T) {
		// When install_time is absent, the phantom record has zero eventTime.
		dir := t.TempDir()
		profilePath := filepath.Join(dir, "Library", "Application Support", "Google", "Chrome", "Default")
		if err := os.MkdirAll(profilePath, 0o755); err != nil {
			t.Fatal(err)
		}
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1}}}}`
		if err := os.WriteFile(filepath.Join(profilePath, "Preferences"), []byte(prefs), 0o644); err != nil {
			t.Fatal(err)
		}
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })

		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1 phantom record with zero event time", len(recs))
		}
		if recs[0].Data["has_on_disk_files"] != false {
			t.Errorf("has_on_disk_files = %v, want false", recs[0].Data["has_on_disk_files"])
		}
		if recs[0].Data["event_time_reliable"] != false {
			t.Errorf("event_time_reliable = %v, want false", recs[0].Data["event_time_reliable"])
		}
	})

	t.Run("phantom not emitted when on-disk record exists", func(t *testing.T) {
		// If the extension directory exists, only on-disk records are emitted (no phantom).
		prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"from_webstore":true}}}}`
		dir, _ := setupProfile(t, prefs, false)
		old := chromeHomesOverride
		chromeHomesOverride = dir
		t.Cleanup(func() { chromeHomesOverride = old })
		recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if recs[0].Data["has_on_disk_files"] != true {
			t.Errorf("has_on_disk_files = %v, want true (on-disk record, not phantom)", recs[0].Data["has_on_disk_files"])
		}
	})
}

// TestRecordStructure verifies top-level record fields are populated correctly.
func TestRecordStructure(t *testing.T) {
	prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"from_webstore":true}}}}`
	dir, _ := setupProfile(t, prefs, false)
	old := chromeHomesOverride
	chromeHomesOverride = dir
	t.Cleanup(func() { chromeHomesOverride = old })
	recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	rec := recs[0]
	if rec.Module != "chrome_extensions" {
		t.Errorf("Module = %q, want %q", rec.Module, "chrome_extensions")
	}
	if rec.Category != "browser" {
		t.Errorf("Category = %q, want %q", rec.Category, "browser")
	}
	if rec.Hostname == "" {
		t.Error("Hostname should not be empty")
	}
	if rec.Collected.IsZero() {
		t.Error("Collected should not be zero")
	}
	if rec.Tool != "kangal" {
		t.Errorf("Tool = %q, want %q", rec.Tool, "kangal")
	}
	if rec.Data == nil {
		t.Error("Data should not be nil")
	}
	if rec.SourcePath == "" {
		t.Error("SourcePath should not be empty")
	}
}

// TestInstallTimeEventTime verifies install_time is preserved as the record event time.
func TestInstallTimeEventTime(t *testing.T) {
	const installTimeMicros = "13375694621000000"
	prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"install_time":"` + installTimeMicros + `"}}}}`
	dir, _ := setupProfile(t, prefs, false)
	old := chromeHomesOverride
	chromeHomesOverride = dir
	t.Cleanup(func() { chromeHomesOverride = old })

	installTime := chromeTimeToUTC(13375694621000000)
	recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	if !recs[0].EventTime.Equal(installTime) {
		t.Fatalf("EventTime = %v, want %v", recs[0].EventTime, installTime)
	}
	if recs[0].EventTimeDesc != "extension install_time from Preferences" {
		t.Fatalf("EventTimeDesc = %q, want install_time", recs[0].EventTimeDesc)
	}
	if got := recs[0].Data["event_time_reliable"]; got != true {
		t.Fatalf("event_time_reliable = %v, want true", got)
	}
}

// TestInstallTimeOutOfRangeKeepsRecord checks that an install_time after the
// year 9999 does not stop the record: JSON cannot encode such a time, so
// install_time keeps the raw value with a null formatted, and event_time is
// the manifest time.
func TestInstallTimeOutOfRangeKeepsRecord(t *testing.T) {
	const forged = "9223372036854775807"
	prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1,"install_time":"` + forged + `","last_update_time":"` + forged + `"}}}}`
	dir, _ := setupProfile(t, prefs, false)
	old := chromeHomesOverride
	chromeHomesOverride = dir
	t.Cleanup(func() { chromeHomesOverride = old })

	recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	if _, err := recs[0].JSONLine(); err != nil {
		t.Fatalf("JSONLine() error = %v, want an encodable record", err)
	}
	if recs[0].EventTimeDesc == "extension install_time from Preferences" {
		t.Errorf("EventTimeDesc = %q, want a time other than the forged install_time", recs[0].EventTimeDesc)
	}
	for _, key := range []string{"install_time", "last_update_time"} {
		got, _ := recs[0].Data[key].(map[string]any)
		if got["value"] != forged || got["formatted"] != nil || got["formatted_error"] != "out of range" {
			t.Errorf("%s = %v, want the raw value, a null formatted and formatted_error", key, got)
		}
	}
}

// TestBuildRecordOutOfRangeEventTime checks that a record with an event time
// after the year 9999 uses the collection time, so that the record encodes.
func TestBuildRecordOutOfRangeEventTime(t *testing.T) {
	forged, ok := chromeTime(1<<63 - 1)
	if ok {
		t.Fatalf("chromeTime(max) = %v, true, want out of range", forged)
	}
	rec := newRecordBuilder(historyModuleName).buildRecord("/p", "h", "u", profileInfo{}, forged, "browser visit time", map[string]any{})
	if _, err := rec.JSONLine(); err != nil {
		t.Fatalf("JSONLine() error = %v, want an encodable record", err)
	}
	if want := "collection time; browser visit time is outside the years 0-9999"; rec.EventTimeDesc != want {
		t.Errorf("EventTimeDesc = %q, want %q", rec.EventTimeDesc, want)
	}
}

// TestMissingArtifact verifies that pointing the module at a directory with no Chrome
// installation produces zero records and no error.
func TestMissingArtifact(t *testing.T) {
	dir := t.TempDir()
	old := chromeHomesOverride
	chromeHomesOverride = dir
	t.Cleanup(func() { chromeHomesOverride = old })
	recs, err := collectDataRecords(t, t.Context(), extensionsModule{})
	if err != nil {
		t.Fatalf("should not error on missing artifacts: %v", err)
	}
	if len(recs) != 0 {
		t.Fatalf("got %d records, want 0", len(recs))
	}
}

// TestStreamCallsCallback verifies that Stream invokes the callback for each record.
func TestStreamCallsCallback(t *testing.T) {
	prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1}}}}`
	dir, _ := setupProfile(t, prefs, false)
	old := chromeHomesOverride
	chromeHomesOverride = dir
	t.Cleanup(func() { chromeHomesOverride = old })

	var count int
	mod := extensionsModule{}
	err := mod.Stream(t.Context(), newTestCollectionRun(t, mod), func(r types.Record) error {
		count++
		return nil
	})
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if count == 0 {
		t.Error("Stream should have called the callback at least once")
	}
}

// TestStreamStopsOnCallbackError verifies that a callback error is returned by Stream.
func TestStreamStopsOnCallbackError(t *testing.T) {
	prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1}}}}`
	dir, _ := setupProfile(t, prefs, false)
	old := chromeHomesOverride
	chromeHomesOverride = dir
	t.Cleanup(func() { chromeHomesOverride = old })

	sentinel := fmt.Errorf("stop")
	mod := extensionsModule{}
	err := mod.Stream(t.Context(), newTestCollectionRun(t, mod), func(r types.Record) error {
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("Stream returned %v, want sentinel error", err)
	}
}

// TestFindProfilesContextSymlinkSkipped checks that profile discovery skips symlinked directories.
func TestFindProfilesContextSymlinkSkipped(t *testing.T) {
	dir := t.TempDir()
	// Create a real profile so we can confirm the symlink doesn't displace it.
	chromeDir := filepath.Join(dir, "Library", "Application Support", "Google", "Chrome")
	realProfile := filepath.Join(chromeDir, "Default")
	if err := os.MkdirAll(realProfile, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realProfile, "Preferences"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Create a symlink alongside the real profile pointing at the fixture root dir.
	symlinkEntry := filepath.Join(chromeDir, "SymlinkedProfile")
	if err := os.Symlink(dir, symlinkEntry); err != nil {
		t.Fatal(err)
	}

	profiles, _, err := findProfiles(t.Context(), dir)
	if err != nil {
		t.Fatalf("findProfiles: %v", err)
	}

	// Only the real profile must be found; the symlinked entry must be skipped.
	if len(profiles) != 1 {
		t.Fatalf("got %d profiles, want 1 (symlinked entry must not be traversed): %+v", len(profiles), profiles)
	}
	if profiles[0].path != realProfile {
		t.Errorf("profile path = %q, want %q", profiles[0].path, realProfile)
	}
}

// TestContextCancellation verifies that a cancelled context prevents collection.
func TestContextCancellation(t *testing.T) {
	prefs := `{"extensions":{"settings":{"` + validExtID + `":{"state":1}}}}`
	dir, _ := setupProfile(t, prefs, false)
	old := chromeHomesOverride
	chromeHomesOverride = dir
	t.Cleanup(func() { chromeHomesOverride = old })

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	recs, err := collectDataRecords(t, ctx, extensionsModule{})
	// Either zero records are returned or a context error is set; a panic is not acceptable.
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Errorf("unexpected error: %v", err)
	}
	_ = recs
}

func TestChromeExtensionsStatusContract(t *testing.T) {
	useEmptyChromeHomes(t)
	m := extensionsModule{}
	statustest.Completed(t, "chrome_extensions", m, newTestCollectionRun(t, m))
	statustest.SinkFailure(t, m, newTestCollectionRun(t, m), 1)
}

func TestChromeExtensionsStatusItemFailure(t *testing.T) {
	home := t.TempDir()
	profile := writeChromeProfile(t, home, "Default", map[string]any{})
	versionDir := filepath.Join(profile, "Extensions", validExtID, "1.0_0")
	if err := os.MkdirAll(versionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeChromeProfile(t, home, "Profile 1", map[string]any{})
	useChromeHomes(t, home)

	// A manifest that is absent is one item: no collection_error record.
	if failures := errorRecords(t, extensionsModule{}); len(failures) != 0 {
		t.Fatalf("collection_error records = %v, want none", failures)
	}
	manifest := filepath.Join(versionDir, "manifest.json")
	records, err := collectDataRecords(t, t.Context(), extensionsModule{})
	if err != nil {
		t.Fatal(err)
	}
	var item map[string]any
	for _, rec := range records {
		if rec.SourcePath == manifest {
			item = rec.Data
		}
	}
	if item == nil || item["evidence_partial"] != true || item["manifest_error"] == nil || item["has_on_disk_files"] != true || item["extension_id"] != validExtID {
		t.Fatalf("manifest item record = %v, want extension_id, manifest_error and evidence_partial true", item)
	}
	status := collectStatus(t, extensionsModule{})
	if status["partial"] != true || status["manifest_errors"] != 1 || status["evidence_partial_emitted"] != 1 || status["source_errors"] != nil {
		t.Errorf("status = %v, want partial, manifest_errors 1, evidence_partial_emitted 1 and no source_errors", status)
	}
	// Profile 1 has no Extensions directory.
	if status["artifacts_excluded"] != 1 || status["profiles_count"] != 2 || status["extensions_emitted"] != 1 {
		t.Errorf("status counters = %v", status)
	}
}

func TestChromeExtensionsStatusSourceFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a directory with mode 0")
	}
	home := t.TempDir()
	profile := writeChromeProfile(t, home, "Default", map[string]any{})
	extDir := filepath.Join(profile, "Extensions")
	if err := os.MkdirAll(extDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(extDir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(extDir, 0o755) })
	useChromeHomes(t, home)

	failures := errorRecords(t, extensionsModule{})
	if len(failures) != 1 || failures[0].SourcePath != extDir || failures[0].Data["source"] != extDir || !strings.HasPrefix(failures[0].Data["error"].(string), "read: ") {
		t.Fatalf("collection_error records = %v, want one read failure for %s", failures, extDir)
	}
	status := collectStatus(t, extensionsModule{})
	if status["partial"] != true || sourceErrorFor(status, extDir) == "" {
		t.Errorf("status = %v, want partial with a source_errors entry for %s", status, extDir)
	}
}

func TestChromeExtensionsSymlinkedProfileIsExcluded(t *testing.T) {
	home := t.TempDir()
	target := writeChromeProfile(t, home, "Default", map[string]any{})
	link := filepath.Join(filepath.Dir(target), "Profile 1")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	useChromeHomes(t, home)

	records, err := collectDataRecords(t, t.Context(), extensionsModule{})
	if err != nil {
		t.Fatal(err)
	}
	var excluded []map[string]any
	for _, rec := range records {
		if rec.Data["record_kind"] == "excluded_entry" {
			excluded = append(excluded, rec.Data)
		}
	}
	if len(excluded) != 1 || excluded[0]["path"] != link || excluded[0]["reason"] != symlinkedProfileReason {
		t.Fatalf("excluded_entry records = %v, want one for %s", excluded, link)
	}
	status := collectStatus(t, extensionsModule{})
	if status["profiles_excluded"] != 1 || status["profiles_count"] != 1 || status["partial"] != false {
		t.Errorf("status = %v, want profiles_excluded 1, profiles_count 1 and not partial", status)
	}
}

// checkKeptBytes checks that data keeps raw as <field>_base64, <field>_sha1
// and <field>_original_length, with a parse_error (R16).
func checkKeptBytes(t *testing.T, data map[string]any, field, raw string) {
	t.Helper()
	sum := sha1.Sum([]byte(raw))
	if data[field+"_base64"] != base64.StdEncoding.EncodeToString([]byte(raw)) || data[field+"_sha1"] != hex.EncodeToString(sum[:]) ||
		data[field+"_original_length"] != len(raw) || data["parse_error"] == nil {
		t.Errorf("record = %v, want the %s bytes and a parse_error", data, field)
	}
}

func TestChromeExtensionsManifestDecodeFailureKeepsBytes(t *testing.T) {
	home := t.TempDir()
	profile := writeChromeProfile(t, home, "Default", map[string]any{})
	manifest := filepath.Join(profile, "Extensions", validExtID, "1.0_0", "manifest.json")
	writeFile(t, manifest, "{broken manifest")
	useChromeHomes(t, home)

	records, err := collectDataRecords(t, t.Context(), extensionsModule{})
	if err != nil {
		t.Fatal(err)
	}
	var item map[string]any
	for _, rec := range records {
		if rec.SourcePath == manifest {
			item = rec.Data
		}
	}
	if item == nil {
		t.Fatalf("records = %v, want a record for %s", records, manifest)
	}
	checkKeptBytes(t, item, "manifest", "{broken manifest")
	if item["evidence_partial"] == true || item["extension_id"] != validExtID {
		t.Errorf("record = %v, want extension_id and no evidence_partial", item)
	}
	status := collectStatus(t, extensionsModule{})
	if status["manifest_unparsed_count"] != 1 || status["manifest_errors"] != 0 || status["partial"] != false {
		t.Errorf("status = %v, want manifest_unparsed_count 1, manifest_errors 0 and not partial", status)
	}
}

func TestChromeExtensionsPreferencesDecodeFailureKeepsBytes(t *testing.T) {
	home := t.TempDir()
	profile := writeChromeProfile(t, home, "Default", map[string]any{})
	prefs := filepath.Join(profile, "Preferences")
	if err := os.WriteFile(prefs, []byte("{broken prefs"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(profile, "Extensions"), 0o755); err != nil {
		t.Fatal(err)
	}
	useChromeHomes(t, home)

	records, err := collectDataRecords(t, t.Context(), extensionsModule{})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].SourcePath != prefs || records[0].Data["record_kind"] != "preferences_file" {
		t.Fatalf("records = %v, want one preferences_file record for %s", records, prefs)
	}
	checkKeptBytes(t, records[0].Data, "preferences", "{broken prefs")
	status := collectStatus(t, extensionsModule{})
	if status["preferences_unparsed_count"] != 1 || status["partial"] != false || status["source_errors"] != nil {
		t.Errorf("status = %v, want preferences_unparsed_count 1, not partial and no source_errors", status)
	}
}

// readExtManifestPath runs readExtManifest on the directory of path, which
// must name a manifest.json.
func readExtManifestPath(t *testing.T, path string) (map[string]any, os.FileInfo, error) {
	t.Helper()
	if filepath.Base(path) != "manifest.json" {
		t.Fatalf("path %s does not name a manifest.json", path)
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	return readExtManifest(dir)
}
