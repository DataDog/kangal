// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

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
