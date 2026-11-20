// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

func TestChromeExtensionsStatusContract(t *testing.T) {
	useEmptyChromeHomes(t)
	m := extensionsModule{}
	statustest.Completed(t, "chrome_extensions", m, newTestCollectionRun(t, m))
	statustest.SinkFailure(t, m, newTestCollectionRun(t, m), 1)
}

func TestChromeExtensionsStatusSourceFailure(t *testing.T) {
	home := t.TempDir()
	profile := writeChromeProfile(t, home, "Default", map[string]any{})
	versionDir := filepath.Join(profile, "Extensions", validExtID, "1.0_0")
	if err := os.MkdirAll(versionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeChromeProfile(t, home, "Profile 1", map[string]any{})
	useChromeHomes(t, home)

	manifest := filepath.Join(versionDir, "manifest.json")
	failures := errorRecords(t, extensionsModule{})
	if len(failures) != 1 || failures[0].SourcePath != manifest || failures[0].Data["source"] != "manifest" {
		t.Fatalf("collection_error records = %v, want one manifest failure for %s", failures, manifest)
	}
	status := collectStatus(t, extensionsModule{})
	if status["partial"] != true || sourceErrorFor(status, manifest) == "" {
		t.Errorf("status = %v, want partial with a source_errors entry for %s", status, manifest)
	}
	// Profile 1 has no Extensions directory.
	if status["artifacts_excluded"] != 1 || status["profiles_count"] != 2 || status["extensions_emitted"] != 0 {
		t.Errorf("status counters = %v", status)
	}
}
