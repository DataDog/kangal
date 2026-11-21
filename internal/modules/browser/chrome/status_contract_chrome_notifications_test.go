// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

func TestChromeNotificationsStatusContract(t *testing.T) {
	useEmptyChromeHomes(t)
	m := notificationsModule{}
	statustest.Completed(t, "chrome_notifications", m, newTestCollectionRun(t, m))
	statustest.SinkFailure(t, m, newTestCollectionRun(t, m), 1)
}

// TestChromeNotificationsNoCallAfterSinkFailure checks that the module does
// not call the callback after it fails, also not for the status record.
func TestChromeNotificationsNoCallAfterSinkFailure(t *testing.T) {
	home := t.TempDir()
	profile := writeChromeProfile(t, home, "Default", map[string]any{})
	writeFile(t, filepath.Join(profile, "Preferences"), "{broken")
	useChromeHomes(t, home)

	sinkErr := errors.New("sink failed")
	calls := 0
	m := notificationsModule{}
	err := m.Stream(t.Context(), newTestCollectionRun(t, m), func(types.Record) error {
		calls++
		return sinkErr
	})
	if !errors.Is(err, sinkErr) {
		t.Errorf("Stream = %v, want the sink error", err)
	}
	if calls != 1 {
		t.Errorf("callback calls = %d, want 1", calls)
	}
}

func TestChromeNotificationsStatusUnparsedPreferences(t *testing.T) {
	home := t.TempDir()
	profile := writeChromeProfile(t, home, "Default", map[string]any{})
	writeFile(t, filepath.Join(profile, "Preferences"), "{broken")
	useChromeHomes(t, home)

	// The parser_diagnostic record keeps all raw bytes: a neutral count (R4).
	status := collectStatus(t, notificationsModule{})
	if status["profiles_count"] != 1 || status["preferences_unparsed_count"] != 1 || status["read_errors"] != 0 || status["partial"] != false {
		t.Errorf("status = %v, want profiles_count 1, preferences_unparsed_count 1, read_errors 0 and not partial", status)
	}
}

func TestChromeNotificationsStatusSourceFailure(t *testing.T) {
	home := t.TempDir()
	profile := writeChromeProfile(t, home, "Default", map[string]any{})
	platform := filepath.Join(profile, "Platform Notifications")
	writeFile(t, platform, "not a directory")
	useChromeHomes(t, home)

	failures := errorRecords(t, notificationsModule{})
	if len(failures) != 1 || failures[0].Data["source"] != platform || !strings.HasPrefix(failures[0].Data["error"].(string), "platform_directory_open: ") {
		t.Fatalf("collection_error records = %v, want one failure for %s", failures, platform)
	}
	records, err := collectDataRecords(t, t.Context(), notificationsModule{})
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range records {
		if rec.Data["record_kind"] == "parser_diagnostic" {
			t.Fatalf("failed source wrote a parser_diagnostic record: %v", rec.Data)
		}
	}
	status := collectStatus(t, notificationsModule{})
	if status["read_errors"] != 1 || status["partial"] != true || sourceErrorFor(status, platform) == "" {
		t.Errorf("status = %v, want read_errors 1, partial and a source_errors entry for %s", status, platform)
	}
}

func TestChromeNotificationsSymlinkedProfileIsExcluded(t *testing.T) {
	home := t.TempDir()
	target := writeChromeProfile(t, home, "Default", map[string]any{})
	link := filepath.Join(filepath.Dir(target), "Profile 1")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	useChromeHomes(t, home)

	status := collectStatus(t, notificationsModule{})
	if status["profiles_excluded"] != 1 || status["profiles_count"] != 1 || status["read_errors"] != 0 || status["partial"] != false {
		t.Errorf("status = %v, want profiles_excluded 1, profiles_count 1, read_errors 0 and not partial", status)
	}
}
