// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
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

// TestChromeNotificationsSourceFailureKeepsFileValues checks that the
// collection_error records of a failed SSTable and a failed WAL log keep the
// status, the mode, the mtime, the size, the account and the chrome_profile
// (R10).
func TestChromeNotificationsSourceFailureKeepsFileValues(t *testing.T) {
	home := filepath.Join(t.TempDir(), "john.doe")
	profile := writeChromeProfile(t, home, "Default", permsPrefs("Work", map[string]any{}, map[string]any{}, map[string]any{"email": "john@example.com", "gaia": "1234"}))
	platform := filepath.Join(profile, "Platform Notifications")
	ldb := filepath.Join(platform, "000005.ldb")
	wal := filepath.Join(platform, "000003.log")
	mtime := time.Date(2024, 3, 4, 5, 6, 7, 0, time.UTC)
	for _, dir := range []string{ldb, wal} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(dir, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	useChromeHomes(t, home)

	failures := errorRecords(t, notificationsModule{})
	if len(failures) != 2 {
		t.Fatalf("collection_error records = %v, want two", failures)
	}
	for _, rec := range failures {
		if rec.Username != "john.doe" {
			t.Errorf("username = %q, want john.doe", rec.Username)
		}
		if rec.Data["mode"] != "drwxr-xr-x" || rec.Data["mod_time"] != mtime.Format(time.RFC3339Nano) || rec.Data["status"] == nil {
			t.Errorf("file values lost: %v", rec.Data)
		}
		if _, ok := rec.Data["size_bytes"]; rec.Data["source"] == wal && !ok {
			t.Errorf("WAL log size lost: %v", rec.Data)
		}
		cp, _ := rec.Data["chrome_profile"].(map[string]any)
		if cp["directory"] != "Default" || cp["browser"] != "Chrome" || cp["name"] != "Work" || cp["email"] != "john@example.com" || cp["gaia_id"] != "1234" {
			t.Errorf("chrome_profile = %v", rec.Data["chrome_profile"])
		}
	}
}

// TestChromeNotificationsPreferencesFailureKeepsValues checks that a
// Preferences file that failed with no raw bytes keeps its size, mtime,
// integrity issues, size limit and chrome_profile in the collection_error
// record (R10).
func TestChromeNotificationsPreferencesFailureKeepsValues(t *testing.T) {
	var records []types.Record
	st := collection.NewStatus(collection.StatusEnvelope{Module: moduleName, Category: "browser"}, func(rec types.Record) error {
		records = append(records, rec)
		return nil
	})
	stats := collectionStats{st: st}
	mtime := time.Date(2024, 3, 4, 5, 6, 7, 0, time.UTC)
	info := profileInfo{username: "john.doe", profilePath: "/Users/john.doe/Default", profileName: "Default", browserName: "Chrome"}
	prefs := notificationPrefsData{path: "/Users/john.doe/Default/Preferences", status: "size_limit_exceeded", errorMessage: "too big", size: 99 << 20, mtime: mtime, integrityIssues: []string{"link_count_changed"}}
	count, err := streamProfileNotifications(t.Context(), info, prefs, &stats, st.Emit)
	if err != nil || count != 1 || len(records) != 1 {
		t.Fatalf("count = %d, err = %v, records = %v", count, err, records)
	}
	data := records[0].Data
	if data["record_kind"] != collection.ErrorRecordKind || records[0].Username != "john.doe" {
		t.Fatalf("record = %v", records[0])
	}
	if data["size_bytes"] != int64(99<<20) || data["max_size_bytes"] != int64(maxPrefsFileSize) || data["mod_time"] != mtime.Format(time.RFC3339Nano) || data["status"] != "size_limit_exceeded" {
		t.Errorf("Preferences values lost: %v", data)
	}
	if issues, _ := data["integrity_issues"].([]string); len(issues) != 1 || issues[0] != "link_count_changed" {
		t.Errorf("integrity_issues = %v", data["integrity_issues"])
	}
	if cp, _ := data["chrome_profile"].(map[string]any); cp["directory"] != "Default" || cp["browser"] != "Chrome" {
		t.Errorf("chrome_profile = %v", data["chrome_profile"])
	}
}

// TestChromeNotificationsPlatformLogAbortKeepsCount checks that a WAL log
// whose parse stopped after it gave records keeps the count, the size and
// the mtime in a parser_diagnostic record.
func TestChromeNotificationsPlatformLogAbortKeepsCount(t *testing.T) {
	home := filepath.Join(t.TempDir(), "john.doe")
	profile := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
	writePlatformLog(t, profile, "000003.log", []byte("0123456789"))
	logPath := filepath.Join(profile, "Platform Notifications", "000003.log")
	mtime := time.Date(2024, 3, 4, 5, 6, 7, 0, time.UTC)
	if err := os.Chtimes(logPath, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("synthetic parser failure")
	mod := notificationsModule{logParser: func(_ context.Context, _ io.Reader, _ string, cb func(ldbEntry) error) error {
		if err := cb(ldbEntry{opType: "malformed", parseStatus: "short_batch", parseError: "short"}); err != nil {
			return err
		}
		return sentinel
	}}
	recs := collectNotificationsWithModule(t, home, mod)
	var found bool
	for _, rec := range recs {
		if rec.Data["status"] != "platform_log_parse_aborted" {
			continue
		}
		found = true
		if rec.Data["record_kind"] != "parser_diagnostic" || rec.Data["records_emitted_before_error"] != 1 || rec.Data["size_bytes"] != int64(10) || rec.Data["mod_time"] != mtime.Format(time.RFC3339Nano) || rec.Data["evidence_partial"] != true {
			t.Errorf("platform log values lost: %v", rec.Data)
		}
		if !rec.EventTime.Equal(mtime) || rec.Username != "john.doe" {
			t.Errorf("event_time = %v, username = %q", rec.EventTime, rec.Username)
		}
	}
	if !found {
		t.Fatalf("no platform_log_parse_aborted record in %v", recs)
	}
}

// TestChromeNotificationsSymlinkedProfileKeepsVariantValues checks that the
// excluded_entry record of a symlinked profile keeps the account as its
// username, the Chrome variant directory, its mode and mtime, and the
// chrome_profile.
func TestChromeNotificationsSymlinkedProfileKeepsVariantValues(t *testing.T) {
	home := t.TempDir()
	target := writeChromeProfile(t, home, "Default", map[string]any{})
	variant := filepath.Dir(target)
	link := filepath.Join(variant, "Profile 1")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	mtime := time.Date(2024, 3, 4, 5, 6, 7, 0, time.UTC)
	if err := os.Chtimes(variant, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	useChromeHomes(t, home)

	records, err := collectDataRecords(t, t.Context(), notificationsModule{})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, rec := range records {
		if rec.Data["record_kind"] != collection.ExcludedRecordKind {
			continue
		}
		found = true
		if rec.Data["path"] != link || rec.Data["chrome_variant"] != "Chrome" || rec.Data["chrome_variant_path"] != variant || rec.Data["chrome_variant_mode"] != "drwxr-xr-x" || rec.Data["chrome_variant_mod_time"] != mtime.Format(time.RFC3339Nano) {
			t.Errorf("variant values lost: %v", rec.Data)
		}
		if cp, _ := rec.Data["chrome_profile"].(map[string]any); cp["directory"] != "Profile 1" || cp["browser"] != "Chrome" {
			t.Errorf("chrome_profile = %v", rec.Data["chrome_profile"])
		}
		if want := filepath.Base(home); rec.Username != want {
			t.Errorf("Username = %q, want the account %q", rec.Username, want)
		}
	}
	if !found {
		t.Fatal("no excluded_entry record")
	}
}
