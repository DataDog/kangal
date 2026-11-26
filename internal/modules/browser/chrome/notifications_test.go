// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/modules/browser/browsertest"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
	"golang.org/x/sys/unix"
)

// chromeMicrosStr formats a Chrome microsecond timestamp the way Chrome stores it in
// Preferences JSON: as a base-10 string.
func chromeMicrosStr(n int64) string { return strconv.FormatInt(n, 10) }

// --- fixture helpers ---

// toChromeMicros converts a time.Time to Chrome's microseconds-since-1601 epoch.
func toChromeMicros(tm time.Time) int64 {
	return (tm.Unix()+chromeToUnixEpochOffset)*1_000_000 + int64(tm.Nanosecond())/1000
}

// writeChromeProfile creates a Chrome profile directory under home with the given
// Preferences map, returning the profile path. It mirrors the real on-disk layout
// so the module's profile discovery finds it.
func writeChromeProfile(t *testing.T, home, profile string, prefs map[string]any) string {
	t.Helper()
	return writeChromeProfileForVariant(t, home, "Google/Chrome", profile, prefs)
}

func writeChromeProfileForVariant(t *testing.T, home, variantDir, profile string, prefs map[string]any) string {
	t.Helper()
	profilePath := filepath.Join(home, "Library", "Application Support", variantDir, profile)
	if err := os.MkdirAll(profilePath, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(prefs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profilePath, "Preferences"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return profilePath
}

// writePlatformLog writes a LevelDB WAL log file into the profile's
// "Platform Notifications" directory.
func writePlatformLog(t *testing.T, profilePath, name string, data []byte) {
	t.Helper()
	dir := filepath.Join(profilePath, "Platform Notifications")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// permsPrefs builds a minimal Preferences map with the given notification
// permission and interaction sub-maps and optional account metadata.
func permsPrefs(name string, notifications, interactions map[string]any, account map[string]any) map[string]any {
	profile := map[string]any{
		"content_settings": map[string]any{
			"exceptions": map[string]any{
				"notifications":             notifications,
				"notification_interactions": interactions,
			},
		},
	}
	if name != "" {
		profile["name"] = name
	}
	prefs := map[string]any{"profile": profile}
	if account != nil {
		prefs["account_info"] = []any{account}
	}
	return prefs
}

func collectNotifications(t *testing.T, home string) []types.Record {
	t.Helper()
	return collectNotificationsWithModule(t, home, notificationsModule{})
}

func collectNotificationsWithModule(t *testing.T, home string, mod notificationsModule) []types.Record {
	t.Helper()
	old := chromeHomesOverride
	chromeHomesOverride = home
	t.Cleanup(func() { chromeHomesOverride = old })
	recs, err := collectTestRecords(t, t.Context(), mod)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	verifyNotificationRecordInvariants(t, recs)
	// Strip collection_status records before returning so count-based tests
	// remain unaffected by the module-level status record.
	var evidence []types.Record
	for _, r := range recs {
		if r.Data["record_kind"] != "collection_status" {
			evidence = append(evidence, r)
		}
	}
	return evidence
}

func dataMap(t *testing.T, m map[string]any, key string) map[string]any {
	t.Helper()
	v, ok := m[key].(map[string]any)
	if !ok {
		t.Fatalf("expected nested map at %q, got %T", key, m[key])
	}
	return v
}

func findRecordByOrigin(t *testing.T, recs []types.Record, origin string) types.Record {
	t.Helper()
	for _, rec := range recs {
		if rec.Data["origin"] == origin {
			return rec
		}
	}
	t.Fatalf("record with origin %q not found in %d records", origin, len(recs))
	return types.Record{}
}

func countOriginRecords(recs []types.Record) int {
	count := 0
	for _, rec := range recs {
		if _, ok := rec.Data["origin"]; ok {
			count++
		}
	}
	return count
}

func verifyRecordStructure(t *testing.T, rec types.Record) {
	t.Helper()
	if _, exists := rec.Data["record_type"]; exists {
		t.Error("data contains legacy record_type")
	}
	if kind, ok := rec.Data["record_kind"].(string); !ok || kind == "" {
		t.Errorf("record_kind = %v, want a non-empty string", rec.Data["record_kind"])
	}
	if rec.Module != moduleName {
		t.Errorf("module = %q, want %q", rec.Module, moduleName)
	}
	if rec.Category != "browser" {
		t.Errorf("category = %q, want browser", rec.Category)
	}
	if rec.Collected.IsZero() {
		t.Error("collected time should not be zero")
	}
	if rec.Tool != "kangal" {
		t.Errorf("tool = %q, want kangal", rec.Tool)
	}
	if rec.Data == nil {
		t.Error("data should not be nil")
	}
	if rec.SourcePath == "" {
		t.Error("source_path should not be empty")
	}
	if rec.EventTime.IsZero() {
		t.Error("event_time should not be zero")
	}
	if rec.EventTimeDesc == "" {
		t.Error("event_time_desc should not be empty")
	}
	if rec.Username == "" {
		t.Error("username should not be empty")
	}
}

func verifyNotificationRecordInvariants(t *testing.T, recs []types.Record) {
	t.Helper()
	for i, rec := range recs {
		t.Run(fmt.Sprintf("record %d invariants", i), func(t *testing.T) {
			// collection_status, collection_error and excluded_entry records
			// are module-level (no username or chrome_profile).
			switch rec.Data["record_kind"] {
			case collection.StatusRecordKind, collection.ErrorRecordKind, collection.ExcludedRecordKind:
				return
			}
			verifyRecordStructure(t, rec)
			source, ok := rec.Data["source"].(string)
			if !ok || source == "" {
				t.Fatalf("data.source = %v (%T), want non-empty string", rec.Data["source"], rec.Data["source"])
			}
			if source != "preferences" && source != "platform_notifications" {
				t.Fatalf("data.source = %q, want preferences or platform_notifications", source)
			}
			if _, ok := rec.Data["chrome_profile"].(map[string]any); !ok {
				t.Fatalf("data.chrome_profile = %v (%T), want map", rec.Data["chrome_profile"], rec.Data["chrome_profile"])
			}
			recordType, hasRecordType := rec.Data["record_kind"].(string)
			if source == "platform_notifications" && !hasRecordType {
				t.Fatalf("platform record missing data.record_kind: %+v", rec.Data)
			}
			if recordType == "parser_diagnostic" {
				status, ok := rec.Data["status"].(string)
				if !ok || status == "" {
					t.Fatalf("parser diagnostic status = %v (%T), want non-empty string", rec.Data["status"], rec.Data["status"])
				}
			}
		})
	}
}

// findSourceFailure returns the collection_error record of path.
func findSourceFailure(recs []types.Record, path string) types.Record {
	for _, rec := range recs {
		if rec.Data["record_kind"] == collection.ErrorRecordKind && rec.Data["source"] == path {
			return rec
		}
	}
	return types.Record{}
}

// requireSourceFailure checks that path has one collection_error record
// whose error text starts with prefix, and returns the error text.
func requireSourceFailure(t *testing.T, recs []types.Record, path, prefix string) string {
	t.Helper()
	rec := findSourceFailure(recs, path)
	if rec.Module == "" {
		t.Fatalf("no collection_error record for %s in %v", path, recs)
	}
	text, _ := rec.Data["error"].(string)
	if !strings.HasPrefix(text, prefix) {
		t.Fatalf("collection_error error = %q, want prefix %q", text, prefix)
	}
	if rec.SourcePath != path || rec.Data["path"] != path {
		t.Fatalf("collection_error path = %q / %v, want %s", rec.SourcePath, rec.Data["path"], path)
	}
	return text
}

func findDiagnosticByStatus(recs []types.Record, source, status string) types.Record {
	for _, rec := range recs {
		if rec.Data["source"] == source && rec.Data["record_kind"] == "parser_diagnostic" && rec.Data["status"] == status {
			return rec
		}
	}
	return types.Record{}
}

// --- happy path ---

func TestNotificationsCollectHappyPath(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	lastMod := time.Date(2025, 11, 14, 17, 32, 8, 123456000, time.UTC)
	origin := "https://news.example.com:443,*"

	notifications := map[string]any{
		origin: map[string]any{
			"setting":       float64(1),
			"last_modified": chromeMicrosStr(toChromeMicros(lastMod)),
		},
	}
	interactions := map[string]any{
		origin: map[string]any{
			"setting": map[string]any{
				"1763251200": map[string]any{"display_count": float64(7), "click_count": float64(0)},
				"1763164800": map[string]any{"display_count": float64(4), "click_count": float64(1)},
			},
			"unknown_field": "kept",
		},
	}
	// This account identifier and email address are synthetic.
	account := map[string]any{"email": "john.doe@example.org", "gaia": "100000000000000000001", "full_name": "John Doe"}
	writeChromeProfile(t, home, "Default", permsPrefs("Personal", notifications, interactions, account))

	recs := collectNotifications(t, home)
	if got := countOriginRecords(recs); got != 1 {
		t.Fatalf("origin record count = %d, want 1 (total = %d)", got, len(recs))
	}
	rec := findRecordByOrigin(t, recs, origin)
	verifyRecordStructure(t, rec)

	if rec.Username != "john.doe" {
		t.Errorf("username = %q, want john.doe", rec.Username)
	}
	if rec.EventTimeDesc != "notification permission last modified" {
		t.Errorf("EventTimeDesc = %q, want %q", rec.EventTimeDesc, "notification permission last modified")
	}
	if !rec.EventTime.Equal(lastMod) {
		t.Errorf("event_time = %v, want %v", rec.EventTime, lastMod)
	}

	if rec.Data["source"] != "preferences" {
		t.Errorf("source = %v, want preferences", rec.Data["source"])
	}
	if rec.Data["origin"] != origin {
		t.Errorf("origin = %v, want %q", rec.Data["origin"], origin)
	}

	setting := dataMap(t, rec.Data, "setting")
	if got, want := setting["name"], "allow"; got != want {
		t.Errorf("setting[\"name\"] = %v, want %v", got, want)
	}
	if got, want := setting["value"].(int64), int64(1); got != want {
		t.Errorf("setting[\"value\"] = %d, want %d", got, want)
	}

	lm := dataMap(t, rec.Data, "last_modified")
	if got, want := lm["formatted"], lastMod.Format(time.RFC3339Nano); got != want {
		t.Errorf("last_modified.formatted = %v, want %v", got, want)
	}
	if got, want := lm["value"].(int64), toChromeMicros(lastMod); got != want {
		t.Errorf("last_modified.value = %d, want %d", got, want)
	}

	inter, ok := rec.Data["interactions"].([]map[string]any)
	if !ok {
		t.Fatalf("interactions type = %T, want []map[string]any", rec.Data["interactions"])
	}
	if len(inter) != 2 {
		t.Fatalf("len(interactions) = %d, want 2", len(inter))
	}
	// Ascending by date_unix.
	if got, want := inter[0]["date_unix"].(int64), int64(1763164800); got != want {
		t.Errorf("interactions[0][\"date_unix\"] = %d, want %d (should be sorted ascending)", got, want)
	}
	if got, want := inter[1]["date_unix"].(int64), int64(1763251200); got != want {
		t.Errorf("interactions[1][\"date_unix\"] = %d, want %d (should be sorted ascending)", got, want)
	}
	if inter[0]["display_count"].(int64) != 4 || inter[0]["click_count"].(int64) != 1 {
		t.Errorf("interaction[0] counts = %+v", inter[0])
	}
	rawInteractionEntry := dataMap(t, rec.Data, "raw_interaction_entry")
	if got, want := rawInteractionEntry["unknown_field"], "kept"; got != want {
		t.Errorf("raw_interaction_entry[\"unknown_field\"] = %v, want %v", got, want)
	}

	prof := dataMap(t, rec.Data, "chrome_profile")
	if got, want := prof["directory"], "Default"; got != want {
		t.Errorf("chrome_profile[\"directory\"] = %v, want %v", got, want)
	}
	if got, want := prof["name"], "Personal"; got != want {
		t.Errorf("chrome_profile[\"name\"] = %v, want %v", got, want)
	}
	if got, want := prof["email"], "john.doe@example.org"; got != want {
		t.Errorf("chrome_profile[\"email\"] = %v, want %v", got, want)
	}
	if got, want := prof["gaia_id"], "100000000000000000001"; got != want {
		t.Errorf("chrome_profile[\"gaia_id\"] = %v, want %v", got, want)
	}
}

func TestNotificationsCollectsChromeFamilyVariants(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	lastMod := time.Date(2025, 11, 14, 17, 32, 8, 0, time.UTC)
	wantVariants := []chromeVariant{
		{dir: "Google/Chrome", name: "Chrome"},
		{dir: "Google/Chrome Canary", name: "Chrome Canary"},
		{dir: "Google/Chrome Beta", name: "Chrome Beta"},
		{dir: "Chromium", name: "Chromium"},
	}

	for _, variant := range wantVariants {
		origin := "https://" + strings.ToLower(strings.ReplaceAll(variant.name, " ", "-")) + ".example.com:443,*"
		writeChromeProfileForVariant(t, home, variant.dir, "Default", permsPrefs(variant.name, map[string]any{
			origin: map[string]any{
				"setting":       float64(1),
				"last_modified": chromeMicrosStr(toChromeMicros(lastMod)),
			},
		}, map[string]any{}, nil))
	}

	recs := collectNotifications(t, home)
	if got, want := countOriginRecords(recs), len(wantVariants); got != want {
		t.Fatalf("origin record count = %d, want %d (total = %d)", got, want, len(recs))
	}

	seenBrowsers := make(map[string]bool)
	for _, rec := range recs {
		if _, ok := rec.Data["origin"]; !ok {
			continue
		}
		profile := dataMap(t, rec.Data, "chrome_profile")
		browserName, ok := profile["browser"].(string)
		if !ok || browserName == "" {
			t.Fatalf("chrome_profile.browser = %v (%T), want non-empty string", profile["browser"], profile["browser"])
		}
		seenBrowsers[browserName] = true
	}
	for _, variant := range wantVariants {
		if !seenBrowsers[variant.name] {
			t.Fatalf("browser variant %q was not collected; seen=%v", variant.name, seenBrowsers)
		}
	}
}

func TestNotificationsChromeVariantSymlinkDiagnostic(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	targetHome := filepath.Join(t.TempDir(), "target-home")
	origin := "https://target.example.com:443,*"
	writeChromeProfile(t, targetHome, "Default", permsPrefs("", map[string]any{
		origin: map[string]any{
			"setting":       float64(1),
			"last_modified": chromeMicrosStr(toChromeMicros(time.Now().UTC())),
		},
	}, map[string]any{}, nil))

	googleDir := filepath.Join(home, "Library", "Application Support", "Google")
	if err := os.MkdirAll(googleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	targetChromeDir := filepath.Join(targetHome, "Library", "Application Support", "Google", "Chrome")
	if err := os.Symlink(targetChromeDir, filepath.Join(googleDir, "Chrome")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	recs := collectNotifications(t, home)
	if len(recs) != 1 {
		t.Fatalf("expected one collection_error for symlinked Chrome variant directory, got %d: %+v", len(recs), recs)
	}
	chromeDir := filepath.Join(googleDir, "Chrome")
	text := requireSourceFailure(t, recs, chromeDir, "chrome_variant_directory_open: non_regular_file: ")
	if !strings.Contains(text, "mode L") {
		t.Fatalf("collection_error error = %q, want the symlink mode", text)
	}
	if recs[0].Data["origin"] == origin {
		t.Fatalf("symlinked Chrome variant target was traversed: %+v", recs[0].Data)
	}
}

// --- interaction-only record ---

func TestNotificationsInteractionOnly(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	lastMod := time.Date(2025, 10, 1, 8, 15, 0, 0, time.UTC)
	origin := "https://updates.example.org:443,*"

	interactions := map[string]any{
		origin: map[string]any{
			"setting": map[string]any{
				"1759276800": map[string]any{
					"display_count": float64(2),
					"click_count":   float64(2),
					"dismiss_count": float64(1),
				},
			},
			"last_modified": chromeMicrosStr(toChromeMicros(lastMod)),
			"unknown_field": "kept",
		},
	}
	writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, interactions, nil))

	recs := collectNotifications(t, home)
	if got := countOriginRecords(recs); got != 1 {
		t.Fatalf("origin record count = %d, want 1 (total = %d)", got, len(recs))
	}
	rec := findRecordByOrigin(t, recs, origin)
	if rec.EventTimeDesc != "notification interaction last modified" {
		t.Errorf("EventTimeDesc = %q, want %q", rec.EventTimeDesc, "notification interaction last modified")
	}
	if _, hasSetting := rec.Data["setting"]; hasSetting {
		t.Error("interaction-only record should not have a setting field")
	}
	if got, want := rec.Data["origin"], origin; got != want {
		t.Errorf("rec.Data[\"origin\"] = %v, want %v", got, want)
	}
	inter, ok := rec.Data["interactions"].([]map[string]any)
	if !ok {
		t.Fatalf("rec.Data[\"interactions\"] type = %T, want []map[string]any", rec.Data["interactions"])
	}
	if len(inter) != 1 {
		t.Fatalf("len(rec.Data[\"interactions\"]) = %d, want 1", len(inter))
	}
	rawEntry := dataMap(t, rec.Data, "raw_entry")
	if got, want := rawEntry["unknown_field"], "kept"; got != want {
		t.Fatalf("raw_entry[\"unknown_field\"] = %v, want %v", got, want)
	}
	rawCounts := dataMap(t, inter[0], "raw_counts")
	if got, want := rawCounts["dismiss_count"], json.Number("1"); got != want {
		t.Fatalf("raw_counts[\"dismiss_count\"] = %v, want %v", got, want)
	}
}

func TestNotificationsMalformedPermissionDoesNotSuppressInteractions(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	origin := "https://mixed.example.com:443,*"
	interactions := map[string]any{
		origin: map[string]any{
			"setting": map[string]any{
				"1763164800": map[string]any{"display_count": float64(3), "click_count": float64(1)},
			},
		},
	}
	writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{
		origin: "malformed-permission-entry",
	}, interactions, nil))

	recs := collectNotifications(t, home)
	diag := findDiagnosticByStatus(recs, "preferences", "unexpected_entry_type")
	if diag.Module == "" {
		t.Fatalf("expected malformed permission diagnostic, got %+v", recs)
	}
	var rec types.Record
	for _, candidate := range recs {
		if candidate.Data["origin"] == origin && candidate.Data["record_kind"] != "parser_diagnostic" {
			rec = candidate
			break
		}
	}
	if rec.Module == "" {
		t.Fatalf("interaction evidence was not emitted separately: %+v", recs)
	}
	inter, ok := rec.Data["interactions"].([]map[string]any)
	if !ok || len(inter) != 1 {
		t.Fatalf("interactions = %T %v, want one parsed interaction", rec.Data["interactions"], rec.Data["interactions"])
	}
}

func TestNotificationsPreferencesJSONNumberTimestampExact(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default")
	if err := os.MkdirAll(profilePath, 0o755); err != nil {
		t.Fatal(err)
	}
	origin := "https://number.example.com:443,*"
	micros := int64(13407615128123457)
	raw := `{"profile":{"content_settings":{"exceptions":{"notifications":{"` + origin + `":{"setting":1,"last_modified":` + chromeMicrosStr(micros) + `}},"notification_interactions":{}}}}}`
	if err := os.WriteFile(filepath.Join(profilePath, "Preferences"), []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}

	rec := findRecordByOrigin(t, collectNotifications(t, home), origin)
	lastModified := dataMap(t, rec.Data, "last_modified")
	if got, want := lastModified["value"], micros; got != want {
		t.Fatalf("last_modified.value = %v (%T), want exact %d", got, got, want)
	}
	if !rec.EventTime.Equal(chromeTimeToUTC(micros)) {
		t.Fatalf("EventTime = %v, want %v", rec.EventTime, chromeTimeToUTC(micros))
	}
}

func TestNotificationsEmitsAllTimestampedOrigins(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	older := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC)

	notifications := map[string]any{
		"https://old.example.com:443,*": map[string]any{"setting": float64(1), "last_modified": chromeMicrosStr(toChromeMicros(older))},
		"https://new.example.com:443,*": map[string]any{"setting": float64(2), "last_modified": chromeMicrosStr(toChromeMicros(newer))},
	}
	writeChromeProfile(t, home, "Default", permsPrefs("", notifications, map[string]any{}, nil))

	recs := collectNotifications(t, home)
	if got := countOriginRecords(recs); got != 2 {
		t.Fatalf("origin record count = %d, want 2 (total = %d)", got, len(recs))
	}
	oldRec := findRecordByOrigin(t, recs, "https://old.example.com:443,*")
	if !oldRec.EventTime.Equal(older) {
		t.Fatalf("old EventTime = %v, want %v", oldRec.EventTime, older)
	}
	newRec := findRecordByOrigin(t, recs, "https://new.example.com:443,*")
	if !newRec.EventTime.Equal(newer) {
		t.Fatalf("new EventTime = %v, want %v", newRec.EventTime, newer)
	}
}

// --- missing / empty artifacts ---

func TestNotificationsMissingArtifact(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	recs := collectNotifications(t, home)
	if len(recs) != 0 {
		t.Fatalf("expected 0 records on missing Chrome dir, got %d", len(recs))
	}
}

func TestNotificationsEmptyNotificationData(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	writeChromeProfile(t, home, "Default", permsPrefs("Personal", map[string]any{}, map[string]any{}, nil))
	recs := collectNotifications(t, home)
	if len(recs) != 0 {
		t.Fatalf("expected 0 records when no notification data, got %d", len(recs))
	}
}

func TestNotificationsRawContentSettingsRecord(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	prefs := map[string]any{
		"profile": map[string]any{
			"content_settings": map[string]any{
				"exceptions": map[string]any{
					"permission_actions": map[string]any{
						"https://revoked.example:443,*": map[string]any{"last_modified": chromeMicrosStr(toChromeMicros(time.Now().UTC()))},
					},
					"geolocation": map[string]any{
						"https://location.example:443,*": map[string]any{"setting": float64(1)},
					},
				},
			},
		},
	}
	writeChromeProfile(t, home, "Default", prefs)

	recs := collectNotifications(t, home)
	if len(recs) != 1 {
		t.Fatalf("expected 1 raw content_settings record, got %d", len(recs))
	}
	if recs[0].Data["record_kind"] != "content_settings" {
		t.Fatalf("record_kind = %v, want content_settings", recs[0].Data["record_kind"])
	}
	contentSettings := dataMap(t, recs[0].Data, "content_settings")
	exceptions := dataMap(t, contentSettings, "exceptions")
	if _, ok := exceptions["permission_actions"]; !ok {
		t.Fatalf("permission_actions not preserved: %+v", exceptions)
	}
	outOfScope := dataMap(t, recs[0].Data, "out_of_scope_content_settings")
	outOfScopeExceptions := dataMap(t, outOfScope, "exceptions")
	if _, ok := outOfScopeExceptions["geolocation"]; !ok {
		t.Fatalf("unrelated geolocation settings should be preserved as out-of-scope evidence: %+v", outOfScopeExceptions)
	}
	if _, ok := exceptions["geolocation"]; ok {
		t.Fatalf("geolocation should be separated from notification-scoped settings: %+v", exceptions)
	}
}

func TestNotificationsMalformedPreferencesDiagnostic(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default")
	if err := os.MkdirAll(profilePath, 0o755); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"profile":`)
	if err := os.WriteFile(filepath.Join(profilePath, "Preferences"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	recs := collectNotifications(t, home)
	if len(recs) != 1 {
		t.Fatalf("expected 1 diagnostic record, got %d", len(recs))
	}
	if got, want := recs[0].Data["record_kind"], "parser_diagnostic"; got != want {
		t.Errorf("rec.Data[\"record_kind\"] = %v, want %v", got, want)
	}
	if got, want := recs[0].Data["status"], "json_parse_failed"; got != want {
		t.Errorf("rec.Data[\"status\"] = %v, want %v", got, want)
	}
	rawPrefs := dataMap(t, recs[0].Data, "raw_preferences")
	if got, want := rawPrefs["value"], string(raw); got != want {
		t.Fatalf("raw_preferences.value = %v, want %q", got, want)
	}
	if got, want := rawPrefs["length"], len(raw); got != want {
		t.Fatalf("raw_preferences.length = %v, want %d", got, want)
	}
}

func TestNotificationsPreferencesTrailingDataDiagnostic(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default")
	if err := os.MkdirAll(profilePath, 0o755); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"profile":{"content_settings":{"exceptions":{"notifications":{},"notification_interactions":{}}}}} {"extra":true}`)
	if err := os.WriteFile(filepath.Join(profilePath, "Preferences"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	recs := collectNotifications(t, home)
	if len(recs) != 1 {
		t.Fatalf("expected 1 diagnostic record, got %d", len(recs))
	}
	if got, want := recs[0].Data["record_kind"], "parser_diagnostic"; got != want {
		t.Fatalf("record_kind = %v, want %v", got, want)
	}
	if got, want := recs[0].Data["status"], "json_parse_failed"; got != want {
		t.Fatalf("status = %v, want %v", got, want)
	}
	if got, _ := recs[0].Data["error"].(string); !strings.Contains(got, "multiple top-level JSON values") {
		t.Fatalf("error = %q, want multiple top-level JSON values", got)
	}
	rawPrefs := dataMap(t, recs[0].Data, "raw_preferences")
	if got, want := rawPrefs["value"], string(raw); got != want {
		t.Fatalf("raw_preferences.value = %v, want %q", got, want)
	}
	if got, want := rawPrefs["length"], len(raw); got != want {
		t.Fatalf("raw_preferences.length = %v, want %d", got, want)
	}
}

func TestNotificationsEmptyPreferencesDiagnosticPreservesRawBytes(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default")
	if err := os.MkdirAll(profilePath, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profilePath, "Preferences"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	recs := collectNotifications(t, home)
	if len(recs) != 1 {
		t.Fatalf("expected 1 diagnostic record, got %d", len(recs))
	}
	rec := recs[0]
	if got, want := rec.Data["status"], "json_parse_failed"; got != want {
		t.Fatalf("status = %v, want %v", got, want)
	}
	file := browsertest.RequireFileObject(t, rec.Data["file"], filepath.Join(profilePath, "Preferences"), collection.FileSourceFstat, "regular")
	if got, want := file["logical_size"], int64(0); got != want {
		t.Fatalf("file.logical_size = %v, want %d", got, want)
	}
	browsertest.RequireNoKeys(t, rec.Data, "size_bytes", "mod_time", "mode")
	rawPrefs := dataMap(t, rec.Data, "raw_preferences")
	if got := rawPrefs["value"]; got != "" {
		t.Fatalf("raw_preferences.value = %v, want empty string", got)
	}
	if got, want := rawPrefs["length"], 0; got != want {
		t.Fatalf("raw_preferences.length = %v, want %d", got, want)
	}
}

func TestFormatRawPreferencesMarksCapturedPrefix(t *testing.T) {
	prefix := []byte("captured-preferences-prefix")
	prefs := notificationPrefsData{
		status: "size_limit_exceeded",
		size:   int64(len(prefix) + 1024),
		raw:    prefix,
	}

	got := formatRawPreferences(&prefs)
	if got["truncated"] != true {
		t.Fatalf("truncated = %v, want true", got["truncated"])
	}
	if got["exact_bytes_preserved"] != false {
		t.Fatalf("exact_bytes_preserved = %v, want false", got["exact_bytes_preserved"])
	}
	if got["captured_length"] != len(prefix) {
		t.Fatalf("captured_length = %v, want %d", got["captured_length"], len(prefix))
	}
	if got["length"] != prefs.size {
		t.Fatalf("length = %v, want %d", got["length"], prefs.size)
	}
	if got["capture_reason"] != prefs.status {
		t.Fatalf("capture_reason = %v, want %s", got["capture_reason"], prefs.status)
	}
	if got["base64_truncated"] != true {
		t.Fatalf("base64_truncated = %v, want true", got["base64_truncated"])
	}
	if got["exact_encoding"] != "base64_prefix" {
		t.Fatalf("exact_encoding = %v, want base64_prefix", got["exact_encoding"])
	}
	if got["sha1"] != nil {
		t.Fatalf("sha1 = %v, want absent for captured prefix", got["sha1"])
	}
	sum := sha1.Sum(prefix)
	if gotHash, wantHash := got["captured_sha1"], fmt.Sprintf("%x", sum[:]); gotHash != wantHash {
		t.Fatalf("captured_sha1 = %v, want %s", gotHash, wantHash)
	}
	encoded, ok := got["base64"].(string)
	if !ok || encoded == "" {
		t.Fatalf("raw_preferences.base64 = %T(%v), want non-empty string", got["base64"], got["base64"])
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, prefix) {
		t.Fatal("raw_preferences base64 did not reconstruct captured prefix")
	}
}

func TestNotificationsOversizedPreferencesDiagnosticPreservesCapturedPrefix(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default")
	if err := os.MkdirAll(profilePath, 0o755); err != nil {
		t.Fatal(err)
	}

	prefix := []byte(`{"profile":{"name":"Default"}}`)
	func() {
		f, err := os.OpenFile(filepath.Join(profilePath, "Preferences"), os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
		}()
		if _, err := f.Write(prefix); err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(maxPrefsFileSize + 1); err != nil {
			t.Fatal(err)
		}
	}()

	recs := collectNotifications(t, home)
	if len(recs) != 2 {
		t.Fatalf("collectNotifications oversized Preferences records = %d, want 2: %+v", len(recs), recs)
	}
	// The size limit makes the file a failed source; the diagnostic record
	// keeps the captured prefix.
	requireSourceFailure(t, recs, filepath.Join(profilePath, "Preferences"), "preferences: size_limit_exceeded: ")

	rec := recs[1]
	if got, want := rec.Data["status"], "size_limit_exceeded"; got != want {
		t.Fatalf("status = %v, want %v", got, want)
	}
	if got, want := rec.Data["raw_preferences_capture_status"], "captured"; got != want {
		t.Fatalf("raw_preferences_capture_status = %v, want %v", got, want)
	}
	// The record keeps the bytes up to the read limit, as chrome_extensions
	// does (never drop data).
	if got, want := rec.Data["raw_preferences_capture_bytes"], maxPrefsFileSize; got != want {
		t.Fatalf("raw_preferences_capture_bytes = %v, want %d", got, want)
	}

	rawPrefs := dataMap(t, rec.Data, "raw_preferences")
	if got, want := rawPrefs["length"], int64(maxPrefsFileSize+1); got != want {
		t.Fatalf("raw_preferences.length = %v, want %d", got, want)
	}
	if got, want := rawPrefs["captured_length"], maxPrefsFileSize; got != want {
		t.Fatalf("raw_preferences.captured_length = %v, want %d", got, want)
	}
	encoded, ok := rawPrefs["base64"].(string)
	if !ok || encoded == "" {
		t.Fatalf("raw_preferences.base64 = %T(%v), want non-empty string", rawPrefs["base64"], rawPrefs["base64"])
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded[:len(prefix)], prefix) {
		t.Fatal("raw_preferences base64 did not preserve Preferences prefix")
	}
}

func TestReadDiagnosticPrefixReportsCaptureFailure(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "prefs-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	raw, status, captureErr := readDiagnosticPrefix(f, f.Name(), "Default")
	if len(raw) != 0 {
		t.Fatalf("captured bytes = %d, want 0", len(raw))
	}
	if status != "read_failed" {
		t.Fatalf("status = %q, want read_failed", status)
	}
	if captureErr == "" {
		t.Fatal("captureErr is empty, want read error")
	}
}

func TestNotificationsUnexpectedPreferencesSubtreeDiagnostic(t *testing.T) {
	cases := []struct {
		name        string
		prefs       map[string]any
		jsonPath    string
		wantRaw     any
		wantRawType string
	}{
		{
			name:        "profile is not an object",
			prefs:       map[string]any{"profile": []any{"not", "object"}},
			jsonPath:    "$.profile",
			wantRaw:     []any{"not", "object"},
			wantRawType: "[]interface {}",
		},
		{
			name: "content settings is not an object",
			prefs: map[string]any{
				"profile": map[string]any{
					"content_settings": "not-object",
				},
			},
			jsonPath:    "$.profile.content_settings",
			wantRaw:     "not-object",
			wantRawType: "string",
		},
		{
			name: "exceptions is not an object",
			prefs: map[string]any{
				"profile": map[string]any{
					"content_settings": map[string]any{
						"exceptions": false,
					},
				},
			},
			jsonPath:    "$.profile.content_settings.exceptions",
			wantRaw:     false,
			wantRawType: "bool",
		},
		{
			name: "notifications is not an object",
			prefs: map[string]any{
				"profile": map[string]any{
					"content_settings": map[string]any{
						"exceptions": map[string]any{
							"notifications":             []any{"not", "object"},
							"notification_interactions": map[string]any{},
						},
					},
				},
			},
			jsonPath:    "$.profile.content_settings.exceptions.notifications",
			wantRaw:     []any{"not", "object"},
			wantRawType: "[]interface {}",
		},
		{
			name: "notification interactions is not an object",
			prefs: map[string]any{
				"profile": map[string]any{
					"content_settings": map[string]any{
						"exceptions": map[string]any{
							"notifications":             map[string]any{},
							"notification_interactions": "not-object",
						},
					},
				},
			},
			jsonPath:    "$.profile.content_settings.exceptions.notification_interactions",
			wantRaw:     "not-object",
			wantRawType: "string",
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "Users", "john.doe")
			writeChromeProfile(t, home, "Default", tt.prefs)

			recs := collectNotifications(t, home)
			rec := findDiagnosticByStatus(recs, "preferences", "unexpected_json_type")
			if rec.Module == "" {
				t.Fatalf("expected unexpected_json_type diagnostic, got %+v", recs)
			}
			if got := rec.Data["json_path"]; got != tt.jsonPath {
				t.Fatalf("json_path = %v, want %v", got, tt.jsonPath)
			}
			if got := rec.Data["expected"]; got != "object" {
				t.Fatalf("expected = %v, want object", got)
			}
			if got := rec.Data["raw_type"]; got != tt.wantRawType {
				t.Fatalf("raw_type = %v, want %v", got, tt.wantRawType)
			}
			assertRawValue(t, rec.Data["raw"], tt.wantRaw)
			if got := rec.EventTimeDesc; got != "preferences file mtime" {
				t.Fatalf("EventTimeDesc = %q, want preferences file mtime", got)
			}
		})
	}
}

func assertRawValue(t *testing.T, got, want any) {
	t.Helper()
	switch want := want.(type) {
	case []any:
		gotSlice, ok := got.([]any)
		if !ok {
			t.Fatalf("raw value type = %T, want []any", got)
		}
		if !slices.Equal(gotSlice, want) {
			t.Fatalf("raw value = %v, want %v", gotSlice, want)
		}
	default:
		if got != want {
			t.Fatalf("raw value = %v, want %v", got, want)
		}
	}
}

func sameStringSet(got, want []string) bool {
	got = slices.Clone(got)
	want = slices.Clone(want)
	slices.Sort(got)
	slices.Sort(want)
	return slices.Equal(got, want)
}

func TestNotificationsPermissionMtimeFallbackEmitted(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	origin := "https://fallback.example.com:443,*"
	writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{
		origin: map[string]any{
			"setting": float64(1),
		},
	}, map[string]any{}, nil))

	prefsPath := filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default", "Preferences")
	fileMtime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(prefsPath, fileMtime, fileMtime); err != nil {
		t.Fatal(err)
	}

	recs := collectNotifications(t, home)
	rec := findRecordByOrigin(t, recs, origin)
	if got, want := rec.EventTimeDesc, "preferences file mtime"; got != want {
		t.Fatalf("EventTimeDesc = %q, want %q", got, want)
	}
	if !rec.EventTime.Equal(fileMtime) {
		t.Fatalf("EventTime = %v, want %v", rec.EventTime, fileMtime)
	}
}

func TestNotificationsInvalidLastModifiedSurfaced(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	origin := "https://invalid-time.example.com:443,*"
	writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{
		origin: map[string]any{
			"setting":       float64(1),
			"last_modified": "not-a-number",
		},
	}, map[string]any{}, nil))

	prefsPath := filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default", "Preferences")
	fileMtime := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(prefsPath, fileMtime, fileMtime); err != nil {
		t.Fatal(err)
	}

	recs := collectNotifications(t, home)
	rec := findRecordByOrigin(t, recs, origin)
	if got, want := rec.EventTimeDesc, "preferences file mtime"; got != want {
		t.Fatalf("EventTimeDesc = %q, want %q", got, want)
	}
	if got, want := rec.Data["last_modified_parse_status"], "non_numeric_string"; got != want {
		t.Fatalf("last_modified_parse_status = %v, want %q", got, want)
	}
	if got, want := rec.Data["last_modified_raw_type"], "string"; got != want {
		t.Fatalf("last_modified_raw_type = %v, want %q", got, want)
	}
	if got, want := rec.Data["last_modified_raw"], "not-a-number"; got != want {
		t.Fatalf("last_modified_raw = %v, want %q", got, want)
	}
	if rec.Data["last_modified_parse_error"] == "" {
		t.Fatalf("last_modified_parse_error missing: %+v", rec.Data)
	}
}

func TestNotificationsInvalidPermissionSettingSurfaced(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	origin := "https://invalid-setting.example.com:443,*"
	writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{
		origin: map[string]any{
			"setting":       "1",
			"last_modified": chromeMicrosStr(toChromeMicros(time.Now().UTC())),
		},
	}, map[string]any{}, nil))

	recs := collectNotifications(t, home)
	rec := findRecordByOrigin(t, recs, origin)
	if _, ok := rec.Data["setting"]; ok {
		t.Fatalf("setting should be absent for malformed setting: %+v", rec.Data["setting"])
	}
	if got, want := rec.Data["setting_parse_status"], "unexpected_type"; got != want {
		t.Fatalf("setting_parse_status = %v, want %q", got, want)
	}
	if got, want := rec.Data["setting_raw_type"], "string"; got != want {
		t.Fatalf("setting_raw_type = %v, want %q", got, want)
	}
	if got, want := rec.Data["setting_raw"], "1"; got != want {
		t.Fatalf("setting_raw = %v, want %q", got, want)
	}
}

func TestNotificationsInteractionMtimeFallbackEmitted(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	origin := "https://interact.example.com:443,*"
	writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{
		origin: map[string]any{
			"setting": map[string]any{
				"1765843200": map[string]any{"display_count": float64(2), "click_count": float64(1)},
			},
		},
	}, nil))

	prefsPath := filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default", "Preferences")
	fileMtime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(prefsPath, fileMtime, fileMtime); err != nil {
		t.Fatal(err)
	}

	recs := collectNotifications(t, home)
	rec := findRecordByOrigin(t, recs, origin)
	if got, want := rec.EventTimeDesc, "preferences file mtime"; got != want {
		t.Fatalf("EventTimeDesc = %q, want %q", got, want)
	}
	if !rec.EventTime.Equal(fileMtime) {
		t.Fatalf("EventTime = %v, want %v", rec.EventTime, fileMtime)
	}
}

func TestNotificationsInteractionSettingParseStatusSurfaced(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	origin := "https://bad-interaction.example.com:443,*"
	lastMod := time.Date(2025, 12, 16, 0, 0, 0, 0, time.UTC)
	writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{
		origin: map[string]any{
			"last_modified": chromeMicrosStr(toChromeMicros(lastMod)),
			"setting":       []any{"bad", "shape"},
		},
	}, nil))

	recs := collectNotifications(t, home)
	rec := findRecordByOrigin(t, recs, origin)
	if got, want := rec.Data["interactions_parse_status"], "unexpected_setting_type"; got != want {
		t.Fatalf("interactions_parse_status = %v, want %q", got, want)
	}
	if rec.Data["interactions_parse_error"] == "" {
		t.Fatalf("interactions_parse_error missing: %+v", rec.Data)
	}
	if got, want := rec.Data["interactions_setting_raw_type"], "[]interface {}"; got != want {
		t.Fatalf("interactions_setting_raw_type = %v, want %q", got, want)
	}
	if _, ok := rec.Data["interactions"]; ok {
		t.Fatalf("interactions should be absent for malformed setting: %+v", rec.Data["interactions"])
	}
}

func TestNotificationFileIntegrityIssues(t *testing.T) {
	base := unix.Stat_t{Dev: 1, Ino: 2, Uid: 501, Gid: 20, Size: 100}

	fatal, warnings := fileIntegrityIssues(
		0o644,
		base,
		unix.Stat_t{Dev: 9, Ino: 8, Uid: 502, Gid: 21, Size: 200},
		0,
	)
	wantFatal := []string{"opened_file_dev_mismatch", "opened_file_ino_mismatch"}
	if !sameStringSet(fatal, wantFatal) {
		t.Fatalf("fatal issues = %v, want %v", fatal, wantFatal)
	}
	wantWarnings := []string{"opened_file_uid_mismatch", "opened_file_gid_mismatch", "opened_file_size_mismatch"}
	if !sameStringSet(warnings, wantWarnings) {
		t.Fatalf("warning issues = %v, want %v", warnings, wantWarnings)
	}

	fatal, warnings = fileIntegrityIssues(
		0o644,
		base,
		unix.Stat_t{Dev: 1, Ino: 2, Uid: 501, Gid: 20, Size: 200},
		0,
	)
	if len(fatal) != 0 {
		t.Fatalf("fatal issues for size drift = %v, want none", fatal)
	}
	if want := []string{"opened_file_size_mismatch"}; !sameStringSet(warnings, want) {
		t.Fatalf("warning issues for size drift = %v, want %v", warnings, want)
	}
}

func TestNotificationsPreferencesSymlinkRejected(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default")
	if err := os.MkdirAll(profilePath, 0o755); err != nil {
		t.Fatal(err)
	}

	targetOrigin := "https://target.example.com:443,*"
	targetPrefs := permsPrefs("Target", map[string]any{
		targetOrigin: map[string]any{
			"setting":       float64(1),
			"last_modified": chromeMicrosStr(toChromeMicros(time.Now().UTC())),
		},
	}, map[string]any{}, nil)
	targetRaw, err := json.Marshal(targetPrefs)
	if err != nil {
		t.Fatal(err)
	}
	targetPath := filepath.Join(t.TempDir(), "target-preferences.json")
	if err := os.WriteFile(targetPath, targetRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetPath, filepath.Join(profilePath, "Preferences")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	recs := collectNotifications(t, home)
	if len(recs) == 0 {
		t.Fatal("expected an excluded_entry record for symlinked Preferences")
	}

	for _, rec := range recs {
		if rec.Data["origin"] == targetOrigin {
			t.Fatalf("symlink target Preferences content was trusted: %+v", rec.Data)
		}
		if profile, ok := rec.Data["chrome_profile"].(map[string]any); ok && profile["name"] == "Target" {
			t.Fatalf("symlink target Preferences metadata was trusted: %+v", rec.Data)
		}
	}
	requireExcludedLink(t, recs, filepath.Join(profilePath, "Preferences"), targetPath)
	requireExcludedStatus(t, collectStatus(t, notificationsModule{}), 1)
}

// A symbolic link at Preferences does not stop the collection of the
// Platform Notifications store of the profile.
func TestNotificationsPreferencesSymlinkKeepsPlatformRecords(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
	key := notificationKey("DATA", "https_a.example.com_0", "https://a.example.com/n#1")
	val := notificationValue("Kept", "", "body", "tag", "https://a.example.com/i.png")
	writePlatformLog(t, profilePath, "000003.log", frameRecord(ldbRecordFull, buildWriteBatch(1, putEntry(key, val), 1)))
	prefsPath := filepath.Join(profilePath, "Preferences")
	targetPath := filepath.Join(t.TempDir(), "target-preferences.json")
	if err := os.Rename(prefsPath, targetPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetPath, prefsPath); err != nil {
		t.Fatal(err)
	}

	recs := collectNotifications(t, home)
	requireExcludedLink(t, recs, prefsPath, targetPath)
	var kept bool
	for _, rec := range recs {
		kept = kept || rec.Data["title"] == "Kept"
	}
	if !kept {
		t.Fatalf("records = %v, want the platform notification of the profile", recs)
	}
}

// --- streaming + error propagation ---

func TestNotificationsStreamErrorPropagation(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	notifications := map[string]any{
		"https://a.example.com:443,*": map[string]any{"setting": float64(1), "last_modified": chromeMicrosStr(toChromeMicros(time.Now().UTC()))},
	}
	writeChromeProfile(t, home, "Default", permsPrefs("", notifications, map[string]any{}, nil))
	old := chromeHomesOverride
	chromeHomesOverride = home
	t.Cleanup(func() { chromeHomesOverride = old })

	sentinel := errors.New("stop")
	mod := notificationsModule{}
	err := mod.Stream(t.Context(), newTestCollectionRun(t, mod), func(types.Record) error {
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want sentinel", err)
	}
}

func TestNotificationsFailsOpenOnProfileParseError(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	firstProfile := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
	writePlatformLog(t, firstProfile, "000003.log", frameRecord(ldbRecordFull, buildWriteBatch(1, putEntry([]byte("k"), []byte("v")), 1)))

	laterOrigin := "https://later.example.com:443,*"
	writeChromeProfile(t, home, "Profile 1", permsPrefs("", map[string]any{
		laterOrigin: map[string]any{
			"setting":       float64(2),
			"last_modified": chromeMicrosStr(toChromeMicros(time.Now().UTC())),
		},
	}, map[string]any{}, nil))

	sentinel := errors.New("synthetic parser failure")
	mod := notificationsModule{}
	mod.logParser = func(context.Context, io.Reader, string, func(ldbEntry) error) error {
		return sentinel
	}

	recs := collectNotificationsWithModule(t, home, mod)
	wantLogPath := filepath.Join(firstProfile, "Platform Notifications", "000003.log")
	if got := requireSourceFailure(t, recs, wantLogPath, "platform_log: platform_log_parse_aborted: "); !strings.Contains(got, sentinel.Error()) {
		t.Errorf("platform_log_parse_aborted error = %q, want to contain %q", got, sentinel.Error())
	}
	if rec := findRecordByOrigin(t, recs, laterOrigin); rec.Data["origin"] != laterOrigin {
		t.Fatalf("later profile was not collected after parser failure: %+v", rec.Data)
	}
}

// --- context cancellation ---

func TestNotificationsContextCancellation(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	notifications := map[string]any{
		"https://a.example.com:443,*": map[string]any{"setting": float64(1), "last_modified": chromeMicrosStr(toChromeMicros(time.Now().UTC()))},
	}
	writeChromeProfile(t, home, "Default", permsPrefs("", notifications, map[string]any{}, nil))
	old := chromeHomesOverride
	chromeHomesOverride = home
	t.Cleanup(func() { chromeHomesOverride = old })

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	mod := notificationsModule{}
	err := mod.Stream(ctx, newTestCollectionRun(t, mod), func(types.Record) error {
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

// --- platform notifications (LevelDB WAL) ---

func TestNotificationsPlatformNotifications(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	origin := "https://news.example.com"
	permOrigin := "https://news.example.com:443,*"
	lastMod := time.Date(2025, 11, 14, 17, 32, 8, 0, time.UTC)

	// Preferences carries a matching permission entry to exercise enrichment.
	notifications := map[string]any{
		permOrigin: map[string]any{"setting": float64(1), "last_modified": chromeMicrosStr(toChromeMicros(lastMod))},
	}
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("Personal", notifications, map[string]any{}, nil))

	// Build a WAL with a write (full content) and a delete (tombstone).
	writeKey := notificationKey("DATA", "https_news.example.com_0", "https://news.example.com/n#story-42")
	writeVal := notificationValue("Breaking", "", "Read more", "story-42", "https://news.example.com/i.png")
	delKey := notificationKey("DATA", "https_news.example.com_0", "https://news.example.com/n#story-99")
	entries := append(putEntry(writeKey, writeVal), putDeletion(delKey)...)
	wal := frameRecord(ldbRecordFull, buildWriteBatch(17, entries, 2))
	writePlatformLog(t, profilePath, "000003.log", wal)

	recs := collectNotifications(t, home)

	var platform []types.Record
	for _, r := range recs {
		if r.Data["source"] == "platform_notifications" {
			platform = append(platform, r)
		}
	}
	if len(platform) != 2 {
		t.Fatalf("expected 2 platform notification records, got %d (total %d)", len(platform), len(recs))
	}

	var write, del types.Record
	for _, r := range platform {
		switch r.Data["ldb_op"] {
		case "write":
			write = r
		case "delete":
			del = r
		}
	}

	verifyRecordStructure(t, write)
	if write.EventTimeDesc != "platform notification log mtime" {
		t.Errorf("EventTimeDesc = %q, want %q", write.EventTimeDesc, "platform notification log mtime")
	}
	if got, want := write.Data["title"], "Breaking"; got != want {
		t.Errorf("write.Data[%q] = %v, want %v", "title", got, want)
	}
	if got, want := write.Data["body"], "Read more"; got != want {
		t.Errorf("write.Data[%q] = %v, want %v", "body", got, want)
	}
	if got, want := write.Data["tag"], "story-42"; got != want {
		t.Errorf("write.Data[%q] = %v, want %v", "tag", got, want)
	}
	if got, want := write.Data["icon_url"], "https://news.example.com/i.png"; got != want {
		t.Errorf("write.Data[%q] = %v, want %v", "icon_url", got, want)
	}
	if write.Data["origin"] != origin {
		t.Errorf("origin = %v, want %q", write.Data["origin"], origin)
	}
	writeKeyMap := dataMap(t, write.Data, "key")
	writeKeyLen, ok := writeKeyMap["length"].(int)
	if !ok || writeKeyLen == 0 {
		t.Fatalf("key[\"length\"] = %v (%T), want non-zero int", writeKeyMap["length"], writeKeyMap["length"])
	}
	keyParts := dataMap(t, write.Data, "key_parts")
	if got, want := keyParts["origin_encoded"], "https_news.example.com_0"; got != want {
		t.Errorf("key_parts[\"origin_encoded\"] = %v, want %v", got, want)
	}
	typeByte := dataMap(t, keyParts, "type_byte")
	if typeByte["value"] != "p" {
		t.Fatalf("key_parts.type_byte = %+v", typeByte)
	}
	if _, hasLang := write.Data["lang"]; hasLang {
		t.Error("lang should be absent when empty")
	}
	// Permission enrichment merged from Preferences.
	perm := dataMap(t, write.Data, "permission")
	permSetting := dataMap(t, perm, "setting")
	if permSetting["name"] != "allow" {
		t.Errorf("permission.setting = %+v", permSetting)
	}

	// Deletion record omits content fields.
	if del.Data["ldb_op"] != "delete" {
		t.Fatalf("expected delete record, got %v", del.Data["ldb_op"])
	}
	if _, ok := del.Data["title"]; ok {
		t.Error("delete record should not carry a title")
	}
}

func TestNotificationsWALSymlinkRejected(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))

	key := notificationKey("DATA", "https_target.example.com_0", "https://target.example.com/n#1")
	val := notificationValue("SymlinkTarget", "", "Target body", "tag", "https://target.example.com/i.png")
	wal := frameRecord(ldbRecordFull, buildWriteBatch(1, putEntry(key, val), 1))
	targetPath := filepath.Join(t.TempDir(), "target.log")
	if err := os.WriteFile(targetPath, wal, 0o644); err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(profilePath, "Platform Notifications")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetPath, filepath.Join(dir, "000003.log")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	recs := collectNotifications(t, home)
	for _, rec := range recs {
		if rec.Data["title"] == "SymlinkTarget" || rec.Data["ldb_op"] == "write" {
			t.Fatalf("symlink target WAL content was trusted: %+v", rec.Data)
		}
	}
	requireExcludedLink(t, recs, filepath.Join(dir, "000003.log"), targetPath)
	requireExcludedStatus(t, collectStatus(t, notificationsModule{}), 1)
}

func TestNotificationsPlatformLangEmittedWhenPresent(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))

	key := notificationKey("DATA", "https_x.com_0", "https://x.com/n#1")
	val := notificationValue("T", "fr-FR", "B", "g", "https://x.com/i.png")
	wal := frameRecord(ldbRecordFull, buildWriteBatch(1, putEntry(key, val), 1))
	writePlatformLog(t, profilePath, "000003.log", wal)

	recs := collectNotifications(t, home)
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}
	if recs[0].Data["lang"] != "fr-FR" {
		t.Errorf("lang = %v, want fr-FR", recs[0].Data["lang"])
	}
}

func TestNotificationsPlatformUnparseableKeyDiagnostic(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))

	val := notificationValue("Recoverable", "", "Body survives", "tag", "https://x.com/i.png")
	wal := frameRecord(ldbRecordFull, buildWriteBatch(9, putEntry([]byte("DATA:no-null#https://x.com/n#1"), val), 1))
	writePlatformLog(t, profilePath, "000003.log", wal)

	recs := collectNotifications(t, home)
	if len(recs) != 1 {
		t.Fatalf("expected 1 diagnostic record, got %d", len(recs))
	}
	rec := recs[0]
	if got, want := rec.Data["record_kind"], "parser_diagnostic"; got != want {
		t.Errorf("rec.Data[\"record_kind\"] = %v, want %v", got, want)
	}
	if got, want := rec.Data["status"], "notification_key_parse_failed"; got != want {
		t.Errorf("rec.Data[\"status\"] = %v, want %v", got, want)
	}
	if rec.Data["title"] != "Recoverable" || rec.Data["body"] != "Body survives" {
		t.Fatalf("value protobuf fields not preserved: %+v", rec.Data)
	}
	rawValue := dataMap(t, rec.Data, "raw_value")
	rawValueLen, ok := rawValue["length"].(int)
	if !ok || rawValueLen != len(val) {
		t.Fatalf("raw_value[\"length\"] = %v (%T), want %d", rawValue["length"], rawValue["length"], len(val))
	}
	if got, want := rawValue["value"], string(val); got != want {
		t.Fatalf("raw_value[\"value\"] = %v, want %q", got, want)
	}
	diagKey := dataMap(t, rec.Data, "key")
	diagKeyLen, ok := diagKey["length"].(int)
	if !ok || diagKeyLen == 0 {
		t.Fatalf("key[\"length\"] = %v (%T), want non-zero int", diagKey["length"], diagKey["length"])
	}
}

func TestNotificationsPlatformLargeMalformedKeyPreservesExactBytes(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))

	largeKey := []byte("DATA:" + strings.Repeat("k", maxExactBinaryDataSize+17))
	val := notificationValue("Recoverable", "", "Body", "tag", "https://x.com/i.png")
	wal := frameFragmentedRecord(buildWriteBatch(12, putEntry(largeKey, val), 1))
	writePlatformLog(t, profilePath, "000003.log", wal)

	recs := collectNotifications(t, home)
	if len(recs) != 1 {
		t.Fatalf("expected 1 diagnostic record, got %d", len(recs))
	}
	key := dataMap(t, recs[0].Data, "key")
	if got, want := key["length"], len(largeKey); got != want {
		t.Fatalf("key.length = %v, want %d", got, want)
	}
	if _, ok := key["value"]; ok {
		t.Fatalf("large key should not include exact value: %+v", key)
	}
	if key["sha1"] == "" {
		t.Fatalf("large key missing sha1: %+v", key)
	}
	decoded, err := base64.StdEncoding.DecodeString(key["base64"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, largeKey) {
		t.Fatal("key base64 did not reconstruct original bytes")
	}
	if key["exact_bytes_preserved"] != true {
		t.Fatalf("exact_bytes_preserved = %v, want true", key["exact_bytes_preserved"])
	}
}

func TestNotificationsPlatformResourcesRecord(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))

	val := protoLenField(1, []byte("image-bytes"))
	val = append(val, protoLenField(2, []byte("icon-bytes"))...)
	val = append(val, protoLenField(3, []byte("badge-bytes"))...)
	val = append(val, protoLenField(4, []byte("action-icon-1"))...)
	val = append(val, protoLenField(99, []byte("future-resource-field"))...)
	key := notificationKey("RESOURCES", "https_resources.example.com_0", "https://resources.example.com/#1tag")
	wal := frameRecord(ldbRecordFull, buildWriteBatch(10, putEntry(key, val), 1))
	writePlatformLog(t, profilePath, "000003.log", wal)

	recs := collectNotifications(t, home)
	if len(recs) != 1 {
		t.Fatalf("expected 1 resources record, got %d", len(recs))
	}
	rec := recs[0]
	if got, want := rec.Data["record_kind"], "RESOURCES"; got != want {
		t.Fatalf("record_kind = %v, want %v", got, want)
	}
	if got := dataMap(t, rec.Data, "key_parts")["record_type"]; got != "RESOURCES" {
		t.Fatalf("key_parts.record_type = %v, want RESOURCES", got)
	}
	image := dataMap(t, rec.Data, "image")
	if got, want := image["value"], "image-bytes"; got != want {
		t.Fatalf("image.value = %v, want %q", got, want)
	}
	icon := dataMap(t, rec.Data, "notification_icon")
	if got, want := icon["value"], "icon-bytes"; got != want {
		t.Fatalf("notification_icon.value = %v, want %q", got, want)
	}
	badge := dataMap(t, rec.Data, "badge")
	if got, want := badge["value"], "badge-bytes"; got != want {
		t.Fatalf("badge.value = %v, want %q", got, want)
	}
	actionIcons, ok := rec.Data["action_icons"].([]map[string]any)
	if !ok || len(actionIcons) != 1 || actionIcons[0]["value"] != "action-icon-1" {
		t.Fatalf("action_icons not preserved: %+v", rec.Data["action_icons"])
	}
	unknown, ok := rec.Data["unknown_proto_fields"].([]map[string]any)
	if !ok || len(unknown) != 1 {
		t.Fatalf("unknown resource field not preserved: %+v", rec.Data["unknown_proto_fields"])
	}
	if got, want := unknown[0]["scope"], "notification_resources"; got != want {
		t.Fatalf("unknown scope = %v, want %q", got, want)
	}
}

func TestNotificationsPlatformSSTableSymlinkExcluded(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
	dir := filepath.Join(profilePath, "Platform Notifications")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	targetPath := filepath.Join(t.TempDir(), "target.ldb")
	if err := os.WriteFile(targetPath, []byte("target sstable bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	ldbPath := filepath.Join(dir, "000004.ldb")
	if err := os.Symlink(targetPath, ldbPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	recs := collectNotifications(t, home)
	if len(recs) != 1 {
		t.Fatalf("expected 1 .ldb symlink excluded_entry, got %d: %+v", len(recs), recs)
	}
	excluded := requireExcludedLink(t, recs, ldbPath, targetPath)
	if file, _ := excluded["file"].(map[string]any); file["source"] != collection.FileSourceFstatat {
		t.Fatalf("excluded_entry file = %v, want source fstatat (the Lstat relative to the store directory)", file)
	}
	requireExcludedStatus(t, collectStatus(t, notificationsModule{}), 1)
}

func TestNotificationsPlatformDirAccessFailureDiagnostic(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
	platformPath := filepath.Join(profilePath, "Platform Notifications")
	if err := os.WriteFile(platformPath, []byte("not a directory"), 0o644); err != nil {
		t.Fatal(err)
	}

	recs := collectNotifications(t, home)
	if len(recs) != 1 {
		t.Fatalf("expected 1 platform directory collection_error, got %d: %+v", len(recs), recs)
	}
	requireSourceFailure(t, recs, platformPath, "platform_directory_open: non_regular_file: ")
}

func TestNotificationsPlatformDirSymlinkDiagnostic(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
	targetDir := filepath.Join(t.TempDir(), "target-platform-notifications")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	key := notificationKey("DATA", "https_target.example.com_0", "https://target.example.com/n#1")
	val := notificationValue("SymlinkDirTarget", "", "Target body", "tag", "https://target.example.com/i.png")
	wal := frameRecord(ldbRecordFull, buildWriteBatch(1, putEntry(key, val), 1))
	if err := os.WriteFile(filepath.Join(targetDir, "000003.log"), wal, 0o644); err != nil {
		t.Fatal(err)
	}
	platformPath := filepath.Join(profilePath, "Platform Notifications")
	if err := os.Symlink(targetDir, platformPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	recs := collectNotifications(t, home)
	if len(recs) != 1 {
		t.Fatalf("expected 1 platform directory excluded_entry, got %d: %+v", len(recs), recs)
	}
	requireExcludedLink(t, recs, platformPath, targetDir)
	requireExcludedStatus(t, collectStatus(t, notificationsModule{}), 1)
	if recs[0].Data["title"] == "SymlinkDirTarget" || recs[0].Data["ldb_op"] == "write" {
		t.Fatalf("symlinked platform directory content was trusted: %+v", recs[0].Data)
	}
}

func TestNotificationsPlatformDiagnosticRawFragmentAndCurrent(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
	writePlatformLog(t, profilePath, "000003.log", []byte("synthetic"))

	mod := notificationsModule{}
	mod.logParser = func(_ context.Context, _ io.Reader, _ string, fn func(ldbEntry) error) error {
		return fn(ldbEntry{
			opType:      "malformed",
			parseStatus: "oversized_fragment",
			parseError:  "synthetic oversized fragment",
			rawFragment: []byte("fragment"),
			rawCurrent:  []byte("current"),
		})
	}

	recs := collectNotificationsWithModule(t, home, mod)
	diag := findDiagnosticByStatus(recs, "platform_notifications", "oversized_fragment")
	if diag.Module == "" {
		t.Fatalf("expected oversized_fragment diagnostic, got %+v", recs)
	}
	rawFragment := dataMap(t, diag.Data, "raw_fragment")
	if got, want := rawFragment["value"], "fragment"; got != want {
		t.Fatalf("raw_fragment.value = %v, want %v", got, want)
	}
	rawCurrent := dataMap(t, diag.Data, "raw_current")
	if got, want := rawCurrent["value"], "current"; got != want {
		t.Fatalf("raw_current.value = %v, want %v", got, want)
	}
}

func TestNotificationsPlatformRecordUsesParsedTimestamp(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))

	eventTime := time.Date(2025, 2, 3, 4, 5, 6, 0, time.UTC)
	var inner []byte
	inner = append(inner, protoLenField(1, []byte("In range"))...)
	inner = append(inner, protoLenField(4, []byte("Body"))...)
	inner = append(inner, protoLenField(5, []byte("tag"))...)
	inner = append(inner, protoLenField(6, []byte("https://x.com/i.png"))...)
	inner = append(inner, protoVarintField(12, uint64(toChromeMicros(eventTime)))...)
	val := protoLenField(4, inner)
	key := notificationKey("DATA", "https_x.com_0", "https://x.com/n#in-range")
	wal := frameRecord(ldbRecordFull, buildWriteBatch(1, putEntry(key, val), 1))
	writePlatformLog(t, profilePath, "000003.log", wal)

	logPath := filepath.Join(profilePath, "Platform Notifications", "000003.log")
	fileMtime := time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(logPath, fileMtime, fileMtime); err != nil {
		t.Fatal(err)
	}

	recs := collectNotifications(t, home)
	if len(recs) != 1 {
		t.Fatalf("expected 1 platform record using parsed notification timestamp, got %d", len(recs))
	}
	if got, want := recs[0].EventTime, eventTime; !got.Equal(want) {
		t.Errorf("EventTime = %v, want %v", got, want)
	}
	if got, want := recs[0].EventTimeDesc, "platform notification timestamp"; got != want {
		t.Errorf("EventTimeDesc = %q, want %q", got, want)
	}
}

func TestNotificationsFileMtimeFallbackNotSilentlyDropped(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))

	fallbackKey := notificationKey("DATA", "https_fallback.example.com_0", "https://fallback.example.com/n#1")
	fallbackVal := notificationValue("Fallback", "", "No proto timestamp", "fallback", "https://fallback.example.com/i.png")

	protoTime := time.Date(2025, 1, 15, 12, 0, 0, 0, time.UTC)
	var inner []byte
	inner = append(inner, protoLenField(1, []byte("Proto Out"))...)
	inner = append(inner, protoLenField(4, []byte("Out of range"))...)
	inner = append(inner, protoLenField(5, []byte("proto"))...)
	inner = append(inner, protoLenField(6, []byte("https://proto.example.com/i.png"))...)
	inner = append(inner, protoVarintField(12, uint64(toChromeMicros(protoTime)))...)
	protoVal := protoLenField(4, inner)
	protoKey := notificationKey("DATA", "https_proto.example.com_0", "https://proto.example.com/n#1")

	entries := append(putEntry(fallbackKey, fallbackVal), putEntry(protoKey, protoVal)...)
	wal := frameRecord(ldbRecordFull, buildWriteBatch(1, entries, 2))
	writePlatformLog(t, profilePath, "000003.log", wal)

	logPath := filepath.Join(profilePath, "Platform Notifications", "000003.log")
	fileMtime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(logPath, fileMtime, fileMtime); err != nil {
		t.Fatal(err)
	}

	recs := collectNotifications(t, home)
	if len(recs) != 2 {
		t.Fatalf("expected fallback and parsed timestamp records, got %d: %+v", len(recs), recs)
	}
	var rec types.Record
	for _, candidate := range recs {
		if candidate.Data["title"] == "Fallback" {
			rec = candidate
			break
		}
	}
	if rec.Data == nil {
		t.Fatalf("missing fallback record: %+v", recs)
	}
	if got, want := rec.Data["title"], "Fallback"; got != want {
		t.Fatalf("title = %v, want %v", got, want)
	}
	if got, want := rec.EventTimeDesc, "platform notification log mtime"; got != want {
		t.Fatalf("EventTimeDesc = %q, want %q", got, want)
	}
	if !rec.EventTime.Equal(fileMtime) {
		t.Fatalf("EventTime = %v, want %v", rec.EventTime, fileMtime)
	}
}

func TestNotificationsNonPositiveCreationTimeUsesFileMtime(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))

	inner := protoLenField(1, []byte("Creation fallback"))
	inner = append(inner, protoLenField(4, []byte("body"))...)
	inner = append(inner, protoVarintField(12, 0)...)
	val := protoLenField(4, inner)
	val = append(val, protoVarintField(9, 0)...)
	key := notificationKey("DATA", "https_creation.example.com_0", "https://creation.example.com/#1tag")
	wal := frameRecord(ldbRecordFull, buildWriteBatch(4, putEntry(key, val), 1))
	writePlatformLog(t, profilePath, "000003.log", wal)

	logPath := filepath.Join(profilePath, "Platform Notifications", "000003.log")
	fileMtime := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	if err := os.Chtimes(logPath, fileMtime, fileMtime); err != nil {
		t.Fatal(err)
	}

	recs := collectNotifications(t, home)
	if len(recs) != 1 {
		t.Fatalf("expected 1 fallback record, got %d: %+v", len(recs), recs)
	}
	rec := recs[0]
	if got, want := rec.EventTimeDesc, "platform notification log mtime"; got != want {
		t.Fatalf("EventTimeDesc = %q, want %q", got, want)
	}
	if !rec.EventTime.Equal(fileMtime) {
		t.Fatalf("EventTime = %v, want %v", rec.EventTime, fileMtime)
	}
	if got, want := rec.Data["creation_time_parse_status"], "non_positive"; got != want {
		t.Fatalf("creation_time_parse_status = %v, want %q", got, want)
	}
	if got, want := rec.Data["timestamp_parse_status"], "non_positive"; got != want {
		t.Fatalf("timestamp_parse_status = %v, want %q", got, want)
	}
}

func TestNotificationsPlatformRichProtoFields(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))

	eventTime := time.Date(2025, 12, 3, 4, 5, 6, 789000000, time.UTC)
	creationTime := eventTime.Add(-2 * time.Minute)
	action := protoLenField(1, []byte("open"))
	action = append(action, protoLenField(2, []byte("Open"))...)
	action = append(action, protoVarintField(4, 0)...)

	var inner []byte
	inner = append(inner, protoLenField(1, []byte("Rich"))...)
	inner = append(inner, protoLenField(4, []byte("Payload"))...)
	inner = append(inner, protoLenField(5, []byte("rich-tag"))...)
	inner = append(inner, protoLenField(6, []byte("https://x.com/icon.png"))...)
	inner = append(inner, protoVarintField(7, 1)...)
	inner = append(inner, protoLenField(8, []byte{0x01, 0x02, 0x03})...)
	inner = append(inner, protoVarintField(9, 100)...)
	inner = append(inner, protoVarintField(9, 200)...)
	inner = append(inner, protoLenField(10, action)...)
	inner = append(inner, protoVarintField(11, 1)...)
	inner = append(inner, protoVarintField(12, uint64(toChromeMicros(eventTime)))...)
	inner = append(inner, protoVarintField(13, 1)...)
	inner = append(inner, protoLenField(14, []byte("https://x.com/badge.png"))...)
	inner = append(inner, protoLenField(15, []byte("https://x.com/image.png"))...)
	inner = append(inner, protoLenField(99, []byte("future-field"))...)

	val := protoLenField(4, inner)
	val = append(val, protoLenField(5, []byte("notif-123"))...)
	val = append(val, protoVarintField(7, 2)...)
	val = append(val, protoVarintField(9, uint64(toChromeMicros(creationTime)))...)

	key := notificationKey("DATA", "https_x.com_0", "https://x.com/#1rich")
	wal := frameRecord(ldbRecordFull, buildWriteBatch(3, putEntry(key, val), 1))
	writePlatformLog(t, profilePath, "000003.log", wal)

	recs := collectNotifications(t, home)
	if len(recs) != 1 {
		t.Fatalf("expected 1 platform record, got %d", len(recs))
	}
	rec := recs[0]
	if got, want := rec.EventTime, eventTime; !got.Equal(want) {
		t.Errorf("EventTime = %v, want %v", got, want)
	}
	rawValue := dataMap(t, rec.Data, "raw_value")
	if got, want := rawValue["length"], len(val); got != want {
		t.Fatalf("raw_value.length = %v, want %d", got, want)
	}
	if got, want := rec.EventTimeDesc, "platform notification timestamp"; got != want {
		t.Errorf("EventTimeDesc = %q, want %q", got, want)
	}
	if got, want := rec.Data["image_url"], "https://x.com/image.png"; got != want {
		t.Errorf("rec.Data[%q] = %v, want %v", "image_url", got, want)
	}
	if got, want := rec.Data["badge_url"], "https://x.com/badge.png"; got != want {
		t.Errorf("rec.Data[%q] = %v, want %v", "badge_url", got, want)
	}
	if got, want := rec.Data["silent"], true; got != want {
		t.Errorf("rec.Data[%q] = %v, want %v", "silent", got, want)
	}
	if got, want := rec.Data["require_interaction"], true; got != want {
		t.Errorf("rec.Data[%q] = %v, want %v", "require_interaction", got, want)
	}
	if got, want := rec.Data["renotify"], true; got != want {
		t.Errorf("rec.Data[%q] = %v, want %v", "renotify", got, want)
	}
	if got, want := rec.Data["notification_id"], "p#https://x.com/#1rich"; got != want {
		t.Errorf("rec.Data[%q] = %v, want %v", "notification_id", got, want)
	}
	if got, want := rec.Data["notification_id_from_proto"], "notif-123"; got != want {
		t.Errorf("rec.Data[%q] = %v, want %v", "notification_id_from_proto", got, want)
	}
	if got, want := rec.Data["num_clicks"], int64(2); got != want {
		t.Errorf("rec.Data[%q] = %v, want %v", "num_clicks", got, want)
	}
	creation := dataMap(t, rec.Data, "creation_time")
	if got, want := creation["value"], toChromeMicros(creationTime); got != want {
		t.Errorf("creation_time[\"value\"] = %v, want %d", got, want)
	}
	if got, want := creation["formatted"], creationTime.Format(time.RFC3339Nano); got != want {
		t.Errorf("creation_time[\"formatted\"] = %v, want %s", got, want)
	}
	payload := dataMap(t, rec.Data, "data_payload")
	payloadLen, ok := payload["length"].(int)
	if !ok || payloadLen != 3 {
		t.Fatalf("data_payload[\"length\"] = %v (%T), want 3", payload["length"], payload["length"])
	}
	vibration, ok := rec.Data["vibration_pattern"].([]int64)
	if !ok || !slices.Equal(vibration, []int64{100, 200}) {
		t.Fatalf("vibration_pattern = %+v, want [100 200]", rec.Data["vibration_pattern"])
	}
	actions, ok := rec.Data["actions"].([]map[string]any)
	if !ok || len(actions) != 1 || actions[0]["action"] != "open" {
		t.Fatalf("actions not parsed: %+v", rec.Data["actions"])
	}
	unknown, ok := rec.Data["unknown_proto_fields"].([]map[string]any)
	if !ok || len(unknown) == 0 {
		t.Fatalf("unknown proto field not preserved: %+v", rec.Data["unknown_proto_fields"])
	}
	if got, want := unknown[0]["scope"], "notification_data"; got != want {
		t.Fatalf("unknown[0].scope = %v, want %q", got, want)
	}
	if got, want := unknown[0]["field"], 99; got != want {
		t.Fatalf("unknown[0].field = %v, want %d", got, want)
	}
	if got, want := unknown[0]["wire_type"], 2; got != want {
		t.Fatalf("unknown[0].wire_type = %v, want %d", got, want)
	}
	rawUnknown := dataMap(t, unknown[0], "raw")
	if got, want := rawUnknown["value"], "future-field"; got != want {
		t.Fatalf("unknown[0].raw.value = %v, want %q", got, want)
	}
}

func TestNotificationsPlatformCurrentDataProtoFields(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))

	inner := protoLenField(1, []byte("Current"))
	inner = append(inner, protoLenField(4, []byte("Body"))...)
	inner = append(inner, protoLenField(5, []byte("tag"))...)
	inner = append(inner, protoLenField(6, []byte("https://current.example.com/i.png"))...)

	metadataOne := protoLenField(1, []byte("campaign"))
	metadataOne = append(metadataOne, protoLenField(2, []byte("spring"))...)
	metadataTwo := protoLenField(1, []byte("campaign"))
	metadataTwo = append(metadataTwo, protoLenField(2, []byte("summer"))...)

	val := protoLenField(4, inner)
	val = append(val, protoVarintField(15, 1)...)
	val = append(val, protoLenField(16, metadataOne)...)
	val = append(val, protoLenField(16, metadataTwo)...)

	key := notificationKey("DATA", "https_current.example.com_0", "https://current.example.com/#1current-tag")
	wal := frameRecord(ldbRecordFull, buildWriteBatch(11, putEntry(key, val), 1))
	writePlatformLog(t, profilePath, "000003.log", wal)

	recs := collectNotifications(t, home)
	if len(recs) != 1 {
		t.Fatalf("expected 1 platform record, got %d", len(recs))
	}
	rec := recs[0]
	if got, want := rec.Data["is_shown_by_browser"], true; got != want {
		t.Fatalf("is_shown_by_browser = %v, want %v", got, want)
	}
	metadata := dataMap(t, rec.Data, "serialized_metadata")
	if got, want := metadata["campaign"], "summer"; got != want {
		t.Fatalf("serialized_metadata[campaign] = %v, want %q", got, want)
	}
	entries, ok := rec.Data["serialized_metadata_entries"].([]map[string]any)
	if !ok || len(entries) != 2 {
		t.Fatalf("serialized_metadata_entries = %+v, want two raw entries", rec.Data["serialized_metadata_entries"])
	}
	if got, want := entries[0]["value"], "spring"; got != want {
		t.Fatalf("first metadata entry value = %v, want %q", got, want)
	}
	if got, want := entries[1]["value"], "summer"; got != want {
		t.Fatalf("second metadata entry value = %v, want %q", got, want)
	}
	dupes, ok := rec.Data["serialized_metadata_duplicate_keys"].([]string)
	if !ok || len(dupes) != 1 || dupes[0] != "campaign" {
		t.Fatalf("serialized_metadata_duplicate_keys = %+v", rec.Data["serialized_metadata_duplicate_keys"])
	}
	keyParts := dataMap(t, rec.Data, "key_parts")
	idParts := dataMap(t, keyParts, "notification_id_parts")
	if got, want := idParts["kind"], "persistent"; got != want {
		t.Fatalf("notification_id_parts.kind = %v, want %q", got, want)
	}
	if got, want := idParts["developer_tag"], "current-tag"; got != want {
		t.Fatalf("notification_id_parts.developer_tag = %v, want %q", got, want)
	}
	if got, want := rec.Data["origin_from_key"], "https://current.example.com"; got != want {
		t.Fatalf("origin_from_key = %v, want %q", got, want)
	}
}

func TestParseNotificationValueOuterFields(t *testing.T) {
	creationTime := time.Date(2025, 12, 5, 6, 7, 8, 9000000, time.UTC)
	val := protoVarintField(1, 101)
	val = append(val, protoLenField(2, []byte("https://proto.example.com"))...)
	val = append(val, protoVarintField(3, 202)...)
	val = append(val, protoVarintField(6, 1)...)
	val = append(val, protoVarintField(8, 4)...)
	val = append(val, protoVarintField(9, uint64(toChromeMicros(creationTime)))...)
	val = append(val, protoVarintField(10, 11)...)
	val = append(val, protoVarintField(11, 22)...)
	val = append(val, protoVarintField(12, 33)...)
	val = append(val, protoVarintField(13, 1)...)
	val = append(val, protoVarintField(14, 1)...)

	parsed := newRecordFormatter().parseNotificationValue(val)
	if got, want := parsed.fields["persistent_notification_id"], int64(101); got != want {
		t.Fatalf("persistent_notification_id = %v, want %v", got, want)
	}
	if got, want := parsed.fields["origin_from_proto"], "https://proto.example.com"; got != want {
		t.Fatalf("origin_from_proto = %v, want %q", got, want)
	}
	if got, want := parsed.fields["service_worker_registration_id"], int64(202); got != want {
		t.Fatalf("service_worker_registration_id = %v, want %v", got, want)
	}
	if got, want := parsed.fields["replaced_existing_notification"], true; got != want {
		t.Fatalf("replaced_existing_notification = %v, want %v", got, want)
	}
	if got, want := parsed.fields["num_action_button_clicks"], int64(4); got != want {
		t.Fatalf("num_action_button_clicks = %v, want %v", got, want)
	}
	if !parsed.eventTime.Equal(creationTime) {
		t.Fatalf("eventTime = %v, want %v", parsed.eventTime, creationTime)
	}
	creation := dataMap(t, parsed.fields, "creation_time")
	if got, want := creation["formatted"], creationTime.Format(time.RFC3339Nano); got != want {
		t.Fatalf("creation_time.formatted = %v, want %v", got, want)
	}
	if got, want := parsed.fields["time_until_first_click_millis"], int64(11); got != want {
		t.Fatalf("time_until_first_click_millis = %v, want %v", got, want)
	}
	if got, want := parsed.fields["time_until_last_click_millis"], int64(22); got != want {
		t.Fatalf("time_until_last_click_millis = %v, want %v", got, want)
	}
	if got, want := parsed.fields["time_until_close_millis"], int64(33); got != want {
		t.Fatalf("time_until_close_millis = %v, want %v", got, want)
	}
	closed := dataMap(t, parsed.fields, "closed_reason")
	if got, want := closed["name"], "developer"; got != want {
		t.Fatalf("closed_reason.name = %v, want %q", got, want)
	}
	if got, want := parsed.fields["has_triggered"], true; got != want {
		t.Fatalf("has_triggered = %v, want %v", got, want)
	}
}

func TestParseNotificationValueWrongWireTypePreservesUnknown(t *testing.T) {
	parsed := newRecordFormatter().parseNotificationValue(protoLenField(7, []byte("not-a-varint")))
	if len(parsed.unknown) != 1 {
		t.Fatalf("unknown fields = %+v, want one field", parsed.unknown)
	}
	unknown := parsed.unknown[0]
	if got, want := unknown["scope"], "outer"; got != want {
		t.Fatalf("unknown.scope = %v, want %q", got, want)
	}
	if got, want := unknown["field"], 7; got != want {
		t.Fatalf("unknown.field = %v, want %v", got, want)
	}
	if got, want := unknown["wire_type"], 2; got != want {
		t.Fatalf("unknown.wire_type = %v, want %v", got, want)
	}
	raw := dataMap(t, unknown, "raw")
	if got, want := raw["value"], "not-a-varint"; got != want {
		t.Fatalf("unknown.raw.value = %v, want %q", got, want)
	}
}

func TestClosedReasonName(t *testing.T) {
	tests := map[int64]string{
		0:  "user",
		1:  "developer",
		2:  "unknown",
		99: "unrecognized_99",
	}
	for value, want := range tests {
		if got := closedReasonName(value); got != want {
			t.Fatalf("closedReasonName(%d) = %q, want %q", value, got, want)
		}
	}
}

// --- unit tests for pure helpers ---

func TestFormatRecordBinaryPreservesLargeValuesAsBase64(t *testing.T) {
	raw := make([]byte, maxExactBinaryDataSize+17)
	for i := range raw {
		raw[i] = byte(i % 251)
	}
	got := formatRecordBinary(raw)
	if got["value"] != nil || got["hex"] != nil {
		t.Fatalf("large binary value should not include exact value/hex keys: %+v", got)
	}
	encoded, ok := got["base64"].(string)
	if !ok || encoded == "" {
		t.Fatalf("large binary value should include exact base64: %+v", got)
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, raw) {
		t.Fatal("base64 payload did not reconstruct original bytes")
	}
	if got["exact_bytes_preserved"] != true {
		t.Fatalf("exact_bytes_preserved = %v, want true", got["exact_bytes_preserved"])
	}
	if got["length"] != len(raw) {
		t.Fatalf("length = %v, want %d", got["length"], len(raw))
	}
	sum := sha1.Sum(raw)
	if gotHash, wantHash := got["sha1"], fmt.Sprintf("%x", sum[:]); gotHash != wantHash {
		t.Fatalf("sha1 = %v, want %s", gotHash, wantHash)
	}
}

func TestFormatRecordBinaryPreservesHugeValuesAsBase64(t *testing.T) {
	raw := make([]byte, 700*1024)
	for i := range raw {
		raw[i] = byte(i % 251)
	}
	got := formatRecordBinary(raw)
	encoded, ok := got["base64"].(string)
	if !ok || encoded == "" {
		t.Fatalf("huge binary value should include exact base64: %+v", got)
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, raw) {
		t.Fatal("base64 payload did not reconstruct original bytes")
	}
	if got["truncated"] != nil {
		t.Fatalf("truncated = %v, want absent", got["truncated"])
	}
	if got["base64_truncated"] != nil {
		t.Fatalf("base64_truncated = %v, want absent", got["base64_truncated"])
	}
	if got["exact_bytes_preserved"] != true {
		t.Fatalf("exact_bytes_preserved = %v, want true", got["exact_bytes_preserved"])
	}
	if got["captured_length"] != nil {
		t.Fatalf("captured_length = %v, want absent", got["captured_length"])
	}
	if got["length"] != len(raw) {
		t.Fatalf("length = %v, want %d", got["length"], len(raw))
	}
}

func TestFormatRecordTextPreservesLargeValuesAsBase64(t *testing.T) {
	raw := []byte(strings.Repeat("x", maxExactTextDataSize+17))
	got, ok := formatRecordText(raw).(map[string]any)
	if !ok {
		t.Fatalf("large text formatting returned %T, want map", formatRecordText(raw))
	}
	if got["encoding"] != "utf-8" {
		t.Fatalf("encoding = %v, want utf-8", got["encoding"])
	}
	if got["value"] != nil || got["hex"] != nil {
		t.Fatalf("large text value should not include exact value/hex: %+v", got)
	}
	encoded, ok := got["base64"].(string)
	if !ok || encoded == "" {
		t.Fatalf("formatter.formatBinary(raw).base64 = %T(%v), want non-empty string", got["base64"], got["base64"])
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, raw) {
		t.Fatal("base64 payload did not reconstruct original text bytes")
	}
}

func TestAddNotificationPreservesExplicitEmptyContentFields(t *testing.T) {
	absent := map[string]any{}
	addNotification(absent, &parsedNotificationValue{fields: make(map[string]any)})
	for _, key := range []string{"title", "body", "icon_url", "tag"} {
		if _, ok := absent[key]; ok {
			t.Fatalf("%s should be absent when proto field is absent: %+v", key, absent)
		}
	}

	present := map[string]any{}
	addNotification(present, &parsedNotificationValue{
		title:      "",
		body:       "",
		iconURL:    "",
		tag:        "",
		hasTitle:   true,
		hasBody:    true,
		hasIconURL: true,
		hasTag:     true,
		fields:     make(map[string]any),
	})
	for _, key := range []string{"title", "body", "icon_url", "tag"} {
		if got, ok := present[key]; !ok || got != "" {
			t.Fatalf("%s = %v (present=%v), want explicit empty string", key, got, ok)
		}
	}
}

func TestRecordFormatterBudgetBoundsManySmallExactValues(t *testing.T) {
	formatter := newRecordFormatter()
	raw := bytes.Repeat([]byte("x"), 100*1024)
	first := formatter.formatBinary(raw)
	if first["value"] == nil {
		t.Fatalf("first field unexpectedly summarized before budget exhaustion: %+v", first)
	}
	second := formatter.formatBinary(raw)
	if second["value"] == nil {
		t.Fatalf("second field unexpectedly summarized before budget exhaustion: %+v", second)
	}
	got := formatter.formatBinary(raw)
	if got["value"] != nil || got["hex"] != nil {
		t.Fatalf("budget-exhausted field should not include exact value/hex: %+v", got)
	}
	if got["format_reason"] != "record_exact_output_budget_exhausted" {
		t.Fatalf("format_reason = %v, want record_exact_output_budget_exhausted", got["format_reason"])
	}
	encoded, ok := got["base64"].(string)
	if !ok || encoded == "" {
		t.Fatalf("formatter.formatBinary(raw).base64 = %T(%v), want non-empty string", got["base64"], got["base64"])
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, raw) {
		t.Fatal("budget-exhausted base64 payload did not reconstruct original bytes")
	}
	if got["truncated"] != nil {
		t.Fatalf("truncated = %v, want absent", got["truncated"])
	}
	if got["exact_bytes_preserved"] != true {
		t.Fatalf("exact_bytes_preserved = %v, want true", got["exact_bytes_preserved"])
	}
	if got["exact_output_budget_bytes"] != maxExactRecordDataSize {
		t.Fatalf("exact_output_budget_bytes = %v, want %d", got["exact_output_budget_bytes"], maxExactRecordDataSize)
	}
}

func TestParseNotificationSetting(t *testing.T) {
	present := []struct {
		name      string
		raw       any
		wantValue int64
		wantName  string
	}{
		{"float64 default", float64(0), 0, "default"},
		{"float64 allow", float64(1), 1, "allow"},
		{"float64 block", float64(2), 2, "block"},
		{"float64 ask", float64(3), 3, "ask"},
		{"float64 session_only", float64(4), 4, "session_only"},
		{"float64 unknown value", float64(9), 9, "unknown"},
		{"int64 allow", int64(1), 1, "allow"},
	}
	for _, tt := range present {
		t.Run(tt.name, func(t *testing.T) {
			val, name, ok := parseNotificationSetting(map[string]any{"setting": tt.raw})
			if !ok {
				t.Fatalf("parseNotificationSetting(%v) ok = false, want true", tt.raw)
			}
			if val != tt.wantValue || name != tt.wantName {
				t.Errorf("parseNotificationSetting(%v) = (%d,%q), want (%d,%q)", tt.raw, val, name, tt.wantValue, tt.wantName)
			}
		})
	}

	absent := []struct {
		name string
		raw  any // nil means absent key
	}{
		{"absent key", nil},
		{"string value", "1"},
		{"fractional json number", json.Number("1.5")},
		{"fractional float64", float64(1.5)},
	}
	for _, tt := range absent {
		t.Run(tt.name, func(t *testing.T) {
			var entry map[string]any
			if tt.raw != nil {
				entry = map[string]any{"setting": tt.raw}
			} else {
				entry = map[string]any{}
			}
			_, _, ok := parseNotificationSetting(entry)
			if ok {
				t.Errorf("parseNotificationSetting(%v) ok = true, want false (key absent or non-numeric type)", tt.raw)
			}
			issue := notificationSettingIssue(entry)
			if tt.raw == nil {
				if issue != nil {
					t.Fatalf("notificationSettingIssue(absent) = %+v, want nil", issue)
				}
				return
			}
			if issue == nil {
				t.Fatalf("notificationSettingIssue(%v) = nil, want issue", tt.raw)
			}
			if issue["status"] == "" || issue["raw_type"] == "" {
				t.Fatalf("notificationSettingIssue(%v) missing status/raw_type: %+v", tt.raw, issue)
			}
		})
	}
}

func TestParseChromeNotificationMicros(t *testing.T) {
	tm := time.Date(2025, 11, 14, 17, 32, 8, 123456000, time.UTC)
	micros := toChromeMicros(tm)

	t.Run("parses string timestamp", func(t *testing.T) {
		gotMicros, gotTime := parseNotificationMicros(chromeMicrosStr(micros))
		if gotMicros != micros || !gotTime.Equal(tm) {
			t.Errorf("got (%d,%v), want (%d,%v)", gotMicros, gotTime, micros, tm)
		}
	})
	t.Run("parses float64 timestamp", func(t *testing.T) {
		// Small value safely representable as float64.
		small := int64(13_000_000_000_000)
		gotMicros, gotTime := parseNotificationMicros(float64(small))
		if gotMicros != small {
			t.Errorf("parseNotificationMicros(float64(%d)) micros = %d, want %d", small, gotMicros, small)
		}
		if gotTime.IsZero() {
			t.Errorf("parseNotificationMicros(float64(%d)) time = zero, want non-zero", small)
		}
	})
	t.Run("parses JSON number exactly", func(t *testing.T) {
		micros := int64(13407615128123457)
		gotMicros, gotTime := parseNotificationMicros(json.Number(chromeMicrosStr(micros)))
		if gotMicros != micros {
			t.Errorf("parseNotificationMicros(json.Number(%d)) micros = %d, want %d", micros, gotMicros, micros)
		}
		if !gotTime.Equal(chromeTimeToUTC(micros)) {
			t.Errorf("parseNotificationMicros(json.Number(%d)) time = %v, want %v", micros, gotTime, chromeTimeToUTC(micros))
		}
	})
	t.Run("invalid string", func(t *testing.T) {
		if m, ts := parseNotificationMicros("not-a-number"); m != 0 || !ts.IsZero() {
			t.Errorf("parseNotificationMicros(%q) = (%d, %v), want (0, zero time)", "not-a-number", m, ts)
		}
	})
	t.Run("rejects zero timestamp", func(t *testing.T) {
		if m, ts := parseNotificationMicros("0"); m != 0 || !ts.IsZero() {
			t.Errorf("parseNotificationMicros(%q) = (%d, %v), want (0, zero time)", "0", m, ts)
		}
	})
	t.Run("rejects negative timestamp", func(t *testing.T) {
		if m, ts := parseNotificationMicros(chromeMicrosStr(-5)); m != 0 || !ts.IsZero() {
			t.Errorf("parseNotificationMicros(%q) = (%d, %v), want (0, zero time)", chromeMicrosStr(-5), m, ts)
		}
	})
	t.Run("unsupported type", func(t *testing.T) {
		if m, ts := parseNotificationMicros(true); m != 0 || !ts.IsZero() {
			t.Errorf("parseNotificationMicros(true) = (%d, %v), want (0, zero time)", m, ts)
		}
	})
}

func TestParseNotificationInteractions(t *testing.T) {
	entry := map[string]any{
		"setting": map[string]any{
			"1763251200": map[string]any{"display_count": float64(7)}, // click_count omitted
			"1763164800": map[string]any{"display_count": float64(4), "click_count": float64(1)},
			"not-a-date": map[string]any{"display_count": float64(1)}, // skipped
		},
	}
	got := parseInteractions(entry)
	if len(got) != 3 {
		t.Fatalf("expected 3 interactions (bad date preserved), got %d", len(got))
	}
	// Sorted ascending, zero-filled missing counts.
	if got[0]["date_unix"].(int64) != 1763164800 {
		t.Errorf("not sorted: %+v", got)
	}
	if got[1]["click_count"].(int64) != 0 {
		t.Errorf("missing click_count not zero-filled: %+v", got[1])
	}
	if got[0]["date"] != "2025-11-15" {
		t.Errorf("date = %v", got[0]["date"])
	}
	rawCounts := dataMap(t, got[0], "raw_counts")
	if got, want := rawCounts["click_count"], float64(1); got != want {
		t.Errorf("raw_counts click_count = %v, want %v", got, want)
	}
	if got[2]["parse_status"] != "invalid_day_key" || got[2]["date_raw"] != "not-a-date" ||
		got[2]["display_count"].(int64) != 1 {
		t.Errorf("invalid day bucket not preserved: %+v", got[2])
	}

	// No setting map => nil.
	if parseInteractions(map[string]any{}) != nil {
		t.Error("expected nil for entry without setting")
	}

	t.Run("non-map setting returns nil", func(t *testing.T) {
		entry := map[string]any{"setting": []any{"bad", "shape"}}
		got := parseInteractions(entry)
		if len(got) != 0 {
			t.Errorf("parseInteractions(non-map setting) = %v, want empty/nil", got)
		}
	})
	t.Run("non-map count bucket preserves raw value", func(t *testing.T) {
		entry := map[string]any{
			"setting": map[string]any{
				"1763251200": "bad-shape",
			},
		}
		got := parseInteractions(entry)
		if len(got) != 1 {
			t.Fatalf("len(got) = %d, want 1: %+v", len(got), got)
		}
		if got[0]["parse_status"] != "unexpected_counts_type" {
			t.Fatalf("parse_status = %v, want unexpected_counts_type", got[0]["parse_status"])
		}
		if got[0]["raw_counts"] != "bad-shape" {
			t.Fatalf("raw_counts = %v, want bad-shape", got[0]["raw_counts"])
		}
		if got[0]["raw_counts_type"] != "string" {
			t.Fatalf("raw_counts_type = %v, want string", got[0]["raw_counts_type"])
		}
	})
	t.Run("non-numeric count value is flagged", func(t *testing.T) {
		entry := map[string]any{
			"setting": map[string]any{
				"1763251200": map[string]any{"display_count": "bad", "click_count": float64(1)},
			},
		}
		got := parseInteractions(entry)
		if len(got) != 1 {
			t.Fatalf("len(got) = %d, want 1: %+v", len(got), got)
		}
		if got[0]["parse_status"] != "unexpected_count_value" {
			t.Fatalf("parse_status = %v, want unexpected_count_value", got[0]["parse_status"])
		}
		if got[0]["display_count"].(int64) != 0 || got[0]["click_count"].(int64) != 1 {
			t.Fatalf("decoded counts = %+v, want invalid display zeroed and click preserved", got[0])
		}
	})
	t.Run("invalid day and count both surfaced", func(t *testing.T) {
		entry := map[string]any{
			"setting": map[string]any{
				"not-a-date": map[string]any{"display_count": "bad", "click_count": float64(1)},
			},
		}
		got := parseInteractions(entry)
		if len(got) != 1 {
			t.Fatalf("len(got) = %d, want 1: %+v", len(got), got)
		}
		statuses, ok := got[0]["parse_statuses"].([]string)
		if !ok {
			t.Fatalf("parse_statuses = %T %v, want []string", got[0]["parse_statuses"], got[0]["parse_statuses"])
		}
		want := []string{"unexpected_count_value", "invalid_day_key"}
		if !slices.Equal(statuses, want) {
			t.Fatalf("parse_statuses = %v, want %v", statuses, want)
		}
		if got[0]["parse_status"] != "unexpected_count_value" {
			t.Fatalf("parse_status = %v, want unexpected_count_value", got[0]["parse_status"])
		}
	})
}

func TestChromeNotificationTimeRoundTrip(t *testing.T) {
	tm := time.Date(2025, 11, 14, 17, 32, 8, 123456000, time.UTC)
	got := chromeTimeToUTC(toChromeMicros(tm))
	if !got.Equal(tm) {
		t.Errorf("chromeTimeToUTC round-trip = %v, want %v", got, tm)
	}
}

func TestChromeNotificationsRegistration(t *testing.T) {
	m, ok := registry.Get("chrome_notifications")
	if !ok {
		t.Fatal("chrome_notifications must be registered")
	}
	if got, want := m.Name(), "chrome_notifications"; got != want {
		t.Errorf("Name() = %q, want %q", got, want)
	}

	// Groups are derived from the package path: browser/chrome → groups "browser" and "browser/chrome"
	g, ok := registry.GetGroup("browser/chrome")
	if !ok {
		t.Fatal("group browser/chrome must exist")
	}
	found := false
	for _, name := range g {
		if name == "chrome_notifications" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("group browser/chrome does not contain chrome_notifications: %v", g)
	}
}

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
		source, _ := rec.Data["source"].(string)
		file := browsertest.RequireFileObject(t, rec.Data["file"], source, "", "directory")
		if file["access_mask"] != uint32(0o755) || file["modified_time"] != mtime.Format(time.RFC3339Nano) || rec.Data["status"] == nil {
			t.Errorf("file values lost: %v", rec.Data)
		}
		if file["source"] == collection.FileSourceNotObserved || file["logical_size"] == nil {
			t.Errorf("file = %v, want the observed stat with the size", file)
		}
		browsertest.RequireNoKeys(t, rec.Data, "mode", "mod_time", "size_bytes")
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
	prefs := notificationPrefsData{path: "/Users/john.doe/Default/Preferences", status: "size_limit_exceeded", errorMessage: "too big", size: 99 << 20, mtime: mtime, integrityIssues: []string{"link_count_changed"},
		info: fakeFileInfo{name: "Preferences", size: 99 << 20, mtime: mtime}, infoSource: collection.FileSourceFstat}
	count, err := streamProfileNotifications(t.Context(), info, prefs, &stats, st.Emit)
	if err != nil || count != 1 || len(records) != 1 {
		t.Fatalf("count = %d, err = %v, records = %v", count, err, records)
	}
	data := records[0].Data
	if data["record_kind"] != collection.ErrorRecordKind || records[0].Username != "john.doe" {
		t.Fatalf("record = %v", records[0])
	}
	file := browsertest.RequireFileObject(t, data["file"], prefs.path, collection.FileSourceFstat, "regular")
	if file["logical_size"] != int64(99<<20) || data["max_size_bytes"] != int64(maxPrefsFileSize) || file["modified_time"] != mtime.Format(time.RFC3339Nano) || data["status"] != "size_limit_exceeded" {
		t.Errorf("Preferences values lost: %v", data)
	}
	browsertest.RequireNoKeys(t, data, "size_bytes", "mod_time")
	if issues, _ := data["integrity_issues"].([]string); len(issues) != 1 || issues[0] != "link_count_changed" {
		t.Errorf("integrity_issues = %v", data["integrity_issues"])
	}
	if cp, _ := data["chrome_profile"].(map[string]any); cp["directory"] != "Default" || cp["browser"] != "Chrome" {
		t.Errorf("chrome_profile = %v", data["chrome_profile"])
	}
}

// A path that was a link at the Lstat and is not the same link after the
// Readlink gives a symlink object with symlink_target_error.
func TestChromeNotificationsChangedLinkHasSymlinkTargetError(t *testing.T) {
	var records []types.Record
	st := collection.NewStatus(collection.StatusEnvelope{Module: moduleName, Category: "browser"}, func(rec types.Record) error {
		records = append(records, rec)
		return nil
	})
	stats := collectionStats{st: st}
	link := filepath.Join(t.TempDir(), "000003.ldb")
	if err := os.Symlink("first", link); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	info := profileInfo{username: "john.doe", profilePath: "/Users/john.doe/Default", profileName: "Default", browserName: "Chrome"}
	if err := stats.failChangedLink(info, link, "sstable_open", fi, errors.New("link changed")); err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("records = %v, want one collection_error", records)
	}
	file := browsertest.RequireFileObject(t, records[0].Data["file"], link, collection.FileSourceFstatat, "symlink")
	if file["symlink_target"] != nil || file["symlink_target_error"] != collection.SymlinkTargetChangedAfterLstat {
		t.Errorf("file symlink_target, symlink_target_error = %#v, %#v; want nil, changed after lstat", file["symlink_target"], file["symlink_target_error"])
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
		file := browsertest.RequireFileObject(t, rec.Data["file"], logPath, collection.FileSourceLstat, "regular")
		if rec.Data["record_kind"] != "parser_diagnostic" || rec.Data["records_emitted_before_error"] != 1 || file["logical_size"] != int64(10) || file["modified_time"] != mtime.Format(time.RFC3339Nano) || rec.Data["evidence_partial"] != true {
			t.Errorf("platform log values lost: %v", rec.Data)
		}
		browsertest.RequireNoKeys(t, rec.Data, "size_bytes", "mod_time", "mode")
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
		file := browsertest.RequireFileObject(t, rec.Data["chrome_variant_file"], variant, collection.FileSourceFstat, "directory")
		if rec.Data["path"] != link || rec.Data["chrome_variant"] != "Chrome" || rec.Data["chrome_variant_path"] != variant || file["modified_time"] != mtime.Format(time.RFC3339Nano) {
			t.Errorf("variant values lost: %v", rec.Data)
		}
		browsertest.RequireNoKeys(t, rec.Data, "chrome_variant_mode", "chrome_variant_mod_time")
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

// TestNotificationsWALListedAsLinkIsCheckedAgain checks that a WAL log that
// the directory listing showed as a symbolic link, but that is a regular
// file when Kangal processes it, is not recorded as an excluded link. The
// listing is old, so Kangal runs Lstat again and reads the regular file
// (R1, R6).
func TestNotificationsWALListedAsLinkIsCheckedAgain(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Users", "john.doe")
	profilePath := writeChromeProfile(t, home, "Default", permsPrefs("", map[string]any{}, map[string]any{}, nil))
	dir := filepath.Join(profilePath, "Platform Notifications")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "000003.log")
	if err := os.Symlink("/elsewhere/000003.log", logPath); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Type()&os.ModeSymlink == 0 {
		t.Fatalf("ReadDir = %v, %v, want one symbolic link", entries, err)
	}
	// The link becomes a regular WAL after the listing.
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	key := notificationKey("DATA", "https_x.com_0", "https://x.com/n#1")
	val := notificationValue("SwappedIn", "", "Body", "tag", "https://x.com/i.png")
	if err := os.WriteFile(logPath, frameRecord(ldbRecordFull, buildWriteBatch(1, putEntry(key, val), 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	dirFile, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer dirFile.Close()

	var recs []types.Record
	st := collection.NewStatus(collection.StatusEnvelope{Module: moduleName, Category: "browser"}, func(rec types.Record) error {
		recs = append(recs, rec)
		return nil
	})
	stats := collectionStats{st: st}
	info := profileInfo{username: "john.doe", profilePath: profilePath, profileName: "Default", browserName: "Chrome"}
	artifact := platformArtifact{name: "000003.log", path: logPath, entry: entries[0]}
	if _, err := processPlatformLog(t.Context(), dirFile, artifact, info, notificationPrefsData{}, newRecordBuilder(moduleName), parseLevelDBLog, &stats, st.Emit); err != nil {
		t.Fatalf("processPlatformLog = %v", err)
	}
	var read bool
	for _, rec := range recs {
		if rec.Data["record_kind"] == collection.ExcludedRecordKind {
			t.Fatalf("record = %v, want no excluded_entry: the path is not a symbolic link now", rec.Data)
		}
		if rec.Data["title"] == "SwappedIn" {
			read = true
		}
	}
	if !read {
		t.Errorf("records = %v, want the record of the regular WAL", recs)
	}
}

// fakeFileInfo is an os.FileInfo without a stat structure.
type fakeFileInfo struct {
	name  string
	size  int64
	mtime time.Time
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return f.size }
func (f fakeFileInfo) Mode() os.FileMode  { return 0o644 }
func (f fakeFileInfo) ModTime() time.Time { return f.mtime }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }
