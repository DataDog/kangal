// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"howett.net/plist"

	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

// =============================================================================
// Fixture helpers
// =============================================================================

// profileFixture describes the fields needed to build a synthetic profile dict
// matching the shape that `profiles show -all -output stdout-xml` emits.
type profileFixture struct {
	Identifier        string
	UUID              string
	DisplayName       string
	Description       string
	Organization      string
	VerificationState string
	ProfileType       string
	ProfileVersion    any
	InstallDate       time.Time
	InstallDateString string
	RemovalDisallowed *bool // nil = key absent (removable by default)
	PayloadTypes      []string
	PayloadItems      []map[string]any
}

func (f profileFixture) toMap() map[string]any {
	profileVersion := f.ProfileVersion
	if profileVersion == nil {
		profileVersion = uint64(0)
	}
	m := map[string]any{
		"ProfileIdentifier":        f.Identifier,
		"ProfileUUID":              f.UUID,
		"ProfileDisplayName":       f.DisplayName,
		"ProfileDescription":       f.Description,
		"ProfileOrganization":      f.Organization,
		"ProfileVerificationState": f.VerificationState,
		"ProfileType":              f.ProfileType,
		"ProfileVersion":           profileVersion,
	}
	if f.InstallDateString != "" {
		m["ProfileInstallDate"] = f.InstallDateString
	} else if !f.InstallDate.IsZero() {
		m["ProfileInstallDate"] = f.InstallDate
	}
	// The profiles CLI emits ProfileRemovalDisallowed as a string, not a bool.
	if f.RemovalDisallowed != nil {
		if *f.RemovalDisallowed {
			m["ProfileRemovalDisallowed"] = "true"
		} else {
			m["ProfileRemovalDisallowed"] = "false"
		}
	}
	if len(f.PayloadItems) > 0 {
		items := make([]any, 0, len(f.PayloadItems))
		for _, item := range f.PayloadItems {
			items = append(items, item)
		}
		m["ProfileItems"] = items
	} else if len(f.PayloadTypes) > 0 {
		// profiles show -output stdout-xml uses ProfileItems (not PayloadContent)
		// as the top-level array, with PayloadType on each item.
		items := make([]any, 0, len(f.PayloadTypes))
		for _, pt := range f.PayloadTypes {
			items = append(items, map[string]any{
				"PayloadType":       pt,
				"PayloadIdentifier": pt + ".payload",
			})
		}
		m["ProfileItems"] = items
	}
	return m
}

func configProfileBoolPtr(b bool) *bool { return &b }

// buildProfilesOutputWithUsers encodes a profiles-CLI-style plist with device
// profiles under _computerlevel and per-user profiles under their username keys.
func buildProfilesOutputWithUsers(t *testing.T, deviceProfiles []profileFixture, userProfiles map[string][]profileFixture) []byte {
	t.Helper()
	root := map[string]any{}
	device := make([]any, 0, len(deviceProfiles))
	for _, p := range deviceProfiles {
		device = append(device, p.toMap())
	}
	root["_computerlevel"] = device
	for user, profiles := range userProfiles {
		arr := make([]any, 0, len(profiles))
		for _, p := range profiles {
			arr = append(arr, p.toMap())
		}
		root[user] = arr
	}
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(root); err != nil {
		t.Fatalf("buildProfilesOutputWithUsers: encode: %v", err)
	}
	return buf.Bytes()
}

// buildProfilesOutput encodes a profiles-CLI-style plist with the given device
// profiles under _computerlevel and returns it as XML plist bytes.
func buildProfilesOutput(t *testing.T, deviceProfiles ...profileFixture) []byte {
	t.Helper()
	profiles := make([]any, 0, len(deviceProfiles))
	for _, p := range deviceProfiles {
		profiles = append(profiles, p.toMap())
	}
	root := map[string]any{
		"_computerlevel": profiles,
	}
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(root); err != nil {
		t.Fatalf("buildProfilesOutput: encode: %v", err)
	}
	return buf.Bytes()
}

// stubProfilesRunner replaces profilesRunner with a fake that returns the
// given bytes/error and restores the original on t.Cleanup.
func stubProfilesRunner(t *testing.T, out []byte, err error) {
	t.Helper()
	orig := profilesRunner
	profilesRunner = func(_ context.Context, _ time.Duration) ([]byte, error) {
		return out, err
	}
	t.Cleanup(func() { profilesRunner = orig })
}

func recordsOfKind(recs []types.Record, kind string) []types.Record {
	var out []types.Record
	for _, rec := range recs {
		if rec.Data["record_kind"] == kind {
			out = append(out, rec)
		}
	}
	return out
}

func requireRecordsOfKind(t *testing.T, recs []types.Record, kind string, want int) []types.Record {
	t.Helper()
	got := recordsOfKind(recs, kind)
	if len(got) != want {
		t.Fatalf("records with record_kind=%q: got %d, want %d; all records=%v", kind, len(got), want, recordKinds(recs))
	}
	return got
}

func requireOneRecordOfKind(t *testing.T, recs []types.Record, kind string) types.Record {
	t.Helper()
	return requireRecordsOfKind(t, recs, kind, 1)[0]
}

func requireConfigProfileRecords(t *testing.T, recs []types.Record, want int) []types.Record {
	t.Helper()
	return requireRecordsOfKind(t, recs, recordKindConfigProfile, want)
}

func requireStatusRecord(t *testing.T, recs []types.Record) types.Record {
	t.Helper()
	return requireOneRecordOfKind(t, recs, recordKindConfigProfilesStatus)
}

func recordKinds(recs []types.Record) []any {
	kinds := make([]any, 0, len(recs))
	for _, rec := range recs {
		kinds = append(kinds, rec.Data["record_kind"])
	}
	return kinds
}

// =============================================================================
// Happy path — single device profile
// =============================================================================

func TestConfigProfilesCollect_Basic(t *testing.T) {
	installDate := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)
	out := buildProfilesOutput(t, profileFixture{
		Identifier:        "com.example.mdm.profile",
		UUID:              "AABBCCDD-1234-5678-ABCD-000000000001",
		DisplayName:       "Example MDM Profile",
		Organization:      "Example Corp",
		VerificationState: "verified",
		InstallDateString: "2026-01-15 10:00:00 +0000",
		RemovalDisallowed: configProfileBoolPtr(true),
		PayloadTypes:      []string{"com.apple.mdm", "com.apple.security.scep"},
	})
	stubProfilesRunner(t, out, nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	rec := requireConfigProfileRecords(t, recs, 1)[0]
	status := requireStatusRecord(t, recs)
	verifyConfigProfileRecordStructure(t, rec)

	if got, want := rec.Data["record_kind"], any("configuration_profile"); got != want {
		t.Errorf("record_kind = %q, want %q", got, want)
	}
	if got, want := rec.Data["profile_identifier"], any("com.example.mdm.profile"); got != want {
		t.Errorf("profile_identifier = %q, want %q", got, want)
	}
	if got, want := rec.Data["profile_uuid"], any("AABBCCDD-1234-5678-ABCD-000000000001"); got != want {
		t.Errorf("profile_uuid = %q, want %q", got, want)
	}
	if got, want := rec.Data["profile_display_name"], any("Example MDM Profile"); got != want {
		t.Errorf("profile_display_name = %q, want %q", got, want)
	}
	if got, want := rec.Data["profile_organization"], any("Example Corp"); got != want {
		t.Errorf("profile_organization = %q, want %q", got, want)
	}
	if got, want := rec.Data["signed"], any("verified"); got != want {
		t.Errorf("signed = %q, want %q", got, want)
	}
	if got, want := rec.Data["scope"], any("device"); got != want {
		t.Errorf("scope = %q, want %q", got, want)
	}
	if got := rec.Data["is_removable"]; got != false {
		t.Errorf("is_removable = %v, want false (ProfileRemovalDisallowed=true)", got)
	}
	if rec.EventTime != installDate {
		t.Errorf("event_time = %v, want %v", rec.EventTime, installDate)
	}
	if got, want := rec.EventTimeDesc, "profile_install_date"; got != want {
		t.Errorf("event_time_desc = %q, want %q", got, want)
	}
	if got, want := rec.SourcePath, "profiles show -all -output stdout-xml"; got != want {
		t.Errorf("SourcePath = %q, want %q", got, want)
	}
	if got, want := status.Data["profiles_emitted"], any(1); got != want {
		t.Errorf("status profiles_emitted = %v, want %v", got, want)
	}
}

func TestConfigProfilesCollect_StatusRecord(t *testing.T) {
	out := buildProfilesOutput(t, profileFixture{
		Identifier:  "com.example.status",
		UUID:        "UUID-STATUS",
		InstallDate: time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC),
	})
	stubProfilesRunner(t, out, nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	profile := requireConfigProfileRecords(t, recs, 1)[0]
	status := requireStatusRecord(t, recs)
	if got, want := status.Data["profiles_emitted"], any(1); got != want {
		t.Errorf("profiles_emitted = %v, want %v", got, want)
	}
	for _, rec := range recs {
		if !rec.Collected.Equal(profile.Collected) {
			t.Errorf("record kind %v collected=%v, want shared collected=%v", rec.Data["record_kind"], rec.Collected, profile.Collected)
		}
	}

	stubProfilesRunner(t, nil, errors.New("exit status 1"))
	recs, err = collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect command error should be emitted as records, got %v", err)
	}
	requireOneRecordOfKind(t, recs, recordKindConfigProfilesError)
	status = requireStatusRecord(t, recs)
	if status.Data["command_error"] == nil {
		t.Fatal("command_error missing from status record")
	}
	if got, want := status.Data["profiles_emitted"], any(0); got != want {
		t.Errorf("profiles_emitted on command error = %v, want %v", got, want)
	}
}

// =============================================================================
// Payload types and notable filtering
// =============================================================================

func TestConfigProfilesCollect_PayloadTypes(t *testing.T) {
	out := buildProfilesOutput(t, profileFixture{
		Identifier:   "com.example.policy",
		UUID:         "AABBCCDD-1234-5678-ABCD-000000000002",
		InstallDate:  time.Now().UTC(),
		PayloadTypes: []string{"com.apple.mdm", "com.apple.webcontent-filter", "com.apple.dock"},
	})
	stubProfilesRunner(t, out, nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	rec := requireConfigProfileRecords(t, recs, 1)[0]
	requireStatusRecord(t, recs)

	pts, ok := rec.Data["payload_types"].([]string)
	if !ok {
		t.Fatalf("payload_types type = %T, want []string", rec.Data["payload_types"])
	}
	if len(pts) != 3 {
		t.Errorf("payload_types len = %d, want 3; got %v", len(pts), pts)
	}

	notable, ok := rec.Data["notable_payload_types"].([]string)
	if !ok {
		t.Fatalf("notable_payload_types type = %T, want []string", rec.Data["notable_payload_types"])
	}
	// com.apple.mdm and com.apple.webcontent-filter are notable; com.apple.dock is not
	if len(notable) != 2 {
		t.Errorf("notable_payload_types = %v, want [com.apple.mdm com.apple.webcontent-filter]", notable)
	}
	for _, want := range []string{"com.apple.mdm", "com.apple.webcontent-filter"} {
		if !slices.Contains(notable, want) {
			t.Errorf("notable_payload_types missing %q", want)
		}
	}
}

func TestConfigProfilesCollect_NoNotablePayloads(t *testing.T) {
	out := buildProfilesOutput(t, profileFixture{
		Identifier:   "com.example.benign",
		UUID:         "AABBCCDD-1234-5678-ABCD-000000000003",
		InstallDate:  time.Now().UTC(),
		PayloadTypes: []string{"com.apple.dock", "com.apple.screensaver"},
	})
	stubProfilesRunner(t, out, nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	rec := requireConfigProfileRecords(t, recs, 1)[0]
	requireStatusRecord(t, recs)

	notable := rec.Data["notable_payload_types"]
	switch v := notable.(type) {
	case []string:
		if len(v) != 0 {
			t.Errorf("notable_payload_types = %v, want empty", v)
		}
	case nil:
		// acceptable
	default:
		t.Errorf("notable_payload_types unexpected type %T", notable)
	}
}

func TestConfigProfilesCollect_PayloadItemsCaptured(t *testing.T) {
	out := buildProfilesOutput(t, profileFixture{
		Identifier:        "com.example.payload-items",
		UUID:              "UUID-PAYLOAD-ITEMS",
		InstallDateString: "2026-01-15 10:00:00 +0000",
		PayloadItems: []map[string]any{
			{
				"PayloadType":       "com.apple.mdm",
				"PayloadIdentifier": "com.example.payload.mdm",
				"PayloadContent": map[string]any{
					"Certificate": []byte{1, 2, 3, 4},
				},
			},
			{
				"PayloadType":       "com.apple.security.scep",
				"PayloadIdentifier": "com.example.payload.scep",
				"PayloadContent": map[string]any{
					"Nested": []any{
						map[string]any{"Blob": []byte{5, 6, 7}},
					},
				},
			},
		},
	})
	stubProfilesRunner(t, out, nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	rec := requireConfigProfileRecords(t, recs, 1)[0]
	requireStatusRecord(t, recs)

	items, ok := rec.Data["payload_items"].([]any)
	if !ok {
		t.Fatalf("payload_items type = %T, want []any", rec.Data["payload_items"])
	}
	if len(items) != 2 {
		t.Fatalf("payload_items len = %d, want 2", len(items))
	}
	first, ok := items[0].(map[string]any)
	if !ok {
		t.Fatalf("payload_items[0] type = %T, want map[string]any", items[0])
	}
	// Standard payload-envelope keys are normalized to snake_case.
	if got, want := first["payload_type"], any("com.apple.mdm"); got != want {
		t.Errorf("payload_type = %v, want %v", got, want)
	}
	if got, want := first["payload_identifier"], any("com.example.payload.mdm"); got != want {
		t.Errorf("payload_identifier = %v, want %v", got, want)
	}
	if _, ok := first["PayloadType"]; ok {
		t.Error("verbatim PayloadType key still present; want normalized payload_type")
	}
	content, ok := first["payload_content"].(map[string]any)
	if !ok {
		t.Fatalf("payload_content type = %T, want map[string]any", first["payload_content"])
	}
	// Keys nested under payload_content stay verbatim (actual Apple config keys).
	if got, want := content["Certificate"], any("AQIDBA=="); got != want {
		t.Errorf("nested []byte value = %v, want base64 %v", got, want)
	}
	pts, ok := rec.Data["payload_types"].([]string)
	if !ok {
		t.Fatalf("payload_types type = %T, want []string", rec.Data["payload_types"])
	}
	if !slices.Equal(pts, []string{"com.apple.mdm", "com.apple.security.scep"}) {
		t.Errorf("payload_types = %v, want [com.apple.mdm com.apple.security.scep]", pts)
	}
}

func TestConfigProfilesCollect_OversizedPayloadGuarded(t *testing.T) {
	out := buildProfilesOutput(t, profileFixture{
		Identifier:        "com.example.oversized-payload",
		UUID:              "UUID-OVERSIZED",
		InstallDateString: "2026-01-15 10:00:00 +0000",
		PayloadItems: []map[string]any{
			{
				"PayloadType":       "com.apple.webcontent-filter",
				"PayloadIdentifier": "com.example.payload.large",
				"PayloadContent": map[string]any{
					"Rules": strings.Repeat("A", maxConfigProfileRecordEncodedBytes),
				},
			},
		},
	})
	stubProfilesRunner(t, out, nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	rec := requireConfigProfileRecords(t, recs, 1)[0]
	status := requireStatusRecord(t, recs)
	if _, ok := rec.Data["payload_items"]; ok {
		t.Fatal("payload_items present on oversized record, want omitted")
	}
	if got, want := rec.Data["payload_items_omitted"], any(true); got != want {
		t.Errorf("payload_items_omitted = %v, want %v", got, want)
	}
	if rec.Data["payload_items_bytes"] == nil {
		t.Error("payload_items_bytes missing")
	}
	pts, ok := rec.Data["payload_types"].([]string)
	if !ok {
		t.Fatalf("payload_types type = %T, want []string", rec.Data["payload_types"])
	}
	if !slices.Equal(pts, []string{"com.apple.webcontent-filter"}) {
		t.Errorf("payload_types = %v, want [com.apple.webcontent-filter]", pts)
	}
	line, err := rec.JSONLine()
	if err != nil {
		t.Fatalf("JSONLine failed: %v", err)
	}
	if len(line) >= 1<<20 {
		t.Fatalf("record JSON line len = %d, want below 1 MiB", len(line))
	}
	if got, want := status.Data["payload_items_omitted"], any(1); got != want {
		t.Errorf("status payload_items_omitted = %v, want %v", got, want)
	}
}

// =============================================================================
// Removability logic
// =============================================================================

func TestConfigProfilesCollect_IsRemovable_DisallowedFalse(t *testing.T) {
	out := buildProfilesOutput(t, profileFixture{
		Identifier:        "com.example.removable",
		UUID:              "AABBCCDD-1234-5678-ABCD-000000000004",
		InstallDate:       time.Now().UTC(),
		RemovalDisallowed: configProfileBoolPtr(false), // "false" string → removable
	})
	stubProfilesRunner(t, out, nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	rec := requireConfigProfileRecords(t, recs, 1)[0]
	requireStatusRecord(t, recs)
	if got := rec.Data["is_removable"]; got != true {
		t.Errorf("is_removable = %v, want true (ProfileRemovalDisallowed=false)", got)
	}
}

func TestConfigProfilesCollect_IsRemovable_KeyAbsent(t *testing.T) {
	out := buildProfilesOutput(t, profileFixture{
		Identifier:  "com.example.unmanaged",
		UUID:        "AABBCCDD-1234-5678-ABCD-000000000005",
		InstallDate: time.Now().UTC(),
		// RemovalDisallowed absent → removable by default
	})
	stubProfilesRunner(t, out, nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	rec := requireConfigProfileRecords(t, recs, 1)[0]
	requireStatusRecord(t, recs)
	if got := rec.Data["is_removable"]; got != true {
		t.Errorf("is_removable = %v, want true (ProfileRemovalDisallowed absent)", got)
	}
}

// =============================================================================
// Multiple profiles
// =============================================================================

func TestConfigProfilesCollect_MultipleProfiles(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	out := buildProfilesOutput(t,
		profileFixture{
			Identifier:  "com.example.profile1",
			UUID:        "AABBCCDD-1234-5678-ABCD-000000000010",
			InstallDate: now,
		},
		profileFixture{
			Identifier:  "com.example.profile2",
			UUID:        "AABBCCDD-1234-5678-ABCD-000000000011",
			InstallDate: now,
		},
		profileFixture{
			Identifier:  "com.example.profile3",
			UUID:        "AABBCCDD-1234-5678-ABCD-000000000012",
			InstallDate: now,
		},
	)
	stubProfilesRunner(t, out, nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	profiles := requireConfigProfileRecords(t, recs, 3)
	status := requireStatusRecord(t, recs)
	seen := map[string]struct{}{}
	for _, r := range profiles {
		id, _ := r.Data["profile_identifier"].(string)
		seen[id] = struct{}{}
	}
	for _, want := range []string{"com.example.profile1", "com.example.profile2", "com.example.profile3"} {
		if _, ok := seen[want]; !ok {
			t.Errorf("missing profile %q in records", want)
		}
	}
	if got, want := status.Data["profiles_emitted"], any(3); got != want {
		t.Errorf("status profiles_emitted = %v, want %v", got, want)
	}
}

// =============================================================================
// Per-user profiles
// =============================================================================

func TestConfigProfilesCollect_PerUserProfiles(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	out := buildProfilesOutputWithUsers(t,
		[]profileFixture{
			{Identifier: "com.example.device", UUID: "UUID-DEV", InstallDate: now},
		},
		map[string][]profileFixture{
			"john.doe": {
				{Identifier: "com.example.user", UUID: "UUID-USER", InstallDate: now},
			},
		},
	)
	stubProfilesRunner(t, out, nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	profiles := requireConfigProfileRecords(t, recs, 2)
	requireStatusRecord(t, recs)

	byScope := map[string]types.Record{}
	for _, r := range profiles {
		byScope[r.Data["scope"].(string)] = r
	}

	deviceRec, ok := byScope["device"]
	if !ok {
		t.Fatal("no record with scope=device")
	}
	if deviceRec.Username != "" {
		t.Errorf("device record username = %q, want empty", deviceRec.Username)
	}

	userRec, ok := byScope["john.doe"]
	if !ok {
		t.Fatal("no record with scope=john.doe")
	}
	if userRec.Username != "john.doe" {
		t.Errorf("user record username = %q, want john.doe", userRec.Username)
	}
	if got, want := userRec.Data["profile_identifier"], any("com.example.user"); got != want {
		t.Errorf("user record profile_identifier = %q, want %q", got, want)
	}
}

// =============================================================================
// Empty output — no device profiles
// =============================================================================

func TestConfigProfilesCollect_NoDeviceProfiles(t *testing.T) {
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(map[string]any{}); err != nil {
		t.Fatalf("plist.Encode(empty map) failed: %v", err)
	}
	stubProfilesRunner(t, buf.Bytes(), nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	requireConfigProfileRecords(t, recs, 0)
	status := requireStatusRecord(t, recs)
	if got, want := status.Data["profiles_emitted"], any(0); got != want {
		t.Errorf("status profiles_emitted = %v, want %v", got, want)
	}
}

func TestConfigProfilesCollect_EmptyDeviceProfiles(t *testing.T) {
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(map[string]any{
		"_computerlevel": []any{},
	}); err != nil {
		t.Fatalf("plist.Encode(empty _computerlevel) failed: %v", err)
	}
	stubProfilesRunner(t, buf.Bytes(), nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	requireConfigProfileRecords(t, recs, 0)
	status := requireStatusRecord(t, recs)
	if got, want := status.Data["profiles_emitted"], any(0); got != want {
		t.Errorf("status profiles_emitted = %v, want %v", got, want)
	}
}

// =============================================================================
// Corrupt profile entries — non-dict elements skipped, siblings still emitted
// =============================================================================

func TestConfigProfilesCollect_CorruptProfileEntry(t *testing.T) {
	good := profileFixture{
		Identifier:  "com.example.good",
		UUID:        "UUID-GOOD",
		InstallDate: time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC),
	}
	raw := map[string]any{
		"_computerlevel": []any{
			"this-is-not-a-dict",
			good.toMap(),
		},
	}
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(raw); err != nil {
		t.Fatalf("encode: %v", err)
	}
	stubProfilesRunner(t, buf.Bytes(), nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	profile := requireConfigProfileRecords(t, recs, 1)[0]
	requireRecordsOfKind(t, recs, recordKindMalformedProfileEntry, 1)
	status := requireStatusRecord(t, recs)
	if got, want := profile.Data["profile_identifier"], any("com.example.good"); got != want {
		t.Errorf("profile_identifier = %q, want %q", got, want)
	}
	if got, want := status.Data["entries_skipped"], any(1); got != want {
		t.Errorf("status entries_skipped = %v, want %v", got, want)
	}
}

func TestConfigProfilesCollect_NonArrayScope(t *testing.T) {
	raw := map[string]any{
		"_computerlevel": "not-an-array",
	}
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(raw); err != nil {
		t.Fatalf("encode: %v", err)
	}
	stubProfilesRunner(t, buf.Bytes(), nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	requireConfigProfileRecords(t, recs, 0)
	malformed := requireOneRecordOfKind(t, recs, recordKindMalformedScope)
	status := requireStatusRecord(t, recs)
	if got, want := malformed.Data["scope"], any("_computerlevel"); got != want {
		t.Errorf("malformed scope = %v, want %v", got, want)
	}
	if got, want := status.Data["scopes_skipped"], any(1); got != want {
		t.Errorf("status scopes_skipped = %v, want %v", got, want)
	}
}

// =============================================================================
// payload item guards
// =============================================================================

func TestConfigProfilesCollect_ProfileItemsNotArray(t *testing.T) {
	// ProfileItems is a string instead of an array. The collector should return
	// nil payload data, increment the status counter, and still emit the profile record.
	raw := map[string]any{
		"_computerlevel": []any{
			map[string]any{
				"ProfileIdentifier": "com.example.bad-items",
				"ProfileUUID":       "UUID-BADITEMS",
				"ProfileItems":      "not-an-array",
			},
		},
	}
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(raw); err != nil {
		t.Fatalf("encode: %v", err)
	}
	stubProfilesRunner(t, buf.Bytes(), nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	rec := requireConfigProfileRecords(t, recs, 1)[0]
	status := requireStatusRecord(t, recs)
	if got, want := rec.Data["profile_identifier"], any("com.example.bad-items"); got != want {
		t.Errorf("profile_identifier = %q, want %q", got, want)
	}
	if got, want := status.Data["payload_entries_skipped"], any(1); got != want {
		t.Errorf("status payload_entries_skipped = %v, want %v", got, want)
	}
}

func TestConfigProfilesCollect_ProfileItemsContainsNonDict(t *testing.T) {
	// ProfileItems array contains a non-dict entry followed by a valid payload.
	// The non-dict entry should be skipped; the valid payload type should still appear.
	raw := map[string]any{
		"_computerlevel": []any{
			map[string]any{
				"ProfileIdentifier": "com.example.mixed-items",
				"ProfileUUID":       "UUID-MIXEDITEMS",
				"ProfileItems": []any{
					"not-a-dict",
					map[string]any{
						"PayloadType":       "com.apple.mdm",
						"PayloadIdentifier": "com.apple.mdm.payload",
					},
				},
			},
		},
	}
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(raw); err != nil {
		t.Fatalf("encode: %v", err)
	}
	stubProfilesRunner(t, buf.Bytes(), nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	rec := requireConfigProfileRecords(t, recs, 1)[0]
	status := requireStatusRecord(t, recs)
	pts, ok := rec.Data["payload_types"].([]string)
	if !ok {
		t.Fatalf("payload_types type = %T, want []string", rec.Data["payload_types"])
	}
	if len(pts) != 1 || pts[0] != "com.apple.mdm" {
		t.Errorf("payload_types = %v, want [com.apple.mdm]", pts)
	}
	if got, want := status.Data["payload_entries_skipped"], any(1); got != want {
		t.Errorf("status payload_entries_skipped = %v, want %v", got, want)
	}
}

func TestConfigProfilesCollect_ProfileItemMissingPayloadType(t *testing.T) {
	out := buildProfilesOutput(t, profileFixture{
		Identifier:        "com.example.missing-payload-type",
		UUID:              "UUID-MISSING-PAYLOAD-TYPE",
		InstallDateString: "2026-01-15 10:00:00 +0000",
		PayloadItems: []map[string]any{
			{
				"PayloadIdentifier": "com.example.payload.no-type",
				"PayloadContent": map[string]any{
					"Setting": "preserved",
				},
			},
		},
	})
	stubProfilesRunner(t, out, nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	rec := requireConfigProfileRecords(t, recs, 1)[0]
	status := requireStatusRecord(t, recs)
	items, ok := rec.Data["payload_items"].([]any)
	if !ok {
		t.Fatalf("payload_items type = %T, want []any", rec.Data["payload_items"])
	}
	if len(items) != 1 {
		t.Fatalf("payload_items len = %d, want 1", len(items))
	}
	if got, want := status.Data["payload_entries_skipped"], any(1); got != want {
		t.Errorf("status payload_entries_skipped = %v, want %v", got, want)
	}
}

// =============================================================================
// Command failure → collection_error record
// =============================================================================

func TestConfigProfilesCollect_CommandError(t *testing.T) {
	stubProfilesRunner(t, nil, errors.New("exit status 1"))

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect should not return error; got %v", err)
	}
	rec := requireOneRecordOfKind(t, recs, recordKindConfigProfilesError)
	status := requireStatusRecord(t, recs)
	if got, want := rec.Data["record_kind"], any("collection_error"); got != want {
		t.Errorf("record_kind = %q, want %q", got, want)
	}
	if rec.Data["error"] == nil {
		t.Error("error field missing from collection_error record")
	}
	if rec.EventTime.IsZero() {
		t.Error("collection_error event_time should be collection time, got zero")
	}
	if rec.EventTimeDesc == "" {
		t.Error("collection_error event_time_desc should describe collection time")
	}
	if status.Data["command_error"] == nil {
		t.Error("status command_error missing")
	}
}

func TestConfigProfilesCollect_BadPlist(t *testing.T) {
	stubProfilesRunner(t, []byte("not a plist at all \xf0\x9f"), nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect should not return error on bad plist; got %v", err)
	}
	rec := requireOneRecordOfKind(t, recs, recordKindConfigProfilesError)
	status := requireStatusRecord(t, recs)
	if got, want := rec.Data["record_kind"], any("collection_error"); got != want {
		t.Errorf("record_kind = %q, want %q", got, want)
	}
	preview, ok := rec.Data["raw_output_preview"].(string)
	if !ok {
		t.Fatalf("raw_output_preview type = %T, want string", rec.Data["raw_output_preview"])
	}
	if !utf8.ValidString(preview) {
		t.Errorf("raw_output_preview is not valid UTF-8: %q", preview)
	}
	if status.Data["decode_error"] == nil {
		t.Error("status decode_error missing")
	}
}

func TestConfigProfilesCollect_GoldenRealOutputWithTrailer(t *testing.T) {
	out, err := os.ReadFile("testdata/configuration_profiles/profiles_show_all_stdout_xml.xml")
	if err != nil {
		t.Fatalf("read golden fixture: %v", err)
	}
	stubProfilesRunner(t, out, nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	requireRecordsOfKind(t, recs, recordKindConfigProfilesError, 0)
	rec := requireConfigProfileRecords(t, recs, 1)[0]
	status := requireStatusRecord(t, recs)
	if got, want := rec.Data["profile_identifier"], any("com.example.scrubbed.profile"); got != want {
		t.Errorf("profile_identifier = %v, want %v", got, want)
	}
	if got, want := status.Data["profiles_reported"], any(1); got != want {
		t.Errorf("profiles_reported = %v, want %v", got, want)
	}
	if status.Data["count_mismatch"] != nil {
		t.Errorf("count_mismatch = %v, want absent", status.Data["count_mismatch"])
	}
	items, ok := rec.Data["payload_items"].([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("payload_items = %#v, want one captured item", rec.Data["payload_items"])
	}
}

// =============================================================================
// Timestamp preservation
// =============================================================================

func TestConfigProfilesCollect_EmitsAllInstallDates(t *testing.T) {
	old := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	recent := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	out := buildProfilesOutput(t,
		profileFixture{Identifier: "com.example.old", UUID: "UUID-OLD", InstallDate: old},
		profileFixture{Identifier: "com.example.recent", UUID: "UUID-RECENT", InstallDate: recent},
	)
	stubProfilesRunner(t, out, nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	profiles := requireConfigProfileRecords(t, recs, 2)
	requireStatusRecord(t, recs)
	got := map[any]bool{}
	for _, rec := range profiles {
		got[rec.Data["profile_identifier"]] = true
	}
	for _, want := range []any{"com.example.old", "com.example.recent"} {
		if !got[want] {
			t.Fatalf("missing profile_identifier %v in %#v", want, got)
		}
	}
}

func TestConfigProfilesCollect_ZeroInstallDateUsesCollectionTime(t *testing.T) {
	out := buildProfilesOutput(t, profileFixture{
		Identifier: "com.example.nodatestamp",
		UUID:       "UUID-NODATE",
		// InstallDate zero — not set in plist
	})
	stubProfilesRunner(t, out, nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	rec := requireConfigProfileRecords(t, recs, 1)[0]
	requireStatusRecord(t, recs)
	if rec.EventTime.IsZero() {
		t.Fatal("event_time is zero, want collection time for missing install date")
	}
	if got, want := rec.EventTimeDesc, "collection_time (install date unknown)"; got != want {
		t.Errorf("event_time_desc = %q, want %q", got, want)
	}
	if got, want := rec.Data["install_date_known"], any(false); got != want {
		t.Errorf("install_date_known = %v, want %v", got, want)
	}
}

// =============================================================================
// ProfileInstallDate as string (real CLI format)
// =============================================================================

func TestConfigProfilesCollect_InstallDateAsString(t *testing.T) {
	// Build the plist manually with ProfileInstallDate as a string, matching
	// what the real `profiles show` CLI emits (not a plist <date> tag).
	want := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)
	raw := map[string]any{
		"_computerlevel": []any{
			map[string]any{
				"ProfileIdentifier":  "com.example.string-date",
				"ProfileUUID":        "UUID-STRDATE",
				"ProfileInstallDate": "2026-01-15 10:00:00 +0000",
			},
		},
	}
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(raw); err != nil {
		t.Fatalf("encode: %v", err)
	}
	stubProfilesRunner(t, buf.Bytes(), nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	rec := requireConfigProfileRecords(t, recs, 1)[0]
	requireStatusRecord(t, recs)
	if got := rec.EventTime; !got.Equal(want) {
		t.Errorf("event_time = %v, want %v (string ProfileInstallDate not parsed correctly)", got, want)
	}

	// Second case: non-UTC offset — verifies the offset component is actually parsed,
	// not silently discarded. "10:00:00 -0700" is 17:00:00 UTC.
	wantShifted := time.Date(2026, 1, 15, 17, 0, 0, 0, time.UTC)
	raw2 := map[string]any{
		"_computerlevel": []any{
			map[string]any{
				"ProfileIdentifier":  "com.example.string-date-tz",
				"ProfileUUID":        "UUID-STRDATE-TZ",
				"ProfileInstallDate": "2026-01-15 10:00:00 -0700",
			},
		},
	}
	var buf2 bytes.Buffer
	if err := plist.NewEncoder(&buf2).Encode(raw2); err != nil {
		t.Fatalf("encode (non-UTC): %v", err)
	}
	stubProfilesRunner(t, buf2.Bytes(), nil)

	recs2, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect (non-UTC) failed: %v", err)
	}
	rec2 := requireConfigProfileRecords(t, recs2, 1)[0]
	requireStatusRecord(t, recs2)
	if got := rec2.EventTime; !got.Equal(wantShifted) {
		t.Errorf("event_time (non-UTC offset) = %v, want %v", got, wantShifted)
	}
}

func TestConfigProfilesCollect_ProfileVersionStringPreserved(t *testing.T) {
	out := buildProfilesOutput(t, profileFixture{
		Identifier:        "com.example.string-version",
		UUID:              "UUID-STRING-VERSION",
		InstallDateString: "2026-01-15 10:00:00 +0000",
		ProfileVersion:    "7",
	})
	stubProfilesRunner(t, out, nil)

	recs, err := collectSystemTestModule(t.Context(), configProfilesModule{}, nil)
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	rec := requireConfigProfileRecords(t, recs, 1)[0]
	requireStatusRecord(t, recs)
	if got, want := rec.Data["profile_version"], any("7"); got != want {
		t.Errorf("profile_version = %v (%T), want %v", got, got, want)
	}
}

// =============================================================================
// Streaming behavior
// =============================================================================

func TestConfigProfilesStream_CallbackInvoked(t *testing.T) {
	out := buildProfilesOutput(t,
		profileFixture{Identifier: "com.example.a", UUID: "UUID-A", InstallDate: time.Now().UTC()},
		profileFixture{Identifier: "com.example.b", UUID: "UUID-B", InstallDate: time.Now().UTC()},
	)
	stubProfilesRunner(t, out, nil)

	var count int
	err := configProfilesModule{}.Stream(t.Context(), newTestCollectionRun(configProfilesModule{}), func(r types.Record) error {
		count++
		return nil
	})
	if err != nil {
		t.Fatalf("stream failed: %v", err)
	}
	if count != 3 {
		t.Errorf("stream called callback %d times, want 3", count)
	}
}

func TestConfigProfilesStream_StopsOnCallbackError(t *testing.T) {
	out := buildProfilesOutput(t,
		profileFixture{Identifier: "com.example.a", UUID: "UUID-SA", InstallDate: time.Now().UTC()},
		profileFixture{Identifier: "com.example.b", UUID: "UUID-SB", InstallDate: time.Now().UTC()},
	)
	stubProfilesRunner(t, out, nil)

	sentinel := errors.New("stop")
	var calls int
	err := configProfilesModule{}.Stream(t.Context(), newTestCollectionRun(configProfilesModule{}), func(r types.Record) error {
		calls++
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
	if calls != 1 {
		t.Errorf("callback called %d times after error, want 1", calls)
	}
}

// =============================================================================
// Context cancellation
// =============================================================================

func TestConfigProfilesCollect_ContextCancelled(t *testing.T) {
	out := buildProfilesOutput(t,
		profileFixture{Identifier: "com.example.x", UUID: "UUID-X1", InstallDate: time.Now().UTC()},
		profileFixture{Identifier: "com.example.y", UUID: "UUID-X2", InstallDate: time.Now().UTC()},
	)
	stubProfilesRunner(t, out, nil)

	ctx, cancel := context.WithCancel(t.Context())
	cancel() // pre-cancel

	// With a pre-cancelled context the runner still returns (stub ignores ctx),
	// but the iteration loop should detect cancellation and stop early.
	var recs []types.Record
	err := configProfilesModule{}.Stream(ctx, newTestCollectionRun(configProfilesModule{}), func(r types.Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Errorf("unexpected error: %v", err)
	}
	status := requireStatusRecord(t, recs)
	if status.Data["context_error"] == nil {
		t.Error("status context_error missing")
	}
}

// =============================================================================
// Registry integration
// =============================================================================

func TestConfigProfilesModule_Registry(t *testing.T) {
	m, ok := registry.Get(configProfilesModuleName)
	if !ok {
		t.Fatalf("module %q not registered", configProfilesModuleName)
	}
	if m.Name() != configProfilesModuleName {
		t.Errorf("Name() = %q, want %q", m.Name(), configProfilesModuleName)
	}
	if m.Category() != configProfilesCategory {
		t.Errorf("Category() = %q, want %q", m.Category(), configProfilesCategory)
	}

	// forensic/persistence group membership is declared in internal/registry/registry.go.
	group, ok := registry.GetGroup("forensic/persistence")
	if !ok {
		t.Fatal("forensic/persistence group not registered")
	}
	if !slices.Contains(group, configProfilesModuleName) {
		t.Errorf("module %q not found in forensic/persistence group; group = %v", configProfilesModuleName, group)
	}

	triage, ok := registry.GroupMembers("triage")
	if !ok {
		t.Fatal("triage group not registered")
	}
	if !slices.Contains(triage, configProfilesModuleName) {
		t.Errorf("module %q not found in triage group; group = %v", configProfilesModuleName, triage)
	}
}

// =============================================================================
// Shared record structure verifier
// =============================================================================

func verifyConfigProfileRecordStructure(t *testing.T, rec types.Record) {
	t.Helper()
	if rec.Module != configProfilesModuleName {
		t.Errorf("Module = %q, want %q", rec.Module, configProfilesModuleName)
	}
	if rec.Category != configProfilesCategory {
		t.Errorf("Category = %q, want %q", rec.Category, configProfilesCategory)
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
}
