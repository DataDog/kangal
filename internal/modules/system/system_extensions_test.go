// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
	"howett.net/plist"
)

// =============================================================================
// Fixture helpers
// =============================================================================

// systemExtensionEntryFixture builds a db.plist "extensions" entry mirroring the
// real macOS schema. Fields left at their zero value are omitted.
type systemExtensionEntryFixture struct {
	Identifier    string
	UniqueID      string
	TeamID        string
	State         string
	OriginPath    string
	ShortVersion  string
	BundleVersion string
	Categories    []string
	ContainerPath string // when set, container is {bundlePath: ...}; else "$null"
	References    []map[string]any
	StagedURL     string
	Launchd       []byte // additionalLaunchdPlistEntries (binary)
}

func (f systemExtensionEntryFixture) toMap() map[string]any {
	m := map[string]any{
		"identifier": f.Identifier,
		"uniqueID":   f.UniqueID,
		"teamID":     f.TeamID,
		"state":      f.State,
		"originPath": f.OriginPath,
		"references": []any{},
		"stagedCdhashes": map[string]any{
			"403f9ced565e913af6691b963117ae78c85bdbbd": map[string]any{
				"cpusubtype": 3,
				"cputype":    16777223,
			},
		},
	}
	if f.ShortVersion != "" || f.BundleVersion != "" {
		m["bundleVersion"] = map[string]any{
			"CFBundleShortVersionString": f.ShortVersion,
			"CFBundleVersion":            f.BundleVersion,
		}
	}
	if len(f.Categories) > 0 {
		cats := make([]any, 0, len(f.Categories))
		for _, c := range f.Categories {
			cats = append(cats, c)
		}
		m["categories"] = cats
	}
	if f.ContainerPath != "" {
		m["container"] = map[string]any{"bundlePath": f.ContainerPath}
	} else {
		m["container"] = "$null"
	}
	if len(f.References) > 0 {
		refs := make([]any, 0, len(f.References))
		for _, r := range f.References {
			refs = append(refs, r)
		}
		m["references"] = refs
	}
	if f.StagedURL != "" {
		m["stagedBundleURL"] = map[string]any{"relative": f.StagedURL}
	}
	if f.Launchd != nil {
		m["additionalLaunchdPlistEntries"] = f.Launchd
	}
	return m
}

// Extension identities, versions, and file references below are synthetic.
// writeSystemExtensionsDB writes a db.plist into root with the given extension
// entries and returns root. A representative extensionPolicies array is included
// so policy preservation is exercised.
func writeSystemExtensionsDB(t *testing.T, root string, entries ...systemExtensionEntryFixture) {
	t.Helper()
	exts := make([]any, 0, len(entries))
	for _, e := range entries {
		exts = append(exts, e.toMap())
	}
	db := map[string]any{
		"bootUUID":      "22222222-2222-4222-8222-222222222222",
		"developerMode": false,
		"version":       1,
		"extensionPolicies": []any{
			map[string]any{
				"allowUserOverrides": true,
				"allowedExtensions": map[string]any{
					"EXAMPLE123": []any{"com.example.network-monitoring"},
				},
				"uniqueID": "33333333-3333-4333-8333-333333333333",
			},
		},
		"extensions": exts,
	}
	writeRawSystemExtensionsDB(t, root, db)
}

// writeRawSystemExtensionsDB encodes an arbitrary top-level structure as the
// db.plist for root. Used by malformed/edge-case tests.
func writeRawSystemExtensionsDB(t *testing.T, root string, db any) {
	t.Helper()
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("mkdir root: %v", err)
	}
	f, err := os.Create(filepath.Join(root, systemExtensionsDBFile))
	if err != nil {
		t.Fatalf("create db.plist: %v", err)
	}
	if err := plist.NewEncoder(f).Encode(db); err != nil {
		f.Close()
		t.Fatalf("encode db.plist: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close db.plist: %v", err)
	}
}

// writeBinarySystemExtensionsDB encodes an arbitrary top-level structure as a
// binary-format (bplist00) db.plist for root. Real macOS writes db.plist in
// binary plist format; this helper lets tests exercise that decode path.
func writeBinarySystemExtensionsDB(t *testing.T, root string, db any) {
	t.Helper()
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("mkdir root: %v", err)
	}
	f, err := os.Create(filepath.Join(root, systemExtensionsDBFile))
	if err != nil {
		t.Fatalf("create db.plist: %v", err)
	}
	if err := plist.NewEncoderForFormat(f, plist.BinaryFormat).Encode(db); err != nil {
		f.Close()
		t.Fatalf("encode binary db.plist: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close db.plist: %v", err)
	}
}

// createStagedBundle creates a <root>/<uniqueID>/<identifier>.systemextension
// bundle with a Contents/Info.plist (CFBundleExecutable) and a Mach-O stand-in
// executable, returning the bundle path. This lets enrichStagedBundle resolve an
// executable for signing/notarization.
func createStagedBundle(t *testing.T, root, uniqueID, identifier string) string {
	t.Helper()
	bundle := filepath.Join(root, uniqueID, identifier+systemExtensionsBundleExt)
	macOS := filepath.Join(bundle, "Contents", "MacOS")
	if err := os.MkdirAll(macOS, 0o755); err != nil {
		t.Fatalf("mkdir bundle: %v", err)
	}
	infoPlist := filepath.Join(bundle, "Contents", "Info.plist")
	f, err := os.Create(infoPlist)
	if err != nil {
		t.Fatalf("create Info.plist: %v", err)
	}
	if err := plist.NewEncoder(f).Encode(map[string]any{"CFBundleExecutable": "ext"}); err != nil {
		f.Close()
		t.Fatalf("encode Info.plist: %v", err)
	}
	f.Close()
	if err := os.WriteFile(filepath.Join(macOS, "ext"), []byte("\xcf\xfa\xed\xfe mach-o stand-in"), 0o755); err != nil {
		t.Fatalf("write executable: %v", err)
	}
	return bundle
}

var systemExtensionsTestHandles *systemTestEnrichmentHandles

// stubSigning installs deterministic shared-service fakes for the next
// collection in this test.
func stubSigning(t *testing.T, signed signedInfo, notarized notarizationInfo) {
	t.Helper()
	previous := systemExtensionsTestHandles
	handles := newSystemTestEnrichmentHandles()
	handles.CodeSign.FileResult = collection.CodeSignResult{
		Signed: signed.Signed, Authorities: signed.Authorities, Identifier: signed.Identifier,
		TeamID: signed.TeamID, Source: signed.Source, Error: signed.Error,
	}
	notarizationResult := collection.NotarizationResult{
		Notarized: notarized.Notarized, Source: notarized.Source, Error: notarized.Error,
	}
	handles.Notarization.FileResult = notarizationResult
	handles.Notarization.BundleResult = notarizationResult
	systemExtensionsTestHandles = handles
	t.Cleanup(func() { systemExtensionsTestHandles = previous })
}

// setRoots points the collector at a fixture tree by swapping the package-level
// systemExtensionsRoots var, restoring it on cleanup. This is the module's
// test-injection seam (it has no env var or user-facing setting).
func setRoots(t *testing.T, roots ...string) {
	t.Helper()
	prev := systemExtensionsRoots
	systemExtensionsRoots = roots
	t.Cleanup(func() { systemExtensionsRoots = prev })
}

func collectExtensions(t *testing.T, root string) []types.Record {
	t.Helper()
	setRoots(t, root)
	recs, err := collectSystemTestModule(t.Context(), systemExtensionsModule{}, systemExtensionsTestHandles)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	return recs
}

func findRecord(recs []types.Record, kind, identifier string) (types.Record, bool) {
	for _, r := range recs {
		if r.Data["record_kind"] == kind && r.Data["bundle_identifier"] == identifier {
			return r, true
		}
	}
	return types.Record{}, false
}

// =============================================================================
// Tests
// =============================================================================

func TestSystemExtensionsHappyPath(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root, systemExtensionEntryFixture{
		Identifier:    "com.example.network-monitoring",
		UniqueID:      "44444444-4444-4444-8444-444444444444",
		TeamID:        "EXAMPLE123",
		State:         "activated_enabled",
		OriginPath:    "/Applications/Example Security/Example Security Extensions.app/Contents/Library/SystemExtensions/com.example.network-monitoring.systemextension",
		ShortVersion:  "1.2.3",
		BundleVersion: "1234",
		Categories:    []string{"com.apple.system_extension.network_extension"},
		ContainerPath: "/Applications/Example Security/Example Security Extensions.app",
		References: []map[string]any{
			{"appIdentifier": "com.example.extensions-wrapper", "appRef": "file:///.file/id=1234567.123456/", "teamID": "EXAMPLE123"},
		},
		StagedURL: "file:///Library/SystemExtensions/44444444-4444-4444-8444-444444444444/com.example.network-monitoring.systemextension/",
		Launchd:   []byte("\x00\x00bplist-stand-in"),
	})

	recs := collectExtensions(t, root)
	rec, ok := findRecord(recs, systemExtensionKindExtension, "com.example.network-monitoring")
	if !ok {
		t.Fatalf("expected system_extension record; got %d records", len(recs))
	}

	verifyRecordStructure(t, rec, systemExtensionsModuleName, systemExtensionsCategory)

	checks := map[string]any{
		"unique_id":            "44444444-4444-4444-8444-444444444444",
		"team_id":              "EXAMPLE123",
		"activation_state":     "activated_enabled",
		"activated":            true,
		"enabled":              true,
		"bundle_short_version": "1.2.3",
		"bundle_version":       "1234",
		"staged_bundle_url":    "file:///Library/SystemExtensions/44444444-4444-4444-8444-444444444444/com.example.network-monitoring.systemextension/",
	}
	for k, want := range checks {
		if rec.Data[k] != want {
			t.Errorf("data[%q] = %#v, want %#v", k, rec.Data[k], want)
		}
	}

	cats, ok := rec.Data["categories"].([]string)
	if !ok || len(cats) != 1 || cats[0] != "com.apple.system_extension.network_extension" {
		t.Errorf("categories = %#v", rec.Data["categories"])
	}
	short, ok := rec.Data["extension_types"].([]string)
	if !ok || len(short) != 1 || short[0] != "network_extension" {
		t.Errorf("extension_types = %#v, want [network_extension]", rec.Data["extension_types"])
	}

	owning, ok := rec.Data["owning_application"].(map[string]any)
	if !ok {
		t.Fatalf("owning_application missing/typed wrong: %#v", rec.Data["owning_application"])
	}
	if owning["bundle_path"] != "/Applications/Example Security/Example Security Extensions.app" {
		t.Errorf("owning_application.bundle_path = %#v", owning["bundle_path"])
	}
	if refs, ok := owning["references"].([]map[string]any); !ok || len(refs) != 1 || refs[0]["app_identifier"] != "com.example.extensions-wrapper" {
		t.Errorf("owning_application.references = %#v", owning["references"])
	}

	// Full raw entry preserved, including the binary launchd blob as a data map.
	ext, ok := rec.Data["extension"].(map[string]any)
	if !ok {
		t.Fatalf("data[extension] missing; raw entry must be preserved")
	}
	if ext["identifier"] != "com.example.network-monitoring" {
		t.Errorf("raw extension.identifier = %#v", ext["identifier"])
	}
	blob, ok := ext["additionalLaunchdPlistEntries"].(map[string]any)
	if !ok || blob["sha1"] == nil || blob["base64"] == nil {
		t.Errorf("additionalLaunchdPlistEntries not preserved as binary map: %#v", ext["additionalLaunchdPlistEntries"])
	}
	// Assert the exact SHA1 of the known fixture bytes so a wrong-buffer bug
	// (e.g. hashing the serialized plist instead of the raw field bytes) would
	// produce a different hash and fail the test. Pre-computed:
	//   printf '\x00\x00bplist-stand-in' | shasum -a 1
	// → 54646bc9580a5709ed3e10c5d3894747def5bed4
	const wantLaunchdSHA1 = "54646bc9580a5709ed3e10c5d3894747def5bed4"
	if got, _ := blob["sha1"].(string); got != wantLaunchdSHA1 {
		t.Errorf("additionalLaunchdPlistEntries sha1 = %q, want %q", got, wantLaunchdSHA1)
	}

	// db-level context preserved.
	dbm, ok := rec.Data["database"].(map[string]any)
	if !ok {
		t.Fatalf("data[database] missing")
	}
	if dbm["policy_count"] != 1 {
		t.Errorf("database.policy_count = %#v, want 1", dbm["policy_count"])
	}
	if dbm["boot_uuid"] != "22222222-2222-4222-8222-222222222222" {
		t.Errorf("database.boot_uuid = %#v", dbm["boot_uuid"])
	}
	dbFile, _ := dbm["file"].(map[string]any)
	assertSystemFileObjectKeys(t, "database.file", dbFile, "sha1")
	if dbFile["source"] != "lstat" || dbFile["object_type"] != "regular" {
		t.Errorf("database.file = %#v, want the lstat object of db.plist", dbFile)
	}
	if sum, _ := dbFile["sha1"].(string); len(sum) != 40 {
		t.Errorf("database.file.sha1 = %#v, want the SHA-1 of the db.plist bytes", dbFile["sha1"])
	}
	if value, ok := dbm["file_sha1"]; ok {
		t.Errorf("database.file_sha1 = %#v, want the SHA-1 only in database.file", value)
	}
	if dbm["file_length"] == nil {
		t.Error("database.file_length missing, want the length of the bytes read")
	}
}

func TestSystemExtensionsActivationStates(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root,
		systemExtensionEntryFixture{Identifier: "ext.disabled", UniqueID: "U1", TeamID: "T1", State: "activated_disabled"},
		systemExtensionEntryFixture{Identifier: "ext.terminated", UniqueID: "U2", TeamID: "T2", State: "terminated_waiting_to_uninstall"},
	)
	recs := collectExtensions(t, root)

	disabled, ok := findRecord(recs, systemExtensionKindExtension, "ext.disabled")
	if !ok {
		t.Fatal("missing disabled record")
	}
	if disabled.Data["activated"] != true || disabled.Data["enabled"] != false {
		t.Errorf("disabled: activated=%#v enabled=%#v", disabled.Data["activated"], disabled.Data["enabled"])
	}

	term, ok := findRecord(recs, systemExtensionKindExtension, "ext.terminated")
	if !ok {
		t.Fatal("missing terminated record")
	}
	if term.Data["terminated"] != true || term.Data["pending"] != true {
		t.Errorf("terminated: terminated=%#v pending=%#v", term.Data["terminated"], term.Data["pending"])
	}
	// Sparse by design (matching sibling modules): a terminated state carries no
	// enabled/disabled disposition, so the enabled key is omitted rather than set
	// to a misleading false.
	if _, present := term.Data["enabled"]; present {
		t.Errorf("terminated state should not assert an enabled boolean, got %#v", term.Data["enabled"])
	}
}

// TestSystemExtensionsTeamIDVendorNotAnomalous confirms the module does not flag
// on vendor identity: a normal third-party extension that carries a team ID and
// has no signature problem is not anomalous. (There is no allowlist to fail.)
func TestSystemExtensionsTeamIDVendorNotAnomalous(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root, systemExtensionEntryFixture{
		Identifier: "com.vendor.ext", UniqueID: "U1", TeamID: "VENDORTEAM", State: "activated_enabled",
	})
	recs := collectExtensions(t, root)
	rec, ok := findRecord(recs, systemExtensionKindExtension, "com.vendor.ext")
	if !ok {
		t.Fatal("missing record")
	}
	if rec.Data["anomalous"] != false {
		t.Errorf("anomalous = %#v, want false (a team-ID-bearing vendor extension is normal)", rec.Data["anomalous"])
	}
	if _, present := rec.Data["anomaly_reasons"]; present {
		t.Errorf("anomaly_reasons should be absent, got %#v", rec.Data["anomaly_reasons"])
	}
}

func TestSystemExtensionsAnomalyMissingTeamID(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root, systemExtensionEntryFixture{
		Identifier: "com.noteam.ext", UniqueID: "U1", TeamID: "", State: "activated_enabled",
	})
	recs := collectExtensions(t, root)
	rec, ok := findRecord(recs, systemExtensionKindExtension, "com.noteam.ext")
	if !ok {
		t.Fatal("missing record")
	}
	if rec.Data["anomalous"] != true || !containsReason(rec.Data["anomaly_reasons"], "missing_team_id") {
		t.Errorf("anomalous=%#v reasons=%#v, want missing_team_id", rec.Data["anomalous"], rec.Data["anomaly_reasons"])
	}
}

func TestSystemExtensionsUnsignedFlagged(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root, systemExtensionEntryFixture{
		Identifier: "com.allow.ext", UniqueID: "U1", TeamID: "GOODTEAM11", State: "activated_enabled",
	})
	createStagedBundle(t, root, "U1", "com.allow.ext")
	// Team ID present (so no missing_team_id) but the staged binary is unsigned:
	// isolate the "unsigned" reason.
	stubSigning(t, signedInfo{Signed: false}, notarizationInfo{Notarized: false})

	recs := collectExtensions(t, root)
	rec, ok := findRecord(recs, systemExtensionKindExtension, "com.allow.ext")
	if !ok {
		t.Fatal("missing record")
	}
	if rec.Data["anomalous"] != true || !containsReason(rec.Data["anomaly_reasons"], "unsigned") {
		t.Errorf("anomalous=%#v reasons=%#v, want unsigned", rec.Data["anomalous"], rec.Data["anomaly_reasons"])
	}
}

func TestSystemExtensionsUnavailableSigningIsNotReportedAsUnsigned(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root, systemExtensionEntryFixture{
		Identifier: "com.unavailable.ext", UniqueID: "U1", TeamID: "GOODTEAM11", State: "activated_enabled",
	})
	bundlePath := createStagedBundle(t, root, "U1", "com.unavailable.ext")
	missingExecutable := filepath.Join(bundlePath, "Contents", "MacOS", "ext")
	if err := os.Remove(missingExecutable); err != nil {
		t.Fatalf("remove staged executable: %v", err)
	}

	handles := newSystemTestEnrichmentHandles()
	previousHandles := systemExtensionsTestHandles
	systemExtensionsTestHandles = handles
	t.Cleanup(func() { systemExtensionsTestHandles = previousHandles })

	recs := collectExtensions(t, root)
	rec, ok := findRecord(recs, systemExtensionKindExtension, "com.unavailable.ext")
	if !ok {
		t.Fatal("missing system-extension record")
	}
	if !containsReason(rec.Data["anomaly_reasons"], "signature_check_failed") {
		t.Errorf("anomaly_reasons = %#v, want signature_check_failed", rec.Data["anomaly_reasons"])
	}
	if containsReason(rec.Data["anomaly_reasons"], "unsigned") {
		t.Errorf("anomaly_reasons = %#v, must not report unsigned when signing did not run", rec.Data["anomaly_reasons"])
	}
	unavailable, _ := rec.Data["code_signing_unavailable"].(string)
	if !strings.Contains(unavailable, missingExecutable) {
		t.Errorf("code_signing_unavailable = %q, want missing executable detail %q", unavailable, missingExecutable)
	}
	if len(handles.CodeSign.FileCalls) != 0 {
		t.Errorf("code-signing file calls = %d, want 0 when no executable reference is available", len(handles.CodeSign.FileCalls))
	}
}

func TestSystemExtensionsSigningEnrichmentAndAppleSuppression(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root, systemExtensionEntryFixture{
		Identifier: "com.apple.ext", UniqueID: "U1", TeamID: "", State: "activated_enabled",
	})
	createStagedBundle(t, root, "U1", "com.apple.ext")
	stubSigning(t,
		signedInfo{Signed: true, Authorities: []string{"Software Signing", "Apple Root CA"}, Identifier: "com.apple.ext", Source: "codesign"},
		notarizationInfo{Notarized: true, Source: "spctl"},
	)

	recs := collectExtensions(t, root)
	rec, ok := findRecord(recs, systemExtensionKindExtension, "com.apple.ext")
	if !ok {
		t.Fatal("missing record")
	}

	bin, ok := rec.Data["binary"].(map[string]any)
	if !ok {
		t.Fatalf("data[binary] missing: %#v", rec.Data["binary"])
	}
	signing, ok := bin["signing"].(map[string]any)
	if !ok || signing["signed"] != true {
		t.Errorf("binary.signing = %#v", bin["signing"])
	}
	notar, ok := bin["notarization"].(map[string]any)
	if !ok || notar["notarized"] != true {
		t.Errorf("binary.notarization = %#v", bin["notarization"])
	}
	// Apple authority suppresses the anomaly even though the team ID is empty
	// (which would otherwise be flagged missing_team_id).
	if rec.Data["anomalous"] != false {
		t.Errorf("anomalous = %#v, want false (Apple-signed)", rec.Data["anomalous"])
	}
	sf, _ := rec.Data["staged_bundle_file"].(map[string]any)
	assertSystemFileObjectKeys(t, "staged_bundle_file", sf)
	if sf["path"] == nil || sf["object_type"] != "directory" {
		t.Errorf("staged_bundle_file = %#v, want the object of the bundle directory", sf)
	}
	for _, key := range []string{"size", "sha1"} {
		if value, ok := bin[key]; ok {
			t.Errorf("binary[%q] = %v, want the key only in binary_file", key, value)
		}
	}
	binaryFile, _ := rec.Data["binary_file"].(map[string]any)
	assertSystemFileObjectKeys(t, "binary_file", binaryFile, "sha1")
	if binaryFile["source"] != "fstat" || binaryFile["path"] != bin["path"] {
		t.Errorf("binary_file = %#v, want the fstat object of %v", binaryFile, bin["path"])
	}
}

func TestSystemExtensionNotarizationAssessesContainingBundle(t *testing.T) {
	root := t.TempDir()
	bundle := createStagedBundle(t, root, "U1", "com.example.ext")
	handles := newSystemTestEnrichmentHandles()
	handles.Notarization.BundleResult = collection.NotarizationResult{
		Notarized:        true,
		AssessmentStatus: "notarized",
		Source:           "Notarized Developer ID",
	}
	enrichment := systemExtensionsEnrichment{
		sha1:         handles.SHA1,
		codeSign:     handles.CodeSign,
		notarization: handles.Notarization,
		bundle:       handles.Bundle,
	}

	data := map[string]any{}
	if _, err := enrichStagedBundle(t.Context(), data, bundle, enrichment); err != nil {
		t.Fatalf("enrichStagedBundle() error = %v", err)
	}
	canonicalBundle := canonicalPath(bundle)
	if !reflect.DeepEqual(handles.Notarization.BundleCalls, []string{canonicalBundle}) || len(handles.Notarization.FileCalls) != 0 {
		t.Fatalf("notarization calls = bundle %#v, file %#v; want bundle %q only", handles.Notarization.BundleCalls, handles.Notarization.FileCalls, canonicalBundle)
	}
	if len(handles.CodeSign.FileCalls) != 1 {
		t.Fatalf("code-signing file calls = %#v, want executable inspection", handles.CodeSign.FileCalls)
	}
	binary, ok := data["binary"].(map[string]any)
	if !ok {
		t.Fatalf("binary = %#v, want map", data["binary"])
	}
	notarization, ok := binary["notarization"].(map[string]any)
	if !ok || notarization["notarized"] != true || notarization["assessment_target"] != canonicalBundle {
		t.Fatalf("notarization = %#v, want notarized bundle assessment", binary["notarization"])
	}
}

// TestSystemExtensionsAppleAuthorityExactMatch guards the Apple-detection logic:
// it must match Apple's leaf authority exactly, never as a substring. An
// extension with no team ID whose authority merely *contains* an Apple authority
// name ("Evil Software Signing Corp" vs "Software Signing") must NOT be treated
// as Apple-signed, so its missing_team_id finding is not suppressed. A substring
// match here would let an attacker name their way out of every signature/team check.
func TestSystemExtensionsAppleAuthorityExactMatch(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root, systemExtensionEntryFixture{
		Identifier: "com.evil.ext", UniqueID: "U1", TeamID: "", State: "activated_enabled",
	})
	createStagedBundle(t, root, "U1", "com.evil.ext")
	stubSigning(t, signedInfo{
		Signed:      true,
		Authorities: []string{"Evil Software Signing Corp", "Developer ID Certification Authority", "Apple Root CA"},
	}, notarizationInfo{Notarized: true})

	recs := collectExtensions(t, root)
	rec, ok := findRecord(recs, systemExtensionKindExtension, "com.evil.ext")
	if !ok {
		t.Fatal("missing record")
	}
	if rec.Data["anomalous"] != true {
		t.Errorf("anomalous = %#v, want true (authority only contains an Apple name; not an exact match)", rec.Data["anomalous"])
	}
	if !containsReason(rec.Data["anomaly_reasons"], "missing_team_id") {
		t.Errorf("anomaly_reasons = %#v, want missing_team_id (Apple match must be exact, not substring)", rec.Data["anomaly_reasons"])
	}
}

func TestSystemExtensionsOrphanStagedBundle(t *testing.T) {
	root := t.TempDir()
	// db.plist with no extensions, but a staged bundle exists on disk.
	writeSystemExtensionsDB(t, root)
	createStagedBundle(t, root, "ORPHAN-UUID", "com.rogue.ext")
	stubSigning(t, signedInfo{Signed: false}, notarizationInfo{})

	recs := collectExtensions(t, root)
	rec, ok := findRecord(recs, systemExtensionKindStagedOrphan, "com.rogue.ext")
	if !ok {
		t.Fatalf("expected staged_bundle_orphan record; got %d records", len(recs))
	}
	if rec.Data["anomalous"] != true {
		t.Errorf("anomalous = %#v, want true", rec.Data["anomalous"])
	}
	if !containsReason(rec.Data["anomaly_reasons"], "staged_bundle_not_in_database") {
		t.Errorf("anomaly_reasons = %#v, want staged_bundle_not_in_database", rec.Data["anomaly_reasons"])
	}
	if rec.Data["unique_id"] != "ORPHAN-UUID" {
		t.Errorf("unique_id = %#v", rec.Data["unique_id"])
	}
	file, _ := rec.Data["file"].(map[string]any)
	assertSystemFileObjectKeys(t, "orphan file", file)
	if file["source"] != "lstat" || file["object_type"] != "directory" {
		t.Errorf("orphan file = %#v, want the lstat object of the bundle directory", file)
	}
}

// TestSystemExtensionsStagingNestedOrphan verifies the collector descends into
// the .staging/<uuid>/ tree — a flat one-level scan would miss a bundle staged
// (but not yet activated) there, which is a prime spot for a dropped implant.
func TestSystemExtensionsStagingNestedOrphan(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root) // no extensions
	createStagedBundle(t, root, filepath.Join(".staging", "STG-UUID"), "com.rogue.ext")
	stubSigning(t, signedInfo{Signed: false}, notarizationInfo{})

	recs := collectExtensions(t, root)
	rec, ok := findRecord(recs, systemExtensionKindStagedOrphan, "com.rogue.ext")
	if !ok {
		t.Fatalf("expected orphan record for a bundle under .staging/<uuid>/; got %d records", len(recs))
	}
	if rec.Data["staged"] != true {
		t.Errorf("staged = %#v, want true (bundle lives under .staging)", rec.Data["staged"])
	}
	if rec.Data["unique_id"] != "STG-UUID" {
		t.Errorf("unique_id = %#v, want STG-UUID", rec.Data["unique_id"])
	}
}

// TestResolveStagedBundlePathRejectsOutsideRoot verifies the stagedBundleURL
// fallback cannot steer collection at a path outside the scanned root (a tampered
// db.plist must not be able to point codesign/spctl at an arbitrary file).
func TestResolveStagedBundlePathRejectsOutsideRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outBundle := createStagedBundle(t, outside, "U1", "com.evil.ext")

	// No bundle at the conventional <root>/U1 path, so resolution falls back to the
	// URL — which points outside root and must be rejected.
	if got := resolveStagedBundlePath(root, "U1", "com.evil.ext", "file://"+outBundle+"/"); got != "" {
		t.Errorf("resolveStagedBundlePath = %q for an out-of-root URL, want \"\" (containment)", got)
	}

	// A bundle within root still resolves.
	inBundle := createStagedBundle(t, root, "U2", "com.ok.ext")
	if got := resolveStagedBundlePath(root, "U2", "com.ok.ext", "file://"+inBundle+"/"); got != inBundle {
		t.Errorf("resolveStagedBundlePath = %q, want %q", got, inBundle)
	}
}

func TestSystemExtensionsStagedBundleNotOrphanedWhenInDB(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root, systemExtensionEntryFixture{
		Identifier: "com.known.ext", UniqueID: "U1", TeamID: "GOODTEAM11", State: "activated_enabled",
	})
	createStagedBundle(t, root, "U1", "com.known.ext")
	stubSigning(t, signedInfo{Signed: true, Authorities: []string{"Developer ID Application: Example"}, TeamID: "GOODTEAM11"}, notarizationInfo{Notarized: true})

	recs := collectExtensions(t, root)
	if _, ok := findRecord(recs, systemExtensionKindStagedOrphan, "com.known.ext"); ok {
		t.Errorf("staged bundle present in db.plist must not be reported as orphan")
	}
	if _, ok := findRecord(recs, systemExtensionKindExtension, "com.known.ext"); !ok {
		t.Errorf("expected the db extension record")
	}
}

func TestSystemExtensionsMissingDatabase(t *testing.T) {
	root := t.TempDir() // empty: no db.plist
	recs := collectExtensions(t, root)
	// The only record is the collection-status record; no extension records must be present.
	if len(recs) != 1 {
		t.Fatalf("expected 1 record (status) for missing db.plist, got %d", len(recs))
	}
	if recs[0].Data["record_kind"] != collection.StatusRecordKind {
		t.Errorf("expected collection_status record, got record_kind=%#v", recs[0].Data["record_kind"])
	}
}

func TestSystemExtensionsMalformedDatabase(t *testing.T) {
	root := t.TempDir() // already exists
	if err := os.WriteFile(filepath.Join(root, systemExtensionsDBFile), []byte("this is not a plist"), 0o644); err != nil {
		t.Fatalf("write malformed db.plist: %v", err)
	}

	recs := collectExtensions(t, root)
	// Expect a database_file record with the raw bytes and the
	// collection-status record. The raw bytes are kept, so the database is
	// not a failed source and the status is not partial.
	if len(recs) != 2 {
		t.Fatalf("expected 2 records (database_file + status), got %d", len(recs))
	}
	status := recs[1]
	if _, ok := status.Data["source_errors"]; ok {
		t.Errorf("source_errors = %#v, want none when the raw bytes are kept", status.Data["source_errors"])
	}
	if status.Data["databases_unparsed_count"] != 1 || status.Data["build_errors"] != 0 || status.Data["partial"] != false {
		t.Errorf("databases_unparsed_count/build_errors/partial = %v/%v/%v, want 1/0/false",
			status.Data["databases_unparsed_count"], status.Data["build_errors"], status.Data["partial"])
	}
	// Find the parse-error record.
	var rec types.Record
	var found bool
	for _, r := range recs {
		if r.Data["record_kind"] == systemExtensionKindFile {
			rec = r
			found = true
		}
	}
	if !found {
		t.Fatal("expected a parse-error record alongside the status record")
	}
	if rec.Data["record_kind"] != systemExtensionKindFile {
		t.Errorf("record_kind = %#v, want %q", rec.Data["record_kind"], systemExtensionKindFile)
	}
	if rec.Data["parse_error"] == nil {
		t.Errorf("expected parse_error on malformed db record")
	}
	if rawDB, ok := rec.Data["raw_db"].(map[string]any); !ok || rawDB["base64"] == nil {
		t.Errorf("expected raw_db blob on malformed db record: %#v", rec.Data["raw_db"])
	}
}

func TestSystemExtensionsNonDictEntrySurfaced(t *testing.T) {
	root := t.TempDir()
	// A valid plist whose extensions array contains a non-dict member.
	writeRawSystemExtensionsDB(t, root, map[string]any{
		"version":    1,
		"extensions": []any{"i-am-not-a-dict"},
	})

	recs := collectExtensions(t, root)
	// Expect the non-dict-entry record plus the collection-status record.
	if len(recs) != 2 {
		t.Fatalf("expected 2 records (non-dict entry + status), got %d", len(recs))
	}
	// Find the extension record (not the status record).
	var extRec types.Record
	for _, r := range recs {
		if r.Data["record_kind"] != collection.StatusRecordKind {
			extRec = r
		}
	}
	ext, ok := extRec.Data["extension"].(map[string]any)
	if !ok {
		t.Fatalf("expected raw extension map, got %#v", extRec.Data["extension"])
	}
	if ext["unexpected_entry"] != "i-am-not-a-dict" {
		t.Errorf("unexpected_entry = %#v, want raw value preserved", ext["unexpected_entry"])
	}
}

func TestSystemExtensionsEmitsDatabaseRecords(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root, systemExtensionEntryFixture{
		Identifier: "com.example.ext", UniqueID: "U1", TeamID: "T1", State: "activated_enabled",
	})
	setRoots(t, root)

	recs, err := collectSystemTestModule(t.Context(), systemExtensionsModule{}, systemExtensionsTestHandles)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	if _, ok := findRecord(recs, systemExtensionKindExtension, "com.example.ext"); !ok {
		t.Fatalf("expected database extension record, got %d records", len(recs))
	}
	var status types.Record
	for _, rec := range recs {
		if rec.Data["record_kind"] == collection.StatusRecordKind {
			status = rec
			break
		}
	}
	if status.Data == nil {
		t.Fatal("expected collection_status record")
	}
	if status.Data["extensions_in_db_count"] != 1 {
		t.Errorf("status.extensions_in_db_count = %#v, want 1", status.Data["extensions_in_db_count"])
	}
	if status.Data["extensions_emitted"] != 1 {
		t.Errorf("status.extensions_emitted = %#v, want 1", status.Data["extensions_emitted"])
	}
}

// TestSystemExtensionsStatusRecord verifies that a collection-status record is
// always emitted (even on an empty run) and that its counters correctly reflect
// what the module found. This is the P1-6 fix: a caller that receives no
// extension records can now distinguish "ran and found nothing" from "never ran".
func TestSystemExtensionsStatusRecord(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root,
		systemExtensionEntryFixture{Identifier: "com.a.ext", UniqueID: "U1", TeamID: "T1", State: "activated_enabled"},
		systemExtensionEntryFixture{Identifier: "com.b.ext", UniqueID: "U2", TeamID: "T2", State: "activated_enabled"},
	)
	createStagedBundle(t, root, "ORPHAN-UUID", "com.orphan.ext")
	stubSigning(t, signedInfo{Signed: false}, notarizationInfo{})

	recs := collectExtensions(t, root)

	var statusRec types.Record
	var found bool
	for _, r := range recs {
		if r.Data["record_kind"] == collection.StatusRecordKind {
			statusRec = r
			found = true
		}
	}
	if !found {
		t.Fatalf("collection-status record missing from %d records", len(recs))
	}

	checks := map[string]int{
		"extensions_in_db_count": 2,
		"extensions_emitted":     2,
		"orphans_emitted":        1,
		"build_errors":           0,
		"records_emitted":        3,
	}
	for k, want := range checks {
		// counters are emitted as int, but Go maps use int for literal values; the
		// JSON-serialised form will also be correct — just check the in-memory value.
		if got := statusRec.Data[k]; got != want {
			t.Errorf("status.%s = %#v, want %d", k, got, want)
		}
	}

	if statusRec.EventTime.IsZero() {
		t.Error("status record EventTime must not be zero")
	}
	if statusRec.Hostname == "" {
		t.Error("status record Hostname must not be empty")
	}
	if statusRec.Module != systemExtensionsModuleName {
		t.Errorf("status record Module = %q, want %q", statusRec.Module, systemExtensionsModuleName)
	}
}

// TestSystemExtensionsKnownBundleNotOrphaned is the regression guard for the
// bug where a database-known extension was re-surfaced as a false-positive
// orphan because the staged bundle on disk was not matched against the seen set.
func TestSystemExtensionsKnownBundleNotOrphaned(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root, systemExtensionEntryFixture{
		Identifier: "com.known.ext", UniqueID: "U1", TeamID: "GOODTEAM11", State: "activated_enabled",
	})
	createStagedBundle(t, root, "U1", "com.known.ext")
	setRoots(t, root)
	stubSigning(t, signedInfo{Signed: true, Authorities: []string{"Developer ID Application: Example"}, TeamID: "GOODTEAM11"}, notarizationInfo{Notarized: true})

	recs, err := collectSystemTestModule(t.Context(), systemExtensionsModule{}, systemExtensionsTestHandles)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	for _, r := range recs {
		if r.Data["record_kind"] == systemExtensionKindStagedOrphan {
			t.Errorf("known db extension must not be reported as orphan: %#v", r.Data)
		}
	}
}

func TestSystemExtensionsReferenceRawPreserved(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root, systemExtensionEntryFixture{
		Identifier: "com.example.ext", UniqueID: "U1", TeamID: "T1", State: "activated_enabled",
		References: []map[string]any{
			{"appIdentifier": "com.example.wrapper", "appRef": "file:///x", "teamID": "T1", "futureField": "keepme"},
		},
	})
	recs := collectExtensions(t, root)
	rec, ok := findRecord(recs, systemExtensionKindExtension, "com.example.ext")
	if !ok {
		t.Fatal("missing record")
	}
	owning, ok := rec.Data["owning_application"].(map[string]any)
	if !ok {
		t.Fatalf("owning_application type = %T, want map[string]any", rec.Data["owning_application"])
	}
	refs, ok := owning["references"].([]map[string]any)
	if !ok || len(refs) != 1 {
		t.Fatalf("references = %#v", owning["references"])
	}
	raw, ok := refs[0]["raw"].(map[string]any)
	if !ok {
		t.Fatalf("reference raw not preserved: %#v", refs[0])
	}
	if raw["futureField"] != "keepme" {
		t.Errorf("reference raw dropped non-standard field: raw[futureField] = %#v, want keepme", raw["futureField"])
	}
}

// TestSystemExtensionsOrphanEmitsRecord pins that an orphan staged bundle is
// surfaced as discrete evidence of an unaccounted-for staged extension.
func TestSystemExtensionsOrphanEmitsRecord(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root) // no extensions
	createStagedBundle(t, root, "ORPHAN-UUID", "com.rogue.ext")
	setRoots(t, root)
	stubSigning(t, signedInfo{Signed: false}, notarizationInfo{})

	recs, err := collectSystemTestModule(t.Context(), systemExtensionsModule{}, systemExtensionsTestHandles)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	if _, ok := findRecord(recs, systemExtensionKindStagedOrphan, "com.rogue.ext"); !ok {
		t.Errorf("orphan bundle must be emitted; got %d records", len(recs))
	}
}

// TestSystemExtensionsUnreadableDir verifies that a staging subdirectory that
// cannot be enumerated is a failed source with a collection_error record (not
// silently skipped).
func TestSystemExtensionsUnreadableDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: chmod 0000 does not block directory reads")
	}
	root := t.TempDir()
	writeSystemExtensionsDB(t, root) // valid db, no extensions
	blocked := filepath.Join(root, "BLOCKED-UUID")
	if err := os.MkdirAll(blocked, 0o755); err != nil {
		t.Fatalf("mkdir blocked: %v", err)
	}
	if err := os.Chmod(blocked, 0o000); err != nil {
		t.Fatalf("chmod blocked: %v", err)
	}
	// Restore perms so t.TempDir cleanup can remove the tree.
	t.Cleanup(func() { _ = os.Chmod(blocked, 0o755) })

	recs := collectExtensions(t, root)
	errRecs := recordsOfKind(recs, collection.ErrorRecordKind)
	if len(errRecs) != 1 || errRecs[0].Data["source"] != blocked || errRecs[0].Data["path"] != blocked {
		t.Fatalf("collection_error records = %v, want one for %s", errRecs, blocked)
	}
	if msg, _ := errRecs[0].Data["error"].(string); !strings.HasPrefix(msg, "read directory: ") {
		t.Errorf("error = %q, want the read directory stage", msg)
	}
	status := recs[len(recs)-1]
	if errs, _ := status.Data["source_errors"].(map[string]string); errs[blocked] == "" {
		t.Errorf("source_errors = %#v, want an entry for %s", status.Data["source_errors"], blocked)
	}
	if status.Data["build_errors"] != 1 || status.Data["partial"] != true {
		t.Errorf("build_errors/partial = %v/%v, want 1/true", status.Data["build_errors"], status.Data["partial"])
	}
}

func TestSystemExtensionsStreamErrorPropagation(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root,
		systemExtensionEntryFixture{Identifier: "a", UniqueID: "U1", TeamID: "T1", State: "activated_enabled"},
		systemExtensionEntryFixture{Identifier: "b", UniqueID: "U2", TeamID: "T2", State: "activated_enabled"},
	)
	setRoots(t, root)

	err := systemExtensionsModule{}.Stream(t.Context(), newSystemTestRun(systemExtensionsModule{}, systemExtensionsTestHandles), func(types.Record) error {
		return errSentinel
	})
	if !errors.Is(err, errSentinel) {
		t.Errorf("Stream() error = %v, want errSentinel", err)
	}
}

func TestSystemExtensionsContextCancellation(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root, systemExtensionEntryFixture{
		Identifier: "a", UniqueID: "U1", TeamID: "T1", State: "activated_enabled",
	})
	setRoots(t, root)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	recs, err := collectSystemTestModule(ctx, systemExtensionsModule{}, systemExtensionsTestHandles)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Stream() with cancelled context: err = %v, want context.Canceled", err)
	}
	if len(recs) != 1 || recs[0].Data["termination"] != collection.TerminationCancelled {
		t.Errorf("Stream() with cancelled context: got %d records, want only a cancelled status record", len(recs))
	}
}

func TestSystemExtensionsSourceArtifactUnmodified(t *testing.T) {
	root := t.TempDir()
	writeSystemExtensionsDB(t, root, systemExtensionEntryFixture{
		Identifier: "com.example.ext", UniqueID: "U1", TeamID: "T1", State: "activated_enabled",
	})
	dbPath := filepath.Join(root, systemExtensionsDBFile)
	before, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read db.plist before collection: %v", err)
	}
	beforeInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat db.plist before collection: %v", err)
	}

	_ = collectExtensions(t, root)

	after, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read db.plist after collection: %v", err)
	}
	afterInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat db.plist after collection: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("collectExtensions() modified %s: content length before=%d after=%d", dbPath, len(before), len(after))
	}
	if !beforeInfo.ModTime().Equal(afterInfo.ModTime()) {
		t.Errorf("db.plist mtime changed during collection: %v -> %v", beforeInfo.ModTime(), afterInfo.ModTime())
	}
}

// TestSystemExtensionsBinaryPlistDecode verifies that the collector can parse a
// binary-format (bplist00) db.plist. Real macOS writes db.plist in binary plist
// format; the test fixture helpers use XML by default (plist.NewEncoder), so the
// binary decode path would otherwise be entirely unexercised.
func TestSystemExtensionsBinaryPlistDecode(t *testing.T) {
	root := t.TempDir()
	db := map[string]any{
		"bootUUID":      "DEADBEEF-0000-0000-0000-BINARYFORMAT1",
		"developerMode": false,
		"version":       1,
		"extensions": []any{
			map[string]any{
				"identifier": "com.binary.ext",
				"uniqueID":   "BIN-UUID-1",
				"teamID":     "BINARYTEAM",
				"state":      "activated_enabled",
				"originPath": "/Applications/Binary.app",
				"references": []any{},
				"container":  "$null",
				"stagedCdhashes": map[string]any{
					"403f9ced565e913af6691b963117ae78c85bdbbd": map[string]any{
						"cpusubtype": 3,
						"cputype":    16777223,
					},
				},
			},
		},
	}
	writeBinarySystemExtensionsDB(t, root, db)

	recs := collectExtensions(t, root)
	rec, ok := findRecord(recs, systemExtensionKindExtension, "com.binary.ext")
	if !ok {
		t.Fatalf("expected system_extension record from binary plist; got %d records", len(recs))
	}
	verifyRecordStructure(t, rec, systemExtensionsModuleName, systemExtensionsCategory)
	if rec.Data["team_id"] != "BINARYTEAM" {
		t.Errorf("team_id = %#v, want BINARYTEAM", rec.Data["team_id"])
	}
	if rec.Data["unique_id"] != "BIN-UUID-1" {
		t.Errorf("unique_id = %#v, want BIN-UUID-1", rec.Data["unique_id"])
	}
	dbm, ok := rec.Data["database"].(map[string]any)
	if !ok {
		t.Fatalf("data[database] missing")
	}
	if dbm["boot_uuid"] != "DEADBEEF-0000-0000-0000-BINARYFORMAT1" {
		t.Errorf("database.boot_uuid = %#v", dbm["boot_uuid"])
	}
}

// TestSystemExtensionsNonDictReferenceSurfaced verifies that a non-dict member
// in an extension's references array is preserved as a parse_error map rather
// than silently dropped. This forensic completeness guarantee covers a future
// macOS format change or malformed db.plist where a reference entry is not a
// dictionary.
func TestSystemExtensionsNonDictReferenceSurfaced(t *testing.T) {
	root := t.TempDir()
	// Construct a plist where one extension has a string (non-dict) reference
	// member alongside a valid dict reference.
	writeRawSystemExtensionsDB(t, root, map[string]any{
		"version": 1,
		"extensions": []any{
			map[string]any{
				"identifier": "com.example.ext",
				"uniqueID":   "U1",
				"teamID":     "T1",
				"state":      "activated_enabled",
				"originPath": "/Applications/Example.app",
				"container":  "$null",
				"references": []any{
					// valid reference dict
					map[string]any{"appIdentifier": "com.example.wrapper", "appRef": "file:///x", "teamID": "T1"},
					// non-dict reference — triggers the parse_error path
					"not-a-dict-reference",
				},
				"stagedCdhashes": map[string]any{},
			},
		},
	})

	recs := collectExtensions(t, root)
	rec, ok := findRecord(recs, systemExtensionKindExtension, "com.example.ext")
	if !ok {
		t.Fatalf("expected system_extension record; got %d records", len(recs))
	}

	owning, ok := rec.Data["owning_application"].(map[string]any)
	if !ok {
		t.Fatalf("owning_application missing/typed wrong: %T", rec.Data["owning_application"])
	}
	refs, ok := owning["references"].([]map[string]any)
	if !ok {
		t.Fatalf("references type = %T, want []map[string]any", owning["references"])
	}
	if len(refs) != 2 {
		t.Fatalf("references len = %d, want 2 (one valid + one parse_error)", len(refs))
	}
	// The second reference must carry parse_error, not be silently dropped.
	var foundParseError bool
	for _, r := range refs {
		if r["parse_error"] == "reference member is not a dictionary" {
			foundParseError = true
			if r["raw_reference"] != "not-a-dict-reference" {
				t.Errorf("raw_reference = %#v, want %q", r["raw_reference"], "not-a-dict-reference")
			}
		}
	}
	if !foundParseError {
		t.Errorf("non-dict reference member must produce a parse_error entry; references = %#v", refs)
	}
}

// TestSystemExtensionsRegistration verifies that the module is registered under
// its canonical name and belongs to the expected group. If the init() function
// is accidentally deleted or the module name constant is changed, no collect or
// list command would find the module and this test would fail immediately.
func TestSystemExtensionsRegistration(t *testing.T) {
	m, ok := registry.Get(systemExtensionsModuleName)
	if !ok {
		t.Fatalf("module %q must be registered", systemExtensionsModuleName)
	}
	if got := m.Name(); got != systemExtensionsModuleName {
		t.Errorf("Name() = %q, want %q", got, systemExtensionsModuleName)
	}
	if got := m.Category(); got != systemExtensionsCategory {
		t.Errorf("Category() = %q, want %q", got, systemExtensionsCategory)
	}

	// Groups are derived from the package path: system → group "system".
	g, ok := registry.GetGroup(systemExtensionsCategory)
	if !ok {
		t.Fatalf("group %q must exist", systemExtensionsCategory)
	}
	found := false
	for _, name := range g {
		if name == systemExtensionsModuleName {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("group %q does not contain %q: %v", systemExtensionsCategory, systemExtensionsModuleName, g)
	}
}

// TestSystemExtensionsDBNotRegularFile verifies the P1-1 IsRegular() fix: when
// db.plist exists but is not a regular file (e.g. a symlink, FIFO, or device),
// the module must surface an access-error record and still run the orphan scan,
// rather than blocking (on a FIFO) or following the symlink to an arbitrary path.
// A symlink is used here because it is the only non-regular file we can create
// portably in a temp directory without root.
func TestSystemExtensionsDBNotRegularFile(t *testing.T) {
	root := t.TempDir()
	dbPath := filepath.Join(root, systemExtensionsDBFile)

	// Create a real file to point the symlink at — this ensures Lstat returns
	// a symlink mode (not ModeSymlink|ModeDir), and that the symlink itself is
	// visible to Lstat. The module must NOT follow it via ReadFile.
	target := filepath.Join(root, "real_db.plist")
	if err := os.WriteFile(target, []byte{}, 0o644); err != nil {
		t.Fatalf("create symlink target: %v", err)
	}
	if err := os.Symlink(target, dbPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	recs := collectExtensions(t, root)

	// Must produce a collection_error record plus the status record.
	// No extension record should be produced; the symlink must not be followed.
	for _, r := range recs {
		if r.Data["record_kind"] == systemExtensionKindExtension {
			t.Errorf("no extension records expected when db.plist is a symlink, got: %#v", r.Data)
		}
	}
	errRecs := recordsOfKind(recs, collection.ErrorRecordKind)
	if len(errRecs) != 1 || errRecs[0].Data["path"] != dbPath {
		t.Fatalf("collection_error records = %v, want one for %s", errRecs, dbPath)
	}
	if msg, _ := errRecs[0].Data["error"].(string); !strings.Contains(msg, "not a regular file") {
		t.Errorf("error = %q, want the not-a-regular-file text", msg)
	}
}

// =============================================================================
// Local helpers
// =============================================================================

var errSentinel = errors.New("sentinel")

func containsReason(v any, want string) bool {
	reasons, ok := v.([]string)
	if !ok {
		return false
	}
	return slices.Contains(reasons, want)
}

func verifyRecordStructure(t *testing.T, rec types.Record, moduleName, category string) {
	t.Helper()
	if rec.Module != moduleName {
		t.Errorf("module = %q, want %q", rec.Module, moduleName)
	}
	if rec.Category != category {
		t.Errorf("category = %q, want %q", rec.Category, category)
	}
	if rec.Hostname == "" {
		t.Error("hostname should not be empty")
	}
	if rec.Collected.IsZero() {
		t.Error("collected time should not be zero")
	}
	if rec.Tool != "kangal" {
		t.Errorf("tool = %q, want %q", rec.Tool, "kangal")
	}
	if rec.Data == nil {
		t.Error("data should not be nil")
	}
}

func TestStatusContract_SystemExtensions(t *testing.T) {
	m := systemExtensionsModule{}
	t.Run("completed", func(t *testing.T) {
		setRoots(t, t.TempDir())
		st := statustest.Completed(t, "system_extensions", m, newSystemTestRun(m, systemExtensionsTestHandles))
		if st.Data["partial"] != false {
			t.Errorf("partial = %v, want false on an empty run", st.Data["partial"])
		}
	})
	t.Run("sink failure", func(t *testing.T) {
		setRoots(t, t.TempDir())
		statustest.SinkFailure(t, m, newSystemTestRun(m, systemExtensionsTestHandles), 1)
	})
	t.Run("cancelled", func(t *testing.T) {
		setRoots(t, t.TempDir())
		statustest.Cancelled(t, m, newSystemTestRun(m, systemExtensionsTestHandles))
		statustest.RejectAfterCancel(t, m, newSystemTestRun(m, systemExtensionsTestHandles))
	})
}

// TestSystemExtensionsUnreadableDatabaseIsFailedSource checks that a db.plist
// that cannot be read (no bytes kept) is a failed source with one
// collection_error record, and that no database_file record is written.
func TestSystemExtensionsUnreadableDatabaseIsFailedSource(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: chmod 0000 does not block file reads")
	}
	root := t.TempDir()
	dbPath := filepath.Join(root, systemExtensionsDBFile)
	if err := os.WriteFile(dbPath, []byte("x"), 0o000); err != nil {
		t.Fatal(err)
	}
	recs := collectExtensions(t, root)
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	if got := recordsOfKind(recs, systemExtensionKindFile); len(got) != 0 {
		t.Errorf("database_file records = %v, want none when no bytes are read", got)
	}
	errRecs := recordsOfKind(recs, collection.ErrorRecordKind)
	if len(errRecs) != 1 || errRecs[0].Data["path"] != dbPath {
		t.Fatalf("collection_error records = %v, want one for %s", errRecs, dbPath)
	}
	if msg, _ := errRecs[0].Data["error"].(string); !strings.HasPrefix(msg, "read: ") {
		t.Errorf("error = %q, want the read stage", msg)
	}
	st := recs[len(recs)-1]
	if st.Data["build_errors"] != 1 || st.Data["partial"] != true {
		t.Errorf("build_errors/partial = %v/%v, want 1/true", st.Data["build_errors"], st.Data["partial"])
	}
}
