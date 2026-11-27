// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
	"howett.net/plist"
)

// =============================================================================
// Helpers
// =============================================================================

// makeKextBundle creates a minimal .kext bundle under dir and returns the path.
// If infoPlist is non-nil it is encoded as the Contents/Info.plist; otherwise
// no Info.plist is written (testing the missing-plist path).
func makeKextBundle(t *testing.T, dir, name string, infoPlist map[string]any) string {
	t.Helper()
	bundlePath := filepath.Join(dir, name+".kext")
	contentsDir := filepath.Join(bundlePath, "Contents")
	macosDir := filepath.Join(contentsDir, "MacOS")
	if err := os.MkdirAll(macosDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if infoPlist != nil {
		plistPath := filepath.Join(contentsDir, "Info.plist")
		f, err := os.Create(plistPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := plist.NewEncoder(f).Encode(infoPlist); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("makeKextBundle: close Info.plist: %v", err)
		}
	}
	return bundlePath
}

// stubInfoPlist returns a representative Info.plist map for a kext.
func stubInfoPlist(bundleID, name, version, executable string) map[string]any {
	return map[string]any{
		"CFBundleIdentifier":         bundleID,
		"CFBundleName":               name,
		"CFBundleVersion":            version,
		"CFBundleShortVersionString": version,
		"CFBundleExecutable":         executable,
		"CFBundlePackageType":        "KEXT",
		"OSBundleRequired":           "Root",
	}
}

var kernelExtensionsTestHandles *systemTestEnrichmentHandles

// silenceExternalCmds replaces the remaining module-local external source and
// installs no-op enrichment handles.
// NOT safe for parallel tests: it mutates package-level vars without a mutex.
func silenceExternalCmds(t *testing.T) {
	t.Helper()

	oldKmutil := kmutilRunner
	kmutilRunner = func(ctx context.Context) ([]byte, error) { return nil, nil }
	t.Cleanup(func() { kmutilRunner = oldKmutil })

	previousHandles := kernelExtensionsTestHandles
	kernelExtensionsTestHandles = newSystemTestEnrichmentHandles()
	t.Cleanup(func() { kernelExtensionsTestHandles = previousHandles })

	// Redirect KextPolicy DB to a nonexistent path so buildAllKextPolicy returns
	// nil and user_approval is absent in records. Tests that need policy data
	// override kextPolicyDBPath after calling silenceExternalCmds.
	oldPolicyDBPath := kextPolicyDBPath
	kextPolicyDBPath = filepath.Join(t.TempDir(), "KextPolicy_nonexistent")
	t.Cleanup(func() { kextPolicyDBPath = oldPolicyDBPath })

	// Reset kextScanDirs so Stream does not walk real system directories.
	// Tests call setKextScanDirs to inject their fixture directories.
	oldKextScanDirs := kextScanDirs
	kextScanDirs = []string{}
	t.Cleanup(func() { kextScanDirs = oldKextScanDirs })
}

// injectKmutil replaces kmutilRunner with one returning the given output.
func injectKmutil(t *testing.T, output string) {
	t.Helper()
	old := kmutilRunner
	kmutilRunner = func(ctx context.Context) ([]byte, error) {
		return []byte(output), nil
	}
	t.Cleanup(func() { kmutilRunner = old })
}

// injectKextPolicyDB redirects kextPolicyDBPath to path for the duration of the test.
func injectKextPolicyDB(t *testing.T, path string) {
	t.Helper()
	old := kextPolicyDBPath
	kextPolicyDBPath = path
	t.Cleanup(func() { kextPolicyDBPath = old })
}

// injectKextNotarization configures the bundle assessment fake.
func injectKextNotarization(t *testing.T, result collection.NotarizationResult, err error) {
	t.Helper()
	if kernelExtensionsTestHandles == nil {
		kernelExtensionsTestHandles = newSystemTestEnrichmentHandles()
	}
	kernelExtensionsTestHandles.Notarization.BundleResult = result
	kernelExtensionsTestHandles.Notarization.BundleErr = err
}

// setKextScanDirs overrides kextScanDirs for the duration of the test.
func setKextScanDirs(t *testing.T, dirs []string) {
	t.Helper()
	old := kextScanDirs
	kextScanDirs = dirs
	t.Cleanup(func() { kextScanDirs = old })
}

// injectKmutilFail replaces kmutilRunner with one that returns the given error.
func injectKmutilFail(t *testing.T, err error) {
	t.Helper()
	old := kmutilRunner
	kmutilRunner = func(ctx context.Context) ([]byte, error) {
		return nil, err
	}
	t.Cleanup(func() { kmutilRunner = old })
}

// =============================================================================
// parseKmutilLine
// =============================================================================

func TestParseKmutilLine(t *testing.T) {
	const testUUID = "95150041-8FB6-34BD-B7CF-223439CC3824"

	cases := []struct {
		desc              string
		line              string
		wantOK            bool
		wantID            string
		wantIdx           int
		wantRefs          int
		wantAddr          string
		wantSize          string
		wantWired         string
		wantVer           string
		wantUUID          string
		wantLinkedIndices []int
	}{
		{
			desc:      "typical loaded kext with empty linked list",
			line:      "   5    2 0xffffff8000202000 0x10c030   0x10c030   com.apple.kpi.bsd (21.0.0) " + testUUID + " <>",
			wantOK:    true,
			wantID:    "com.apple.kpi.bsd",
			wantIdx:   5,
			wantRefs:  2,
			wantAddr:  "0xffffff8000202000",
			wantSize:  "0x10c030",
			wantWired: "0x10c030",
			wantVer:   "21.0.0",
			wantUUID:  testUUID,
		},
		{
			desc:              "kext with linked-against dependencies",
			line:              "   7    0 0xffffff8000300000 0x5000     0x5000     com.example.Foo (2.0.0) " + testUUID + " <1 2 3>",
			wantOK:            true,
			wantID:            "com.example.Foo",
			wantIdx:           7,
			wantAddr:          "0xffffff8000300000",
			wantSize:          "0x5000",
			wantWired:         "0x5000",
			wantVer:           "2.0.0",
			wantUUID:          testUUID,
			wantLinkedIndices: []int{1, 2, 3},
		},
		{
			desc:   "header line skipped",
			line:   "Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>",
			wantOK: false,
		},
		{
			desc:   "empty line skipped",
			line:   "",
			wantOK: false,
		},
		{
			desc:   "preamble line skipped (No variant specified)",
			line:   "No variant specified, falling back to release",
			wantOK: false,
		},
		{
			desc:   "too few fields skipped (7 fields, no UUID)",
			line:   "1 2 addr size wired com.example.nokext (1.0)",
			wantOK: false,
		},
		{
			desc:      "Apple Silicon zero-address format",
			line:      "   3  216 0 0 0 com.apple.kpi.bsd (25.5.0) " + testUUID + " <>",
			wantOK:    true,
			wantID:    "com.apple.kpi.bsd",
			wantIdx:   3,
			wantRefs:  216,
			wantAddr:  "0",
			wantSize:  "0",
			wantWired: "0",
			wantVer:   "25.5.0",
			wantUUID:  testUUID,
		},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			id, entry, linkedIndices, ok := parseKmutilLine(tc.line)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if id != tc.wantID {
				t.Errorf("id = %q, want %q", id, tc.wantID)
			}
			if entry.Index != tc.wantIdx {
				t.Errorf("Index = %d, want %d", entry.Index, tc.wantIdx)
			}
			if entry.Refs != tc.wantRefs {
				t.Errorf("Refs = %d, want %d", entry.Refs, tc.wantRefs)
			}
			if entry.Address != tc.wantAddr {
				t.Errorf("Address = %q, want %q", entry.Address, tc.wantAddr)
			}
			if entry.Size != tc.wantSize {
				t.Errorf("Size = %q, want %q", entry.Size, tc.wantSize)
			}
			if entry.Wired != tc.wantWired {
				t.Errorf("Wired = %q, want %q", entry.Wired, tc.wantWired)
			}
			if entry.Version != tc.wantVer {
				t.Errorf("Version = %q, want %q", entry.Version, tc.wantVer)
			}
			if entry.UUID != tc.wantUUID {
				t.Errorf("UUID = %q, want %q", entry.UUID, tc.wantUUID)
			}
			if !slices.Equal(linkedIndices, tc.wantLinkedIndices) {
				t.Errorf("linkedIndices = %v, want %v", linkedIndices, tc.wantLinkedIndices)
			}
		})
	}
}

// =============================================================================
// classifyKextTag
// =============================================================================

func TestClassifyKextTag(t *testing.T) {
	cases := []struct {
		desc     string
		path     string
		bundleID string
		want     string
	}{
		{
			desc:     "System/Library path → system_builtin regardless of bundle ID",
			path:     "/System/Library/Extensions/foo.kext",
			bundleID: "com.example.foo",
			want:     "system_builtin",
		},
		{
			desc:     "com.apple. bundle ID in /Library/Extensions → apple_builtin",
			path:     "/Library/Extensions/bar.kext",
			bundleID: "com.apple.bar",
			want:     "apple_builtin",
		},
		{
			desc:     "third-party bundle ID in /Library/Extensions → custom",
			path:     "/Library/Extensions/evil.kext",
			bundleID: "com.evil.rootkit",
			want:     "custom",
		},
		{
			desc:     "empty bundle ID in /Library/Extensions → custom",
			path:     "/Library/Extensions/legit.kext",
			bundleID: "",
			want:     "custom",
		},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			got := classifyKextTag(tc.path, tc.bundleID)
			if got != tc.want {
				t.Errorf("classifyKextTag(%q, %q) = %q, want %q", tc.path, tc.bundleID, got, tc.want)
			}
		})
	}
}

// =============================================================================
// kextStringField
// =============================================================================

func TestKextStringField(t *testing.T) {
	pl := map[string]any{
		"CFBundleIdentifier": "com.example.test",
		"NotAString":         42,
	}
	cases := []struct {
		desc string
		pl   map[string]any
		key  string
		want string
	}{
		{desc: "string field returns value", pl: pl, key: "CFBundleIdentifier", want: "com.example.test"},
		{desc: "non-string field returns empty", pl: pl, key: "NotAString", want: ""},
		{desc: "missing key returns empty", pl: pl, key: "Missing", want: ""},
		{desc: "nil map returns empty", pl: nil, key: "any", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			if got := kextStringField(tc.pl, tc.key); got != tc.want {
				t.Errorf("kextStringField(%v, %q) = %q, want %q", tc.pl, tc.key, got, tc.want)
			}
		})
	}
}

// =============================================================================
// buildKmutilMap
// =============================================================================

func TestBuildKmutilMap(t *testing.T) {
	// kext index 2 (com.example.Foo) links against index 1 (com.apple.kpi.bsd).
	// The second pass must resolve "1" → "com.apple.kpi.bsd".
	const (
		uuidBSD = "95150041-8FB6-34BD-B7CF-223439CC3824"
		uuidFoo = "11223344-1122-3344-5566-112233445566"
	)
	output := "Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>\n" +
		"   1    0 0xffffff8000202000 0x10c030   0x10c030   com.apple.kpi.bsd (21.0.0) " + uuidBSD + " <>\n" +
		"   2    3 0x0000000000000000 0x00001000 0x00002000 com.example.Foo (2.0.1) " + uuidFoo + " <1>\n"
	injectKmutil(t, output)
	got, _, err := buildKmutilMap(t.Context())
	if err != nil {
		t.Fatalf("buildKmutilMap() unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("buildKmutilMap() returned %d entries, want 2", len(got))
	}
	if e, ok := got["com.apple.kpi.bsd"]; !ok {
		t.Error("buildKmutilMap()[com.apple.kpi.bsd] missing")
	} else {
		if e.Index != 1 {
			t.Errorf("Index = %d, want 1", e.Index)
		}
		if e.Refs != 0 {
			t.Errorf("Refs = %d, want 0", e.Refs)
		}
		// Verify hex strings are preserved verbatim (not parsed to integers).
		if e.Address != "0xffffff8000202000" {
			t.Errorf("Address = %q, want 0xffffff8000202000", e.Address)
		}
		if e.Size != "0x10c030" {
			t.Errorf("Size = %q, want 0x10c030", e.Size)
		}
		if e.Wired != "0x10c030" {
			t.Errorf("Wired = %q, want 0x10c030", e.Wired)
		}
		if e.Version != "21.0.0" {
			t.Errorf("Version = %q, want 21.0.0", e.Version)
		}
		if e.UUID != uuidBSD {
			t.Errorf("UUID = %q, want %q", e.UUID, uuidBSD)
		}
	}
	if e, ok := got["com.example.Foo"]; !ok {
		t.Error("buildKmutilMap()[com.example.Foo] missing")
	} else {
		if e.Refs != 3 {
			t.Errorf("Refs = %d, want 3", e.Refs)
		}
		if e.Size != "0x00001000" {
			t.Errorf("Size = %q, want 0x00001000", e.Size)
		}
		if e.Wired != "0x00002000" {
			t.Errorf("Wired = %q, want 0x00002000 (distinct from Size)", e.Wired)
		}
		if e.UUID != uuidFoo {
			t.Errorf("UUID = %q, want %q", e.UUID, uuidFoo)
		}
		// linked_against should be resolved to bundle IDs, not raw index numbers.
		if len(e.LinkedAgainst) != 1 || e.LinkedAgainst[0] != "com.apple.kpi.bsd" {
			t.Errorf("LinkedAgainst = %v, want [com.apple.kpi.bsd]", e.LinkedAgainst)
		}
	}
}

func TestBuildKmutilMapRunnerError(t *testing.T) {
	injectKmutilFail(t, errors.New("kmutil not available"))

	got, _, err := buildKmutilMap(t.Context())
	if got != nil {
		t.Errorf("buildKmutilMap() with runner error = %v, want nil", got)
	}
	if err == nil {
		t.Error("buildKmutilMap() with runner error: expected non-nil error, got nil")
	}
}

// TestBuildKmutilMapUnresolvableLinkedIndex verifies that a linked-against
// index that has no matching kext entry is preserved as a raw numeric string
// rather than dropped. This forensic fallback ensures that cross-references to
// kexts not present in the output (e.g. already unloaded) are still visible.
func TestBuildKmutilMapUnresolvableLinkedIndex(t *testing.T) {
	const uuid = "95150041-8FB6-34BD-B7CF-223439CC3824"
	// kext at index 5 links against index 99, which is not in the output.
	output := "Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>\n" +
		"   5    0 0xffffff8000202000 0x10c030   0x10c030   com.example.kext (1.0.0) " + uuid + " <99>\n"
	injectKmutil(t, output)
	got, _, err := buildKmutilMap(t.Context())
	if err != nil {
		t.Fatalf("buildKmutilMap() unexpected error: %v", err)
	}
	e, ok := got["com.example.kext"]
	if !ok {
		t.Fatal("com.example.kext missing from map")
	}
	if len(e.LinkedAgainst) != 1 || e.LinkedAgainst[0] != "99" {
		t.Errorf("LinkedAgainst = %v, want [\"99\"] (raw index for unresolvable link)", e.LinkedAgainst)
	}
}

// =============================================================================
// Collection — happy path
// =============================================================================

func TestKernelExtensionsCollectBasic(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)

	makeKextBundle(t, dir, "com.example.TestKext", stubInfoPlist(
		"com.example.TestKext", "TestKext", "1.2.3", "TestKext",
	))

	setKextScanDirs(t, []string{dir})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}

	verifyKextRecord(t, recs[0])
}

// =============================================================================
// Collection — data fields
// =============================================================================

func TestKernelExtensionsDataFields(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)

	const (
		bundleID = "com.example.TestKext"
		name     = "TestKext"
		version  = "3.1.4"
		execName = "TestKextBin"
	)

	makeKextBundle(t, dir, "com.example.TestKext", stubInfoPlist(bundleID, name, version, execName))
	const testUUID = "95150041-8FB6-34BD-B7CF-223439CC3824"
	// injectKmutil registers its t.Cleanup after silenceExternalCmds, so LIFO
	// cleanup fires injectKmutil's restore first, then silenceExternalCmds'
	// restore — both target kmutilRunner, final state is always the production runner.
	injectKmutil(t, fmt.Sprintf(
		"Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>\n"+
			"   7    1 0x0000000000001000 0x00002000 0x00002000 %s (%s) "+testUUID+" <>\n",
		bundleID, version,
	))

	setKextScanDirs(t, []string{dir})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("kextModule.Stream() failed: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("kextModule.Stream() returned %d records, want 1", len(recs))
	}

	data := recs[0].Data

	// Key identity fields.
	if data["bundle_id"] != bundleID {
		t.Errorf("bundle_id = %v, want %q", data["bundle_id"], bundleID)
	}
	if data["bundle_name"] != name {
		t.Errorf("bundle_name = %v, want %q", data["bundle_name"], name)
	}
	if data["bundle_version"] != version {
		t.Errorf("bundle_version = %v, want %q", data["bundle_version"], version)
	}
	if p, ok := data["path"].(string); !ok || p == "" {
		t.Errorf(`Data["path"] = %v (%T), want non-empty string`, data["path"], data["path"])
	}
	if data["tag"] != "custom" {
		t.Errorf("tag = %v, want custom", data["tag"])
	}

	// Load status — kext was in kmutil showloaded output.
	if data["load_status"] != "loaded" {
		t.Errorf("load_status = %v, want \"loaded\"", data["load_status"])
	}
	if data["kmutil_error"] != nil {
		t.Errorf("kmutil_error = %v, want nil", data["kmutil_error"])
	}
	kmutilData, ok := data["kmutil"].(map[string]any)
	if !ok {
		t.Fatal("kmutil field should be a map")
	}
	if kmutilData["index"] != 7 {
		t.Errorf("kmutil.index = %v, want 7", kmutilData["index"])
	}
	if kmutilData["wired"] == nil {
		t.Error("kmutil.wired should be present")
	}
	if kmutilData["uuid"] != testUUID {
		t.Errorf("kmutil.uuid = %v, want %q", kmutilData["uuid"], testUUID)
	}
	if kmutilData["load_time_note"] == "" {
		t.Error("kmutil.load_time_note should document timestamp absence")
	}

	// Info.plist fields captured.
	plistMap, ok := data["plist"].(map[string]any)
	if !ok {
		t.Fatal("plist field should be a map")
	}
	if plistMap["CFBundleIdentifier"] != bundleID {
		t.Errorf("plist.CFBundleIdentifier = %v, want %q", plistMap["CFBundleIdentifier"], bundleID)
	}
	if data["plist_sha1"] == nil {
		t.Errorf(`Data["plist_sha1"] = nil, want non-nil string`)
	}

	// File metadata present.
	file, _ := data["file"].(map[string]any)
	assertSystemFileObjectKeys(t, "file", file)
	if file["source"] != "lstat" || file["object_type"] != "directory" {
		t.Errorf("file = %#v, want the lstat object of the bundle directory", file)
	}

	// Signing and notarization present (even if empty from stubs).
	if data["signing"] == nil {
		t.Errorf(`Data["signing"] = nil, want non-nil map`)
	}
	if data["notarization"] == nil {
		t.Errorf(`Data["notarization"] = nil, want non-nil map`)
	}
}

// =============================================================================
// Collection — kext not loaded
// =============================================================================

func TestKernelExtensionsNotLoaded(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	// kmutil returns output with a different bundle ID — not the one on disk.
	const uuid = "95150041-8FB6-34BD-B7CF-223439CC3824"
	injectKmutil(t, fmt.Sprintf(
		"Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>\n"+
			"   1    0 0 0 0 com.other.Kext (1.0.0) "+uuid+" <>\n",
	))

	makeKextBundle(t, dir, "com.example.UnloadedKext", stubInfoPlist(
		"com.example.UnloadedKext", "UnloadedKext", "1.0.0", "UnloadedKext",
	))
	setKextScanDirs(t, []string{dir})

	all, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	// com.other.Kext is loaded with no bundle on disk: a loaded_kext record.
	if ghosts := recordsOfKind(all, loadedKextRecordKind); len(ghosts) != 1 || ghosts[0].Data["bundle_id"] != "com.other.Kext" {
		t.Errorf("loaded_kext records = %v, want one for com.other.Kext", ghosts)
	}
	var recs []types.Record
	for _, rec := range all {
		if rec.Data["record_kind"] == nil {
			recs = append(recs, rec)
		}
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}

	if recs[0].Data["load_status"] != "not_loaded" {
		t.Errorf("load_status = %v, want \"not_loaded\"", recs[0].Data["load_status"])
	}
	if recs[0].Data["kmutil_error"] != nil {
		t.Errorf("kmutil_error = %v, want nil", recs[0].Data["kmutil_error"])
	}
	if recs[0].Data["kmutil"] != nil {
		t.Errorf("kmutil should be nil when kext is not loaded, got %v", recs[0].Data["kmutil"])
	}
}

// =============================================================================
// Collection — tag classification
// =============================================================================

func TestKernelExtensionsTagClassification(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)

	// com.apple. bundle ID in /Library/Extensions → apple_builtin.
	makeKextBundle(t, dir, "com.apple.Foo", stubInfoPlist(
		"com.apple.Foo", "Foo", "1.0", "Foo",
	))
	// Third-party bundle ID in /Library/Extensions → custom.
	makeKextBundle(t, dir, "com.evil.Rootkit", stubInfoPlist(
		"com.evil.Rootkit", "Rootkit", "1.0", "Rootkit",
	))
	setKextScanDirs(t, []string{dir})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected 2 records, got %d", len(recs))
	}

	tags := make(map[string]string, len(recs))
	for _, r := range recs {
		id, _ := r.Data["bundle_id"].(string)
		tag, _ := r.Data["tag"].(string)
		tags[id] = tag
	}
	if tags["com.apple.Foo"] != "apple_builtin" {
		t.Errorf("com.apple.Foo tag = %q, want apple_builtin", tags["com.apple.Foo"])
	}
	if tags["com.evil.Rootkit"] != "custom" {
		t.Errorf("com.evil.Rootkit tag = %q, want custom", tags["com.evil.Rootkit"])
	}
}

// =============================================================================
// Collection — missing Info.plist
// =============================================================================

func TestKernelExtensionsMissingPlist(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)

	// Create a .kext bundle with no Info.plist.
	makeKextBundle(t, dir, "com.example.NoPlist", nil)
	setKextScanDirs(t, []string{dir})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("collect should not fail on missing Info.plist: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 record even without plist, got %d", len(recs))
	}

	data := recs[0].Data
	if data["plist_error"] == nil {
		t.Error("plist_error should be set when Info.plist is missing")
	}
	if data["bundle_id"] != "" {
		t.Errorf("bundle_id should be empty without plist, got %v", data["bundle_id"])
	}
	// A missing Info.plist is an observed fact, not lost evidence.
	if data["evidence_partial"] == true || data["bundle_incomplete"] != true || data["load_status"] != "unknown" {
		t.Errorf("evidence_partial = %v, want not true; bundle_incomplete = %v, want true; load_status = %v, want unknown", data["evidence_partial"], data["bundle_incomplete"], data["load_status"])
	}
}

// =============================================================================
// Collection — non-.kext entries skipped
// =============================================================================

func TestKernelExtensionsSkipsNonKextEntries(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)

	// A regular directory without .kext extension should be ignored.
	if err := os.MkdirAll(filepath.Join(dir, "NotAKext"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A file (not a directory) with .kext extension should be ignored.
	if err := os.WriteFile(filepath.Join(dir, "file.kext"), []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	// One valid kext to confirm collection still works.
	makeKextBundle(t, dir, "com.example.Valid", stubInfoPlist(
		"com.example.Valid", "Valid", "1.0", "Valid",
	))
	setKextScanDirs(t, []string{dir})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected exactly 1 record, got %d", len(recs))
	}
}

// =============================================================================
// Collection — empty directory
// =============================================================================

func TestKernelExtensionsEmptyDirectory(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	setKextScanDirs(t, []string{dir})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("should not error on empty directory: %v", err)
	}
	if len(recs) != 0 {
		t.Fatalf("expected 0 records, got %d", len(recs))
	}
}

// =============================================================================
// Collection — missing directory
// =============================================================================

func TestKernelExtensionsMissingDirectory(t *testing.T) {
	silenceExternalCmds(t)
	setKextScanDirs(t, []string{"/nonexistent/path/to/kext/dir"})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("should not error on missing directory: %v", err)
	}
	if len(recs) != 0 {
		t.Fatalf("expected 0 records, got %d", len(recs))
	}
}

// =============================================================================
// Collection — deduplication across multiple dirs
// =============================================================================

func TestKernelExtensionsDeduplicate(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)

	makeKextBundle(t, dir, "com.example.Dup", stubInfoPlist(
		"com.example.Dup", "Dup", "1.0", "Dup",
	))
	// Same dir twice exercises Stream's seen-map deduplication by canonical path.
	// See TestKernelExtensionsDeduplicateSymlink for symlink-based deduplication.
	setKextScanDirs(t, []string{dir, dir})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	excluded := recordsOfKind(recs, collection.ExcludedRecordKind)
	if len(recs)-len(excluded) != 1 {
		t.Fatalf("expected 1 deduplicated record, got %d", len(recs)-len(excluded))
	}
	if len(excluded) != 1 || excluded[0].Data["path"] != filepath.Join(dir, "com.example.Dup.kext") {
		t.Fatalf("excluded_entry records = %v, want one for the duplicate path", excluded)
	}
}

// TestKernelExtensionsDeduplicateSymlink verifies Stream's canonicalPath-based
// deduplication: a symlink in dir2 pointing to the same physical kext as dir1
// must not produce a second record.
func TestKernelExtensionsDeduplicateSymlink(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	silenceExternalCmds(t)

	makeKextBundle(t, dir1, "com.example.Sym", stubInfoPlist(
		"com.example.Sym", "Sym", "1.0", "Sym",
	))
	// Symlink dir2/com.example.Sym.kext → dir1/com.example.Sym.kext
	src := filepath.Join(dir1, "com.example.Sym.kext")
	dst := filepath.Join(dir2, "com.example.Sym.kext")
	if err := os.Symlink(src, dst); err != nil {
		t.Fatal(err)
	}
	setKextScanDirs(t, []string{dir1, dir2})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	excluded := recordsOfKind(recs, collection.ExcludedRecordKind)
	if len(recs)-len(excluded) != 1 {
		t.Fatalf("expected 1 record after symlink dedup via canonicalPath, got %d", len(recs)-len(excluded))
	}
	if len(excluded) != 1 || excluded[0].Data["path"] != dst {
		t.Fatalf("excluded_entry records = %v, want one for %s", excluded, dst)
	}
}

func TestKernelExtensionsSymlinkUsesCanonicalAssessmentTarget(t *testing.T) {
	targetDir := t.TempDir()
	scanDir := t.TempDir()
	silenceExternalCmds(t)

	target := makeKextBundle(t, targetDir, "com.example.Linked", stubInfoPlist(
		"com.example.Linked", "Linked", "1.0", "Linked",
	))
	discovered := filepath.Join(scanDir, "com.example.Linked.kext")
	if err := os.Symlink(target, discovered); err != nil {
		t.Fatalf("create kext symlink: %v", err)
	}
	setKextScanDirs(t, []string{scanDir})

	records, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("collect symlinked kext: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1", len(records))
	}
	if records[0].SourcePath != discovered || records[0].Data["path"] != discovered {
		t.Fatalf("discovered path evidence was not preserved: source=%q data.path=%v", records[0].SourcePath, records[0].Data["path"])
	}
	canonical := canonicalPath(target)
	if !slices.Equal(kernelExtensionsTestHandles.CodeSign.BundleCalls, []string{canonical}) {
		t.Fatalf("code-signing bundle calls = %#v, want [%q]", kernelExtensionsTestHandles.CodeSign.BundleCalls, canonical)
	}
	if !slices.Equal(kernelExtensionsTestHandles.Notarization.BundleCalls, []string{canonical}) {
		t.Fatalf("notarization bundle calls = %#v, want [%q]", kernelExtensionsTestHandles.Notarization.BundleCalls, canonical)
	}
	if !slices.Equal(kernelExtensionsTestHandles.Notarization.BundleKinds, []collection.NotarizationAssessment{collection.NotarizationAssessmentKext}) {
		t.Fatalf("notarization kinds = %#v, want kext", kernelExtensionsTestHandles.Notarization.BundleKinds)
	}
}

// TestKextRecordBundleReadsUseCanonicalBundlePath verifies the plist fields,
// inner binary, and bundle assessments all follow the canonical bundle path
// resolved at enumeration time. A symlink re-pointed after Stream's
// EvalSymlinks must not mix bundle generations inside one record: kextPath is
// reserved for symlink metadata and provenance fields only.
func TestKextRecordBundleReadsUseCanonicalBundlePath(t *testing.T) {
	silenceExternalCmds(t)
	targetDir := t.TempDir()
	scanDir := t.TempDir()

	// Generation A: the canonical target when Stream resolved the link.
	targetA := makeKextBundle(t, targetDir, "com.example.GenerationA", stubInfoPlist(
		"com.example.generation-a", "A", "1.0", "GenA",
	))
	if err := os.WriteFile(filepath.Join(targetA, "Contents", "MacOS", "GenA"), []byte("generation a executable"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Generation B: what a re-pointed symlink would expose through kextPath.
	targetB := makeKextBundle(t, targetDir, "com.example.GenerationB", stubInfoPlist(
		"com.example.generation-b", "B", "2.0", "GenB",
	))
	if err := os.WriteFile(filepath.Join(targetB, "Contents", "MacOS", "GenB"), []byte("generation b executable"), 0o755); err != nil {
		t.Fatal(err)
	}

	discovered := filepath.Join(scanDir, "com.example.Swapped.kext")
	if err := os.Symlink(targetA, discovered); err != nil {
		t.Fatalf("create kext symlink: %v", err)
	}
	// Simulate the symlink being re-pointed after Stream's EvalSymlinks: the
	// canonical path still names generation A while kextPath now resolves to
	// generation B.
	if err := os.Remove(discovered); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetB, discovered); err != nil {
		t.Fatalf("re-point kext symlink: %v", err)
	}
	canonical := canonicalPath(targetA)

	handles := kernelExtensionsTestHandles
	var records []types.Record
	called, err := emitKextRecord(t.Context(), discovered, canonical, nil, kextCollectCtx{
		sha1:         handles.SHA1,
		codeSign:     handles.CodeSign,
		notarization: handles.Notarization,
	}, func(r types.Record) error {
		records = append(records, r)
		return nil
	})
	if err != nil || !called {
		t.Fatalf("emitKextRecord = (%v, %v), want (true, nil)", called, err)
	}
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1", len(records))
	}
	data := records[0].Data
	if got, _ := data["bundle_id"].(string); got != "com.example.generation-a" {
		t.Fatalf("bundle_id = %q, want generation-a read through the canonical bundle path", got)
	}
	binary, _ := data["binary"].(map[string]any)
	if binary == nil {
		t.Fatal("binary is missing")
	}
	if binPath, _ := binary["path"].(string); binPath != filepath.Join(canonical, "Contents", "MacOS", "GenA") {
		t.Fatalf("binary path = %q, want the canonical generation-a executable", binPath)
	}
	binaryFile, _ := data["binary_file"].(map[string]any)
	assertSystemFileObjectKeys(t, "binary_file", binaryFile, "sha1")
	if binaryFile["path"] != filepath.Join(canonical, "Contents", "MacOS", "GenA") || binaryFile["source"] != "fstat" {
		t.Fatalf("binary_file = %#v, want the fstat object of the canonical generation-a executable", binaryFile)
	}
	for _, key := range []string{"size", "sha1"} {
		if value, ok := binary[key]; ok {
			t.Errorf("binary[%q] = %v, want the key only in binary_file", key, value)
		}
	}
	if !slices.Equal(handles.CodeSign.BundleCalls, []string{canonical}) {
		t.Fatalf("bundle code-sign calls = %#v, want only %q", handles.CodeSign.BundleCalls, canonical)
	}
	// Provenance keeps the discovered symlink path.
	if records[0].SourcePath != discovered || data["path"] != discovered {
		t.Fatalf("provenance paths = (%q, %v), want the discovered symlink path", records[0].SourcePath, data["path"])
	}
}

// =============================================================================
// Collection
// =============================================================================

func TestKernelExtensionsCollectEmitsRecord(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	makeKextBundle(t, dir, "com.example.Kext", stubInfoPlist(
		"com.example.Kext", "Kext", "1.0", "Kext",
	))
	setKextScanDirs(t, []string{dir})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("kextModule.Stream(): %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1, got %d", len(recs))
	}
}

// =============================================================================
// Streaming behavior
// =============================================================================

func TestKernelExtensionsStreamCallsCallback(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)

	makeKextBundle(t, dir, "com.example.A", stubInfoPlist("com.example.A", "A", "1.0", "A"))
	makeKextBundle(t, dir, "com.example.B", stubInfoPlist("com.example.B", "B", "2.0", "B"))
	setKextScanDirs(t, []string{dir})

	var count int
	err := kextModule{}.Stream(t.Context(), newSystemTestRun(kextModule{}, kernelExtensionsTestHandles), func(r types.Record) error {
		count++
		return nil
	})
	if err != nil {
		t.Fatalf("stream failed: %v", err)
	}
	// Two kext records and the status record.
	if count != 3 {
		t.Errorf("stream callback called %d times, want 3", count)
	}
}

func TestKernelExtensionsStreamStopsOnCallbackError(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)

	makeKextBundle(t, dir, "com.example.A", stubInfoPlist("com.example.A", "A", "1.0", "A"))
	makeKextBundle(t, dir, "com.example.B", stubInfoPlist("com.example.B", "B", "2.0", "B"))
	setKextScanDirs(t, []string{dir})

	sentinel := errors.New("stop here")
	var count int
	err := kextModule{}.Stream(t.Context(), newSystemTestRun(kextModule{}, kernelExtensionsTestHandles), func(r types.Record) error {
		count++
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Errorf("Stream() error = %v, want sentinel error", err)
	}
	if count != 1 {
		t.Errorf("Stream() callback call count = %d, want 1", count)
	}
}

// =============================================================================
// Context cancellation
// =============================================================================

func TestKernelExtensionsContextCancellation(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)

	for i := range 5 {
		name := fmt.Sprintf("com.example.Kext%d", i)
		makeKextBundle(t, dir, name, stubInfoPlist(name, name, "1.0", name))
	}
	setKextScanDirs(t, []string{dir})

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// The context is already canceled before Collect is called, so the first
	// ctx.Err() check inside Stream (before any directory is opened) must fire
	// and return context.Canceled.
	_, err := collectSystemTestModule(ctx, kextModule{}, kernelExtensionsTestHandles)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got: %v", err)
	}
}

// =============================================================================
// kextLoadEntry.toMap
// =============================================================================

func TestKextLoadEntryToMap(t *testing.T) {
	e := kextLoadEntry{
		Index:         3,
		Refs:          1,
		Address:       "0xdeadbeef",
		Size:          "0x1000",
		Wired:         "0x800",
		Version:       "4.5.6",
		LinkedAgainst: []string{"com.apple.kpi.bsd", "com.apple.kpi.iokit"},
	}
	m := e.toMap()
	if m["index"] != 3 {
		t.Errorf("index = %v, want 3", m["index"])
	}
	if m["refs"] != 1 {
		t.Errorf("refs = %v, want 1", m["refs"])
	}
	if m["address"] != "0xdeadbeef" {
		t.Errorf("address = %v, want 0xdeadbeef", m["address"])
	}
	if m["size"] != "0x1000" {
		t.Errorf("size = %v, want 0x1000", m["size"])
	}
	if m["wired"] != "0x800" {
		t.Errorf("wired = %v, want 0x800", m["wired"])
	}
	if m["version"] != "4.5.6" {
		t.Errorf("version = %v, want 4.5.6", m["version"])
	}
	if m["source"] != kmutilSource {
		t.Errorf("source = %v, want %q", m["source"], kmutilSource)
	}
	if m["load_time_note"] == "" {
		t.Error("load_time_note should be present to document timestamp absence")
	}
	la, ok := m["linked_against"].([]string)
	if !ok || len(la) != 2 {
		t.Errorf("linked_against = %v, want 2-element []string", m["linked_against"])
	}

	// When LinkedAgainst is empty the key should be present as an empty slice (static schema).
	emptyEntry := kextLoadEntry{Index: 1, Address: "0x0", Size: "0x0", Wired: "0x0"}
	emptyMap := emptyEntry.toMap()
	la2, ok2 := emptyMap["linked_against"].([]string)
	if !ok2 {
		t.Errorf("linked_against should always be present as []string, got %T", emptyMap["linked_against"])
	} else if len(la2) != 0 {
		t.Errorf("linked_against should be empty slice when no dependencies, got %v", la2)
	}
}

// verifyKextRecord asserts the invariant schema present on every kext record.
func verifyKextRecord(t *testing.T, rec types.Record) {
	t.Helper()
	if rec.Module != kextModuleName {
		t.Errorf("Module = %q, want %q", rec.Module, kextModuleName)
	}
	if rec.Category != kextCategory {
		t.Errorf("Category = %q, want %q", rec.Category, kextCategory)
	}
	if rec.Collected.IsZero() {
		t.Error("Collected time should not be zero")
	}
	if rec.Tool != "kangal" {
		t.Errorf("Tool = %q, want kangal", rec.Tool)
	}
	if rec.ToolVersion == "" {
		t.Error("ToolVersion should not be empty")
	}
	if rec.SourcePath == "" {
		t.Error("SourcePath should not be empty")
	}
	if rec.Data == nil {
		t.Fatal("Data should not be nil")
	}
	// These fields must always be present in every record, even when null.
	for _, key := range []string{
		"bundle_id", "bundle_name", "bundle_version", "path", "tag", "load_status", "kmutil_error",
		"file", "signing", "notarization",
		"kmutil", "user_approval", "mdm_approval",
		"binary", "binary_file", "plist", "plist_sha1", "plist_error",
	} {
		if _, ok := rec.Data[key]; !ok {
			t.Errorf("Record.Data missing key %q; present keys: %v", key, sortedKeys(rec.Data))
		}
	}
	// EventTimeDesc must be kext-bundle-specific, not a generic "file creation time".
	wantDescs := []string{"kext bundle directory creation time", "kext bundle directory modification time"}
	if !slices.Contains(wantDescs, rec.EventTimeDesc) {
		t.Errorf("EventTimeDesc = %q, want one of %v", rec.EventTimeDesc, wantDescs)
	}
}

// =============================================================================
// plist SHA1 present
// =============================================================================

func TestKernelExtensionsPlistSHA1(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)

	makeKextBundle(t, dir, "com.example.SHA1Test", stubInfoPlist(
		"com.example.SHA1Test", "SHA1Test", "1.0", "SHA1Test",
	))
	setKextScanDirs(t, []string{dir})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}

	sha1, ok := recs[0].Data["plist_sha1"].(string)
	if !ok || sha1 == "" {
		t.Errorf("plist_sha1 should be a non-empty string, got %v", recs[0].Data["plist_sha1"])
	}
	// SHA1 hex strings are 40 characters.
	if len(sha1) != 40 {
		t.Errorf("plist_sha1 length = %d, want 40", len(sha1))
	}
}

// =============================================================================
// plist SHA1 — corrupt plist (bytes present, decode fails)
// =============================================================================

// TestKernelExtensionsPlistSHA1CorruptPlist verifies that plist_sha1 is
// populated even when the plist cannot be decoded — the raw bytes are still
// forensically meaningful evidence as the code comment states.
func TestKernelExtensionsPlistSHA1CorruptPlist(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)

	bundlePath := makeKextBundle(t, dir, "com.example.Corrupt", nil)
	// Write an unparseable plist file so decodePlist returns raw bytes + error.
	plistPath := filepath.Join(bundlePath, "Contents", "Info.plist")
	if err := os.WriteFile(plistPath, []byte("this is not a valid plist"), 0o644); err != nil {
		t.Fatal(err)
	}
	setKextScanDirs(t, []string{dir})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}

	data := recs[0].Data
	// plist_error must be set because the file exists but is not valid plist.
	if data["plist_error"] == nil {
		t.Error("plist_error should be set for a corrupt plist")
	}
	// plist_sha1 must be populated even though decoding failed.
	sha1, ok := data["plist_sha1"].(string)
	if !ok || sha1 == "" {
		t.Errorf("plist_sha1 should be populated even on decode failure, got %v", data["plist_sha1"])
	}
	if len(sha1) != 40 {
		t.Errorf("plist_sha1 length = %d, want 40", len(sha1))
	}
	// plist is always present; null when decoding failed (no structured data).
	if plist, hasPlist := data["plist"]; !hasPlist {
		t.Error("plist key must always be present")
	} else if plist != nil {
		t.Errorf("plist should be nil when decoding failed, got %v", plist)
	}
}

// =============================================================================
// Notarization injection
// =============================================================================

func TestKernelExtensionsNotarizationNotarized(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	injectKextNotarization(t, collection.NotarizationResult{
		Notarized: true,
		Source:    "Notarized Developer ID",
	}, nil)

	makeKextBundle(t, dir, "com.example.Notarized", stubInfoPlist(
		"com.example.Notarized", "Notarized", "1.0", "Notarized",
	))
	setKextScanDirs(t, []string{dir})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}

	notarization, ok := recs[0].Data["notarization"].(map[string]any)
	if !ok {
		t.Fatal("notarization should be a map")
	}
	if notarization["notarized"] != true {
		t.Errorf("notarization.notarized = %v, want true", notarization["notarized"])
	}
	if notarization["source"] != "Notarized Developer ID" {
		t.Errorf("notarization.source = %v, want Notarized Developer ID", notarization["source"])
	}
}

func TestKernelExtensionsNotarizationNotNotarized(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	// The default fake result is not notarized.

	makeKextBundle(t, dir, "com.example.Unsigned", stubInfoPlist(
		"com.example.Unsigned", "Unsigned", "1.0", "Unsigned",
	))
	setKextScanDirs(t, []string{dir})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}

	notarization, ok := recs[0].Data["notarization"].(map[string]any)
	if !ok {
		t.Fatal("notarization should be a map")
	}
	if notarization["notarized"] != false {
		t.Errorf("notarization.notarized = %v, want false", notarization["notarized"])
	}
}

func TestKernelExtensionsNotarizationError(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	injectKextNotarization(t, collection.NotarizationResult{}, errors.New("exit status 1"))

	makeKextBundle(t, dir, "com.example.SpctlFail", stubInfoPlist(
		"com.example.SpctlFail", "SpctlFail", "1.0", "SpctlFail",
	))
	setKextScanDirs(t, []string{dir})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}

	notarization, ok := recs[0].Data["notarization"].(map[string]any)
	if !ok {
		t.Fatal("notarization should be a map")
	}
	errVal, _ := notarization["error"].(string)
	if errVal == "" {
		t.Error("notarization.error should be non-empty when spctl exits non-zero")
	}
	if notarization["notarized"] != false {
		t.Errorf("notarization.notarized = %v, want false on spctl error", notarization["notarized"])
	}
}

// =============================================================================
// Registry — module registered
// =============================================================================

func TestKernelExtensionsRegistered(t *testing.T) {
	m := kextModule{}
	if m.Name() != kextModuleName {
		t.Errorf("Name() = %q, want %q", m.Name(), kextModuleName)
	}
	if m.Category() != kextCategory {
		t.Errorf("Category() = %q, want %q", m.Category(), kextCategory)
	}
}

// =============================================================================
// user_approval — KextPolicy integration
// =============================================================================

// kextPolicyRow represents one row in kext_policy or kext_policy_mdm.
type kextPolicyRow struct {
	teamID        string
	bundleID      string
	allowed       int
	developerName string
	flags         int
	modifiedTime  int64
}

// makeKextPolicyDB creates a temporary SQLite KextPolicy database populated
// with the given user-approval and MDM-approval rows.
func makeKextPolicyDB(t *testing.T, userRows, mdmRows []kextPolicyRow) string {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "KextPolicy")

	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("makeKextPolicyDB: open: %v", err)
	}
	defer db.Close()

	schema := `CREATE TABLE %s (
		team_id        TEXT    NOT NULL,
		bundle_id      TEXT    NOT NULL,
		allowed        TINYINT NOT NULL,
		developer_name TEXT    NOT NULL,
		flags          INTEGER NOT NULL,
		modified_time  INTEGER NOT NULL,
		PRIMARY KEY (team_id, bundle_id)
	)`
	for _, tbl := range []string{"kext_policy", "kext_policy_mdm"} {
		if _, err := db.Exec(fmt.Sprintf(schema, tbl)); err != nil {
			t.Fatalf("makeKextPolicyDB: create %s: %v", tbl, err)
		}
	}
	insertRows(t, db, "kext_policy", userRows)
	insertRows(t, db, "kext_policy_mdm", mdmRows)
	return dbPath
}

func insertRows(t *testing.T, db *sql.DB, tbl string, rows []kextPolicyRow) {
	t.Helper()
	for _, row := range rows {
		_, err := db.Exec(
			`INSERT INTO `+tbl+`(team_id, bundle_id, allowed, developer_name, flags, modified_time) VALUES(?,?,?,?,?,?)`,
			row.teamID, row.bundleID, row.allowed, row.developerName, row.flags, row.modifiedTime,
		)
		if err != nil {
			t.Fatalf("insertRows: insert into %s: %v", tbl, err)
		}
	}
}

// streamOne is a test helper that runs Stream and returns the single kext
// record collected, fataling if the count is not exactly 1.
func streamOne(t *testing.T) types.Record {
	t.Helper()
	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}
	return recs[0]
}

func TestKernelExtensionsUserApprovalAllowed(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	setKextScanDirs(t, []string{dir})

	bundleID := "com.example.custom"
	makeKextBundle(t, dir, "Custom", stubInfoPlist(bundleID, "Custom", "1.0", "Custom"))
	injectKextPolicyDB(t, makeKextPolicyDB(t,
		[]kextPolicyRow{{teamID: "TEAMID12345", bundleID: bundleID, allowed: 1, developerName: "Example Corp", modifiedTime: 1700000000}},
		nil,
	))

	rec := streamOne(t)
	// user_approval is a slice (one entry per team_id that approved this bundle).
	rows, ok := rec.Data["user_approval"].([]map[string]any)
	if !ok || len(rows) != 1 {
		t.Fatalf("user_approval = %v (%T), want []map[string]any of length 1", rec.Data["user_approval"], rec.Data["user_approval"])
	}
	ua := rows[0]
	// allowed is the raw SQLite integer, not a bool.
	if ua["allowed"] != int64(1) {
		t.Errorf("user_approval[0].allowed = %v (%T), want int64(1)", ua["allowed"], ua["allowed"])
	}
	if ua["team_id"] != "TEAMID12345" {
		t.Errorf("user_approval[0].team_id = %v, want %q", ua["team_id"], "TEAMID12345")
	}
	if ua["developer_name"] != "Example Corp" {
		t.Errorf("user_approval[0].developer_name = %v, want %q", ua["developer_name"], "Example Corp")
	}
	// modified_time is split into raw + both epoch interpretations.
	if ua["modified_time_raw"] != int64(1700000000) {
		t.Errorf("user_approval[0].modified_time_raw = %v, want int64(1700000000)", ua["modified_time_raw"])
	}
	if _, ok := ua["modified_time_unix"]; !ok {
		t.Error("user_approval[0].modified_time_unix missing")
	}
	if _, ok := ua["modified_time_cocoa"]; !ok {
		t.Error("user_approval[0].modified_time_cocoa missing")
	}
	if _, present := ua["modified_time"]; present {
		t.Error("user_approval[0].modified_time should not be present (replaced by _raw/_unix/_cocoa)")
	}
	// mdm_approval is always present as an empty slice when the DB is readable but has no MDM entry.
	mdmRows, ok := rec.Data["mdm_approval"].([]map[string]any)
	if !ok {
		t.Errorf("mdm_approval = %v (%T), want []map[string]any", rec.Data["mdm_approval"], rec.Data["mdm_approval"])
	} else if len(mdmRows) != 0 {
		t.Errorf("mdm_approval = %v, want empty slice when MDM table has no entry for bundle", mdmRows)
	}
}

func TestKernelExtensionsUserApprovalDenied(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	setKextScanDirs(t, []string{dir})

	bundleID := "com.example.denied"
	makeKextBundle(t, dir, "Denied", stubInfoPlist(bundleID, "Denied", "2.0", "Denied"))
	injectKextPolicyDB(t, makeKextPolicyDB(t,
		[]kextPolicyRow{{teamID: "TEAMID12345", bundleID: bundleID, allowed: 0, developerName: "Sketchy Corp", modifiedTime: 1700000000}},
		nil,
	))

	rec := streamOne(t)
	rows, ok := rec.Data["user_approval"].([]map[string]any)
	if !ok || len(rows) != 1 {
		t.Fatalf("user_approval = %v (%T), want []map[string]any of length 1", rec.Data["user_approval"], rec.Data["user_approval"])
	}
	// allowed = 0 in the DB; preserved as raw int64.
	if rows[0]["allowed"] != int64(0) {
		t.Errorf("user_approval[0].allowed = %v (%T), want int64(0)", rows[0]["allowed"], rows[0]["allowed"])
	}
}

func TestKernelExtensionsMDMApproval(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	setKextScanDirs(t, []string{dir})

	bundleID := "com.example.mdmkext"
	makeKextBundle(t, dir, "MDMKext", stubInfoPlist(bundleID, "MDMKext", "3.0", "MDMKext"))
	injectKextPolicyDB(t, makeKextPolicyDB(t,
		nil, // no user approval
		[]kextPolicyRow{{teamID: "MDMTEAM99", bundleID: bundleID, allowed: 1, developerName: "MDM Vendor", modifiedTime: 1700000000}},
	))

	rec := streamOne(t)
	// user_approval is always an empty slice when DB is readable but has no entry.
	uaRows, ok := rec.Data["user_approval"].([]map[string]any)
	if !ok {
		t.Errorf("user_approval = %v (%T), want []map[string]any", rec.Data["user_approval"], rec.Data["user_approval"])
	} else if len(uaRows) != 0 {
		t.Errorf("user_approval = %v, want empty slice when only MDM approved the kext", uaRows)
	}
	mdmRows, ok := rec.Data["mdm_approval"].([]map[string]any)
	if !ok || len(mdmRows) != 1 {
		t.Fatalf("mdm_approval = %v (%T), want []map[string]any of length 1", rec.Data["mdm_approval"], rec.Data["mdm_approval"])
	}
	if mdmRows[0]["allowed"] != int64(1) {
		t.Errorf("mdm_approval[0].allowed = %v, want int64(1)", mdmRows[0]["allowed"])
	}
	if mdmRows[0]["team_id"] != "MDMTEAM99" {
		t.Errorf("mdm_approval[0].team_id = %v, want %q", mdmRows[0]["team_id"], "MDMTEAM99")
	}
}

// TestKernelExtensionsDuplicateTeamID verifies that two kext_policy rows with
// the same bundle_id but different team_ids both appear in user_approval.
func TestKernelExtensionsDuplicateTeamID(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	setKextScanDirs(t, []string{dir})

	bundleID := "com.example.shared"
	makeKextBundle(t, dir, "Shared", stubInfoPlist(bundleID, "Shared", "1.0", "Shared"))
	injectKextPolicyDB(t, makeKextPolicyDB(t,
		[]kextPolicyRow{
			{teamID: "TEAM_A", bundleID: bundleID, allowed: 1, developerName: "Vendor A", modifiedTime: 1700000000},
			{teamID: "TEAM_B", bundleID: bundleID, allowed: 1, developerName: "Vendor B", modifiedTime: 1700000001},
		},
		nil,
	))

	rec := streamOne(t)
	rows, ok := rec.Data["user_approval"].([]map[string]any)
	if !ok || len(rows) != 2 {
		t.Fatalf("user_approval = %v, want []map[string]any of length 2", rec.Data["user_approval"])
	}
}

func TestKernelExtensionsUserApprovalNotInPolicy(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	setKextScanDirs(t, []string{dir})

	makeKextBundle(t, dir, "Unapproved", stubInfoPlist("com.example.unapproved", "Unapproved", "1.0", "Unapproved"))
	// Policy DB exists but contains a different bundle — simulates a system kext
	// or one installed before the approval mechanism existed.
	injectKextPolicyDB(t, makeKextPolicyDB(t,
		[]kextPolicyRow{{teamID: "TEAMIDOTHER", bundleID: "com.other.kext", allowed: 1, developerName: "Other Corp", modifiedTime: 1700000000}},
		nil,
	))

	rec := streamOne(t)
	// KextPolicy was readable but this bundle has no entry → empty slice, not nil.
	uaRows, ok := rec.Data["user_approval"].([]map[string]any)
	if !ok {
		t.Errorf("user_approval = %v (%T), want []map[string]any", rec.Data["user_approval"], rec.Data["user_approval"])
	} else if len(uaRows) != 0 {
		t.Errorf("user_approval = %v, want empty slice when bundle not in kext_policy", uaRows)
	}
	mdmRows, ok2 := rec.Data["mdm_approval"].([]map[string]any)
	if !ok2 {
		t.Errorf("mdm_approval = %v (%T), want []map[string]any", rec.Data["mdm_approval"], rec.Data["mdm_approval"])
	} else if len(mdmRows) != 0 {
		t.Errorf("mdm_approval = %v, want empty slice when bundle not in kext_policy_mdm", mdmRows)
	}
}

func TestKernelExtensionsUserApprovalDBUnavailable(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	setKextScanDirs(t, []string{dir})

	makeKextBundle(t, dir, "NoPolicy", stubInfoPlist("com.example.nopolicy", "NoPolicy", "1.0", "NoPolicy"))
	// silenceExternalCmds already redirected kextPolicyDBPath to a nonexistent path.

	rec := streamOne(t)
	// KextPolicy was not readable → nil (distinguishable from "readable but no entry").
	if rec.Data["user_approval"] != nil {
		t.Errorf("user_approval should be nil when KextPolicy DB unavailable, got %v", rec.Data["user_approval"])
	}
	if rec.Data["mdm_approval"] != nil {
		t.Errorf("mdm_approval should be nil when KextPolicy DB unavailable, got %v", rec.Data["mdm_approval"])
	}
}

// =============================================================================
// Flat bundle layout
// =============================================================================

// makeFlatKextBundle creates a kext in the older flat bundle format where
// Info.plist is at the bundle root (not Contents/Info.plist) and the executable
// is directly inside the bundle (not Contents/MacOS/<exec>).
func makeFlatKextBundle(t *testing.T, dir, name string, infoPlist map[string]any) string {
	t.Helper()
	bundlePath := filepath.Join(dir, name+".kext")
	if err := os.MkdirAll(bundlePath, 0o755); err != nil {
		t.Fatal(err)
	}
	if infoPlist != nil {
		plistPath := filepath.Join(bundlePath, "Info.plist")
		f, err := os.Create(plistPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := plist.NewEncoder(f).Encode(infoPlist); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("makeFlatKextBundle: close Info.plist: %v", err)
		}
	}
	return bundlePath
}

func TestKernelExtensionsFlatBundlePlist(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	setKextScanDirs(t, []string{dir})

	bundleID := "com.example.flat"
	makeFlatKextBundle(t, dir, "FlatKext", stubInfoPlist(bundleID, "FlatKext", "1.0", "FlatKext"))

	rec := streamOne(t)
	if rec.Data["bundle_id"] != bundleID {
		t.Errorf("bundle_id = %v, want %q (flat bundle plist not read)", rec.Data["bundle_id"], bundleID)
	}
	if rec.Data["plist_error"] != nil {
		t.Errorf("plist_error should be nil for flat bundle, got: %v", rec.Data["plist_error"])
	}
}

// =============================================================================
// StagedExtensions default path included
// =============================================================================

// TestKernelExtensionsStagedExtensionsCollected verifies that kexts placed in a
// directory used as a staged-extensions path are collected by Stream. This
// guards against /Library/StagedExtensions being accidentally removed from the
// default scan list in Stream.
func TestKernelExtensionsStagedExtensionsCollected(t *testing.T) {
	stagedDir := t.TempDir()
	silenceExternalCmds(t)
	setKextScanDirs(t, []string{stagedDir})

	makeKextBundle(t, stagedDir, "com.example.staged", stubInfoPlist(
		"com.example.staged", "StagedKext", "1.0", "StagedKext",
	))

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("kextModule.Stream() failed: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("kextModule.Stream() returned %d records, want 1", len(recs))
	}
	if recs[0].Data["bundle_id"] != "com.example.staged" {
		t.Errorf("bundle_id = %v, want %q", recs[0].Data["bundle_id"], "com.example.staged")
	}
}

// TestKernelExtensionsKmutilFailureLoadStatusUnknown verifies the end-to-end
// three-state load_status behaviour when kmutil fails: every collected kext
// must carry load_status="unknown" and a non-nil kmutil_error, never
// load_status="not_loaded", so analysts are not misled into thinking the kext
// is confirmed unloaded when the tool simply could not run.
func TestKernelExtensionsKmutilFailureLoadStatusUnknown(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	injectKmutilFail(t, errors.New("kmutil: permission denied"))
	makeKextBundle(t, dir, "com.example.MysteryKext", stubInfoPlist(
		"com.example.MysteryKext", "MysteryKext", "1.0.0", "MysteryKext",
	))
	setKextScanDirs(t, []string{dir})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}
	data := recs[0].Data
	if data["load_status"] != "unknown" {
		t.Errorf("load_status = %v, want \"unknown\" when kmutil fails", data["load_status"])
	}
	if data["kmutil_error"] == nil {
		t.Error("kmutil_error should be non-nil when kmutil fails")
	}
	if data["kmutil"] != nil {
		t.Errorf("kmutil should be nil when kmutil fails, got %v", data["kmutil"])
	}
	all, err := collectSystemTestModule(t.Context(), kextModule{}, kernelExtensionsTestHandles)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	errRecs := recordsOfKind(all, collection.ErrorRecordKind)
	if len(errRecs) != 1 || errRecs[0].Data["source"] != "kmutil" {
		t.Fatalf("collection_error records = %v, want one for kmutil", errRecs)
	}
	status := all[len(all)-1]
	if errs, _ := status.Data["source_errors"].(map[string]string); errs["kmutil"] == "" {
		t.Errorf("source_errors = %#v, want a kmutil entry", status.Data["source_errors"])
	}
	if status.Data["partial"] != true {
		t.Errorf("partial = %v, want true when kmutil fails", status.Data["partial"])
	}
}

// TestKernelExtensionsKmutilFailureKeepsOutput verifies that the
// collection_error record of a failed kmutil run keeps the combined output in
// full: as text when it is valid UTF-8, else as base64.
func TestKernelExtensionsKmutilFailureKeepsOutput(t *testing.T) {
	for _, tc := range []struct {
		name   string
		output []byte
		key    string
		want   string
	}{
		{name: "utf8", output: []byte("No variant specified, falling back to release\nError: permission denied\n"), key: "kmutil_output", want: "No variant specified, falling back to release\nError: permission denied\n"},
		{name: "binary", output: []byte{0xff, 0xfe, 'x'}, key: "kmutil_output_base64", want: "//54"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			silenceExternalCmds(t)
			old := kmutilRunner
			kmutilRunner = func(context.Context) ([]byte, error) { return tc.output, errors.New("exit status 1") }
			t.Cleanup(func() { kmutilRunner = old })
			setKextScanDirs(t, []string{dir})

			all, err := collectSystemTestModule(t.Context(), kextModule{}, kernelExtensionsTestHandles)
			if err != nil {
				t.Fatalf("Stream failed: %v", err)
			}
			errRecs := recordsOfKind(all, collection.ErrorRecordKind)
			if len(errRecs) != 1 || errRecs[0].Data["source"] != "kmutil" {
				t.Fatalf("collection_error records = %v, want one for kmutil", errRecs)
			}
			if got := errRecs[0].Data[tc.key]; got != tc.want {
				t.Errorf("%s = %#v, want %q", tc.key, got, tc.want)
			}
		})
	}
}

// TestKernelExtensionsAnomalousKextPolicyRows verifies that anomalous
// KextPolicy rows (those stashed under sentinel keys) are emitted as synthetic
// records rather than silently dropped. A row with empty bundle_id is the
// canonical anomaly case — it can indicate DB tampering or corruption.
func TestKernelExtensionsAnomalousKextPolicyRows(t *testing.T) {
	// Build a KextPolicy DB with one normal row and one anomalous row (empty bundle_id).
	// The schema enforces NOT NULL on bundle_id, so we inject the anomalous row
	// directly via a PRAGMA-disabled constraint.
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "KextPolicy")
	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open KextPolicy: %v", err)
	}
	_, err = db.Exec(`CREATE TABLE kext_policy (
		team_id TEXT NOT NULL, bundle_id TEXT NOT NULL, allowed TINYINT NOT NULL,
		developer_name TEXT NOT NULL, flags INTEGER NOT NULL, modified_time INTEGER NOT NULL,
		PRIMARY KEY (team_id, bundle_id))`)
	if err != nil {
		t.Fatalf("create kext_policy: %v", err)
	}
	_, err = db.Exec(`CREATE TABLE kext_policy_mdm (
		team_id TEXT NOT NULL, bundle_id TEXT NOT NULL, allowed TINYINT NOT NULL,
		developer_name TEXT NOT NULL, flags INTEGER NOT NULL, modified_time INTEGER NOT NULL,
		PRIMARY KEY (team_id, bundle_id))`)
	if err != nil {
		t.Fatalf("create kext_policy_mdm: %v", err)
	}
	// Normal row.
	_, err = db.Exec(`INSERT INTO kext_policy VALUES('TEAMID1','com.example.Normal',1,'Vendor',0,0)`)
	if err != nil {
		t.Fatalf("insert normal row: %v", err)
	}
	// Anomalous row: empty bundle_id (bypass NOT NULL via PRAGMA).
	_, err = db.Exec(`PRAGMA ignore_check_constraints=ON`)
	if err != nil {
		t.Logf("PRAGMA ignore_check_constraints not supported: %v", err)
	}
	_, err = db.Exec(`INSERT INTO kext_policy VALUES('TEAMID2','',1,'Attacker',0,0)`)
	if err != nil {
		// If the driver enforces NOT NULL even with pragma, skip rather than fail.
		t.Skipf("cannot insert empty bundle_id row (driver enforces constraint): %v", err)
	}
	db.Close()

	kextDir := t.TempDir()
	silenceExternalCmds(t)
	injectKextPolicyDB(t, dbPath)
	makeKextBundle(t, kextDir, "com.example.Normal", stubInfoPlist(
		"com.example.Normal", "Normal", "1.0.0", "Normal",
	))
	setKextScanDirs(t, []string{kextDir})

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}

	var anomalyRecs []types.Record
	for _, r := range recs {
		if bid, _ := r.Data["bundle_id"].(string); bid == "<kext-policy-anomaly>" {
			anomalyRecs = append(anomalyRecs, r)
		}
	}
	if len(anomalyRecs) == 0 {
		t.Error("expected at least one <kext-policy-anomaly> synthetic record, got none")
		return
	}
	status := recs[len(recs)-1]
	for _, r := range anomalyRecs {
		if r.SourcePath == "" {
			t.Error("anomalous kext policy record: SourcePath should not be empty")
		}
		// OUT-1, OUT-2: the run hostname and the run collection time; the
		// event time is never zero.
		if r.Hostname == "" || r.Hostname != status.Hostname || !r.Collected.Equal(status.Collected) || !r.EventTime.Equal(status.Collected) {
			t.Errorf("anomaly record hostname/collected/event_time = %q/%v/%v, want %q and the run collection time %v", r.Hostname, r.Collected, r.EventTime, status.Hostname, status.Collected)
		}
		if r.EventTimeDesc != kextPolicyAnomalyEventTimeDesc {
			t.Errorf("anomaly record EventTimeDesc = %q, want %q", r.EventTimeDesc, kextPolicyAnomalyEventTimeDesc)
		}
		if r.Data["kext_policy_table"] == nil {
			t.Error("anomalous kext policy record: kext_policy_table should be set")
		}
		if r.Data["sentinel_key"] == nil {
			t.Error("anomalous kext policy record: sentinel_key should be set")
		}
	}
}

// TestKernelExtensionsStagedExtensionsInDefaultDirs verifies that
// /Library/StagedExtensions is present in kextScanDirs (Stream's default scan list).
func TestKernelExtensionsStagedExtensionsInDefaultDirs(t *testing.T) {
	if !slices.Contains(kextScanDirs, "/Library/StagedExtensions") {
		t.Errorf("/Library/StagedExtensions not in default scan dirs: %v", kextScanDirs)
	}
}

// collectKextTestRecords runs Stream with the test handles. It checks the
// status record and returns the records without the status and
// collection_error records.
func collectKextTestRecords(ctx context.Context, t *testing.T) ([]types.Record, error) {
	t.Helper()
	recs, err := collectSystemTestModule(ctx, kextModule{}, kernelExtensionsTestHandles)
	if verr := statustest.Validate(recs); verr != nil {
		t.Errorf("kernel_extensions status record: %v", verr)
	}
	var out []types.Record
	for _, rec := range recs {
		switch rec.Data["record_kind"] {
		case collection.StatusRecordKind, collection.ErrorRecordKind:
			continue
		}
		out = append(out, rec)
	}
	return out, err
}

// TestKernelExtensionsLoadedWithoutBundle verifies that a successful kmutil
// run keeps its full output on the status record, and that a loaded kext with
// no bundle in the scan directories gives a loaded_kext record.
func TestKernelExtensionsLoadedWithoutBundle(t *testing.T) {
	const (
		uuidFoo   = "11223344-1122-3344-5566-112233445566"
		uuidGhost = "AABBCCDD-1122-3344-5566-112233445566"
	)
	output := "Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>\n" +
		"   1    0 0x0000000000000000 0x00001000 0x00001000 com.example.Foo (1.0.0) " + uuidFoo + " <>\n" +
		"   2    0 0x0000000000000000 0x00002000 0x00002000 com.example.Ghost (6.6.6) " + uuidGhost + " <1>\n"
	dir := t.TempDir()
	silenceExternalCmds(t)
	injectKmutil(t, output)
	makeKextBundle(t, dir, "com.example.Foo", stubInfoPlist("com.example.Foo", "Foo", "1.0.0", "Foo"))
	setKextScanDirs(t, []string{dir})

	all, err := collectSystemTestModule(t.Context(), kextModule{}, kernelExtensionsTestHandles)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	if verr := statustest.Validate(all); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	loaded := recordsOfKind(all, "loaded_kext")
	if len(loaded) != 1 {
		t.Fatalf("loaded_kext records = %v, want one for com.example.Ghost", loaded)
	}
	data := loaded[0].Data
	if data["bundle_id"] != "com.example.Ghost" || data["load_status"] != "loaded" || data["bundle_record_matched"] != false {
		t.Errorf("loaded_kext data = %#v", data)
	}
	if _, ok := data["bundle_on_disk"]; ok {
		t.Errorf("loaded_kext data has bundle_on_disk; want bundle_record_matched only: %#v", data)
	}
	entry, _ := data["kmutil"].(map[string]any)
	if entry["uuid"] != uuidGhost || entry["version"] != "6.6.6" {
		t.Errorf("loaded_kext kmutil = %#v, want the Ghost load entry", data["kmutil"])
	}
	status := all[len(all)-1]
	if status.Data["kmutil_output"] != output {
		t.Errorf("status kmutil_output = %#v, want the full output", status.Data["kmutil_output"])
	}
	if status.Data["loaded_without_bundle_emitted"] != 1 {
		t.Errorf("loaded_without_bundle_emitted = %#v, want 1", status.Data["loaded_without_bundle_emitted"])
	}
}

// TestKernelExtensionsKmutilSuccessKeepsBinaryOutput verifies that a
// successful kmutil run with output that is not valid UTF-8 keeps the bytes as
// base64 on the status record.
func TestKernelExtensionsKmutilSuccessKeepsBinaryOutput(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	old := kmutilRunner
	kmutilRunner = func(context.Context) ([]byte, error) { return []byte{0xff, 0xfe, 'x'}, nil }
	t.Cleanup(func() { kmutilRunner = old })
	setKextScanDirs(t, []string{dir})

	all, err := collectSystemTestModule(t.Context(), kextModule{}, kernelExtensionsTestHandles)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	status := all[len(all)-1]
	if status.Data["kmutil_output_base64"] != "//54" {
		t.Errorf("status kmutil_output_base64 = %#v, want //54", status.Data["kmutil_output_base64"])
	}
}

// TestKernelExtensionsLoadedKextEnvelope verifies that a loaded_kext record
// has the run hostname, the status collected time and a real event time.
func TestKernelExtensionsLoadedKextEnvelope(t *testing.T) {
	output := "Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>\n" +
		"   1    0 0x0000000000000000 0x00002000 0x00002000 com.example.Ghost (6.6.6) AABBCCDD-1122-3344-5566-112233445566 <>\n"
	dir := t.TempDir()
	silenceExternalCmds(t)
	injectKmutil(t, output)
	setKextScanDirs(t, []string{dir})

	before := time.Now().UTC()
	all, err := collectSystemTestModule(t.Context(), kextModule{}, kernelExtensionsTestHandles)
	after := time.Now().UTC()
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	if verr := statustest.Validate(all); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	loaded := recordsOfKind(all, loadedKextRecordKind)
	if len(loaded) != 1 {
		t.Fatalf("loaded_kext records = %v, want one", loaded)
	}
	rec := loaded[0]
	status := all[len(all)-1]
	if rec.Hostname != "test-host" {
		t.Errorf("loaded_kext Hostname = %q, want the run snapshot hostname test-host", rec.Hostname)
	}
	if !rec.Collected.Equal(status.Collected) {
		t.Errorf("loaded_kext Collected = %v, want the status collected time %v", rec.Collected, status.Collected)
	}
	if rec.EventTime.IsZero() || rec.EventTime.Before(before) || rec.EventTime.After(after) {
		t.Errorf("loaded_kext EventTime = %v, want the kmutil run time in [%v, %v]", rec.EventTime, before, after)
	}
	if rec.EventTimeDesc != kmutilRunEventTimeDesc {
		t.Errorf("loaded_kext EventTimeDesc = %q, want %q", rec.EventTimeDesc, kmutilRunEventTimeDesc)
	}
}

// TestKernelExtensionsLoadedKextUndecodablePlist verifies that a loaded kext
// whose bundle has an Info.plist that does not decode gets a loaded_kext
// record with bundle_record_matched false, and that the bundle record keeps
// load_status unknown.
func TestKernelExtensionsLoadedKextUndecodablePlist(t *testing.T) {
	output := "Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>\n" +
		"   1    0 0x0000000000000000 0x00002000 0x00002000 com.example.Broken (1.0.0) AABBCCDD-1122-3344-5566-112233445566 <>\n"
	dir := t.TempDir()
	silenceExternalCmds(t)
	injectKmutil(t, output)
	bundle := makeKextBundle(t, dir, "com.example.Broken", nil)
	if err := os.WriteFile(filepath.Join(bundle, "Contents", "Info.plist"), []byte("not a plist"), 0o644); err != nil {
		t.Fatal(err)
	}
	setKextScanDirs(t, []string{dir})

	all, err := collectSystemTestModule(t.Context(), kextModule{}, kernelExtensionsTestHandles)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	var bundleRec *types.Record
	for i := range all {
		if all[i].SourcePath == bundle {
			bundleRec = &all[i]
		}
	}
	if bundleRec == nil {
		t.Fatalf("no bundle record for %s", bundle)
	}
	if bundleRec.Data["bundle_id"] != "" || bundleRec.Data["load_status"] != "unknown" {
		t.Errorf("bundle record bundle_id = %#v, load_status = %#v; want empty and unknown", bundleRec.Data["bundle_id"], bundleRec.Data["load_status"])
	}
	loaded := recordsOfKind(all, loadedKextRecordKind)
	if len(loaded) != 1 || loaded[0].Data["bundle_id"] != "com.example.Broken" {
		t.Fatalf("loaded_kext records = %v, want one for com.example.Broken", loaded)
	}
	if loaded[0].Data["bundle_record_matched"] != false {
		t.Errorf("loaded_kext bundle_record_matched = %#v, want false", loaded[0].Data["bundle_record_matched"])
	}
	if _, ok := loaded[0].Data["bundle_on_disk"]; ok {
		t.Errorf("loaded_kext has bundle_on_disk, which is wrong when the bundle exists: %#v", loaded[0].Data)
	}
}

func TestStatusContract_KernelExtensions(t *testing.T) {
	m := kextModule{}
	t.Run("completed", func(t *testing.T) {
		silenceExternalCmds(t)
		st := statustest.Completed(t, "kernel_extensions", m, newSystemTestRun(m, kernelExtensionsTestHandles))
		if st.Data["partial"] != false {
			t.Errorf("partial = %v, want false on an empty run", st.Data["partial"])
		}
	})
	t.Run("sink failure", func(t *testing.T) {
		silenceExternalCmds(t)
		statustest.SinkFailure(t, m, newSystemTestRun(m, kernelExtensionsTestHandles), 1)
	})
	t.Run("cancelled", func(t *testing.T) {
		silenceExternalCmds(t)
		statustest.Cancelled(t, m, newSystemTestRun(m, kernelExtensionsTestHandles))
		statustest.RejectAfterCancel(t, m, newSystemTestRun(m, kernelExtensionsTestHandles))
	})
}

// TestKernelExtensionsUnreadableDirectoryIsFailedSource checks that a scan
// directory that cannot be read gives a source error and a collection_error
// record. An absent directory is only excluded.
func TestKernelExtensionsUnreadableDirectoryIsFailedSource(t *testing.T) {
	silenceExternalCmds(t)
	notDir := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join(t.TempDir(), "absent")
	setKextScanDirs(t, []string{notDir, absent})

	recs, err := collectSystemTestModule(t.Context(), kextModule{}, kernelExtensionsTestHandles)
	if err != nil {
		t.Fatalf("Stream = %v, want nil", err)
	}
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	errRecs := recordsOfKind(recs, collection.ErrorRecordKind)
	if len(errRecs) != 1 || errRecs[0].Data["path"] != notDir {
		t.Fatalf("collection_error records = %v, want one for %s", errRecs, notDir)
	}
	st := recs[len(recs)-1]
	if errs, _ := st.Data["source_errors"].(map[string]string); errs[notDir] == "" {
		t.Errorf("source_errors = %#v, want an entry for %s", st.Data["source_errors"], notDir)
	}
	if got := st.Data["directories_excluded"]; got != 1 {
		t.Errorf("directories_excluded = %v, want 1", got)
	}
	if st.Data["partial"] != true {
		t.Errorf("partial = %v, want true", st.Data["partial"])
	}
}

// TestKernelExtensionsPolicyDatabaseFailureIsFailedSource checks that a
// KextPolicy database that cannot be queried gives one collection_error
// record for each failed table and a source error under the database path.
func TestKernelExtensionsPolicyDatabaseFailureIsFailedSource(t *testing.T) {
	silenceExternalCmds(t)
	db := filepath.Join(t.TempDir(), "KextPolicy")
	if err := os.WriteFile(db, []byte("not a sqlite database"), 0o600); err != nil {
		t.Fatal(err)
	}
	injectKextPolicyDB(t, db)
	setKextScanDirs(t, []string{t.TempDir()})

	recs, err := collectSystemTestModule(t.Context(), kextModule{}, kernelExtensionsTestHandles)
	if err != nil {
		t.Fatalf("Stream = %v, want nil", err)
	}
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	errRecs := recordsOfKind(recs, collection.ErrorRecordKind)
	if len(errRecs) != 2 {
		t.Fatalf("collection_error records = %v, want one for each KextPolicy table", errRecs)
	}
	for i, prefix := range []string{"kext_policy: ", "kext_policy_mdm: "} {
		rec := errRecs[i]
		if rec.Data["source"] != db || rec.Data["path"] != db || !strings.HasPrefix(fmt.Sprint(rec.Data["error"]), prefix) {
			t.Errorf("collection_error %d = %v, want source and path %s and an error that starts with %q", i, rec.Data, db, prefix)
		}
	}
	st := recs[len(recs)-1]
	if errs, _ := st.Data["source_errors"].(map[string]string); errs[db] == "" {
		t.Errorf("source_errors = %#v, want an entry for %s", st.Data["source_errors"], db)
	}
	if st.Data["partial"] != true {
		t.Errorf("partial = %v, want true", st.Data["partial"])
	}
}

// TestKernelExtensionsStatPlaceholderIsEvidencePartial checks that the
// placeholder record of a kext bundle that cannot be examined says that its
// evidence is partial.
func TestKernelExtensionsStatPlaceholderIsEvidencePartial(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "com.example.Gone.kext")
	var got []types.Record
	env := kextEnvelope{hostname: "test-host", collectedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	called, err := emitKextRecord(t.Context(), missing, missing, nil, kextCollectCtx{env: env}, func(rec types.Record) error {
		got = append(got, rec)
		return nil
	})
	if err != nil || !called {
		t.Fatalf("emitKextRecord = (%v, %v), want (true, nil)", called, err)
	}
	if len(got) != 1 {
		t.Fatalf("records = %d, want 1", len(got))
	}
	if got[0].Data["stat_error"] == nil || got[0].Data["evidence_partial"] != true {
		t.Errorf("placeholder data = %v, want stat_error and evidence_partial true", got[0].Data)
	}
	file, _ := got[0].Data["file"].(map[string]any)
	assertSystemFileObjectKeys(t, "placeholder file", file)
	if file["path"] != missing || file["source"] != "not_observed" {
		t.Errorf("placeholder file = %#v, want the not_observed object of %s", file, missing)
	}
	if value, ok := got[0].Data["binary_file"]; !ok || value != nil {
		t.Errorf("placeholder binary_file = %#v (present %v), want null", value, ok)
	}
	// OUT-1, OUT-2: the run hostname and the run collection time; the event
	// time is never zero.
	if rec := got[0]; rec.Hostname != env.hostname || !rec.Collected.Equal(env.collectedAt) || !rec.EventTime.Equal(env.collectedAt) || rec.EventTimeDesc != kextStatPlaceholderEventTimeDesc {
		t.Errorf("placeholder hostname/collected/event_time/desc = %q/%v/%v/%q, want %q, %v and %q", rec.Hostname, rec.Collected, rec.EventTime, rec.EventTimeDesc, env.hostname, env.collectedAt, kextStatPlaceholderEventTimeDesc)
	}
}

// TestKernelExtensionsKeepsDirectoryOrderWithWorkers checks that the kexts
// of one directory are checked at the same time and that the records keep
// the directory order when the checks finish out of order.
func TestKernelExtensionsKeepsDirectoryOrderWithWorkers(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	for i := range 8 {
		name := fmt.Sprintf("item%d", i)
		makeKextBundle(t, dir, name, stubInfoPlist("com.example."+name, name, "1.0", ""))
	}
	setKextScanDirs(t, []string{dir})
	var work outOfOrderWork
	kernelExtensionsTestHandles.CodeSign.Before = work.delay

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	paths := make([]string, 0, len(recs))
	for _, rec := range recs {
		paths = append(paths, rec.SourcePath)
	}
	want := make([]string, 8)
	for i := range want {
		want[i] = fmt.Sprintf("item%d.kext", i)
	}
	work.assertOrder(t, paths, want)
}

func TestKextNotarizationFromSigning(t *testing.T) {
	apple := []string{"Software Signing", "Apple Code Signing Certification Authority", "Apple Root CA"}
	tests := []struct {
		name    string
		path    string
		signing collection.CodeSignResult
		want    string
	}{
		{name: "unsigned", path: "/Library/Extensions/A.kext", signing: collection.CodeSignResult{Unsigned: true, Error: "code object is not signed at all"}, want: "unsigned"},
		// An Apple leaf name is not proof (codesign --display does not verify
		// the chain), also in /System/Library/Extensions: spctl runs.
		{name: "Apple leaf in the system directory", path: "/System/Library/Extensions/A.kext", signing: collection.CodeSignResult{Signed: true, Authorities: apple}},
		{name: "Apple leaf name in another directory", path: "/Library/Extensions/A.kext", signing: collection.CodeSignResult{Signed: true, Authorities: apple}},
		{name: "Apple leaf with a codesign error", path: "/System/Library/Extensions/A.kext", signing: collection.CodeSignResult{Signed: true, Authorities: apple, Error: "ambiguous codesign output"}},
		{name: "Developer ID", path: "/System/Library/Extensions/A.kext", signing: collection.CodeSignResult{Signed: true, Authorities: []string{"Developer ID Application: Example (TEAM123456)", "Developer ID Certification Authority", "Apple Root CA"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			test.signing.Source = "codesign --display --verbose=4"
			info, known := kextNotarizationFromSigning(test.path, test.signing)
			if known != (test.want != "") || info.AssessmentStatus != test.want {
				t.Fatalf("kextNotarizationFromSigning() = (%+v, %v), want status %q", info, known, test.want)
			}
			if known && (info.Source != test.signing.Source || info.Notarized) {
				t.Fatalf("info = %+v, want the codesign source and notarized false", info)
			}
		})
	}
}

// TestKernelExtensionsNotarizationSkipsSpctlForUnsigned checks that a kext
// that codesign reports as unsigned gets no spctl run, and that the record
// shows the status and the codesign source.
func TestKernelExtensionsNotarizationSkipsSpctlForUnsigned(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	makeKextBundle(t, dir, "com.example.Unsigned", stubInfoPlist("com.example.Unsigned", "Unsigned", "1.0", ""))
	setKextScanDirs(t, []string{dir})
	kernelExtensionsTestHandles.CodeSign.BundleResult = collection.CodeSignResult{Unsigned: true, Source: "codesign --display --verbose=4", Error: "code object is not signed at all"}

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil || len(recs) != 1 {
		t.Fatalf("Stream = %d records, %v", len(recs), err)
	}
	if calls := kernelExtensionsTestHandles.Notarization.BundleCalls; len(calls) != 0 {
		t.Fatalf("spctl calls = %q, want none", calls)
	}
	want := map[string]any{"notarized": false, "assessment_status": "unsigned", "source": "codesign --display --verbose=4"}
	if got := recs[0].Data["notarization"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("notarization = %#v, want %#v", got, want)
	}
}

// TestKernelExtensionsNotarizationKeepsSpctlVerdict checks that the record
// keeps the spctl status and the raw spctl output.
func TestKernelExtensionsNotarizationKeepsSpctlVerdict(t *testing.T) {
	dir := t.TempDir()
	silenceExternalCmds(t)
	bundle := makeKextBundle(t, dir, "com.example.DeveloperID", stubInfoPlist("com.example.DeveloperID", "DeveloperID", "1.0", ""))
	setKextScanDirs(t, []string{dir})
	output := bundle + ": rejected\nsource=Developer ID\norigin=Developer ID Application: Example (TEAM123456)\n"
	injectKextNotarization(t, collection.NotarizationResult{AssessmentStatus: "not_notarized", AssessmentTarget: bundle, Source: "Developer ID", Output: output}, nil)

	recs, err := collectKextTestRecords(t.Context(), t)
	if err != nil || len(recs) != 1 {
		t.Fatalf("Stream = %d records, %v", len(recs), err)
	}
	want := map[string]any{"notarized": false, "assessment_status": "not_notarized", "source": "Developer ID", "output": output}
	if got := recs[0].Data["notarization"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("notarization = %#v, want %#v", got, want)
	}
	if kinds := kernelExtensionsTestHandles.Notarization.BundleKinds; !slices.Equal(kinds, []collection.NotarizationAssessment{collection.NotarizationAssessmentKext}) {
		t.Fatalf("assessment kinds = %v, want kext", kinds)
	}
}

// TestKernelExtensionsAppleOriginNeedsVerifiedAnchor checks that an spctl
// apple_platform verdict, which comes only from the origin name, stays only
// when codesign verifies the Apple anchor. A self-signed certificate can have
// the name "macOS Software Signing".
func TestKernelExtensionsAppleOriginNeedsVerifiedAnchor(t *testing.T) {
	const source = "codesign --verify -R=anchor apple"
	for _, test := range []struct {
		name       string
		spctlErr   string
		verified   collection.AppleSignatureResult
		wantStatus string
		wantError  []string
	}{
		{name: "Apple anchor", verified: collection.AppleSignatureResult{Status: "apple", Source: source}, wantStatus: "apple_platform"},
		{name: "self-signed Apple name", verified: collection.AppleSignatureResult{Status: "non_apple", Source: source, Diagnostic: "test-requirement: code failed to satisfy specified code requirement(s)\n"}, wantStatus: "assessment_error",
			wantError: []string{"Apple anchor check (" + source + ") gave status non_apple", "codesign output: test-requirement"}},
		{name: "spctl error is kept", spctlErr: "notarization-bundle-post-command: bundle changed", verified: collection.AppleSignatureResult{Status: "non_apple", Source: source}, wantStatus: "assessment_error",
			wantError: []string{"notarization-bundle-post-command: bundle changed", "gave status non_apple"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			silenceExternalCmds(t)
			bundle := makeKextBundle(t, dir, "com.example.Forged", stubInfoPlist("com.example.Forged", "Forged", "1.0", ""))
			setKextScanDirs(t, []string{dir})
			output := bundle + ": rejected\norigin=macOS Software Signing\n"
			injectKextNotarization(t, collection.NotarizationResult{AssessmentStatus: "apple_platform", AssessmentTarget: bundle, Output: output, Error: test.spctlErr}, nil)
			kernelExtensionsTestHandles.CodeSign.AppleResult = test.verified

			recs, err := collectKextTestRecords(t.Context(), t)
			if err != nil || len(recs) != 1 {
				t.Fatalf("Stream = %d records, %v", len(recs), err)
			}
			notarization := recs[0].Data["notarization"].(map[string]any)
			if notarization["assessment_status"] != test.wantStatus || notarization["output"] != output {
				t.Fatalf("notarization = %#v, want status %q and the spctl output", notarization, test.wantStatus)
			}
			errText, _ := notarization["error"].(string)
			for _, want := range test.wantError {
				if !strings.Contains(errText, want) {
					t.Fatalf("error = %q, want text %q", errText, want)
				}
			}
			if test.wantError == nil && errText != "" {
				t.Fatalf("error = %q, want none", errText)
			}
			if calls := kernelExtensionsTestHandles.CodeSign.AppleCalls; len(calls) != 1 || calls[0] != bundle {
				t.Fatalf("Apple anchor checks = %q, want one for %q", calls, bundle)
			}
		})
	}
}
