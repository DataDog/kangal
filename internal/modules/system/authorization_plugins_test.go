// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/types"
)

// --- fixtures ---------------------------------------------------------------

// useFixtureDirs points the module at two temp directories (third-party and
// first-party) and disables mechanism correlation (no host subprocesses).
// Correlation tests override the seams again after calling this.
func useFixtureDirs(t *testing.T) (thirdParty, firstParty string) {
	t.Helper()
	thirdParty = t.TempDir()
	firstParty = t.TempDir()

	old := authPluginsDirs
	authPluginsDirs = []authPluginsDir{
		{path: thirdParty, firstParty: false},
		{path: firstParty, firstParty: true},
	}
	t.Cleanup(func() { authPluginsDirs = old })

	stubEUID(t, 1000)
	usePolicyPlist(t, `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>rights</key><dict/></dict></plist>`)
	oldSecurity := securityCommand
	securityCommand = func(context.Context, ...string) *exec.Cmd {
		return exec.Command("sh", "-c", "echo 'securityCommand must not be called in this test' >&2; exit 1")
	}
	t.Cleanup(func() { securityCommand = oldSecurity })

	return thirdParty, firstParty
}

// stubEUID makes the module believe it runs as root (0) or not.
func stubEUID(t *testing.T, euid int) {
	t.Helper()
	old := authPluginsEUID
	authPluginsEUID = func() int { return euid }
	t.Cleanup(func() { authPluginsEUID = old })
}

// usePolicyPlist points the static-plist seam at a temp file with content.
func usePolicyPlist(t *testing.T, content string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "authorization.plist")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	old := authPolicyPath
	authPolicyPath = path
	t.Cleanup(func() { authPolicyPath = old })
}

// authTestHandles builds enrichment handles whose shared code-signing
// service returns result/err for every bundle inspection. Every bundle
// passes the Apple anchor check unless a test sets AppleResult.
func authTestHandles(result collection.CodeSignResult, err error) *systemTestEnrichmentHandles {
	handles := newSystemTestEnrichmentHandles()
	handles.CodeSign.BundleResult = result
	handles.CodeSign.BundleErr = err
	valid, anchored := true, true
	handles.CodeSign.AppleResult = collection.AppleSignatureResult{Status: "apple", SignatureValid: &valid, AppleAnchor: &anchored}
	return handles
}

// defaultAuthHandles reports every bundle as a third-party Developer ID
// signed bundle, the common case across tests.
func defaultAuthHandles() *systemTestEnrichmentHandles {
	return authTestHandles(collection.CodeSignResult{
		Signed:      true,
		Authorities: []string{"Developer ID Application: X (TEAMID1234)", "Developer ID Certification Authority", "Apple Root CA"},
		Identifier:  "x",
		TeamID:      "TEAMID1234",
		Source:      "codesign --display --verbose=4",
	}, nil)
}

// writeBundle creates a minimal .bundle directory tree.
func writeBundle(t *testing.T, dir, name string) string {
	t.Helper()
	bundle := filepath.Join(dir, name+".bundle")
	if err := os.MkdirAll(filepath.Join(bundle, "Contents", "MacOS"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "Contents", "MacOS", name), []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	return bundle
}

func collectAuthPlugins(t *testing.T) []types.Record {
	t.Helper()
	return collectWithHandles(t, defaultAuthHandles())
}

func collectWithHandles(t *testing.T, handles *systemTestEnrichmentHandles) []types.Record {
	t.Helper()
	records, err := collectSystemTestModule(t.Context(), authPluginsModule{}, handles)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	return records
}

func pluginRecords(records []types.Record) []types.Record {
	var out []types.Record
	for _, r := range records {
		if r.Data["record_kind"] == authPluginKind {
			out = append(out, r)
		}
	}
	return out
}

func statusRecord(t *testing.T, records []types.Record) types.Record {
	t.Helper()
	var statuses []types.Record
	for _, r := range records {
		if r.Data["record_kind"] == authStatusKind {
			statuses = append(statuses, r)
		}
	}
	if len(statuses) != 1 {
		t.Fatalf("expected exactly one status record, got %d", len(statuses))
	}
	return statuses[0]
}

// --- tests ------------------------------------------------------------------

func TestAuthPlugins_EmptyDirsEmitStatusOnly(t *testing.T) {
	useFixtureDirs(t)

	records := collectAuthPlugins(t)
	if got := pluginRecords(records); len(got) != 0 {
		t.Fatalf("expected no plugin records, got %d", len(got))
	}

	status := statusRecord(t, records)
	if status.Data["plugins_present"] != false {
		t.Errorf("plugins_present = %v, want false", status.Data["plugins_present"])
	}
	if status.Data["dirs_scanned_count"] != 2 {
		t.Errorf("dirs_scanned_count = %v, want 2", status.Data["dirs_scanned_count"])
	}
}

func TestAuthPlugins_AbsentDirsCounted(t *testing.T) {
	useFixtureDirs(t) // stub all correlation seams first: no host I/O
	old := authPluginsDirs
	authPluginsDirs = []authPluginsDir{
		{path: filepath.Join(t.TempDir(), "does-not-exist"), firstParty: false},
	}
	t.Cleanup(func() { authPluginsDirs = old })

	status := statusRecord(t, collectAuthPlugins(t))
	if status.Data["dirs_excluded"] != 1 {
		t.Errorf("dirs_excluded = %v, want 1", status.Data["dirs_excluded"])
	}
	if status.Data["dirs_scanned_count"] != 0 {
		t.Errorf("dirs_scanned_count = %v, want 0", status.Data["dirs_scanned_count"])
	}
}

func TestAuthPlugins_AppleBundleOmitsTeamID(t *testing.T) {
	_, firstParty := useFixtureDirs(t)
	writeBundle(t, firstParty, "CryptoTokenKit")
	handles := authTestHandles(collection.CodeSignResult{
		Signed: true,
		Authorities: []string{
			"Apple Software Signing",
			"Apple Code Signing Certification Authority",
			"Apple Root CA",
		},
		Identifier: "com.apple.SecurityAgentPlugin.CryptoTokenKit",
		Source:     "codesign --display --verbose=4",
	}, nil)

	plugins := pluginRecords(collectWithHandles(t, handles))
	if len(plugins) != 1 {
		t.Fatalf("expected 1 plugin record, got %d", len(plugins))
	}
	data := plugins[0].Data
	if data["signing_status"] != signingApple {
		t.Errorf("signing_status = %v, want %v", data["signing_status"], signingApple)
	}
	if _, ok := data["team_id"]; ok {
		t.Errorf("team_id must be omitted when codesign reports 'not set', got %v", data["team_id"])
	}
	if data["first_party"] != true {
		t.Errorf("first_party = %v, want true", data["first_party"])
	}
	if data["bundle_identifier"] != "com.apple.SecurityAgentPlugin.CryptoTokenKit" {
		t.Errorf("bundle_identifier = %v", data["bundle_identifier"])
	}
}

func TestAuthPlugins_MacOSSoftwareSigningIsApple(t *testing.T) {
	// Regression: real first-party bundles use the leaf "macOS Software
	// Signing" (observed on macOS 15), which must classify as signed-apple.
	_, firstParty := useFixtureDirs(t)
	writeBundle(t, firstParty, "CryptoTokenKit")
	handles := authTestHandles(collection.CodeSignResult{
		Signed: true,
		Authorities: []string{
			"macOS Software Signing",
			"Apple Code Signing Certification Authority",
			"Apple Root CA",
		},
		Identifier: "com.apple.securityAgentPlugins.CryptoTokenKit",
		Source:     "codesign --display --verbose=4",
	}, nil)

	apple := pluginByName(t, collectWithHandles(t, handles), "CryptoTokenKit.bundle")
	if apple.Data["signing_status"] != signingApple {
		t.Errorf("signing_status = %v, want %v for macOS Software Signing leaf", apple.Data["signing_status"], signingApple)
	}
}

func TestAuthPlugins_ThirdPartyBundleHasTeamID(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "EvilAuth")
	handles := authTestHandles(collection.CodeSignResult{
		Signed: true,
		Authorities: []string{
			"Developer ID Application: Evil Corp (ABCDE12345)",
			"Developer ID Certification Authority",
			"Apple Root CA",
		},
		Identifier: "com.evil.auth",
		TeamID:     "ABCDE12345",
		Source:     "codesign --display --verbose=4",
	}, nil)

	plugins := pluginRecords(collectWithHandles(t, handles))
	if len(plugins) != 1 {
		t.Fatalf("expected 1 plugin record, got %d", len(plugins))
	}
	data := plugins[0].Data
	if data["signing_status"] != signingThirdParty {
		t.Errorf("signing_status = %v, want %v", data["signing_status"], signingThirdParty)
	}
	if data["team_id"] != "ABCDE12345" {
		t.Errorf("team_id = %v, want ABCDE12345", data["team_id"])
	}
	if data["first_party"] != false {
		t.Errorf("first_party = %v, want false", data["first_party"])
	}
	auths, ok := data["signing_authorities"].([]string)
	if !ok || len(auths) != 3 {
		t.Errorf("signing_authorities = %v, want 3 entries", data["signing_authorities"])
	}
}

func TestAuthPlugins_Canceled(t *testing.T) {
	useFixtureDirs(t)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	run := newSystemTestRun(authPluginsModule{}, defaultAuthHandles())
	err := authPluginsModule{}.Stream(ctx, run, func(types.Record) error { return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stream() = %v, want context.Canceled", err)
	}
}

func TestAuthPlugins_SigningStatusCases(t *testing.T) {
	appleChain := []string{"Software Signing", "Apple Code Signing Certification Authority", "Apple Root CA"}
	valid, anchored, notAnchored := true, true, false
	appleVerified := collection.AppleSignatureResult{Status: "apple", SignatureValid: &valid, AppleAnchor: &anchored}
	selfSigned := collection.AppleSignatureResult{Status: "non_apple", SignatureValid: &valid, AppleAnchor: &notAnchored}
	verifyFailed := collection.AppleSignatureResult{Status: "unknown", Error: "fixture verify timeout"}
	invalidSignature := false
	verifyInvalid := collection.AppleSignatureResult{Status: "invalid", SignatureValid: &invalidSignature, Diagnostic: "test.bundle: invalid signature (code or signature have been modified)"}
	verifyUnsigned := collection.AppleSignatureResult{Status: "unsigned", SignatureValid: &invalidSignature, Diagnostic: "test.bundle: code object is not signed at all"}
	cases := []struct {
		name       string
		result     collection.CodeSignResult
		err        error
		apple      collection.AppleSignatureResult
		appleErr   error
		wantStatus string
		// wantVerified is true only when the Apple anchor check ran and
		// passed.
		wantVerified bool
	}{
		{"adhoc", collection.CodeSignResult{Identifier: "com.test.adhoc", Adhoc: true}, nil, appleVerified, nil, signingAdhoc, false},
		{"unsigned", collection.CodeSignResult{}, errors.New("test.bundle: code object is not signed at all"), appleVerified, nil, signingUnsigned, false},
		{"check failure", collection.CodeSignResult{}, errors.New("test.bundle: bundle format unrecognized"), appleVerified, nil, signingFailed, false},
		{"bare Apple platform leaf", collection.CodeSignResult{Signed: true, Authorities: appleChain, Identifier: "com.apple.test"}, nil, appleVerified, nil, signingApple, true},
		// A self-signed certificate can have a platform leaf name. Only the
		// Apple anchor check gives signed-apple.
		{"self-signed platform leaf name", collection.CodeSignResult{Signed: true, Authorities: []string{"Software Signing"}, Identifier: "com.evil.auth"}, nil, selfSigned, nil, signingThirdParty, false},
		{"Apple anchor check failed", collection.CodeSignResult{Signed: true, Authorities: appleChain, Identifier: "com.apple.test"}, nil, verifyFailed, errors.New("fixture verify timeout"), signingFailed, false},
		{"modified Apple bundle", collection.CodeSignResult{Signed: true, Authorities: appleChain, Identifier: "com.apple.test"}, nil, verifyInvalid, nil, signingInvalid, false},
		{"verify reports unsigned", collection.CodeSignResult{Signed: true, Authorities: appleChain, Identifier: "com.apple.test"}, nil, verifyUnsigned, nil, signingUnsigned, false},
		// An attacker-controlled leaf CN ending in "Software Signing" must not
		// classify as Apple: the match is exact, never substring/suffix.
		{"attacker suffix lookalike", collection.CodeSignResult{Signed: true, Authorities: []string{"Evil Software Signing", "Evil CA"}, Identifier: "com.evil.auth"}, nil, appleVerified, nil, signingThirdParty, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			thirdParty, _ := useFixtureDirs(t)
			writeBundle(t, thirdParty, "Test")
			handles := authTestHandles(tc.result, tc.err)
			handles.CodeSign.AppleResult, handles.CodeSign.AppleErr = tc.apple, tc.appleErr

			plugins := pluginRecords(collectWithHandles(t, handles))
			if len(plugins) != 1 {
				t.Fatalf("expected 1 plugin record, got %d", len(plugins))
			}
			if got := plugins[0].Data["signing_status"]; got != tc.wantStatus {
				t.Errorf("signing_status = %v, want %v", got, tc.wantStatus)
			}
			if tc.wantStatus == signingFailed && plugins[0].Data["signing_detail"] == nil {
				t.Error("signing-check-failed record must carry signing_detail")
			}
			if verified, ok := plugins[0].Data["signing_verified"].(bool); !ok || verified != tc.wantVerified {
				t.Errorf("signing_verified = %v, want %v", plugins[0].Data["signing_verified"], tc.wantVerified)
			}
			if _, ok := plugins[0].Data["signing_source"]; tc.result.Source == "" && ok {
				t.Error("signing_source must not invent command provenance after a preflight failure")
			}
		})
	}
}

func TestAuthPlugins_SymlinkMetadataOnly(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	real := writeBundle(t, thirdParty, "Real")
	link := filepath.Join(thirdParty, "Linked.bundle")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	// codesign must never be invoked through the symlink; the shared fake
	// records every InspectBundle path so a call through the link is visible.
	handles := defaultAuthHandles()

	plugins := pluginRecords(collectWithHandles(t, handles))
	if len(plugins) != 2 {
		t.Fatalf("expected 2 plugin records, got %d", len(plugins))
	}
	if len(handles.CodeSign.BundleCalls) != 1 {
		t.Errorf("codesign invoked %d times, want 1 (real bundle only)", len(handles.CodeSign.BundleCalls))
	}

	var symlinkRec *types.Record
	for i := range plugins {
		if plugins[i].Data["entry_type"] == "symlink" {
			symlinkRec = &plugins[i]
		}
	}
	if symlinkRec == nil {
		t.Fatal("no symlink record emitted")
	}
	if _, ok := symlinkRec.Data["signing_status"]; ok {
		t.Error("symlink record must not carry signing_status")
	}
	if symlinkRec.Data["read_error"] == nil {
		t.Error("symlink record must explain why signing was not checked")
	}
	object := assertRecordFileObject(t, "symlink plugin", symlinkRec.Data, "file", link, "symlink_target")
	if object["object_type"] != "symlink" || object["symlink_target"] != real {
		t.Errorf("file object_type, symlink_target = %#v, %#v, want symlink, %q", object["object_type"], object["symlink_target"], real)
	}
}

func TestAuthPlugins_NonBundleEntriesRecorded(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	if err := os.WriteFile(filepath.Join(thirdParty, "suspicious"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(thirdParty, "NotABundle"), 0o755); err != nil {
		t.Fatal(err)
	}

	plugins := pluginRecords(collectAuthPlugins(t))
	if len(plugins) != 2 {
		t.Fatalf("expected 2 plugin records (nothing silently skipped), got %d", len(plugins))
	}
	typesSeen := map[string]bool{}
	for _, p := range plugins {
		entryType, ok := p.Data["entry_type"].(string)
		if !ok {
			t.Fatalf("entry_type missing or not a string: %v", p.Data)
		}
		typesSeen[entryType] = true
		// Bundle signing inspection must not run for non-bundle entries: it
		// can only produce bogus signing-check-failed noise.
		if _, ok := p.Data["signing_status"]; ok {
			t.Errorf("%s record must not carry signing_status", entryType)
		}
		if p.Data["signing_not_checked"] == nil {
			t.Errorf("%s record must explain why signing was not checked", entryType)
		}
	}
	if !typesSeen["file"] || !typesSeen["directory"] {
		t.Errorf("entry types = %v, want file and directory", typesSeen)
	}
}

// TestAuthPlugins_NonBundleLookalikeDoesNotSuppressOrphan covers a tampering
// case: an entry that merely looks like a plugin (a plain file or directory
// named after the referenced label) must not satisfy orphan correlation and
// suppress the deletion signal for the missing bundle.
func TestAuthPlugins_NonBundleLookalikeDoesNotSuppressOrphan(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string)
	}{
		{
			name: "plain file named like the label",
			setup: func(t *testing.T, dir string) {
				if err := os.WriteFile(filepath.Join(dir, "Missing"), []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "plain directory named like the label",
			setup: func(t *testing.T, dir string) {
				if err := os.Mkdir(filepath.Join(dir, "Missing"), 0o755); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "plain file with the bundle suffix",
			setup: func(t *testing.T, dir string) {
				if err := os.WriteFile(filepath.Join(dir, "Missing.bundle"), []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			thirdParty, firstParty := useFixtureDirs(t)
			writeBundle(t, thirdParty, "EvilAuth")
			writeBundle(t, firstParty, "CryptoTokenKit")
			tc.setup(t, thirdParty)

			stubEUID(t, 0)
			useAuthDB(t, writeDBFixture(t))

			records := collectAuthPlugins(t)
			orphans := orphanRecords(records)
			if len(orphans) != 1 {
				t.Fatalf("expected 1 orphan record (Missing), got %d", len(orphans))
			}
			if orphans[0].Data["plugin"] != "Missing" {
				t.Errorf("orphan plugin = %v, want Missing (a non-bundle entry must not suppress the tampering signal)", orphans[0].Data["plugin"])
			}
		})
	}
}

// TestAuthPlugins_DirErrorSkipsOrphanConclusions covers the case where a
// configured directory cannot be enumerated: orphan conclusions are skipped
// and surfaced in the status note instead of being emitted from partial
// knowledge as false deletion signals.
func TestAuthPlugins_DirErrorSkipsOrphanConclusions(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "EvilAuth")

	stubEUID(t, 0)
	useAuthDB(t, writeDBFixture(t))

	// Replace the first-party directory with a regular file so its scan fails.
	sabotage := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(sabotage, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	authPluginsDirs[1].path = sabotage

	records := collectAuthPlugins(t)
	if orphans := orphanRecords(records); len(orphans) != 0 {
		t.Errorf("expected 0 orphan records (directory enumeration incomplete), got %d", len(orphans))
	}
	status := statusRecord(t, records)
	if status.Data["orphans_emitted"] != 0 {
		t.Errorf("status orphans_emitted = %v, want 0", status.Data["orphans_emitted"])
	}
	if cerr := authSourceError(status, sabotage); cerr != "check: configured path is not a directory" {
		t.Errorf("status source_errors[%s] = %q, want the check failure of the first-party directory", sabotage, cerr)
	}
	if errRecs := recordsOfKind(records, collection.ErrorRecordKind); len(errRecs) != 1 || errRecs[0].Data["path"] != sabotage || errRecs[0].Data["source"] != sabotage {
		t.Errorf("collection_error records = %v, want one for the failed directory", errRecs)
	}
	note, _ := status.Data["note"].(string)
	if !strings.Contains(note, "orphan evaluation skipped") {
		t.Errorf("status note = %q, want the orphan-evaluation-skipped caveat", note)
	}
	// The scanned directory still produces its plugin record with join state.
	if evil := pluginByName(t, records, "EvilAuth.bundle"); evil.Data["join_state"] != joinReferenced {
		t.Errorf("EvilAuth join_state = %v, want %v (scanned directory evidence is unaffected)", evil.Data["join_state"], joinReferenced)
	}
}

// TestAuthPlugins_EmitOrphansCanceled verifies orphan emission stops promptly
// when the collection context is canceled.
func TestAuthPlugins_EmitOrphansCanceled(t *testing.T) {
	w := &authPluginsWalk{
		collectedAt:  time.Now().UTC(),
		stats:        &authPluginsStats{},
		coverage:     coverageFull,
		bundleNames:  map[string]struct{}{},
		refsByPlugin: map[string][]authMechanismRef{},
		fn:           func(types.Record) error { return nil },
		mechanismRefs: []authMechanismRef{
			{right: "com.kangal.test", plugin: "Missing", mechanism: "login", privileged: true},
		},
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := w.emitOrphans(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("emitOrphans() = %v, want context.Canceled", err)
	}
	if w.stats.orphans != 0 {
		t.Errorf("stats.orphans = %d, want 0 (canceled before emission)", w.stats.orphans)
	}
}

// TestAuthPlugins_CfaToTimeSubMillisecond verifies the CFAbsoluteTime
// conversion preserves sub-millisecond precision.
func TestAuthPlugins_CfaToTimeSubMillisecond(t *testing.T) {
	const v = 60.000123456 // 2001-01-01T00:01:00.000123456Z
	got := cfaToTime(v)
	want := time.Unix(978307200+60, 123456).UTC()
	if !got.Equal(want) {
		t.Errorf("cfaToTime(%v) = %v, want %v", v, got, want)
	}
	if r := got.Format(time.RFC3339Nano); r != "2001-01-01T00:01:00.000123456Z" {
		t.Errorf("RFC3339Nano rendering = %q, want the full fractional seconds", r)
	}
}

// TestAuthPlugins_UnsignedVerdictNotSpoofable verifies the unsigned verdict is
// honored only when the marker comes from the codesign assessment itself: a
// path named after the verdict, or a genuine unsigned result joined with a
// directory-integrity failure, stays signing-check-failed with full detail.
func TestAuthPlugins_UnsignedVerdictNotSpoofable(t *testing.T) {
	cases := []struct {
		name       string
		bundleName string
		err        error
		want       string
	}{
		{
			name:       "attacker path lookalike",
			bundleName: "code object is not signed at all",
			err:        errors.New("unexpected codesign output"),
			want:       signingFailed,
		},
		{
			name:       "unsigned joined with directory integrity failure",
			bundleName: "Tampered",
			err: errors.Join(
				errors.New("Tampered.bundle: code object is not signed at all"),
				&collection.FileIntegrityError{Path: "/Tampered.bundle", Stage: "codesign-bundle-post-command", Issues: []string{"identity_mismatch"}},
			),
			want: signingFailed,
		},
		{
			name:       "genuine unsigned verdict",
			bundleName: "Plain",
			err:        errors.New("Plain.bundle: code object is not signed at all"),
			want:       signingUnsigned,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			thirdParty, _ := useFixtureDirs(t)
			writeBundle(t, thirdParty, tc.bundleName)
			handles := authTestHandles(collection.CodeSignResult{}, tc.err)

			plugins := pluginRecords(collectWithHandles(t, handles))
			if len(plugins) != 1 {
				t.Fatalf("expected 1 plugin record, got %d", len(plugins))
			}
			if got := plugins[0].Data["signing_status"]; got != tc.want {
				t.Errorf("signing_status = %v, want %v", got, tc.want)
			}
			if plugins[0].Data["signing_detail"] == nil {
				t.Error("record must preserve the composite signing detail")
			}
		})
	}
}

// --- correlation tests --------------------------------------------------------

// writeDBFixture builds a SQLite db with the confirmed auth.db schema
// (subset) and a realistic row set:
//   - system.login.console: builtin:prelogin, CryptoTokenKit:login
//   - com.kangal.test:      EvilAuth:login(privileged), Missing:login(privileged)
func writeDBFixture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	stmts := []string{
		`CREATE TABLE rules (id INTEGER PRIMARY KEY AUTOINCREMENT UNIQUE, name TEXT NOT NULL UNIQUE, type INTEGER, class INTEGER, created REAL NOT NULL DEFAULT (0), modified REAL NOT NULL DEFAULT (0))`,
		`CREATE TABLE mechanisms (id INTEGER PRIMARY KEY AUTOINCREMENT UNIQUE, plugin TEXT NOT NULL, param TEXT NOT NULL, privileged INTEGER NOT NULL DEFAULT (0))`,
		`CREATE TABLE mechanisms_map (r_id INTEGER NOT NULL, m_id INTEGER NOT NULL, ord INTEGER NOT NULL)`,
		`INSERT INTO rules (id, name, type, class, created, modified) VALUES
			(1, 'system.login.console', 1, 2, 0, 0),
			(2, 'com.kangal.test', 1, 2, 1.5, 1.5)`,
		`INSERT INTO mechanisms (id, plugin, param, privileged) VALUES
			(1, 'builtin', 'prelogin', 0),
			(2, 'EvilAuth', 'login', 1),
			(3, 'Missing', 'login', 1),
			(4, 'CryptoTokenKit', 'login', 0)`,
		`INSERT INTO mechanisms_map (r_id, m_id, ord) VALUES
			(1, 1, 0), (1, 4, 1), (2, 2, 0), (2, 3, 1)`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("fixture setup: %v", err)
		}
	}
	return path
}

func useAuthDB(t *testing.T, path string) {
	t.Helper()
	old := authDBPath
	authDBPath = path
	t.Cleanup(func() { authDBPath = old })
}

func pluginByName(t *testing.T, records []types.Record, name string) types.Record {
	t.Helper()
	for _, r := range records {
		if r.Data["record_kind"] == authPluginKind && r.Data["plugin_name"] == name {
			return r
		}
	}
	t.Fatalf("no plugin record named %q", name)
	return types.Record{}
}

func orphanRecords(records []types.Record) []types.Record {
	var out []types.Record
	for _, r := range records {
		if r.Data["record_kind"] == authOrphanKind {
			out = append(out, r)
		}
	}
	return out
}

func TestAuthPlugins_RootCorrelation(t *testing.T) {
	thirdParty, firstParty := useFixtureDirs(t)
	writeBundle(t, thirdParty, "EvilAuth")
	writeBundle(t, thirdParty, "Dormant")
	writeBundle(t, firstParty, "CryptoTokenKit")

	stubEUID(t, 0)
	useAuthDB(t, writeDBFixture(t))

	records := collectAuthPlugins(t)

	evil := pluginByName(t, records, "EvilAuth.bundle")
	if evil.Data["join_state"] != joinReferenced {
		t.Errorf("EvilAuth join_state = %v, want %v", evil.Data["join_state"], joinReferenced)
	}
	rights, ok := evil.Data["referenced_by_rights"].([]string)
	if !ok || len(rights) != 1 || rights[0] != "com.kangal.test" {
		t.Errorf("EvilAuth referenced_by_rights = %v, want [com.kangal.test]", evil.Data["referenced_by_rights"])
	}
	// Installed, referenced plugins carry the complete mechanism evidence, not
	// just right names: which right, mechanism, order, privileged mode.
	mechRefs, ok := evil.Data["mechanism_refs"].([]map[string]any)
	if !ok || len(mechRefs) != 1 {
		t.Fatalf("EvilAuth mechanism_refs = %v, want one entry", evil.Data["mechanism_refs"])
	}
	if mechRefs[0]["right"] != "com.kangal.test" || mechRefs[0]["mechanism"] != "login" || mechRefs[0]["privileged"] != true || mechRefs[0]["ord"] != 0 {
		t.Errorf("EvilAuth mechanism_refs[0] = %v, want com.kangal.test/login/privileged/ord 0 (full auth.db evidence on installed plugins)", mechRefs[0])
	}
	if evil.Data["coverage_mode"] != coverageFull {
		t.Errorf("coverage_mode = %v, want %v", evil.Data["coverage_mode"], coverageFull)
	}

	dormant := pluginByName(t, records, "Dormant.bundle")
	if dormant.Data["join_state"] != joinDormant {
		t.Errorf("Dormant join_state = %v, want %v", dormant.Data["join_state"], joinDormant)
	}

	apple := pluginByName(t, records, "CryptoTokenKit.bundle")
	if apple.Data["join_state"] != joinReferenced {
		t.Errorf("CryptoTokenKit join_state = %v, want %v", apple.Data["join_state"], joinReferenced)
	}

	orphans := orphanRecords(records)
	if len(orphans) != 1 {
		t.Fatalf("expected exactly 1 orphan (Missing; builtin excluded), got %d: %v", len(orphans), orphans)
	}
	orphan := orphans[0].Data
	if orphan["plugin"] != "Missing" || orphan["right"] != "com.kangal.test" {
		t.Errorf("orphan = %v/%v, want Missing/com.kangal.test", orphan["plugin"], orphan["right"])
	}
	if orphan["privileged"] != true {
		t.Errorf("orphan privileged = %v, want true", orphan["privileged"])
	}
	if orphan["mechanism_ord"] != 1 {
		t.Errorf("orphan mechanism_ord = %v, want 1 (evaluation order read from auth.db must be preserved)", orphan["mechanism_ord"])
	}
	modified, ok := orphan["right_modified"].(map[string]any)
	if !ok {
		t.Fatalf("orphan right_modified = %v, want value/formatted map", orphan["right_modified"])
	}
	if modified["value"] != 1.5 {
		t.Errorf("right_modified.value = %v, want 1.5 (raw CFA preserved)", modified["value"])
	}
	if modified["formatted"] != "2001-01-01T00:00:01.5Z" {
		t.Errorf("right_modified.formatted = %v, want 2001-01-01T00:00:01.5Z", modified["formatted"])
	}

	status := statusRecord(t, records)
	if status.Data["coverage_mode"] != coverageFull {
		t.Errorf("status coverage_mode = %v, want %v", status.Data["coverage_mode"], coverageFull)
	}
	if status.Data["mechanisms_count"] != 4 {
		t.Errorf("status mechanisms_count = %v, want 4", status.Data["mechanisms_count"])
	}
	if status.Data["non_bundle_provider_refs_count"] != 1 {
		t.Errorf("status non_bundle_provider_refs_count = %v, want 1 (builtin:prelogin)", status.Data["non_bundle_provider_refs_count"])
	}
	if status.Data["orphans_emitted"] != 1 {
		t.Errorf("status orphans_emitted = %v, want 1", status.Data["orphans_emitted"])
	}
	checked, ok := status.Data["rights_checked"].([]string)
	if !ok || len(checked) != 2 {
		t.Errorf("status rights_checked = %v, want 2 entries", status.Data["rights_checked"])
	}
}

func TestAuthPlugins_FallbackCorrelation(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "EvilAuth")

	stubEUID(t, 1000)
	usePolicyPlist(t, `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>rights</key>
	<dict>
		<key>system.login.console</key>
		<dict><key>class</key><string>evaluate-mechanisms</string></dict>
		<key>com.example.notmechanisms</key>
		<dict><key>class</key><string>rule</string></dict>
	</dict>
</dict>
</plist>`)

	securityCalls := 0
	oldSecurity := securityCommand
	securityCommand = func(_ context.Context, args ...string) *exec.Cmd {
		securityCalls++
		if len(args) != 3 || args[0] != "authorizationdb" || args[1] != "read" || args[2] != "system.login.console" {
			return exec.Command("sh", "-c", "echo 'unexpected right read' >&2; exit 1")
		}
		return exec.Command("printf", "%s", `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>created</key><real>0</real>
	<key>modified</key><real>1.5</real>
	<key>mechanisms</key>
	<array>
		<string>EvilAuth:prelogin</string>
		<string>builtin:prelogin</string>
		<string>EvilAuth:login,privileged</string>
		<string>Ghost:login</string>
		<string>NoColonEntry</string>
	</array>
</dict>
</plist>
YES (0)`)
	}
	t.Cleanup(func() { securityCommand = oldSecurity })

	records := collectAuthPlugins(t)

	if securityCalls != 1 {
		t.Errorf("security CLI called %d times, want 1 (evaluate-mechanisms rights or rules only)", securityCalls)
	}

	evil := pluginByName(t, records, "EvilAuth.bundle")
	if evil.Data["join_state"] != joinReferenced {
		t.Errorf("EvilAuth join_state = %v, want %v", evil.Data["join_state"], joinReferenced)
	}
	if evil.Data["coverage_mode"] != coverageStandard {
		t.Errorf("coverage_mode = %v, want %v", evil.Data["coverage_mode"], coverageStandard)
	}
	refs, ok := evil.Data["mechanism_refs"].([]map[string]any)
	if !ok || len(refs) != 2 {
		t.Fatalf("mechanism_refs = %v, want both EvilAuth registrations", evil.Data["mechanism_refs"])
	}
	if refs[0]["ord"] != 0 || refs[1]["ord"] != 2 {
		t.Errorf("mechanism_refs = %v, want array positions 0 and 2 across the builtin", refs)
	}

	orphans := orphanRecords(records)
	if len(orphans) != 2 {
		t.Fatalf("expected 2 orphans (Ghost + malformed NoColonEntry; builtin excluded), got %d", len(orphans))
	}
	byPlugin := map[string]map[string]any{}
	for _, o := range orphans {
		label, ok := o.Data["plugin"].(string)
		if !ok {
			t.Fatalf("orphan plugin missing or not a string: %v", o.Data)
		}
		byPlugin[label] = o.Data
	}
	ghost, ok := byPlugin["Ghost"]
	if !ok {
		t.Fatal("no orphan record for Ghost")
	}
	if ghost["mechanism"] != "login" || ghost["privileged"] != false {
		t.Errorf("Ghost orphan = %v/%v, want login/false", ghost["mechanism"], ghost["privileged"])
	}
	if ghost["mechanism_ord"] != 3 {
		t.Errorf("Ghost mechanism_ord = %v, want array position 3", ghost["mechanism_ord"])
	}
	malformed, ok := byPlugin[""]
	if !ok {
		t.Fatal("no orphan record for malformed NoColonEntry")
	}
	if malformed["raw_entry"] != "NoColonEntry" || malformed["note"] == nil {
		t.Errorf("malformed orphan missing raw_entry/note: %v", malformed)
	}
	if malformed["mechanism_ord"] != 4 {
		t.Errorf("malformed mechanism_ord = %v, want array position 4", malformed["mechanism_ord"])
	}
}

// rulesPolicyPlist holds one evaluate-mechanisms right and two
// evaluate-mechanisms rules. system.login.console is deliberately in both
// dictionaries to prove each label is read once; authenticate-admin is a
// class=user rule that must not be read.
const rulesPolicyPlist = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>rights</key>
	<dict>
		<key>system.login.console</key>
		<dict><key>class</key><string>evaluate-mechanisms</string></dict>
	</dict>
	<key>rules</key>
	<dict>
		<key>authenticate</key>
		<dict><key>class</key><string>evaluate-mechanisms</string></dict>
		<key>authenticate-admin</key>
		<dict><key>class</key><string>user</string></dict>
		<key>system.login.console</key>
		<dict><key>class</key><string>evaluate-mechanisms</string></dict>
	</dict>
</dict>
</plist>`

// useMechanismReads stubs the security CLI. A label in mechanismXMLByLabel
// returns a right plist whose mechanisms array holds that XML fragment; any
// other label fails like a missing right. It returns the labels read, in order.
func useMechanismReads(t *testing.T, mechanismXMLByLabel map[string]string) *[]string {
	t.Helper()
	var reads []string
	old := securityCommand
	securityCommand = func(_ context.Context, args ...string) *exec.Cmd {
		if len(args) != 3 || args[0] != "authorizationdb" || args[1] != "read" {
			return exec.Command("sh", "-c", "echo 'unexpected security invocation' >&2; exit 1")
		}
		reads = append(reads, args[2])
		body, ok := mechanismXMLByLabel[args[2]]
		if !ok {
			return exec.Command("sh", "-c", "echo 'stubbed right read failure' >&2; exit 1")
		}
		return exec.Command("printf", "%s", `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>class</key><string>evaluate-mechanisms</string>
	<key>mechanisms</key>
	<array>`+body+`</array>
</dict>
</plist>
YES (0)`)
	}
	t.Cleanup(func() { securityCommand = old })
	return &reads
}

// orphanSummary renders orphan records as plugin@right pairs for messages.
func orphanSummary(orphans []types.Record) []string {
	out := make([]string, 0, len(orphans))
	for _, o := range orphans {
		out = append(out, fmt.Sprintf("%v@%v", o.Data["plugin"], o.Data["right"]))
	}
	return out
}

// Default evaluate-mechanisms rules (authenticate, localauthentication-context)
// invoke plugins exactly like rights do. The CLI fallback must read them, or
// an installed plugin registered only in a rule is called dormant and a rule
// reference to a missing bundle produces no orphan.
func TestAuthPlugins_FallbackReadsMechanismRules(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "RuleAuth")
	writeBundle(t, thirdParty, "Idle") // referenced by no label: dormant is supported

	usePolicyPlist(t, rulesPolicyPlist)
	reads := useMechanismReads(t, map[string]string{
		"system.login.console": `<string>builtin:prelogin</string>`,
		"authenticate":         `<string>RuleAuth:invoke,privileged</string><string>RuleGhost:invoke</string>`,
	})

	records := collectAuthPlugins(t)

	if want := []string{"authenticate", "system.login.console"}; !slices.Equal(*reads, want) {
		t.Errorf("security CLI reads = %v, want %v (evaluate-mechanisms rights and rules, each once)", *reads, want)
	}

	rulePlugin := pluginByName(t, records, "RuleAuth.bundle")
	if rulePlugin.Data["join_state"] != joinReferenced {
		t.Errorf("RuleAuth join_state = %v, want %v (registered in the authenticate rule)", rulePlugin.Data["join_state"], joinReferenced)
	}
	if rights, _ := rulePlugin.Data["referenced_by_rights"].([]string); !slices.Equal(rights, []string{"authenticate"}) {
		t.Errorf("RuleAuth referenced_by_rights = %v, want [authenticate]", rulePlugin.Data["referenced_by_rights"])
	}
	if rulePlugin.Data["coverage_mode"] != coverageStandard {
		t.Errorf("RuleAuth coverage_mode = %v, want %v", rulePlugin.Data["coverage_mode"], coverageStandard)
	}
	if idle := pluginByName(t, records, "Idle.bundle"); idle.Data["join_state"] != joinDormant {
		t.Errorf("Idle join_state = %v, want %v (every label was read)", idle.Data["join_state"], joinDormant)
	}

	if got := orphanSummary(orphanRecords(records)); !slices.Equal(got, []string{"RuleGhost@authenticate"}) {
		t.Errorf("orphans_emitted = %v, want [RuleGhost@authenticate]", got)
	}

	status := statusRecord(t, records)
	if checked, _ := status.Data["rights_checked"].([]string); !slices.Equal(checked, []string{"authenticate", "system.login.console"}) {
		t.Errorf("status rights_checked = %v, want both evaluate-mechanisms labels", status.Data["rights_checked"])
	}
	if status.Data["mechanisms_count"] != 3 {
		t.Errorf("status mechanisms_count = %v, want 3 (refs from the right and the rule combined)", status.Data["mechanisms_count"])
	}
	for _, key := range []string{"source_errors", "source_issues", "note"} {
		if status.Data[key] != nil {
			t.Errorf("status %s = %v, want none (every label read succeeded)", key, status.Data[key])
		}
	}
	if status.Data["right_read_errors"] != 0 || status.Data["partial"] != false {
		t.Errorf("status right_read_errors/partial = %v/%v, want 0/false", status.Data["right_read_errors"], status.Data["partial"])
	}
	if errRecs := recordsOfKind(records, collection.ErrorRecordKind); len(errRecs) != 0 {
		t.Errorf("collection_error records = %v, want none", errRecs)
	}
}

// An unreadable label may hold the only reference to an installed plugin.
// Positive joins and orphans from readable labels stand, but no bundle may be
// called dormant, and the failure must be durable on the status record.
func TestAuthPlugins_FallbackLabelFailureWithholdsDormant(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "ConsoleAuth")
	writeBundle(t, thirdParty, "RuleAuth") // referenced only by the unreadable authenticate rule

	usePolicyPlist(t, rulesPolicyPlist)
	useMechanismReads(t, map[string]string{
		"system.login.console": `<string>ConsoleAuth:login</string><string>RuleGhost:login</string>`,
	})

	records := collectAuthPlugins(t)

	consolePlugin := pluginByName(t, records, "ConsoleAuth.bundle")
	if consolePlugin.Data["join_state"] != joinReferenced {
		t.Errorf("ConsoleAuth join_state = %v, want %v (readable label still correlates)", consolePlugin.Data["join_state"], joinReferenced)
	}
	rulePlugin := pluginByName(t, records, "RuleAuth.bundle")
	if js, ok := rulePlugin.Data["join_state"]; ok {
		t.Errorf("RuleAuth join_state = %v, want absent (its only label was unreadable)", js)
	}
	if rulePlugin.Data["coverage_mode"] != coverageStandard {
		t.Errorf("RuleAuth coverage_mode = %v, want %v", rulePlugin.Data["coverage_mode"], coverageStandard)
	}
	if got := orphanSummary(orphanRecords(records)); !slices.Equal(got, []string{"RuleGhost@system.login.console"}) {
		t.Errorf("orphans_emitted = %v, want [RuleGhost@system.login.console] (readable label still evaluated)", got)
	}

	status := statusRecord(t, records)
	if status.Data["right_read_errors"] != 1 {
		t.Errorf("status right_read_errors = %v, want 1", status.Data["right_read_errors"])
	}
	if checked, _ := status.Data["rights_checked"].([]string); !slices.Equal(checked, []string{"system.login.console"}) {
		t.Errorf("status rights_checked = %v, want [system.login.console]", status.Data["rights_checked"])
	}
	readErrors := recordsOfKind(records, authUnreadableRightKind)
	if len(readErrors) != 1 || readErrors[0].Data["right"] != "authenticate" || readErrors[0].Data["raw_output"] == nil || readErrors[0].Data["evidence_partial"] != true {
		t.Errorf("unreadable_right records = %v, want one authenticate failure with raw_output and evidence_partial", readErrors)
	}
	if n := len(recordsOfKind(records, collection.ErrorRecordKind)); n != 0 {
		t.Errorf("collection_error records = %d, want none for an item failure", n)
	}
	if status.Data["source_issue_count"] != 1 || status.Data["partial"] != true {
		t.Errorf("status source_issue_count/partial = %v/%v, want 1/true", status.Data["source_issue_count"], status.Data["partial"])
	}
	note, _ := status.Data["note"].(string)
	if !strings.Contains(note, "1 of 2 default mechanism-bearing rights or rules") || !strings.Contains(note, "dormant join_state withheld") {
		t.Errorf("status note = %q, want the withheld-dormant caveat with counts", note)
	}
	if status.Data["source_errors"] != nil {
		t.Errorf("status source_errors = %v, want none (one label was readable)", status.Data["source_errors"])
	}
}

// When every label read fails, correlation is unavailable, but the per-label
// evidence and the failure count must still reach the status record.
func TestAuthPlugins_FallbackAllLabelsFailKeepsStatusEvidence(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "Solo")

	usePolicyPlist(t, rulesPolicyPlist)
	useMechanismReads(t, nil) // every label fails

	records := collectAuthPlugins(t)

	solo := pluginByName(t, records, "Solo.bundle")
	if js, ok := solo.Data["join_state"]; ok {
		t.Errorf("Solo join_state = %v, want absent (no label was readable)", js)
	}
	status := statusRecord(t, records)
	if status.Data["coverage_mode"] != coverageUnavailable {
		t.Errorf("status coverage_mode = %v, want %v", status.Data["coverage_mode"], coverageUnavailable)
	}
	if status.Data["right_read_errors"] != 2 {
		t.Errorf("status right_read_errors = %v, want 2", status.Data["right_read_errors"])
	}
	if rightFailures := len(recordsOfKind(records, authUnreadableRightKind)); rightFailures != 2 {
		t.Errorf("unreadable_right records = %d, want one for each failed label", rightFailures)
	}
	if errRecs := recordsOfKind(records, collection.ErrorRecordKind); len(errRecs) != 1 || errRecs[0].Data["source"] != "security" {
		t.Errorf("collection_error records = %v, want one for the security source", errRecs)
	}
	if cerr := authSourceError(status, "security"); !strings.Contains(cerr, "no rights or rules readable (2 of 2 failed)") {
		t.Errorf("status source_errors[security] = %q, want the all-labels-failed cause", cerr)
	}
	if status.Data["rights_checked"] != nil {
		t.Errorf("status rights_checked = %v, want absent", status.Data["rights_checked"])
	}
}

// A root auth.db failure followed by a partial CLI failure keeps both layers
// of evidence: the auth.db diagnostics and the per-label CLI failure.
func TestAuthPlugins_AuthDBFailureThenPartialLabelFailure(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "ConsoleAuth")
	path := writeDBFixture(t)
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecContext(t.Context(), `UPDATE rules SET created = 'corrupt'`); err != nil {
		t.Fatal(err)
	}
	stubEUID(t, 0)
	useAuthDB(t, path)
	usePolicyPlist(t, rulesPolicyPlist)
	useMechanismReads(t, map[string]string{
		"system.login.console": `<string>ConsoleAuth:login</string>`,
	})

	records := collectAuthPlugins(t)

	if p := pluginByName(t, records, "ConsoleAuth.bundle"); p.Data["join_state"] != joinReferenced {
		t.Errorf("ConsoleAuth join_state = %v, want %v", p.Data["join_state"], joinReferenced)
	}
	status := statusRecord(t, records)
	if status.Data["coverage_mode"] != coverageStandard || status.Data["rows_skipped"] != 4 || status.Data["right_read_errors"] != 1 {
		t.Errorf("status coverage/skipped_rows/rights_failed = %v/%v/%v, want standard/4/1",
			status.Data["coverage_mode"], status.Data["rows_skipped"], status.Data["right_read_errors"])
	}
	if cerr := authSourceError(status, authDBPath); !strings.HasPrefix(cerr, "read: ") {
		t.Errorf("status source_errors[auth.db] = %q, want the auth.db failure kept after fallback", cerr)
	}
	if note, _ := status.Data["note"].(string); !strings.Contains(note, "dormant join_state withheld") {
		t.Errorf("status note = %q, want the withheld-dormant caveat", note)
	}
}

// loginwindow mechanisms are served by SecurityAgentPlugins/loginwindow.bundle,
// so the bundle must correlate like any plugin and orphan when it is missing.
// Only builtin has no bundle.
func TestAuthPlugins_LoginwindowIsABundlePlugin(t *testing.T) {
	for _, present := range []bool{true, false} {
		t.Run(fmt.Sprintf("bundle_present_%t", present), func(t *testing.T) {
			_, firstParty := useFixtureDirs(t)
			if present {
				writeBundle(t, firstParty, "loginwindow")
			}
			usePolicyPlist(t, rulesPolicyPlist)
			useMechanismReads(t, map[string]string{
				"system.login.console": `<string>builtin:prelogin</string><string>loginwindow:login</string>`,
				"authenticate":         `<string>builtin:authenticate</string>`,
			})

			records := collectAuthPlugins(t)

			orphans := orphanSummary(orphanRecords(records))
			if present {
				p := pluginByName(t, records, "loginwindow.bundle")
				if p.Data["join_state"] != joinReferenced {
					t.Errorf("loginwindow join_state = %v, want %v", p.Data["join_state"], joinReferenced)
				}
				if rights, _ := p.Data["referenced_by_rights"].([]string); !slices.Equal(rights, []string{"system.login.console"}) {
					t.Errorf("loginwindow referenced_by_rights = %v, want [system.login.console]", p.Data["referenced_by_rights"])
				}
				if len(orphans) != 0 {
					t.Errorf("orphans_emitted = %v, want none", orphans)
				}
			} else if !slices.Equal(orphans, []string{"loginwindow@system.login.console"}) {
				t.Errorf("orphans_emitted = %v, want [loginwindow@system.login.console] (deleted loginwindow.bundle)", orphans)
			}
			if status := statusRecord(t, records); status.Data["non_bundle_provider_refs_count"] != 2 {
				t.Errorf("status non_bundle_provider_refs_count = %v, want 2 (builtin only)", status.Data["non_bundle_provider_refs_count"])
			}
		})
	}
}

func TestAuthPlugins_CorrelationUnavailable(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "Solo")

	// Root, but the db path is unusable AND the fallback plist is malformed, so
	// both correlation paths genuinely fail.
	stubEUID(t, 0)
	useAuthDB(t, filepath.Join(t.TempDir(), "does-not-exist.db"))
	usePolicyPlist(t, "not a plist")

	records := collectAuthPlugins(t)

	solo := pluginByName(t, records, "Solo.bundle")
	if _, ok := solo.Data["join_state"]; ok {
		t.Errorf("join_state must be absent when correlation is unavailable, got %v", solo.Data["join_state"])
	}
	if solo.Data["coverage_mode"] != coverageUnavailable {
		t.Errorf("coverage_mode = %v, want %v", solo.Data["coverage_mode"], coverageUnavailable)
	}

	status := statusRecord(t, records)
	if authSourceError(status, authDBPath) == "" || authSourceError(status, "security") == "" {
		t.Errorf("status source_errors = %v, want both failed paths", status.Data["source_errors"])
	}
	if status.Data["note"] == nil {
		t.Error("status must surface note when the auth.db snapshot copy failed")
	}
}

// A readable policy plist with zero evaluate-mechanisms rights or rules is
// evidence of a tampered baseline, not a correlation failure: coverage stays
// standard with a durable note, so join_state evidence is not suppressed.
func TestAuthPlugins_NoMechanismRightsIsStandardCoverage(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t) // installs a policy plist with zero rights and no rules
	writeBundle(t, thirdParty, "Solo")

	stubEUID(t, 1000)

	records := collectAuthPlugins(t)

	solo := pluginByName(t, records, "Solo.bundle")
	if solo.Data["coverage_mode"] != coverageStandard {
		t.Errorf("coverage_mode = %v, want %v (zero mechanism-bearing entries is standard coverage, not unavailable)", solo.Data["coverage_mode"], coverageStandard)
	}
	if solo.Data["join_state"] != joinDormant {
		t.Errorf("join_state = %v, want %v (no rights or rules exist to reference it)", solo.Data["join_state"], joinDormant)
	}
	status := statusRecord(t, records)
	note, _ := status.Data["note"].(string)
	if !strings.Contains(note, "no evaluate-mechanisms rights or rules") {
		t.Errorf("status note = %q, want the zero-mechanism-entries caveat", note)
	}
	if status.Data["source_errors"] != nil {
		t.Errorf("status source_errors = %v, want none (the plist read succeeded)", status.Data["source_errors"])
	}
}

// A stalled securityd IPC must not hang collection: a per-label read that
// exceeds securityTimeout is recorded as a durable per-label failure (which
// withholds dormant) while the remaining labels still correlate.
func TestAuthPlugins_SecurityCLITimeout(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "EvilAuth")

	stubEUID(t, 1000)
	usePolicyPlist(t, `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>rights</key>
	<dict>
		<key>slow.right</key>
		<dict><key>class</key><string>evaluate-mechanisms</string></dict>
		<key>system.login.console</key>
		<dict><key>class</key><string>evaluate-mechanisms</string></dict>
	</dict>
</dict>
</plist>`)

	oldTimeout := securityTimeout
	securityTimeout = 50 * time.Millisecond
	t.Cleanup(func() { securityTimeout = oldTimeout })

	oldSecurity := securityCommand
	securityCommand = func(ctx context.Context, args ...string) *exec.Cmd {
		if len(args) == 3 && args[2] == "slow.right" {
			return exec.CommandContext(ctx, "/bin/sleep", "30")
		}
		return exec.Command("printf", "%s", `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>created</key><real>0</real>
	<key>modified</key><real>1.5</real>
	<key>mechanisms</key>
	<array>
		<string>EvilAuth:login,privileged</string>
	</array>
</dict>
</plist>
YES (0)`)
	}
	t.Cleanup(func() { securityCommand = oldSecurity })

	records := collectAuthPlugins(t)

	evil := pluginByName(t, records, "EvilAuth.bundle")
	if evil.Data["join_state"] != joinReferenced {
		t.Errorf("EvilAuth join_state = %v, want %v (good right must still correlate)", evil.Data["join_state"], joinReferenced)
	}

	status := statusRecord(t, records)
	readErrors := fmt.Sprint(recordsOfKind(records, collection.ErrorRecordKind), status.Data["source_issues"])
	if !strings.Contains(readErrors, "timed out") || !strings.Contains(readErrors, "slow.right") {
		t.Errorf("collection_error records and issues must name the timed-out right, got %v", readErrors)
	}
	if status.Data["right_read_errors"] != 1 {
		t.Errorf("status right_read_errors = %v, want 1 (the timed-out right)", status.Data["right_read_errors"])
	}
}

// A failing codesign inspection must not fail collection: the bundle is
// recorded with signing-check-failed and a signing_detail that carries the
// service's surfaced error. (Timeout bounding lives in the shared service.)
func TestAuthPlugins_CodesignCheckFailed(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "HangingSign")

	serviceErr := errors.New("codesign assessment for \"HangingSign.bundle\": context deadline exceeded")
	handles := authTestHandles(collection.CodeSignResult{Error: serviceErr.Error()}, serviceErr)

	records := collectWithHandles(t, handles)

	p := pluginByName(t, records, "HangingSign.bundle")
	if p.Data["signing_status"] != signingFailed {
		t.Errorf("signing_status = %v, want %v", p.Data["signing_status"], signingFailed)
	}
	detail, _ := p.Data["signing_detail"].(string)
	if !strings.Contains(detail, "deadline exceeded") {
		t.Errorf("signing_detail = %q, want the service error surfaced", detail)
	}
	// Code signing is enrichment (R20): its failure loses no plugin evidence.
	if p.Data["evidence_partial"] == true {
		t.Errorf("evidence_partial = true, want no partial for a failed signing check")
	}
	status := statusRecord(t, records).Data
	if status["signing_failed_count"] != 1 || status["partial"] != false {
		t.Errorf("status = %#v, want signing_failed_count 1 and partial false", status)
	}
	if _, ok := status["signing_errors"]; ok {
		t.Errorf("status has signing_errors, want signing_failed_count")
	}
}

// The original mechanism entry must survive successful decoding: unknown,
// repeated, or reordered option tokens stay distinguishable in emitted
// records instead of collapsing into the derived privileged bool.
func TestAuthPlugins_RawEntryPreservedOnDecodedRefs(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "EvilAuth")

	stubEUID(t, 1000)
	usePolicyPlist(t, `<plist version="1.0"><dict><key>rights</key><dict><key>system.login.console</key><dict><key>class</key><string>evaluate-mechanisms</string></dict></dict></dict></plist>`)
	oldSecurity := securityCommand
	securityCommand = func(context.Context, ...string) *exec.Cmd {
		return exec.Command("printf", "%s", `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>created</key><real>0</real>
	<key>modified</key><real>1.5</real>
	<key>mechanisms</key>
	<array>
		<string>EvilAuth:login,other,privileged</string>
		<string>Ghost:login,other,privileged</string>
		<string>Ghost:login,privileged</string>
		<string>NoColonEntry</string>
	</array>
</dict>
</plist>
YES (0)`)
	}
	t.Cleanup(func() { securityCommand = oldSecurity })

	records := collectAuthPlugins(t)

	evil := pluginByName(t, records, "EvilAuth.bundle")
	refs, ok := evil.Data["mechanism_refs"].([]map[string]any)
	if !ok || len(refs) != 1 {
		t.Fatalf("EvilAuth mechanism_refs = %v, want one entry", evil.Data["mechanism_refs"])
	}
	if refs[0]["raw_entry"] != "EvilAuth:login,other,privileged" {
		t.Errorf("installed raw_entry = %v, want the original decoded entry with unknown options", refs[0]["raw_entry"])
	}
	if refs[0]["privileged"] != true || refs[0]["mechanism"] != "login" {
		t.Errorf("derived fields changed: %v, want login/privileged", refs[0])
	}

	raw := map[string]string{}
	for _, o := range orphanRecords(records) {
		entry, ok := o.Data["raw_entry"].(string)
		if !ok {
			t.Errorf("orphan %v missing raw_entry", o.Data)
			continue
		}
		raw[entry] = o.Data["plugin"].(string)
	}
	if len(raw) != 3 || raw["Ghost:login,other,privileged"] != "Ghost" || raw["Ghost:login,privileged"] != "Ghost" || raw["NoColonEntry"] != "" {
		t.Errorf("orphan raw entries = %v, want each original entry distinguishable", raw)
	}
}

// A failed snapshot copy must never degrade to opening the live database:
// even mode=ro can create WAL/SHM sidecars beside a live WAL-mode source.
// The copy failure is returned durably to the existing CLI fallback instead.
func TestAuthPlugins_CopyFailureNeverOpensLiveDB(t *testing.T) {
	useFixtureDirs(t)
	path := writeDBFixture(t)
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), `PRAGMA journal_mode=WAL`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), `INSERT INTO mechanisms_map VALUES (1, 1, 0)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	names := func() map[string]bool {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, e := range entries {
			out[e.Name()] = true
		}
		return out
	}
	before := names()
	useAuthDB(t, path)

	// Point temp-file creation at a missing directory so the snapshot copy
	// fails before anything touches the source database.
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))

	read, err := refsFromDB(t.Context())
	if err == nil {
		t.Fatalf("refsFromDB = %+v, nil error; want the copy failure returned", read)
	}
	if !strings.Contains(err.Error(), "copying auth.db snapshot") {
		t.Errorf("error = %v, want the snapshot copy failure", err)
	}
	if !strings.Contains(read.note, "live SQLite open not attempted") {
		t.Errorf("note = %q, want the durable no-live-open caveat", read.note)
	}
	if after := names(); len(after) != len(before) {
		t.Errorf("source directory changed from %v to %v; the live database must not gain sidecars", before, after)
	}
}

// Damaged and dangling mechanisms_map rows must not vanish behind the
// join: every readable selected field, the mapping IDs, and the per-field
// errors survive as partial_mapping_row records, and damaged rows are never
// classified as proven orphans.
func TestAuthPlugins_PartialRowsPreserveReadableFields(t *testing.T) {
	_, firstParty := useFixtureDirs(t) // only CryptoTokenKit installed: every recovered ref must stay accounted for
	writeBundle(t, firstParty, "CryptoTokenKit")
	path := writeDBFixture(t)
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	stmts := []string{
		`UPDATE rules SET created = 'bad-time' WHERE id = 2`,
		`INSERT INTO mechanisms VALUES (5, 'RecoverableGhost', 'execute', 1)`,
		`INSERT INTO mechanisms_map VALUES (999, 5, 7), (999, 5, 8)`,
	}
	for _, s := range stmts {
		if _, err := db.ExecContext(t.Context(), s); err != nil {
			t.Fatalf("fixture setup: %v", err)
		}
	}
	stubEUID(t, 0)
	useAuthDB(t, path)

	records := collectAuthPlugins(t)
	status := statusRecord(t, records)
	if status.Data["rows_skipped"] != 2 || status.Data["dangling_rows_count"] != 2 {
		t.Errorf("counters = skipped %v dangling %v, want 2/2 (mapping multiplicity preserved)", status.Data["rows_skipped"], status.Data["dangling_rows_count"])
	}
	if status.Data["orphans_emitted"] != 0 || len(orphanRecords(records)) != 0 {
		t.Errorf("damaged or dangling rows must not become proven orphans: %v", status.Data["orphans_emitted"])
	}
	partial, ok := authPartialRows(records)
	if !ok || len(partial) != 4 {
		t.Fatalf("partial_rows = %v, want four preserved damaged rows (two dangling multiplicity rows, two registrations of the corrupt right)", partial)
	}
	if _, err := json.Marshal(status); err != nil {
		t.Fatalf("status with partial rows must encode as JSON: %v", err)
	}
	// Only the two rows with unreadable values lose evidence. The two
	// dangling rows keep all of their values, so they are not issues.
	if issues, _ := status.Data["source_issues"].([]map[string]any); len(issues) != 2 || issues[0]["kind"] != "partial_row" || status.Data["partial"] != true {
		t.Errorf("source_issues = %v partial = %v, want two partial_row issues and partial true", status.Data["source_issues"], status.Data["partial"])
	}
	if status.Data["evidence_partial_emitted"] != 2 {
		t.Errorf("evidence_partial_emitted = %v, want 2 (the rows with unreadable values)", status.Data["evidence_partial_emitted"])
	}

	var ghostRows []map[string]any
	var corruptRows []map[string]any
	for _, row := range partial {
		if row["plugin"] == "RecoverableGhost" {
			ghostRows = append(ghostRows, row)
		} else {
			corruptRows = append(corruptRows, row)
		}
	}
	if len(ghostRows) != 2 {
		t.Fatalf("recovered dangling mappings = %v, want both multiplicity rows", ghostRows)
	}
	for _, row := range ghostRows {
		if row["mechanism"] != "execute" || row["privileged"] != true {
			t.Errorf("dangling mapping readable fields lost: %v", row)
		}
		if row["mapping_r_id"] != int64(999) {
			t.Errorf("dangling mapping_r_id = %v, want 999", row["mapping_r_id"])
		}
		missing, ok := row["missing"].([]string)
		if !ok || len(missing) != 1 || missing[0] != "right" {
			t.Errorf("dangling mapping missing sides = %v, want [right]", row["missing"])
		}
	}
	ords := map[any]bool{int64(7): false, int64(8): false}
	for _, row := range ghostRows {
		if seen, ok := ords[row["ord"]]; !ok || seen {
			t.Errorf("dangling mapping ord = %v, want 7 and 8 preserved", row["ord"])
		}
		ords[row["ord"]] = true
	}
	if len(corruptRows) != 2 {
		t.Fatalf("corrupt-right rows = %v, want both registrations of the bad right", corruptRows)
	}
	for _, row := range corruptRows {
		if row["right"] != "com.kangal.test" {
			t.Errorf("corrupt row right = %v, want the readable right label", row["right"])
		}
		if row["right_created"] != "bad-time" {
			t.Errorf("corrupt row right_created = %v, want the raw undecodable value", row["right_created"])
		}
		errs, ok := row["field_errors"].([]string)
		if !ok || len(errs) == 0 {
			t.Errorf("corrupt row field_errors = %v, want the conversion diagnostics", row["field_errors"])
		}
	}
}

// auth.db-sourced refs carry no mechanism string, so raw_entry stays absent
// there instead of claiming a raw form that does not exist.
func TestAuthPlugins_RawEntryAbsentForAuthDBRefs(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "EvilAuth")
	stubEUID(t, 0)
	useAuthDB(t, writeDBFixture(t))
	evil := pluginByName(t, collectAuthPlugins(t), "EvilAuth.bundle")
	refs, ok := evil.Data["mechanism_refs"].([]map[string]any)
	if !ok || len(refs) != 1 {
		t.Fatalf("EvilAuth mechanism_refs = %v, want one entry", evil.Data["mechanism_refs"])
	}
	if _, present := refs[0]["raw_entry"]; present {
		t.Errorf("auth.db ref gained fabricated raw_entry: %v", refs[0])
	}
}

// --- parser unit tests (D4: hand-rolled grammar must have table coverage) ---

func TestSplitMechanismEntry(t *testing.T) {
	cases := []struct {
		entry          string
		plugin, mech   string
		privileged, ok bool
	}{
		{"builtin:prelogin", "builtin", "prelogin", false, true},
		{"EvilAuth:login,privileged", "EvilAuth", "login", true, true},
		{"NoColonEntry", "", "", false, false},
		{":mech", "", "", false, false},
		{"plugin:", "plugin", "", false, true},
		{"plugin:mech, privileged ,x", "plugin", "mech", true, true},
		{"plugin:mech,other", "plugin", "mech", false, true},
		{"a:b:c", "a", "b:c", false, true},
		{"", "", "", false, false},
	}
	for _, tc := range cases {
		plugin, mech, priv, ok := splitMechanismEntry(tc.entry)
		if plugin != tc.plugin || mech != tc.mech || priv != tc.privileged || ok != tc.ok {
			t.Errorf("splitMechanismEntry(%q) = (%q, %q, %v, %v), want (%q, %q, %v, %v)",
				tc.entry, plugin, mech, priv, ok, tc.plugin, tc.mech, tc.privileged, tc.ok)
		}
	}
}

func TestParseAuthorizationReadMalformed(t *testing.T) {
	cases := []struct {
		name    string
		out     []byte
		wantErr bool
	}{
		{"no plist document", []byte("Authorization Database garbage, no plist here"), true},
		// A document whose terminator precedes its opening tag must be rejected,
		// not sliced into a panic.
		{"reversed plist tags", []byte("</plist>garbage<plist"), true},
		{"empty mechanisms array", []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>created</key><real>0</real>
	<key>modified</key><real>1</real>
	<key>mechanisms</key>
	<array/>
</dict>
</plist>
YES (0)`), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			refs, err := parseAuthorizationRead(tc.out, "x.right")
			if tc.wantErr {
				if err == nil {
					t.Errorf("parseAuthorizationRead(%q) = nil error, want error", tc.name)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseAuthorizationRead(%q) = %v, want nil error", tc.name, err)
			}
			if len(refs) != 0 {
				t.Errorf("parseAuthorizationRead(%q) = %d refs, want 0", tc.name, len(refs))
			}
		})
	}
}

// --- bplist robustness (D2: the policy plist may be binary or XML) ----------

func TestAuthPlugins_PolicyPlistBinary(t *testing.T) {
	usePolicyPlist(t, `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>rights</key>
	<dict>
		<key>system.login.console</key>
		<dict><key>class</key><string>evaluate-mechanisms</string></dict>
		<key>com.example.notmechanisms</key>
		<dict><key>class</key><string>rule</string></dict>
	</dict>
	<key>rules</key>
	<dict>
		<key>authenticate</key>
		<dict><key>class</key><string>evaluate-mechanisms</string></dict>
		<key>authenticate-admin</key>
		<dict><key>class</key><string>user</string></dict>
	</dict>
</dict>
</plist>`)

	// Convert the stubbed plist to binary in place to exercise the bplist
	// decode path; /System/Library/Security/authorization.plist is XML on
	// current releases, but nothing guarantees that format.
	if out, err := exec.CommandContext(t.Context(), "/usr/bin/plutil", "-convert", "binary1", authPolicyPath).CombinedOutput(); err != nil {
		t.Fatalf("plutil convert: %v (%s)", err, out)
	}
	if data, err := os.ReadFile(authPolicyPath); err != nil || !bytes.HasPrefix(data, []byte("bplist00")) {
		t.Fatalf("converted policy plist is not bplist00 (err %v)", err)
	}

	labels, err := mechanismPolicyLabels()
	if err != nil {
		t.Fatalf("mechanismPolicyLabels on binary plist: %v", err)
	}
	if want := []string{"authenticate", "system.login.console"}; !slices.Equal(labels, want) {
		t.Errorf("mechanismPolicyLabels() = %v, want %v", labels, want)
	}
}

// --- policy label discovery ------------------------------------------------

func TestAuthPlugins_MechanismPolicyLabels(t *testing.T) {
	entry := func(label, class string) string {
		return "<key>" + label + "</key><dict><key>class</key><string>" + class + "</string></dict>"
	}
	section := func(key string, entries ...string) string {
		return "<key>" + key + "</key><dict>" + strings.Join(entries, "") + "</dict>"
	}
	cases := []struct {
		name        string
		body        string // plist root dict content; unused with missingFile
		missingFile bool
		want        []string
		wantErr     string // substring of the error message
		wantIs      error  // sentinel the error must wrap
		wantPath    bool   // error must name the policy path
	}{
		{
			name: "rights only",
			body: section("rights", entry("a.right", "evaluate-mechanisms"), entry("b.right", "rule")),
			want: []string{"a.right"},
		},
		{
			name: "rules without rights key",
			body: section("rules", entry("authenticate", "evaluate-mechanisms"), entry("authenticate-admin", "user")),
			want: []string{"authenticate"},
		},
		{
			name: "label in both dictionaries read once",
			body: section("rights", entry("shared", "evaluate-mechanisms")) +
				section("rules", entry("shared", "evaluate-mechanisms"), entry("authenticate", "evaluate-mechanisms")),
			want: []string{"authenticate", "shared"},
		},
		{
			name: "class differs between dictionaries",
			body: section("rights", entry("shared", "evaluate-mechanisms")) + section("rules", entry("shared", "user")),
			want: []string{"shared"},
		},
		{
			name: "class differs between dictionaries, rules side",
			body: section("rights", entry("shared", "user")) + section("rules", entry("shared", "evaluate-mechanisms")),
			want: []string{"shared"},
		},
		{
			name: "rules present but none mechanism-bearing",
			body: section("rights") + section("rules", entry("authenticate-admin", "user")),
		},
		{
			name:     "rules section has wrong type",
			body:     section("rights", entry("a.right", "evaluate-mechanisms")) + "<key>rules</key><string>x</string>",
			wantErr:  "parsing authorization policy plist",
			wantPath: true,
		},
		{
			name:        "missing policy plist",
			missingFile: true,
			wantErr:     "reading authorization policy plist",
			wantIs:      fs.ErrNotExist,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.missingFile {
				old := authPolicyPath
				authPolicyPath = filepath.Join(t.TempDir(), "absent.plist")
				t.Cleanup(func() { authPolicyPath = old })
			} else {
				usePolicyPlist(t, `<plist version="1.0"><dict>`+tc.body+`</dict></plist>`)
			}
			labels, err := mechanismPolicyLabels()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("mechanismPolicyLabels() error = %v, want it to contain %q", err, tc.wantErr)
				}
				if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
					t.Errorf("mechanismPolicyLabels() error = %v, want it to wrap %v", err, tc.wantIs)
				}
				if tc.wantPath && !strings.Contains(err.Error(), authPolicyPath) {
					t.Errorf("mechanismPolicyLabels() error = %v, want it to name %s", err, authPolicyPath)
				}
				return
			}
			if err != nil {
				t.Fatalf("mechanismPolicyLabels() error = %v", err)
			}
			if !slices.Equal(labels, tc.want) {
				t.Errorf("mechanismPolicyLabels() = %v, want %v", labels, tc.want)
			}
		})
	}
}

// Invalid map foreign keys must not vanish behind the valid-reference join.
func TestAuthPlugins_AuthDBDanglingMappings(t *testing.T) {
	cases := []struct {
		name        string
		sql         string
		want        int
		wantMissing []string
	}{
		{name: "intact"},
		{name: "missing mechanism", sql: `INSERT INTO mechanisms_map VALUES (2, 999, 2)`, want: 1, wantMissing: []string{"mechanism"}},
		{name: "missing right", sql: `INSERT INTO mechanisms_map VALUES (999, 2, 2)`, want: 1, wantMissing: []string{"right"}},
		{name: "both missing counted once", sql: `INSERT INTO mechanisms_map VALUES (999, 999, 2)`, want: 1, wantMissing: []string{"right", "mechanism"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			thirdParty, firstParty := useFixtureDirs(t)
			writeBundle(t, thirdParty, "EvilAuth")
			writeBundle(t, firstParty, "CryptoTokenKit")
			path := writeDBFixture(t)
			if tc.sql != "" {
				db, err := sql.Open("sqlite", "file:"+path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = db.Close() })
				if _, err := db.ExecContext(t.Context(), tc.sql); err != nil {
					t.Fatal(err)
				}
			}
			stubEUID(t, 0)
			useAuthDB(t, path)
			records := collectAuthPlugins(t)
			status := statusRecord(t, records)
			if status.Data["dangling_rows_count"] != tc.want {
				t.Errorf("dangling_rows_count = %v, want %d", status.Data["dangling_rows_count"], tc.want)
			}
			partial, _ := authPartialRows(records)
			if len(partial) != tc.want {
				t.Errorf("partial_rows = %v, want %d preserved damaged mapping(s)", partial, tc.want)
			}
			if tc.want > 0 {
				missing := map[string]bool{}
				for _, row := range partial {
					for _, side := range row["missing"].([]string) {
						missing[side] = true
					}
				}
				wantSides := map[string]bool{}
				for _, side := range tc.wantMissing {
					wantSides[side] = true
				}
				if len(missing) != len(wantSides) {
					t.Errorf("partial missing sides = %v, want %v", missing, tc.wantMissing)
				}
				for side := range wantSides {
					if !missing[side] {
						t.Errorf("partial missing sides = %v, want %v", missing, tc.wantMissing)
					}
				}
			}
			coverage := coverageFull
			if tc.want > 0 {
				coverage = coveragePartial
				note := fmt.Sprint(status.Data["note"])
				if !strings.Contains(note, "dangling mechanism mapping") {
					t.Errorf("correlation_note = %q, want dangling mapping diagnostic", note)
				}
			}
			if status.Data["coverage_mode"] != coverage || status.Data["mechanisms_count"] != 4 {
				t.Errorf("status = %v, want coverage %q and four preserved valid mechanisms", status.Data, coverage)
			}
			evil := pluginByName(t, records, "EvilAuth.bundle")
			if evil.Data["coverage_mode"] != coverage || evil.Data["join_state"] != joinReferenced {
				t.Errorf("valid plugin correlation lost or misqualified: %v", evil.Data)
			}
			orphans := orphanRecords(records)
			if len(orphans) != 1 || orphans[0].SourcePath != path {
				t.Errorf("orphans_emitted = %v, want Missing with auth.db source path in either full or partial mode", orphans)
			}
		})
	}
}

func TestAuthPlugins_AuthDBAllCorruptRowsKeepDiagnosticsOnFallback(t *testing.T) {
	useFixtureDirs(t)
	path := writeDBFixture(t)
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecContext(t.Context(), `UPDATE rules SET created = 'corrupt'`); err != nil {
		t.Fatal(err)
	}
	stubEUID(t, 0)
	useAuthDB(t, path)
	records := collectAuthPlugins(t)
	status := statusRecord(t, records)
	if status.Data["coverage_mode"] != coverageStandard || status.Data["rows_skipped"] != 4 {
		t.Errorf("status = %v, want CLI fallback with four counted corrupt auth.db rows", status.Data)
	}
	partial, ok := authPartialRows(records)
	if !ok || len(partial) != 4 {
		t.Fatalf("partial_rows = %v, want four preserved row projections even after fallback", partial)
	}
	for _, row := range partial {
		if row["source"] != path {
			t.Errorf("partial row source = %v, want the auth.db path", row["source"])
		}
		errs, ok := row["field_errors"].([]string)
		if !ok || len(errs) == 0 {
			t.Errorf("partial row %v missing conversion diagnostics", row)
		}
	}
}

// --- corrupt auth.db rows (one corrupt row must not drop good rows) ---------

func TestAuthPlugins_AuthDBCorruptRowSkipped(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "GoodAuth")

	// Fixture: a right whose created column holds TEXT, which fails the
	// float64 scan, sorted BETWEEN two good rights so the rows after the
	// corrupt one must still be read. The good rows must survive and the
	// corrupt one must be counted, not silently dropped.
	path := filepath.Join(t.TempDir(), "auth.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	stmts := []string{
		`CREATE TABLE rules (id INTEGER PRIMARY KEY AUTOINCREMENT UNIQUE, name TEXT NOT NULL UNIQUE, type INTEGER, class INTEGER, created REAL NOT NULL DEFAULT (0), modified REAL NOT NULL DEFAULT (0))`,
		`CREATE TABLE mechanisms (id INTEGER PRIMARY KEY AUTOINCREMENT UNIQUE, plugin TEXT NOT NULL, param TEXT NOT NULL, privileged INTEGER NOT NULL DEFAULT (0))`,
		`CREATE TABLE mechanisms_map (r_id INTEGER NOT NULL, m_id INTEGER NOT NULL, ord INTEGER NOT NULL)`,
		`INSERT INTO rules (id, name, type, class, created, modified) VALUES
			(1, 'aaa.good', 1, 2, 0, 0),
			(2, 'mmm.corrupt', 1, 2, 'corrupt', 0),
			(3, 'zzz.good', 1, 2, 0, 0)`,
		`INSERT INTO mechanisms (id, plugin, param, privileged) VALUES
			(1, 'GoodAuth', 'login', 1),
			(2, 'BadRow', 'login', 0),
			(3, 'GoodAuth', 'logout', 0)`,
		`INSERT INTO mechanisms_map (r_id, m_id, ord) VALUES (1, 1, 0), (2, 2, 0), (3, 3, 0)`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("fixture setup: %v", err)
		}
	}

	stubEUID(t, 0)
	useAuthDB(t, path)

	records := collectAuthPlugins(t)

	good := pluginByName(t, records, "GoodAuth.bundle")
	if good.Data["join_state"] != joinReferenced {
		t.Errorf("GoodAuth join_state = %v, want %v (rows on both sides of the corrupt row must survive)", good.Data["join_state"], joinReferenced)
	}
	if good.Data["coverage_mode"] != coveragePartial {
		t.Errorf("coverage_mode = %v, want %v (a skipped row makes correlation incomplete even when later rows survive)", good.Data["coverage_mode"], coveragePartial)
	}
	rights, ok := good.Data["referenced_by_rights"].([]string)
	if !ok || len(rights) != 2 || rights[0] != "aaa.good" || rights[1] != "zzz.good" {
		t.Errorf("GoodAuth referenced_by_rights = %v, want [aaa.good zzz.good] (the corrupt row must not hide the later right)", good.Data["referenced_by_rights"])
	}
	status := statusRecord(t, records)
	if status.Data["rows_skipped"] != 1 {
		t.Errorf("status rows_skipped = %v, want 1 (the corrupt row must be counted)", status.Data["rows_skipped"])
	}
	note, _ := status.Data["note"].(string)
	if !strings.Contains(note, "skipped 1 corrupt row") {
		t.Errorf("status note = %q, want the skipped-corrupt-row caveat", note)
	}
	partial, ok := authPartialRows(records)
	if !ok || len(partial) != 1 {
		t.Fatalf("status partial_rows = %v, want one preserved corrupt-row projection", partial)
	}
	row := partial[0]
	if row["right"] != "mmm.corrupt" || row["plugin"] != "BadRow" || row["mechanism"] != "login" || row["ord"] != int64(0) {
		t.Errorf("partial row = %v, want the readable right/plugin/mechanism/ord projection", row)
	}
	if row["right_created"] != "corrupt" {
		t.Errorf("partial right_created = %v, want the raw undecodable value", row["right_created"])
	}
	errs, ok := row["field_errors"].([]string)
	if !ok || len(errs) != 1 || !strings.Contains(errs[0], "corrupt") {
		t.Errorf("partial field_errors = %v, want the underlying conversion failure", row["field_errors"])
	}
}

func TestStatusContract_AuthorizationPlugins(t *testing.T) {
	m := authPluginsModule{}
	t.Run("completed", func(t *testing.T) {
		useFixtureDirs(t)
		st := statustest.Completed(t, "authorization_plugins", m, newSystemTestRun(m, defaultAuthHandles()))
		if st.Data["partial"] != false {
			t.Errorf("partial = %v, want false on an empty run", st.Data["partial"])
		}
	})
	t.Run("sink failure", func(t *testing.T) {
		useFixtureDirs(t)
		statustest.SinkFailure(t, m, newSystemTestRun(m, defaultAuthHandles()), 1)
	})
	t.Run("cancelled", func(t *testing.T) {
		useFixtureDirs(t)
		statustest.Cancelled(t, m, newSystemTestRun(m, defaultAuthHandles()))
		statustest.RejectAfterCancel(t, m, newSystemTestRun(m, defaultAuthHandles()))
	})
}

// useAuthTestStatus gives w a status whose callback appends to records.
func useAuthTestStatus(w *authPluginsWalk, records *[]types.Record) {
	w.st = collection.NewStatus(collection.StatusEnvelope{Module: authModuleName, Category: authPluginsCategory},
		func(r types.Record) error {
			*records = append(*records, r)
			return nil
		})
	w.fn = w.st.Emit
}

// finishAuthTestStatus writes the module fields and the status record of w.
func finishAuthTestStatus(t *testing.T, w *authPluginsWalk) {
	t.Helper()
	w.addStatus()
	if err := w.st.Finish(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
}

// authSourceError returns the source_errors text of source.
func authSourceError(status types.Record, source string) string {
	errs, _ := status.Data["source_errors"].(map[string]string)
	return errs[source]
}

// authPartialRows returns the data of each partial_mapping_row record. ok is
// true when there is at least one.
func authPartialRows(records []types.Record) (rows []map[string]any, ok bool) {
	for _, rec := range recordsOfKind(records, authPartialRowKind) {
		rows = append(rows, rec.Data)
	}
	return rows, len(rows) > 0
}

// A modified Apple bundle is a result of the Apple anchor check, not a failed
// check: it is signed-invalid, keeps the codesign diagnostic and does not
// count in signing_failed_count.
func TestAuthPlugins_ModifiedAppleBundleIsSignedInvalid(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "Modified")
	handles := authTestHandles(collection.CodeSignResult{Signed: true, Authorities: []string{"Software Signing", "Apple Code Signing Certification Authority", "Apple Root CA"}, Identifier: "com.apple.test"}, nil)
	invalid := false
	diagnostic := "Modified.bundle: invalid signature (code or signature have been modified)"
	handles.CodeSign.AppleResult = collection.AppleSignatureResult{Status: "invalid", SignatureValid: &invalid, Diagnostic: diagnostic}

	records := collectWithHandles(t, handles)
	d := pluginByName(t, records, "Modified.bundle").Data
	if d["signing_status"] != signingInvalid || d["apple_signature_status"] != "invalid" || d["apple_signature_diagnostic"] != diagnostic {
		t.Errorf("signing_status/apple_signature_status/apple_signature_diagnostic = %v/%v/%v, want %v/invalid/%q", d["signing_status"], d["apple_signature_status"], d["apple_signature_diagnostic"], signingInvalid, diagnostic)
	}
	if d["signing_verified"] != false || d["evidence_partial"] != nil {
		t.Errorf("signing_verified/evidence_partial = %v/%v, want false/absent", d["signing_verified"], d["evidence_partial"])
	}
	status := statusRecord(t, records).Data
	if status["signing_failed_count"] != 0 || status["partial"] != false {
		t.Errorf("signing_failed_count/partial = %v/%v, want 0/false", status["signing_failed_count"], status["partial"])
	}
}

// A verified Apple bundle records the Apple anchor check result.
func TestAuthPlugins_VerifiedAppleBundleFields(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "Apple")
	handles := authTestHandles(collection.CodeSignResult{Signed: true, Authorities: []string{"Software Signing"}, Identifier: "com.apple.test"}, nil)

	d := pluginByName(t, collectWithHandles(t, handles), "Apple.bundle").Data
	if d["signing_status"] != signingApple || d["signing_verified"] != true || d["apple_signature_status"] != "apple" {
		t.Errorf("signing_status/signing_verified/apple_signature_status = %v/%v/%v, want %v/true/apple", d["signing_status"], d["signing_verified"], d["apple_signature_status"], signingApple)
	}
	if _, ok := d["apple_signature_diagnostic"]; ok {
		t.Errorf("apple_signature_diagnostic = %v, want absent for empty output", d["apple_signature_diagnostic"])
	}
}

// A failed Apple anchor check is enrichment (R20). The record keeps the
// codesign diagnostic in signing_detail, has apple_signature_status unknown,
// counts in signing_failed_count and is not partial.
func TestAuthPlugins_FailedAppleCheckKeepsDiagnostic(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "Changed")
	handles := authTestHandles(collection.CodeSignResult{Signed: true, Authorities: []string{"Software Signing"}, Identifier: "com.apple.test"}, nil)
	valid := true
	failure := "Apple anchor verification: security tool output truncated"
	diagnostic := "Changed.bundle: partial codesign output"
	handles.CodeSign.AppleResult = collection.AppleSignatureResult{Status: "unknown", SignatureValid: &valid, Diagnostic: diagnostic, Error: failure}
	handles.CodeSign.AppleErr = errors.New(failure)

	records := collectWithHandles(t, handles)
	d := pluginByName(t, records, "Changed.bundle").Data
	detail, _ := d["signing_detail"].(string)
	if d["signing_status"] != signingFailed || d["apple_signature_status"] != "unknown" || !strings.Contains(detail, failure) || !strings.Contains(detail, diagnostic) {
		t.Errorf("signing_status/apple_signature_status/signing_detail = %v/%v/%q, want %v/unknown/error and diagnostic", d["signing_status"], d["apple_signature_status"], detail, signingFailed)
	}
	if d["signing_verified"] != false || d["evidence_partial"] != nil {
		t.Errorf("signing_verified/evidence_partial = %v/%v, want false/absent", d["signing_verified"], d["evidence_partial"])
	}
	status := statusRecord(t, records).Data
	if status["signing_failed_count"] != 1 || status["partial"] != false {
		t.Errorf("signing_failed_count/partial = %v/%v, want 1/false", status["signing_failed_count"], status["partial"])
	}
}
