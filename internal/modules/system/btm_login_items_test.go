// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
	"github.com/google/uuid"
	"howett.net/plist"
)

func TestEnrichBTMLoginItemSigningKeepsDiscoveredAppSemantics(t *testing.T) {
	target := filepath.Join(t.TempDir(), "ResolvedBundle")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatalf("create bundle target: %v", err)
	}
	discovered := filepath.Join(t.TempDir(), "Alias.app")
	if err := os.Symlink(target, discovered); err != nil {
		t.Fatalf("create app symlink: %v", err)
	}

	handles := newSystemTestEnrichmentHandles()
	handles.Bundle.MetadataFunc = func(_ context.Context, path string) (collection.BundleMetadata, error) {
		return collection.BundleMetadata{
			ExecutableReference: collection.FileReference{
				Path:     filepath.Join(path, "Contents", "MacOS", "Alias"),
				Identity: collection.FileIdentity{Device: 1, Inode: 2, Mode: 0o100755, LinkCount: 1},
			},
		}, nil
	}
	handles.CodeSign.FileResult = collection.CodeSignResult{Signed: true, TeamID: "TEAM123456"}
	record := types.Record{Data: map[string]any{"path": discovered}}

	if err := enrichBTMLoginItemSigning(t.Context(), &record, handles.SHA1, handles.CodeSign, handles.Bundle); err != nil {
		t.Fatalf("enrich signing: %v", err)
	}
	canonical := canonicalPath(discovered)
	if len(handles.Bundle.Calls) != 1 || handles.Bundle.Calls[0] != canonical {
		t.Fatalf("bundle calls = %#v, want [%q]", handles.Bundle.Calls, canonical)
	}
	if len(handles.CodeSign.FileCalls) != 1 || len(handles.CodeSign.BundleCalls) != 0 {
		t.Fatalf("code-signing file/bundle calls = %d/%d, want 1/0", len(handles.CodeSign.FileCalls), len(handles.CodeSign.BundleCalls))
	}
	if got := record.Data["team_id"]; got != "TEAM123456" {
		t.Fatalf("team_id = %#v, want TEAM123456", got)
	}
}

func TestEnrichBTMLoginItemSigningPrefersExecutablePath(t *testing.T) {
	dir := t.TempDir()
	itemPath := filepath.Join(dir, "com.example.agent.plist")
	if err := os.WriteFile(itemPath, []byte("launch item"), 0o644); err != nil {
		t.Fatalf("write item path: %v", err)
	}
	// An executable path is a file target even when its basename ends in .app.
	executablePath := filepath.Join(dir, "example-agent.app")
	if err := os.WriteFile(executablePath, []byte("executable"), 0o755); err != nil {
		t.Fatalf("write executable: %v", err)
	}

	handles := newSystemTestEnrichmentHandles()
	handles.CodeSign.FileResult = collection.CodeSignResult{Signed: true, Identifier: "com.example.agent"}
	record := types.Record{Data: map[string]any{
		"path":            itemPath,
		"executable_path": executablePath,
	}}

	if err := enrichBTMLoginItemSigning(t.Context(), &record, handles.SHA1, handles.CodeSign, handles.Bundle); err != nil {
		t.Fatalf("enrich signing: %v", err)
	}
	canonicalExecutable := canonicalPath(executablePath)
	sha1Handle := handles.SHA1.(*systemTestSHA1Handle)
	if len(sha1Handle.ObserveCalls) != 1 || sha1Handle.ObserveCalls[0] != canonicalExecutable {
		t.Fatalf("SHA-1 observe calls = %#v, want [%q]", sha1Handle.ObserveCalls, canonicalExecutable)
	}
	if len(handles.CodeSign.FileCalls) != 1 || handles.CodeSign.FileCalls[0].Path != canonicalExecutable {
		t.Fatalf("code-signing file calls = %#v, want executable %q", handles.CodeSign.FileCalls, canonicalExecutable)
	}
	if len(handles.Bundle.Calls) != 0 || len(handles.CodeSign.BundleCalls) != 0 {
		t.Fatalf("bundle metadata/code-signing calls = %d/%d, want 0/0", len(handles.Bundle.Calls), len(handles.CodeSign.BundleCalls))
	}
	signing, ok := record.Data["code_signing"].(map[string]any)
	if !ok || signing["signed"] != true || signing["identifier"] != "com.example.agent" {
		t.Fatalf("code_signing = %#v, want executable signing result", record.Data["code_signing"])
	}
}

func TestEnrichBTMLoginItemSigningFallsBackFromInvalidExecutablePath(t *testing.T) {
	for _, executablePath := range []string{
		"../untrusted-executable",
		"/tmp/link/../untrusted",
		"file://remote.example/etc/untrusted",
	} {
		t.Run(executablePath, func(t *testing.T) {
			handles := newSystemTestEnrichmentHandles()
			handles.Bundle.MetadataFunc = func(context.Context, string) (collection.BundleMetadata, error) {
				return collection.BundleMetadata{}, nil
			}
			handles.CodeSign.BundleResult = collection.CodeSignResult{Signed: true}
			record := types.Record{Data: map[string]any{
				"path":            "/Applications/Example.app",
				"executable_path": executablePath,
			}}

			if err := enrichBTMLoginItemSigning(t.Context(), &record, handles.SHA1, handles.CodeSign, handles.Bundle); err != nil {
				t.Fatalf("enrich signing: %v", err)
			}
			wantBundle := canonicalPath("/Applications/Example.app")
			if len(handles.Bundle.Calls) != 1 || handles.Bundle.Calls[0] != wantBundle {
				t.Fatalf("bundle calls = %#v, want safe fallback [%q]", handles.Bundle.Calls, wantBundle)
			}
			if len(handles.CodeSign.FileCalls) != 0 || len(handles.CodeSign.BundleCalls) != 1 || handles.CodeSign.BundleCalls[0] != wantBundle {
				t.Fatalf("code-signing file/bundle calls = %#v/%#v, want no file call and bundle fallback", handles.CodeSign.FileCalls, handles.CodeSign.BundleCalls)
			}
		})
	}
}

func TestEnrichBTMLoginItemSigningSeparatesBundleMetadataError(t *testing.T) {
	handles := newSystemTestEnrichmentHandles()
	metadataErr := errors.New("unsafe CFBundleExecutable")
	handles.Bundle.MetadataFunc = func(context.Context, string) (collection.BundleMetadata, error) {
		return collection.BundleMetadata{Error: metadataErr.Error()}, metadataErr
	}
	handles.CodeSign.BundleResult = collection.CodeSignResult{
		Signed: true,
		Source: "codesign --display --verbose=4",
	}
	record := types.Record{Data: map[string]any{"path": "/Applications/Example.app"}}

	if err := enrichBTMLoginItemSigning(t.Context(), &record, handles.SHA1, handles.CodeSign, handles.Bundle); err != nil {
		t.Fatalf("enrich signing: %v", err)
	}
	if got := record.Data["bundle_metadata_error"]; got != metadataErr.Error() {
		t.Fatalf("bundle_metadata_error = %#v, want %q", got, metadataErr)
	}
	signing, ok := record.Data["code_signing"].(map[string]any)
	if !ok {
		t.Fatalf("code_signing = %#v, want map", record.Data["code_signing"])
	}
	if signing["signed"] != true {
		t.Fatalf("code_signing.signed = %#v, want true", signing["signed"])
	}
	if got, exists := signing["error"]; exists {
		t.Fatalf("code_signing.error = %#v, want absent", got)
	}
}

// setBTMLoginItemTargets points collection at fixture stores only, so no real
// user home or system store is scanned during tests.
func setBTMLoginItemTargets(t *testing.T, targets ...btmLoginItemTarget) {
	t.Helper()
	original := btmLoginItemTargetsResolver
	btmLoginItemTargetsResolver = func(context.Context) ([]btmLoginItemTarget, []dsclDiscoveryIssue) { return targets, nil }
	t.Cleanup(func() { btmLoginItemTargetsResolver = original })
}

// setBTMLegacyHomeFixture targets the legacy per-user store under home.
func setBTMLegacyHomeFixture(t *testing.T, home string) {
	t.Helper()
	setBTMLoginItemTargets(t, btmLoginItemTarget{
		Home:     home,
		BTMPath:  filepath.Join(home, btmLoginItemsRelPath),
		Username: filepath.Base(home),
		Kind:     btmLoginItemSourceBTMUserFile,
	})
}

// setBTMSystemStoreFixtures targets the modern system stores written to dir.
func setBTMSystemStoreFixtures(t *testing.T, dir string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "BackgroundItems-v*.btm"))
	if err != nil {
		t.Fatalf("glob system store fixtures: %v", err)
	}
	targets := make([]btmLoginItemTarget, 0, len(matches))
	for _, path := range matches {
		targets = append(targets, btmLoginItemTarget{
			BTMPath:      path,
			Kind:         btmLoginItemSourceBTMSystemStore,
			StoreVersion: btmStoreVersionFromPath(path),
		})
	}
	setBTMLoginItemTargets(t, targets...)
}

func TestBTMLoginItemsCollectHappyPath(t *testing.T) {
	home := t.TempDir()
	if err := writeFixtureBTM(home); err != nil {
		t.Fatalf("writeFixtureBTM failed: %v", err)
	}
	setBTMLegacyHomeFixture(t, home)

	recs, err := collectBTM(t, t.Context())
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	recs = btmWithoutStoreRecord(t, recs)
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}

	rec := recs[0]
	if rec.Module != btmLoginItemsModuleName {
		t.Fatalf("module = %q, want %q", rec.Module, btmLoginItemsModuleName)
	}
	if rec.Category != btmLoginItemsCategory {
		t.Fatalf("category = %q, want %q", rec.Category, btmLoginItemsCategory)
	}
	if rec.Data["name"] != "TestHelper" {
		t.Fatalf("name = %#v, want TestHelper", rec.Data["name"])
	}
	if rec.Data["path"] != "/Applications/TestApp.app/Contents/Library/LoginItems/TestHelper.app" {
		t.Fatalf("path = %#v", rec.Data["path"])
	}
	if rec.Data["enabled_state"] != "enabled" {
		t.Fatalf("enabled_state = %#v", rec.Data["enabled_state"])
	}
	if rec.Data["enabled"] != true {
		t.Fatalf("enabled = %#v, want true", rec.Data["enabled"])
	}
	if rec.Data["autorun"] != true {
		t.Fatalf("autorun = %#v, want true", rec.Data["autorun"])
	}
	if rec.Data["enabled_source"] != "btm_user_election" {
		t.Fatalf("enabled_source = %#v, want btm_user_election", rec.Data["enabled_source"])
	}
	if rec.Data["item_id"] != "99999999-aaaa-bbbb-cccc-dddddddddddd" {
		t.Fatalf("item_id = %#v", rec.Data["item_id"])
	}
	bookmark, ok := rec.Data["bookmark"].(map[string]any)
	if !ok {
		t.Fatalf("expected bookmark map")
	}
	paths, ok := bookmark["paths"].([]string)
	if !ok || len(paths) != 2 {
		t.Fatalf("bookmark.paths = %#v, want two paths", bookmark["paths"])
	}
	if rec.Data["seen_in_container"] != true || rec.Data["seen_as_item"] != true {
		t.Fatalf("expected reconciled container/item record, got seen_in_container=%#v seen_as_item=%#v", rec.Data["seen_in_container"], rec.Data["seen_as_item"])
	}
	if _, ok := rec.Data["container"].(map[string]any); !ok {
		t.Fatalf("expected raw container fields in record")
	}
	if _, ok := rec.Data["item"].(map[string]any); !ok {
		t.Fatalf("expected raw item fields in record")
	}
	if got, ok := rec.Data["source_home"].(string); !ok || got != home {
		t.Errorf("source_home = %#v, want %q", rec.Data["source_home"], home)
	}
	assertRecordFileObject(t, "item", rec.Data, "file", btmFixturePath(home), "sha1")
}

func TestBTMLoginItemsMissingArtifact(t *testing.T) {
	home := t.TempDir()
	setBTMLegacyHomeFixture(t, home)

	recs, err := collectBTM(t, t.Context())
	if err != nil {
		t.Fatalf("collect should not fail: %v", err)
	}
	// An absent store is excluded by design (R6): one excluded_entry record.
	if len(recs) != 1 || recs[0].Data["record_kind"] != "excluded_entry" || recs[0].Data["path"] != btmFixturePath(home) {
		t.Fatalf("records = %v, want one excluded_entry for %s", recs, btmFixturePath(home))
	}
}

func TestBTMLoginItemsEmitsRecords(t *testing.T) {
	home := t.TempDir()
	if err := writeFixtureBTM(home); err != nil {
		t.Fatalf("writeFixtureBTM failed: %v", err)
	}
	setBTMLegacyHomeFixture(t, home)

	recs, err := collectBTM(t, t.Context())
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	if len(recs) == 0 {
		t.Fatal("expected records")
	}
}

func TestBTMLoginItemsStreamStopsOnCallbackError(t *testing.T) {
	home := t.TempDir()
	if err := writeFixtureBTM(home); err != nil {
		t.Fatalf("writeFixtureBTM failed: %v", err)
	}
	setBTMLegacyHomeFixture(t, home)

	sentinel := errors.New("stop")
	err := btmLoginItemsModule{}.Stream(t.Context(), newSystemTestRun(btmLoginItemsModule{}, nil), func(_ types.Record) error {
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
}

func TestBTMLoginItemsContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := collectBTM(t, ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context canceled, got %v", err)
	}
}

func TestBTMLoginItemsUserElection(t *testing.T) {
	cases := []struct {
		name         string
		userElection int
		wantEnabled  *bool
		wantState    string
		wantSource   string
	}{
		{
			name:         "enabled",
			userElection: 0,
			wantEnabled:  boolPtr(true),
			wantState:    "enabled",
			wantSource:   "btm_user_election",
		},
		{
			name:         "disabled",
			userElection: 1,
			wantEnabled:  boolPtr(false),
			wantState:    "disabled",
			wantSource:   "btm_user_election",
		},
		{
			name:         "unknown_election",
			userElection: 2,
			wantEnabled:  nil, // absent on unknown
			wantState:    "unknown",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			if err := writeFixtureBTMWithUserElection(home, tc.userElection); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			setBTMLegacyHomeFixture(t, home)
			recs, err := collectBTM(t, t.Context())
			if err != nil {
				t.Fatalf("collect: %v", err)
			}
			recs = btmWithoutStoreRecord(t, recs)
			if len(recs) != 1 {
				t.Fatalf("expected 1 record, got %d", len(recs))
			}
			rec := recs[0]
			if got := rec.Data["enabled_state"]; got != tc.wantState {
				t.Errorf("enabled_state = %#v, want %#v", got, tc.wantState)
			}
			if tc.wantEnabled != nil {
				if got := rec.Data["enabled"]; got != *tc.wantEnabled {
					t.Errorf("enabled = %#v, want %#v", got, *tc.wantEnabled)
				}
				if got := rec.Data["autorun"]; got != *tc.wantEnabled {
					t.Errorf("autorun = %#v, want %#v", got, *tc.wantEnabled)
				}
				if tc.wantSource != "" {
					if got := rec.Data["enabled_source"]; got != tc.wantSource {
						t.Errorf("enabled_source = %#v, want %#v", got, tc.wantSource)
					}
				}
			} else {
				if _, ok := rec.Data["enabled"]; ok {
					t.Errorf("enabled should be absent for %q election, got %#v", tc.name, rec.Data["enabled"])
				}
				if _, ok := rec.Data["autorun"]; ok {
					t.Errorf("autorun should be absent for %q election, got %#v", tc.name, rec.Data["autorun"])
				}
			}
		})
	}
}

func boolPtr(b bool) *bool { return &b }

func TestBTMLoginItemsParseErrorRecord(t *testing.T) {
	home := t.TempDir()
	path := btmFixturePath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("not a plist"), 0o644); err != nil {
		t.Fatal(err)
	}
	setBTMLegacyHomeFixture(t, home)

	recs, err := collectBTM(t, t.Context())
	if err != nil {
		t.Fatalf("collect corrupt fixture: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 parse-error record, got %d", len(recs))
	}
	if recs[0].Data["record_kind"] != btmLoginItemKindFile {
		t.Fatalf("record_kind = %#v, want file", recs[0].Data["record_kind"])
	}
	if recs[0].Data["parse_error"] == nil || recs[0].Data["raw_btm_base64"] == nil {
		t.Fatalf("expected parse_error and raw_btm_base64, got %#v", recs[0].Data)
	}
}

// A store that the run cannot access (lstat) or read is a failed source.
// Its collection_error record keeps the account, source_type, source_home
// and btm_store_version of the store, and the file metadata when lstat
// worked (R10).
func TestBTMLoginItemsStoreFailureKeepsTarget(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission bits do not constrain root")
	}
	denied, unreadable := t.TempDir(), t.TempDir()
	deniedPath := btmFixturePath(denied)
	unreadablePath := btmFixturePath(unreadable)
	for _, path := range []string{deniedPath, unreadablePath} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(unreadablePath, 0o000); err != nil {
		t.Fatal(err)
	}
	deniedDir := filepath.Dir(deniedPath)
	if err := os.Chmod(deniedDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(deniedDir, 0o755)
		_ = os.Chmod(unreadablePath, 0o644)
	})
	setBTMLoginItemTargets(t,
		btmLoginItemTarget{Home: denied, BTMPath: deniedPath, Username: "alice", Kind: btmLoginItemSourceBTMUserFile, StoreVersion: "v4"},
		btmLoginItemTarget{Home: unreadable, BTMPath: unreadablePath, Username: "bob", Kind: btmLoginItemSourceBTMUserFile},
	)

	recs, err := collectBTM(t, t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]types.Record{}
	for _, rec := range recs {
		if rec.Data["record_kind"] == collection.ErrorRecordKind {
			got[rec.SourcePath] = rec
		}
	}
	for _, tc := range []struct {
		path, home, user, stage, version string
		wantFile                         bool
	}{
		{path: deniedPath, home: denied, user: "alice", stage: "lstat: ", version: "v4"},
		{path: unreadablePath, home: unreadable, user: "bob", stage: "read: ", wantFile: true},
	} {
		rec, ok := got[tc.path]
		if !ok {
			t.Errorf("no collection_error record for %s in %#v", tc.path, recs)
			continue
		}
		if text, _ := rec.Data["error"].(string); !strings.HasPrefix(text, tc.stage) {
			t.Errorf("%s error = %q, want the %q stage", tc.path, text, tc.stage)
		}
		if rec.Username != tc.user || rec.Data["source_home"] != tc.home || rec.Data["source_type"] != string(btmLoginItemSourceBTMUserFile) {
			t.Errorf("%s record = %s %#v, want user %s, source_home %s and source_type", tc.path, rec.Username, rec.Data, tc.user, tc.home)
		}
		if version, _ := rec.Data["btm_store_version"].(string); version != tc.version {
			t.Errorf("%s btm_store_version = %q, want %q", tc.path, version, tc.version)
		}
		if _, ok := rec.Data["file"].(map[string]any); ok != tc.wantFile {
			t.Errorf("%s file = %#v, want present %v", tc.path, rec.Data["file"], tc.wantFile)
		}
	}
}

func TestBTMLoginItemsMissingObjectsRecord(t *testing.T) {
	home := t.TempDir()
	if err := writeBTMDocument(home, map[string]any{
		"$archiver": "NSKeyedArchiver",
		"$version":  100000,
		"$top":      map[string]any{"root": uid(1)},
	}); err != nil {
		t.Fatalf("write missing objects fixture: %v", err)
	}
	setBTMLegacyHomeFixture(t, home)

	recs, err := collectBTM(t, t.Context())
	if err != nil {
		t.Fatalf("collect missing objects fixture: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 parse-error record, got %d", len(recs))
	}
	if recs[0].Data["parse_error"] == nil {
		t.Fatalf("expected parse_error, got %#v", recs[0].Data)
	}
}

func TestBTMLoginItemsUnreconciledObjects(t *testing.T) {
	home := t.TempDir()
	if err := writeBTMDocument(home, fixtureBTMDocument(fixtureOptions{
		AllContainerRefs: []any{uid(7)},
		InternalRefs:     []any{},
	})); err != nil {
		t.Fatalf("write unreconciled fixture: %v", err)
	}
	setBTMLegacyHomeFixture(t, home)

	recs, err := collectBTM(t, t.Context())
	if err != nil {
		t.Fatalf("collect unreconciled fixture: %v", err)
	}
	recs = btmWithoutStoreRecord(t, recs)
	if len(recs) != 2 {
		t.Fatalf("expected unreconciled container and item records, got %d", len(recs))
	}
	var sawContainer, sawItem bool
	for _, rec := range recs {
		if rec.Data["source_type"] != string(btmLoginItemSourceUnreconciled) {
			t.Fatalf("source_type = %#v, want unreconciled", rec.Data["source_type"])
		}
		if rec.Data["source_mismatch_reason"] == nil {
			t.Fatalf("expected source_mismatch_reason in %#v", rec.Data)
		}
		switch rec.Data["record_kind"] {
		case btmLoginItemKindContainer:
			sawContainer = true
			// Container had no item, so item-derived fields must be absent
			// rather than leaking zero values (item_type 0, empty path/name).
			for _, k := range []string{"path", "name", "item_id", "item_type", "item"} {
				if _, ok := rec.Data[k]; ok {
					t.Errorf("unreconciled container leaked item field %q = %#v", k, rec.Data[k])
				}
			}
		case btmLoginItemKindItem:
			sawItem = true
			// Item had no container, so container-derived fields must be absent
			// (user_election 0 would falsely read as enabled; enabled_state "").
			for _, k := range []string{"container_id", "user_election", "enabled_state", "container"} {
				if _, ok := rec.Data[k]; ok {
					t.Errorf("unreconciled item leaked container field %q = %#v", k, rec.Data[k])
				}
			}
		}
	}
	if !sawContainer || !sawItem {
		t.Fatalf("expected both container and item fallback records, sawContainer=%v sawItem=%v", sawContainer, sawItem)
	}
}

func TestBTMLoginItemsNonUIDInternalItemReference(t *testing.T) {
	home := t.TempDir()
	if err := writeBTMDocument(home, fixtureBTMDocument(fixtureOptions{
		AllContainerRefs: []any{uid(7)},
		InternalRefs:     []any{"not-a-uid"},
	})); err != nil {
		t.Fatalf("write non-uid fixture: %v", err)
	}
	setBTMLegacyHomeFixture(t, home)

	recs, err := collectBTM(t, t.Context())
	if err != nil {
		t.Fatalf("collect non-uid fixture: %v", err)
	}
	var containerRec *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == btmLoginItemKindContainer {
			containerRec = &recs[i]
			break
		}
	}
	if containerRec == nil {
		t.Fatalf("expected unreconciled container record, got %d records", len(recs))
	}
	refs, ok := containerRec.Data["unexpected_internal_item_refs"].([]map[string]any)
	if !ok || len(refs) != 1 {
		t.Fatalf("unexpected_internal_item_refs = %#v", containerRec.Data["unexpected_internal_item_refs"])
	}
	if strings.Contains(fmt.Sprint(containerRec.Data["match_fingerprint"]), "uid=0") {
		t.Fatalf("non-UID reference should not be treated as UID 0: %#v", containerRec.Data["match_fingerprint"])
	}
}

// A container that references a valid UID whose object is NOT a BackgroundItem
// (here uid(8), the container's own NSUUID identifier) must surface that
// dangling reference as a record rather than dropping it.
func TestBTMLoginItemsDanglingInternalReference(t *testing.T) {
	home := t.TempDir()
	if err := writeBTMDocument(home, fixtureBTMDocument(fixtureOptions{
		AllContainerRefs: []any{uid(7)},
		InternalRefs:     []any{uid(8)}, // obj 8 is an NSUUID, not a BackgroundItem
	})); err != nil {
		t.Fatalf("write dangling fixture: %v", err)
	}
	setBTMLegacyHomeFixture(t, home)

	recs, err := collectBTM(t, t.Context())
	if err != nil {
		t.Fatalf("collect dangling fixture: %v", err)
	}

	var refRec *types.Record
	for i := range recs {
		if recs[i].Data["record_kind"] == btmLoginItemKindReference {
			refRec = &recs[i]
			break
		}
	}
	if refRec == nil {
		t.Fatalf("expected an unresolved_reference record, got %d records: %#v", len(recs), recs)
	}
	if refRec.Data["referenced_item_uid"] != 8 {
		t.Errorf("referenced_item_uid = %#v, want 8", refRec.Data["referenced_item_uid"])
	}
	if refRec.Data["source_mismatch_reason"] == nil {
		t.Errorf("expected source_mismatch_reason, got %#v", refRec.Data)
	}
	if refRec.Data["referenced_object"] == nil {
		t.Errorf("expected raw referenced_object snapshot to be preserved")
	}
	// The unreferenced BackgroundItem (obj 10) must still surface as an item.
	var sawItem bool
	for i := range recs {
		if recs[i].Data["record_kind"] == btmLoginItemKindItem {
			sawItem = true
		}
	}
	if !sawItem {
		t.Errorf("expected the unreferenced BackgroundItem to surface as an item record")
	}
}

func writeFixtureBTM(home string) error {
	return writeFixtureBTMWithUserElection(home, 0)
}

func writeFixtureBTMWithUserElection(home string, userElection int) error {
	return writeBTMDocument(home, fixtureBTMDocument(fixtureOptions{
		UserElection:     userElection,
		AllContainerRefs: []any{uid(7)},
		InternalRefs:     []any{uid(10)},
	}))
}

type fixtureOptions struct {
	UserElection     int
	AllContainerRefs []any
	InternalRefs     []any
}

func fixtureBTMDocument(opts fixtureOptions) map[string]any {
	containerID := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	itemID := uuid.MustParse("99999999-aaaa-bbbb-cccc-dddddddddddd")
	if opts.AllContainerRefs == nil {
		opts.AllContainerRefs = []any{uid(7)}
	}
	if opts.InternalRefs == nil {
		opts.InternalRefs = []any{uid(10)}
	}

	objects := []any{
		"$null", // 0
		map[string]any{"NS.keys": []any{uid(2), uid(3)}, "NS.objects": []any{uid(4), uid(5)}}, // 1
		"version",                               // 2
		"backgroundItems",                       // 3
		2,                                       // 4
		map[string]any{"allContainers": uid(6)}, // 5
		map[string]any{"NS.objects": opts.AllContainerRefs}, // 6
		map[string]any{
			"$class":        uid(14),
			"identifier":    uid(8),
			"userElection":  opts.UserElection,
			"internalItems": uid(9),
		}, // 7
		map[string]any{"NS.uuidbytes": containerID[:]},  // 8
		map[string]any{"NS.objects": opts.InternalRefs}, // 9
		map[string]any{
			"$class":     uid(15),
			"identifier": uid(11),
			"type":       2,
			"bookmark":   uid(12),
		}, // 10
		map[string]any{"NS.uuidbytes": itemID[:]},                                                                          // 11
		map[string]any{"$class": uid(16), "data": uid(13), "identifier": uid(11)},                                          // 12
		[]byte("book;meta;/Applications/TestApp.app;/Applications/TestApp.app/Contents/Library/LoginItems/TestHelper.app"), // 13
		map[string]any{"$classname": "BackgroundItemContainer"},                                                            // 14
		map[string]any{"$classname": "BackgroundItem"},                                                                     // 15
		map[string]any{"$classname": "Bookmark"},                                                                           // 16
	}

	return map[string]any{
		"$archiver": "NSKeyedArchiver",
		"$version":  100000,
		"$objects":  objects,
		"$top": map[string]any{
			"root": uid(1),
		},
	}
}

func writeBTMDocument(home string, doc map[string]any) error {
	path := btmFixturePath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := plist.NewEncoder(f).Encode(doc); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func btmFixturePath(home string) string {
	return filepath.Join(home, "Library", "Application Support", "com.apple.backgroundtaskmanagementagent", "backgrounditems.btm")
}

func uid(v uint64) plist.UID { return plist.UID(v) }

// =============================================================================
// Modern system store (Storage / ItemRecord) tests use synthetic user UUIDs.
// =============================================================================

func TestBTMSystemStoreCollect(t *testing.T) {
	dir := t.TempDir()
	const userUUID = "00000000-0000-4000-8000-000000000105"
	if err := writeFixtureModernBTM(dir, userUUID, 3, 2); err != nil { // disp=enabled(0x1)|allowed(0x2), type=app(0x2)
		t.Fatalf("writeFixtureModernBTM failed: %v", err)
	}
	setBTMSystemStoreFixtures(t, dir)

	// Stub the dscl-backed username resolver so the test is hermetic.
	origResolver := btmUserNameResolver
	btmUserNameResolver = func(context.Context) (map[string]string, error) {
		return map[string]string{userUUID: "alice"}, nil
	}
	defer func() { btmUserNameResolver = origResolver }()

	recs, err := collectBTM(t, t.Context())
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	recs = btmWithoutStoreRecord(t, recs)
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}
	rec := recs[0]

	type kv struct {
		key  string
		want any
	}
	checks := []kv{
		{"source_type", string(btmLoginItemSourceBTMSystemStore)},
		{"record_kind", btmLoginItemKindItem},
		{"path", "/Applications/Example.app"},
		{"name", "TestModernHelper"},
		{"item_type", int64(2)},
		{"disposition", int64(3)},
		{"enabled", true},
		{"enabled_state", "enabled"},
		{"autorun", true},
		{"enabled_source", "btm_disposition"},
		{"team_id", "TEAMID1234"},
		{"team_id_source", "btm_record"},
		{"bundle_identifier", "com.example.helper"},
		{"developer_name", "Example Dev"},
		{"container", "Example Container"},
		{"btm_user_uuid", userUUID},
		{"btm_user_scope", "user"},
		{"btm_store_version", "16"},
		{"btm_schema_version", int64(16)},
		{"btm_item_class", "ItemRecord"},
		{"item_id", "99999999-aaaa-bbbb-cccc-dddddddddddd"},
	}
	for _, c := range checks {
		if got := rec.Data[c.key]; got != c.want {
			t.Errorf("data[%q] = %#v, want %#v", c.key, got, c.want)
		}
	}
	if rec.Username != "alice" {
		t.Errorf("username = %q, want alice", rec.Username)
	}
	if df, _ := rec.Data["disposition_flags"].([]string); len(df) != 2 || df[0] != "enabled" || df[1] != "allowed" {
		t.Errorf("disposition_flags = %#v, want [enabled allowed]", rec.Data["disposition_flags"])
	}
	if tf, _ := rec.Data["type_flags"].([]string); len(tf) != 1 || tf[0] != "app" {
		t.Errorf("type_flags = %#v, want [app]", rec.Data["type_flags"])
	}
	if rec.Data["match_fingerprint"] != "item=99999999-aaaa-bbbb-cccc-dddddddddddd" {
		t.Errorf("match_fingerprint = %#v", rec.Data["match_fingerprint"])
	}
	if _, ok := rec.Data["source_home"]; ok {
		t.Errorf("source_home should be absent for system-store records, got %#v", rec.Data["source_home"])
	}
}

func TestBTMSystemStoreDisabledAndScope(t *testing.T) {
	dir := t.TempDir()
	// disp=2 (allowed but not enabled) => disabled. Root's synthetic UUID => system scope.
	const rootUUID = "FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000"
	if err := writeFixtureModernBTM(dir, rootUUID, 2, 0x10008); err != nil { // disp=allowed(0x2), type=legacy(0x10000)|agent(0x8)
		t.Fatalf("writeFixtureModernBTM failed: %v", err)
	}
	setBTMSystemStoreFixtures(t, dir)
	origResolver := btmUserNameResolver
	btmUserNameResolver = func(context.Context) (map[string]string, error) {
		return map[string]string{rootUUID: "root"}, nil
	}
	defer func() { btmUserNameResolver = origResolver }()

	recs, err := collectBTM(t, t.Context())
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	recs = btmWithoutStoreRecord(t, recs)
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}
	rec := recs[0]
	if enabled, ok := rec.Data["enabled"].(bool); !ok || enabled {
		t.Errorf("expected enabled=false, got %#v", rec.Data["enabled"])
	}
	if rec.Data["enabled_state"] != "disabled" {
		t.Errorf("enabled_state = %#v, want disabled", rec.Data["enabled_state"])
	}
	if rec.Data["btm_user_scope"] != "system" {
		t.Errorf("btm_user_scope = %#v, want system", rec.Data["btm_user_scope"])
	}
	// Order matches btmTypeFlagNames declaration: agent (0x8) before legacy (0x10000).
	if tf, _ := rec.Data["type_flags"].([]string); len(tf) != 2 || tf[0] != "agent" || tf[1] != "legacy" {
		t.Errorf("type_flags = %#v, want [agent legacy]", rec.Data["type_flags"])
	}
}

// A non-object member in a user bucket (here a bare string) must surface as an
// unresolved_reference record rather than being silently dropped.
func TestBTMSystemStoreSurfacesNonObjectBucketMember(t *testing.T) {
	dir := t.TempDir()
	const userUUID = "00000000-0000-4000-8000-000000000105"
	if err := writeFixtureModernBTM(dir, userUUID, 3, 2, "junk-scalar-member"); err != nil {
		t.Fatalf("writeFixtureModernBTM failed: %v", err)
	}
	setBTMSystemStoreFixtures(t, dir)
	origResolver := btmUserNameResolver
	btmUserNameResolver = func(context.Context) (map[string]string, error) {
		return map[string]string{userUUID: "alice"}, nil
	}
	defer func() { btmUserNameResolver = origResolver }()

	recs, err := collectBTM(t, t.Context())
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}

	var item, anomaly int
	var anomalyRec *types.Record
	for i := range recs {
		switch recs[i].Data["record_kind"] {
		case btmLoginItemKindItem:
			item++
		case btmLoginItemKindReference:
			anomaly++
			anomalyRec = &recs[i]
		}
	}
	if item != 1 {
		t.Errorf("expected 1 item record, got %d", item)
	}
	if anomaly != 1 || anomalyRec == nil {
		t.Fatalf("expected 1 unresolved_reference record, got %d (recs=%d)", anomaly, len(recs))
	}
	if anomalyRec.Data["source_mismatch_reason"] == nil {
		t.Errorf("expected source_mismatch_reason on anomaly record")
	}
	if anomalyRec.Data["referenced_object"] == nil {
		t.Errorf("expected referenced_object snapshot on anomaly record")
	}
	if anomalyRec.Data["btm_user_uuid"] != userUUID {
		t.Errorf("btm_user_uuid = %#v, want %q", anomalyRec.Data["btm_user_uuid"], userUUID)
	}
}

func TestBTMUserScope(t *testing.T) {
	cases := []struct {
		uuid, name, want string
	}{
		{"FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000", "root", "system"},
		{"FFFFEEEE-DDDD-CCCC-BBBB-AAAAFFFFFFFF", "", "all_users"},
		{"FFFFEEEE-DDDD-CCCC-BBBB-AAAAFFFFFFFE", "", "nobody"},
		{"FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000064", "", "synthetic"},
		{"00000000-0000-4000-8000-000000000105", "alice", "user"},
		{"00000000-0000-4000-8000-000000000105", "", "unknown"},
	}
	for _, tc := range cases {
		if got := btmUserScope(tc.uuid, tc.name); got != tc.want {
			t.Errorf("btmUserScope(%q, %q) = %q, want %q", tc.uuid, tc.name, got, tc.want)
		}
	}
}

func TestDecodeBitFlagsSurfacesUnknownBits(t *testing.T) {
	// A future macOS adding type bit 0x100000 must not be silently dropped.
	got := decodeBTMTypeFlags(0x2 | 0x100000)
	if len(got) != 2 || got[0] != "app" || got[1] != "unknown_0x100000" {
		t.Fatalf("decodeBTMTypeFlags = %#v, want [app unknown_0x100000]", got)
	}
	if df := decodeBTMDispositionFlags(0x1 | 0x40); len(df) != 2 || df[0] != "enabled" || df[1] != "unknown_0x40" {
		t.Fatalf("decodeBTMDispositionFlags = %#v, want [enabled unknown_0x40]", df)
	}
	if none := decodeBTMTypeFlags(0); none != nil {
		t.Fatalf("decodeBTMTypeFlags(0) = %#v, want nil", none)
	}
	// nilToEmptySlice ensures zero-flag values emit [] in JSON, not null.
	if got := nilToEmptySlice(decodeBTMTypeFlags(0)); got == nil || len(got) != 0 {
		t.Fatalf("nilToEmptySlice(decodeBTMTypeFlags(0)) = %#v, want empty non-nil slice", got)
	}
}

func TestChoosePrimaryBookmarkPath(t *testing.T) {
	cases := []struct {
		name  string
		paths []string
		want  string
	}{
		{
			name:  "deepest_app_wins_not_last",
			paths: []string{"/Applications/Foo.app/Contents/Library/LoginItems/Helper.app", "/Applications/Foo.app"},
			want:  "/Applications/Foo.app/Contents/Library/LoginItems/Helper.app",
		},
		{
			name:  "last_app_is_also_longest",
			paths: []string{"/Applications/Foo.app", "/Applications/Foo.app/Contents/Library/LoginItems/Helper.app"},
			want:  "/Applications/Foo.app/Contents/Library/LoginItems/Helper.app",
		},
		{
			name:  "no_app_returns_first",
			paths: []string{"/private/tmp/helper", "/usr/local/bin/tool"},
			want:  "/private/tmp/helper",
		},
		{
			name:  "empty_paths",
			paths: nil,
			want:  "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := choosePrimaryBookmarkPath(tc.paths); got != tc.want {
				t.Errorf("choosePrimaryBookmarkPath(%v) = %q, want %q", tc.paths, got, tc.want)
			}
		})
	}
}

func TestPathFromFileURL(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"file:///Applications/Example.app/", "/Applications/Example.app"},
		{"file:///Applications/Foo%20Bar.app", "/Applications/Foo Bar.app"},
		{"/Applications/Already/A/Path", "/Applications/Already/A/Path"},
		{"", ""},
		{"file:///", "/"},
		// Non-filesystem inputs must be rejected so they can't become data.path.
		{"com.example.helper", ""},    // bundle identifier
		{"16.us.zoom.ZoomDaemon", ""}, // bundle identifier
		{"relative/path", ""},         // relative path
		{"file://not-absolute", ""},   // file URL with non-absolute path
	}
	for _, tc := range cases {
		if got := pathFromFileURL(tc.in); got != tc.want {
			t.Errorf("pathFromFileURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFirstFilesystemPath(t *testing.T) {
	// Bundle identifiers are skipped; the first real absolute path wins.
	got := firstFilesystemPath([]string{"com.jamf.management.enroll", "/Applications/Jamf.app", "/other"})
	if got != "/Applications/Jamf.app" {
		t.Errorf("firstFilesystemPath = %q, want /Applications/Jamf.app", got)
	}
	if got := firstFilesystemPath([]string{"com.example.a", "com.example.b"}); got != "" {
		t.Errorf("firstFilesystemPath(bundle ids only) = %q, want \"\"", got)
	}
	if got := firstFilesystemPath(nil); got != "" {
		t.Errorf("firstFilesystemPath(nil) = %q, want \"\"", got)
	}
}

func writeFixtureModernBTM(dir, userUUID string, disposition, itemType int64, extraBucketMembers ...any) error {
	itemID := uuid.MustParse("99999999-aaaa-bbbb-cccc-dddddddddddd")
	bucketMembers := append([]any{uid(5)}, extraBucketMembers...)
	objects := []any{
		"$null", // 0
		map[string]any{"$class": uid(15), "itemsByUserIdentifier": uid(2)},                       // 1 Storage
		map[string]any{"$class": uid(16), "NS.keys": []any{uid(3)}, "NS.objects": []any{uid(4)}}, // 2 NSDictionary
		userUUID, // 3
		map[string]any{"$class": uid(17), "NS.objects": bucketMembers}, // 4 NSArray
		map[string]any{ // 5 ItemRecord
			"$class":           uid(18),
			"uuid":             uid(6),
			"name":             uid(7),
			"type":             itemType,
			"disposition":      disposition,
			"url":              uid(8),
			"teamIdentifier":   uid(9),
			"bundleIdentifier": uid(10),
			"developerName":    uid(11),
			"container":        uid(14),
		},
		map[string]any{"NS.uuidbytes": itemID[:]},                 // 6
		"TestModernHelper",                                        // 7
		map[string]any{"NS.relative": uid(12), "NS.base": uid(0)}, // 8 NSURL
		"TEAMID1234",                                   // 9
		"com.example.helper",                           // 10
		"Example Dev",                                  // 11
		"file:///Applications/Example.app",             // 12
		"unused",                                       // 13
		"Example Container",                            // 14
		map[string]any{"$classname": "Storage"},        // 15
		map[string]any{"$classname": "NSDictionary"},   // 16
		map[string]any{"$classname": "NSMutableArray"}, // 17
		map[string]any{"$classname": "ItemRecord"},     // 18
	}
	doc := map[string]any{
		"$archiver": "NSKeyedArchiver",
		"$version":  100000,
		"$objects":  objects,
		"$top": map[string]any{
			"store":   uid(1),
			"version": 16,
		},
	}
	path := filepath.Join(dir, "BackgroundItems-v16.btm")
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := plist.NewEncoder(f).Encode(doc); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Each failed discovery source (dscl, /Users) is one collection_error
// record (OUT-7) and one source_errors entry. A cancelled run returns its
// cause, never a dscl failure.
func TestBTMLoginItemsSurfacesDsclFailure(t *testing.T) {
	original := btmLoginItemTargetsResolver
	t.Cleanup(func() { btmLoginItemTargetsResolver = original })
	btmLoginItemTargetsResolver = func(context.Context) ([]btmLoginItemTarget, []dsclDiscoveryIssue) {
		return nil, []dsclDiscoveryIssue{
			{Reason: "dscl_exec_failed", ParseError: "exit status 1"},
			{Reason: "missing_home"},
			{Home: "/Users", Reason: "users_dir_unreadable", ParseError: "permission denied"},
		}
	}
	recs, status, err := collectBTMWithStatus(t, t.Context())
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if want := map[string]string{"dscl": "exec: exit status 1", "/Users": "list: permission denied"}; !reflect.DeepEqual(status.Data["source_errors"], want) {
		t.Errorf("status source_errors = %v, want %v", status.Data["source_errors"], want)
	}
	if status.Data["accounts_excluded"] != 1 {
		t.Errorf("status accounts_excluded = %v, want 1", status.Data["accounts_excluded"])
	}
	var got []map[string]any
	for _, rec := range recs {
		got = append(got, rec.Data)
	}
	want := []map[string]any{
		{"record_kind": "collection_error", "source": "/Users", "path": "/Users", "error": "list: permission denied"},
		{"record_kind": "collection_error", "source": "dscl", "error": "exec: exit status 1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("records = %v, want %v", got, want)
	}

	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("fixture cancellation cause")
	btmLoginItemTargetsResolver = func(context.Context) ([]btmLoginItemTarget, []dsclDiscoveryIssue) {
		cancel(cause) // cancelled while dscl runs
		return nil, []dsclDiscoveryIssue{{Reason: "dscl_exec_failed", ParseError: "signal: killed"}}
	}
	recs, err = collectBTM(t, ctx)
	if !errors.Is(err, cause) || len(recs) != 0 {
		t.Fatalf("cancelled collect = %+v, %v; want no record and the cause", recs, err)
	}
}

// The legacy per-user store is named by the directory service's account
// name only; a home with no account record names no user (ACQ-6), and its
// records do not fall back to the store owner's name.
func TestBTMLoginItemsHomeAttribution(t *testing.T) {
	base := t.TempDir()
	listed := filepath.Join(base, "listed")
	departed := filepath.Join(base, "departed")
	setHomeDiscoveryFixture(t, []userHome{{Home: listed, UID: 501, Username: "alice"}}, nil, func() []userHome {
		return []userHome{{Home: departed, UID: 502}}
	})
	targets, issues := btmLoginItemTargetsResolver(t.Context())
	users := map[string]string{}
	for _, target := range targets {
		if target.Kind == btmLoginItemSourceBTMUserFile {
			users[target.Home] = target.Username
		}
	}
	if want := map[string]string{listed: "alice", departed: ""}; !reflect.DeepEqual(users, want) {
		t.Errorf("legacy store users = %v, want %v", users, want)
	}
	if want := []dsclDiscoveryIssue{{Home: departed, UIDRaw: "502", Reason: "home_without_account"}}; !reflect.DeepEqual(issues, want) {
		t.Errorf("issues = %+v, want %+v", issues, want)
	}

	if err := writeFixtureBTM(departed); err != nil {
		t.Fatalf("writeFixtureBTM: %v", err)
	}
	setBTMLoginItemTargets(t, btmLoginItemTarget{Home: departed, BTMPath: filepath.Join(departed, btmLoginItemsRelPath), Kind: btmLoginItemSourceBTMUserFile})
	recs, err := collectBTM(t, t.Context())
	if err != nil || len(recs) == 0 {
		t.Fatalf("collect: %v, %d records", err, len(recs))
	}
	for _, rec := range recs {
		if rec.Username != "" {
			t.Errorf("record %q Username = %q, want empty for a home with no account", rec.SourcePath, rec.Username)
		}
	}
}

// assertBTMUnreadStoreRecord checks that recs is one file record for path
// with the Lstat metadata, evidence_partial and no store content (R18).
func assertBTMUnreadStoreRecord(t *testing.T, recs []types.Record, path, wantIssue string) {
	t.Helper()
	if len(recs) != 1 {
		t.Fatalf("records = %#v, want one file record", recs)
	}
	data := recs[0].Data
	if data["record_kind"] != btmLoginItemKindFile || data["path"] != path {
		t.Fatalf("record = %#v, want a file record for %s", data, path)
	}
	// A symbolic link is not followed by design: its metadata is the
	// evidence, so the record is complete, as in tal_apps_relaunch.
	if wantPartial := wantIssue != "symbolic_link"; data["evidence_partial"] != wantPartial && (wantPartial || data["evidence_partial"] != nil) {
		t.Errorf("evidence_partial = %#v, want %v", data["evidence_partial"], wantPartial)
	}
	if _, ok := data["file"].(map[string]any); !ok {
		t.Errorf("file = %#v, want the Lstat metadata", data["file"])
	}
	if text, _ := data["read_error"].(string); text == "" {
		t.Errorf("read_error = %#v, want the reason", data["read_error"])
	}
	for _, key := range []string{"raw_btm_base64", "raw_btm_sha1", "parse_error"} {
		if _, ok := data[key]; ok {
			t.Errorf("%s = present, want absent (no content read)", key)
		}
	}
	issues, _ := data["integrity_issues"].([]string)
	if wantIssue == "" {
		if len(issues) != 0 {
			t.Errorf("integrity_issues = %#v, want absent", issues)
		}
	} else if !slices.Contains(issues, wantIssue) {
		t.Errorf("integrity_issues = %#v, want %q", issues, wantIssue)
	}
}

// collectBTMWithTimeout runs the module and fails the test when the run
// does not finish, for example when a read blocks on a FIFO.
func collectBTMWithTimeout(t *testing.T) ([]types.Record, types.Record) {
	t.Helper()
	type result struct {
		recs []types.Record
		err  error
	}
	done := make(chan result, 1)
	go func() {
		recs, err := collectSystemTestModule(t.Context(), btmLoginItemsModule{}, nil)
		done <- result{recs, err}
	}()
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("collect: %v", res.err)
		}
		if verr := statustest.Validate(res.recs); verr != nil {
			t.Fatalf("status record: %v", verr)
		}
		return res.recs[:len(res.recs)-1], res.recs[len(res.recs)-1]
	case <-time.After(10 * time.Second):
		t.Fatal("collect did not finish: the store read blocked")
		return nil, types.Record{}
	}
}

// A per-user store that is a symbolic link to another store is not
// followed (R18): the file record keeps the link metadata only.
func TestBTMLoginItemsSymlinkStoreNotFollowed(t *testing.T) {
	other := t.TempDir()
	if err := writeFixtureBTM(other); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	path := btmFixturePath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(btmFixturePath(other), path); err != nil {
		t.Fatal(err)
	}
	setBTMLegacyHomeFixture(t, home)

	recs, status := collectBTMWithTimeout(t)
	assertBTMUnreadStoreRecord(t, recs, path, "symbolic_link")
	// The link counts in symlinks_excluded. It is not an issue and does not
	// set partial.
	if status.Data["partial"] != false || status.Data["symlinks_excluded"] != 1 || status.Data["source_issue_count"] != 0 {
		t.Errorf("status = %#v, want partial false, symlinks_excluded 1 and no issue", status.Data)
	}
	if _, ok := status.Data["source_errors"]; ok {
		t.Errorf("source_errors = %#v, want absent", status.Data["source_errors"])
	}
}

// A per-user store that is a FIFO is not read (R18): the read does not
// block, and the file record keeps the metadata only.
func TestBTMLoginItemsFIFOStoreNotRead(t *testing.T) {
	home := t.TempDir()
	path := btmFixturePath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Fatal(err)
	}
	setBTMLegacyHomeFixture(t, home)

	recs, _ := collectBTMWithTimeout(t)
	assertBTMUnreadStoreRecord(t, recs, path, "non_regular_file")
}

// A large per-user store is read whole: a store that does not decode keeps
// all of its bytes on its file record, with no prefix and no truncation.
func TestBTMLoginItemsLargeStoreReadWhole(t *testing.T) {
	home := t.TempDir()
	path := btmFixturePath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	content := bytes.Repeat([]byte{'x'}, 8<<20+1)
	copy(content, "bplist00 large store")
	content[len(content)-1] = 0xff
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	setBTMLegacyHomeFixture(t, home)

	recs, status := collectBTMWithTimeout(t)
	if len(recs) != 1 {
		t.Fatalf("records = %#v, want one file record", recs)
	}
	if status.Data["partial"] != false || status.Data["stores_unparsed_count"] != 1 {
		t.Errorf("status partial/stores_unparsed_count = %v/%v, want false/1", status.Data["partial"], status.Data["stores_unparsed_count"])
	}
	data := recs[0].Data
	if data["record_kind"] != btmLoginItemKindFile || data["path"] != path {
		t.Fatalf("record = %#v, want a file record for %s", data, path)
	}
	if data["raw_btm_base64"] != base64.StdEncoding.EncodeToString(content) || data["raw_btm_sha1"] != sha1Sum(content) {
		t.Fatal("raw_btm_base64 or raw_btm_sha1 is not of the whole store")
	}
	for _, key := range []string{"raw_btm_truncated", "raw_btm_prefix_base64", "raw_btm_original_size", "skip_reason", "evidence_partial"} {
		if _, ok := data[key]; ok {
			t.Errorf("%s = present, want absent", key)
		}
	}
}

// writeBTMStoreFixture writes data to a store file and returns its path and
// its Lstat baseline.
func writeBTMStoreFixture(t *testing.T, name string, data []byte) (string, os.FileInfo) {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, fi
}

// A stale Lstat baseline of another file gives opened_file_mismatch.
func TestReadBTMStoreOpenedFileMismatch(t *testing.T) {
	path, _ := writeBTMStoreFixture(t, "BackgroundItems-v4.btm", []byte("bplist00"))
	_, other := writeBTMStoreFixture(t, "other.btm", []byte("bplist00"))
	_, err := readBTMStore(path, other)
	var notRead *btmStoreNotReadError
	if !errors.As(err, &notRead) || notRead.Issue != "opened_file_mismatch" {
		t.Fatalf("readBTMStore() error = %v, want opened_file_mismatch", err)
	}
}

// An empty home gives one completed status record. A sink failure on the
// status record stops the run with that error.
func TestStatusContractBTMLoginItems(t *testing.T) {
	setBTMLegacyHomeFixture(t, t.TempDir())
	statustest.Completed(t, "btm_login_items", btmLoginItemsModule{}, newSystemTestRun(btmLoginItemsModule{}, nil))
	statustest.SinkFailure(t, btmLoginItemsModule{}, newSystemTestRun(btmLoginItemsModule{}, nil), 1)
}

// collectBTM runs the module, checks its status record and returns the
// records before the status record.
func collectBTM(t *testing.T, ctx context.Context) ([]types.Record, error) {
	t.Helper()
	recs, _, err := collectBTMWithStatus(t, ctx)
	return recs, err
}

// collectBTMWithStatus runs the module, checks its status record and
// returns the records before the status record and the status record.
func collectBTMWithStatus(t *testing.T, ctx context.Context) ([]types.Record, types.Record, error) {
	t.Helper()
	recs, err := collectSystemTestModule(ctx, btmLoginItemsModule{}, nil)
	if verr := statustest.Validate(recs); verr != nil {
		t.Fatalf("status record: %v", verr)
	}
	return recs[:len(recs)-1], recs[len(recs)-1], err
}

// The status record counts the stores and the records. An absent store is
// excluded (an excluded_entry record, R6). A store that does not parse keeps
// its raw bytes in the file record, so it counts in stores_unparsed_count
// and adds no issue (R4). A failed GeneratedUID lookup is enrichment.
func TestBTMLoginItemsStatusCounters(t *testing.T) {
	absent, corrupt := t.TempDir(), t.TempDir()
	corruptPath := btmFixturePath(corrupt)
	if err := os.MkdirAll(filepath.Dir(corruptPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corruptPath, []byte("not a plist"), 0o644); err != nil {
		t.Fatal(err)
	}
	store := t.TempDir()
	if err := writeFixtureModernBTM(store, "00000000-0000-4000-8000-000000000105", 3, 2); err != nil {
		t.Fatal(err)
	}
	matches, err := filepath.Glob(filepath.Join(store, "BackgroundItems-v*.btm"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("system store fixture = %v, %v", matches, err)
	}
	setBTMLoginItemTargets(t,
		btmLoginItemTarget{Home: absent, BTMPath: btmFixturePath(absent), Kind: btmLoginItemSourceBTMUserFile},
		btmLoginItemTarget{Home: corrupt, BTMPath: corruptPath, Kind: btmLoginItemSourceBTMUserFile},
		btmLoginItemTarget{BTMPath: matches[0], Kind: btmLoginItemSourceBTMSystemStore, StoreVersion: btmStoreVersionFromPath(matches[0])},
	)
	original := btmUserNameResolver
	t.Cleanup(func() { btmUserNameResolver = original })
	btmUserNameResolver = func(context.Context) (map[string]string, error) {
		return nil, errors.New("exit status 1")
	}

	recs, status, err := collectBTMWithStatus(t, t.Context())
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	want := map[string]any{
		"stores_count": 3, "stores_excluded": 1, "stores_unparsed_count": 1,
		"items_emitted": 1, "files_emitted": 2, "containers_emitted": 0, "unresolved_references_emitted": 0,
		"partial": false, "termination": "completed",
	}
	for key, value := range want {
		if status.Data[key] != value {
			t.Errorf("status %s = %#v, want %#v", key, status.Data[key], value)
		}
	}
	wantText := "dscl list GeneratedUID: exit status 1"
	if _, present := status.Data["source_errors"]; present {
		t.Errorf("source_errors = %v, want none for enrichment", status.Data["source_errors"])
	}
	wantIssues := []map[string]any{{"kind": "enrichment", "path": "", "error": wantText}}
	if !reflect.DeepEqual(status.Data["source_issues"], wantIssues) {
		t.Errorf("source_issues = %v, want %v", status.Data["source_issues"], wantIssues)
	}
	var errorRecords, excludedRecords int
	for _, rec := range recs {
		switch rec.Data["record_kind"] {
		case "collection_error":
			errorRecords++
		case "excluded_entry":
			excludedRecords++
			if rec.Data["path"] != btmFixturePath(absent) {
				t.Errorf("excluded_entry = %v, want the absent store", rec.Data)
			}
		case btmLoginItemKindFile:
			if rec.SourcePath == corruptPath && (rec.Data["raw_btm_base64"] == nil || rec.Data["evidence_partial"] != nil) {
				t.Errorf("corrupt store record = %v, want raw_btm_base64 and no evidence_partial", rec.Data)
			}
		}
	}
	if errorRecords != 0 || excludedRecords != 1 {
		t.Errorf("collection_error records = %d, excluded_entry records = %d, want 0 and 1", errorRecords, excludedRecords)
	}
}

// A store that becomes a symbolic link after the caller's Lstat is not a
// link by design. It gives opened_file_mismatch, so the record keeps
// evidence_partial (R18).
func TestReadBTMStoreSymlinkAfterLstatIsMismatch(t *testing.T) {
	path, baseline := writeBTMStoreFixture(t, "BackgroundItems-v4.btm", []byte("bplist00"))
	target, _ := writeBTMStoreFixture(t, "target.btm", []byte("bplist00"))
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	raw, err := readBTMStore(path, baseline)
	var notRead *btmStoreNotReadError
	if !errors.As(err, &notRead) || notRead.Issue != "opened_file_mismatch" {
		t.Fatalf("readBTMStore() error = %v, want opened_file_mismatch", err)
	}
	if raw != nil {
		t.Fatalf("readBTMStore() raw = %q, want nil", raw)
	}
	rec := buildBTMUnreadStoreRecord(btmLoginItemTarget{BTMPath: path}, fileMetadata{}, time.Time{}, "", notRead)
	if rec.Data["evidence_partial"] != true {
		t.Fatalf("evidence_partial = %v, want true", rec.Data["evidence_partial"])
	}
}

// A read error after some bytes keeps those bytes on the failed source
// (R16). The error is still a read failure.
func TestCheckBTMStoreReadKeepsPrefixOnReadError(t *testing.T) {
	path, baseline := writeBTMStoreFixture(t, "BackgroundItems-v4.btm", []byte("bplist00"))
	prefix := []byte("bplist")
	_, err := checkBTMStoreRead(path, baseline, prefix, baseline, &os.PathError{Op: "read", Path: path, Err: syscall.EIO})
	var readErr *btmStoreReadError
	if !errors.As(err, &readErr) || !bytes.Equal(readErr.Prefix, prefix) || !errors.Is(err, syscall.EIO) {
		t.Fatalf("checkBTMStoreRead() error = %#v, want *btmStoreReadError with the prefix and EIO", err)
	}
	failure := btmStoreFailure(btmLoginItemTarget{BTMPath: path}, "read", err, nil)
	if got := failure.Fields["raw_btm_prefix_base64"]; got != base64.StdEncoding.EncodeToString(prefix) {
		t.Fatalf("raw_btm_prefix_base64 = %v", got)
	}
	if got := failure.Fields["raw_btm_prefix_sha1"]; got != sha1Sum(prefix) {
		t.Fatalf("raw_btm_prefix_sha1 = %v", got)
	}
	if failure.Fields["raw_btm_truncated"] != true {
		t.Fatalf("raw_btm_truncated = %v, want true", failure.Fields["raw_btm_truncated"])
	}
}

// A store that changes after the caller's Lstat is mapped to an integrity
// result, not followed and not a plain read failure (R18, BOUNDS).
func TestReadBTMStoreChangeAfterLstat(t *testing.T) {
	t.Run("fifo", func(t *testing.T) {
		path, baseline := writeBTMStoreFixture(t, "BackgroundItems-v4.btm", []byte("bplist00"))
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
		// The FIFO is a replacement of the file of the baseline.
		_, err := readBTMStore(path, baseline)
		var notRead *btmStoreNotReadError
		if !errors.As(err, &notRead) || notRead.Issue != "opened_file_mismatch" {
			t.Fatalf("readBTMStore() error = %v, want opened_file_mismatch", err)
		}
	})
	t.Run("growth after lstat", func(t *testing.T) {
		path, baseline := writeBTMStoreFixture(t, "BackgroundItems-v4.btm", []byte("bplist00"))
		grown := bytes.Repeat([]byte{'a'}, 8<<20+1)
		if err := os.WriteFile(path, grown, 0o600); err != nil {
			t.Fatal(err)
		}
		raw, err := readBTMStore(path, baseline)
		if err != nil || !bytes.Equal(raw, grown) {
			t.Fatalf("readBTMStore() = %d bytes, %v, want all %d bytes", len(raw), err, len(grown))
		}
	})
}

// A read that failed on a file that is not the file of the baseline keeps
// no prefix: it is opened_file_mismatch (R16, R18).
func TestCheckBTMStoreReadMismatchOnReadError(t *testing.T) {
	path, baseline := writeBTMStoreFixture(t, "BackgroundItems-v4.btm", []byte("bplist00"))
	_, other := writeBTMStoreFixture(t, "other.btm", []byte("bplist00"))
	raw, err := checkBTMStoreRead(path, baseline, []byte("bplist"), other, &os.PathError{Op: "read", Path: path, Err: syscall.EIO})
	var notRead *btmStoreNotReadError
	if !errors.As(err, &notRead) || notRead.Issue != "opened_file_mismatch" || raw != nil {
		t.Fatalf("checkBTMStoreRead() = %q, %v, want opened_file_mismatch with no bytes", raw, err)
	}
}

// A symbolic link that changes during the Readlink of the open is
// opened_file_mismatch, not a plain read failure.
func TestCheckBTMStoreReadLinkChangedIsMismatch(t *testing.T) {
	path, baseline := writeBTMStoreFixture(t, "BackgroundItems-v4.btm", []byte("bplist00"))
	changed := &os.PathError{Op: "readlink", Path: path, Err: safefile.ErrLinkChanged}
	_, err := checkBTMStoreRead(path, baseline, nil, nil, changed)
	var notRead *btmStoreNotReadError
	if !errors.As(err, &notRead) || notRead.Issue != "opened_file_mismatch" {
		t.Fatalf("checkBTMStoreRead() error = %v, want opened_file_mismatch", err)
	}
}

// A symbolic link store that another link replaces after the Lstat does not
// give the target of the new link. The file record is opened_file_mismatch.
func TestBTMStoreSymlinkReplacedAfterLstat(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "BackgroundItems-v4.btm")
	if err := os.Symlink("first", path); err != nil {
		t.Fatal(err)
	}
	baseline, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("second", path); err != nil {
		t.Fatal(err)
	}
	meta := buildFileMetadata(path, baseline)
	if meta.Symlink != "" {
		t.Fatalf("buildFileMetadata() symlink target = %q, want none for a replaced link", meta.Symlink)
	}

	meta, raw, readErr := readBTMStoreWithMetadata(path, baseline)
	var notRead *btmStoreNotReadError
	if !errors.As(readErr, &notRead) || notRead.Issue != "opened_file_mismatch" || meta.Symlink != "" || raw != nil {
		t.Fatalf("readBTMStoreWithMetadata() = %+v, %q, %v, want opened_file_mismatch and no target", meta, raw, readErr)
	}

}

// A store that Kangal read in full gets its SHA-1 in the file object, so a
// search on file.sha1 finds it as in other modules. A store that was not
// read gets no sha1.
func TestReadBTMStoreWithMetadataSetsFileSHA1(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "BackgroundItems-v4.btm")
	content := []byte("btm store content")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	meta, raw, err := readBTMStoreWithMetadata(path, fi)
	if err != nil {
		t.Fatalf("readBTMStoreWithMetadata: %v", err)
	}
	if string(raw) != string(content) {
		t.Fatalf("raw = %q, want %q", raw, content)
	}
	if got, want := meta.toMap()["sha1"], sha1Sum(content); got != want {
		t.Errorf("file.sha1 = %v, want %s", got, want)
	}
}

// The decoded archive view resolves nested references at any depth, ends a
// cycle at a uid without value, and keeps a NaN leaf as text.
func TestNormalizeArchiveValueVisitedSet(t *testing.T) {
	objects := []any{
		"$null",
		map[string]any{"child": plist.UID(2)},
		map[string]any{"child": plist.UID(3)},
		map[string]any{"child": plist.UID(4), "weight": math.NaN()},
		map[string]any{"back": plist.UID(1), "leaf": "deep"},
	}
	view := normalizeArchiveValue(plist.UID(1), objects, map[int]bool{})
	level := view.(map[string]any)
	for depth := 1; depth <= 4; depth++ {
		value, ok := level["value"].(map[string]any)
		if !ok {
			t.Fatalf("depth %d: value = %v, want the resolved object", depth, level["value"])
		}
		if depth == 3 && value["weight"] != "NaN" {
			t.Fatalf("weight = %v, want NaN text", value["weight"])
		}
		if depth == 4 {
			back := value["back"].(map[string]any)
			if value["leaf"] != "deep" || back["uid"] != 1 || back["value"] != nil {
				t.Fatalf("depth 4 = %v, want leaf and a uid-only back reference", value)
			}
			return
		}
		level = value["child"].(map[string]any)
	}
}

// A record view shows an object that has its own record as a uid
// reference only, so a record does not hold the whole archive.
func TestArchiveObjectFieldsOwnedObjectsAreReferences(t *testing.T) {
	objects := []any{
		"$null",
		map[string]any{"sibling": plist.UID(2), "detail": plist.UID(3)},
		map[string]any{"name": "other item"},
		map[string]any{"leaf": "kept"},
	}
	view := archiveObjectFields(1, objectMap(objects[1]), objects, map[int]bool{1: true, 2: true})
	sibling, _ := view["sibling"].(map[string]any)
	detail, _ := view["detail"].(map[string]any)
	if sibling["uid"] != 2 || sibling["value"] != nil {
		t.Errorf("sibling = %v, want a uid reference only", sibling)
	}
	if value, _ := detail["value"].(map[string]any); value["leaf"] != "kept" {
		t.Errorf("detail = %v, want the resolved object", detail)
	}
	top := normalizeArchiveMap(map[string]any{"root": plist.UID(1)}, objects, allArchiveObjects(objects))
	if root, _ := top["root"].(map[string]any); root["uid"] != 1 || root["value"] != nil {
		t.Errorf("top = %v, want uid references only", top)
	}
}

// An empty store does not decode, but the record keeps all of its zero
// bytes: stores_unparsed_count, not partial (R4).
func TestBTMLoginItemsEmptyStoreNotPartial(t *testing.T) {
	home := t.TempDir()
	path := btmFixturePath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	setBTMLegacyHomeFixture(t, home)

	recs, err := collectBTM(t, t.Context())
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 parse-error record, got %d", len(recs))
	}
	data := recs[0].Data
	if data["parse_error"] == nil || data["raw_btm_base64"] != "" || data["raw_btm_sha1"] != sha1Sum(nil) {
		t.Errorf("record = %v, want parse_error and the empty raw store", data)
	}
	if _, ok := data["evidence_partial"]; ok {
		t.Errorf("evidence_partial = %v, want absent", data["evidence_partial"])
	}
}

// btmWithoutStoreRecord checks that recs start with the one store record of a
// parsed store (record_kind file with the full archive view) and returns the
// other records.
func btmWithoutStoreRecord(t *testing.T, recs []types.Record) []types.Record {
	t.Helper()
	if len(recs) == 0 || recs[0].Data["record_kind"] != btmLoginItemKindFile || recs[0].Data["archive"] == nil {
		t.Fatalf("first record is not the store record: %#v", recs)
	}
	return recs[1:]
}

// The store record keeps root values that have no record of their own, such
// as the legacy root's version value. Item records keep the reference-only
// view, and a container in the store view is a uid reference.
func TestBTMLoginItemsStoreRecordKeepsRootValues(t *testing.T) {
	home := t.TempDir()
	if err := writeFixtureBTM(home); err != nil {
		t.Fatalf("writeFixtureBTM failed: %v", err)
	}
	setBTMLegacyHomeFixture(t, home)
	recs, err := collectBTM(t, t.Context())
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	store, err := json.Marshal(recs[0].Data["archive"])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`{"uid":2,"value":"version"}`, `{"uid":4,"value":2}`, `{"class_name":"BackgroundItemContainer","uid":7}`} {
		if !strings.Contains(string(store), want) {
			t.Errorf("store archive view lacks %s: %s", want, store)
		}
	}
	item, err := json.Marshal(btmWithoutStoreRecord(t, recs)[0].Data["archive"])
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := recs[0].Data["code_signing"]; ok {
		t.Errorf("store record has code_signing: %#v", recs[0].Data["code_signing"])
	}
	if !strings.Contains(string(item), `"top":{"root":{"uid":1}}`) {
		t.Errorf("item archive view is not reference-only: %s", item)
	}
}

// The modern store record keeps root values, such as $top.version, and shows
// an owned item record as a uid reference, because the item has its own
// record.
func TestBTMModernStoreRecordKeepsRootValues(t *testing.T) {
	dir := t.TempDir()
	const userUUID = "00000000-0000-4000-8000-000000000105"
	if err := writeFixtureModernBTM(dir, userUUID, 3, 2); err != nil {
		t.Fatalf("writeFixtureModernBTM failed: %v", err)
	}
	setBTMSystemStoreFixtures(t, dir)
	origResolver := btmUserNameResolver
	btmUserNameResolver = func(context.Context) (map[string]string, error) {
		return map[string]string{userUUID: "alice"}, nil
	}
	t.Cleanup(func() { btmUserNameResolver = origResolver })

	recs, err := collectBTM(t, t.Context())
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	btmWithoutStoreRecord(t, recs)
	store, err := json.Marshal(recs[0].Data["archive"])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"version":16`, `"NS.objects":[{"class_name":"ItemRecord","uid":5}]`, userUUID} {
		if !strings.Contains(string(store), want) {
			t.Errorf("store archive view lacks %s: %s", want, store)
		}
	}
	if strings.Contains(string(store), "TestModernHelper") {
		t.Errorf("store archive view expands the owned item record: %s", store)
	}
}

// The store file record names the .btm plist, not a login item. It has no
// code-signing target, so Kangal does not hash or inspect it.
func TestEnrichBTMLoginItemSigningSkipsStoreRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "BackgroundItems-v16.btm")
	if err := os.WriteFile(path, []byte("store"), 0o644); err != nil {
		t.Fatal(err)
	}
	handles := newSystemTestEnrichmentHandles()
	record := types.Record{Data: map[string]any{"record_kind": btmLoginItemKindFile, "path": path}}

	if err := enrichBTMLoginItemSigning(t.Context(), &record, handles.SHA1, handles.CodeSign, handles.Bundle); err != nil {
		t.Fatalf("enrich signing: %v", err)
	}
	sha1Handle := handles.SHA1.(*systemTestSHA1Handle)
	if len(sha1Handle.ObserveCalls) != 0 || len(handles.CodeSign.FileCalls) != 0 || len(handles.CodeSign.BundleCalls) != 0 || len(handles.Bundle.Calls) != 0 {
		t.Fatalf("store record calls: sha1=%v codesign=%v/%v bundle=%v, want none", sha1Handle.ObserveCalls, handles.CodeSign.FileCalls, handles.CodeSign.BundleCalls, handles.Bundle.Calls)
	}
	if _, ok := record.Data["code_signing"]; ok {
		t.Fatalf("store record has code_signing: %#v", record.Data["code_signing"])
	}
}
