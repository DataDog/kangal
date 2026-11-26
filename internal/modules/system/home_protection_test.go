// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

// protectedFixture is one macOS protection case: the flags lookup result
// and the root with Full Disk Access answer.
type protectedFixture struct {
	name      string
	flags     uint32
	flagsErr  error
	rootFDA   bool
	protected bool   // the path is an excluded_entry, not a failure
	counter   string // the counter of the excluded_entry
}

// protectedFixtures are the cases of the macOS protected-path rule
// (collection.MacOSProtectionFor).
var protectedFixtures = []protectedFixture{
	{name: "data vault", flags: collection.UFDataVault, protected: true, counter: collection.DataVaultCounter},
	{name: "protected for root with Full Disk Access", rootFDA: true, protected: true, counter: collection.ProtectedByMacOSCounter},
	{name: "flags unknown, root with Full Disk Access", flagsErr: errors.New("fixture flags error"), rootFDA: true, protected: true, counter: collection.ProtectedByMacOSCounter},
	{name: "no root with Full Disk Access", flagsErr: errors.New("fixture flags error")},
}

// wantProtectedFields checks the fields of the excluded_entry of a
// protected path (collection.MacOSProtection.Exclusion).
func wantProtectedFields(t *testing.T, rec types.Record, tc protectedFixture, path, readError string) {
	t.Helper()
	if rec.Data["record_kind"] != collection.ExcludedRecordKind || rec.Data["path"] != path || rec.Data["read_error"] != readError {
		t.Fatalf("record = %v, want the excluded_entry of %s with read_error %q", rec.Data, path, readError)
	}
	wantVault := any(tc.flags&collection.UFDataVault != 0)
	if tc.flagsErr != nil {
		wantVault = nil
		if rec.Data["uf_datavault_error"] != tc.flagsErr.Error() {
			t.Errorf("uf_datavault_error = %v, want %q", rec.Data["uf_datavault_error"], tc.flagsErr)
		}
	}
	if v, ok := rec.Data["uf_datavault"]; !ok || v != wantVault {
		t.Errorf("uf_datavault = %v (present %v), want %v", v, ok, wantVault)
	}
}

// wantProtectedCounters checks the two counters of the protected-path
// rule: present at 0, and 1 for the counter of the case.
func wantProtectedCounters(t *testing.T, status types.Record, tc protectedFixture) {
	t.Helper()
	for _, counter := range []string{collection.DataVaultCounter, collection.ProtectedByMacOSCounter} {
		want := 0
		if tc.protected && counter == tc.counter {
			want = 1
		}
		if status.Data[counter] != want {
			t.Errorf("status %s = %v, want %d", counter, status.Data[counter], want)
		}
	}
}

// setHomeProtection replaces the shared home discovery seams: an lstat of a
// path in denied fails with EPERM, and the flags and root answers come from
// tc.
func setHomeProtection(t *testing.T, tc protectedFixture, denied ...string) {
	t.Helper()
	oldLstat, oldFlags, oldRoot := homeDiscoveryLstat, homeDiscoveryEntryFlags, homeDiscoveryRootWithFullDiskAccess
	t.Cleanup(func() {
		homeDiscoveryLstat, homeDiscoveryEntryFlags, homeDiscoveryRootWithFullDiskAccess = oldLstat, oldFlags, oldRoot
	})
	homeDiscoveryLstat = func(path string) (os.FileInfo, error) {
		for _, d := range denied {
			if path == d {
				return nil, &os.PathError{Op: "lstat", Path: path, Err: syscall.EPERM}
			}
		}
		return os.Lstat(path)
	}
	homeDiscoveryEntryFlags = func(_ context.Context, path string) (uint32, error) {
		for _, d := range denied {
			if path == d {
				return tc.flags, tc.flagsErr
			}
		}
		t.Errorf("EntryFlags(%q) on a path that is not denied", path)
		return 0, errors.New("not denied")
	}
	homeDiscoveryRootWithFullDiskAccess = func() bool { return tc.rootFDA }
}

// A home that macOS protects (a data vault, or EPERM for root with Full
// Disk Access) is an excluded_entry of the shared home discovery: not
// partial, no source issue, no source error. Without root or Full Disk
// Access, EPERM stays a home_unreadable issue that sets partial.
func TestUserHomesExcludesProtectedHome(t *testing.T) {
	for _, tc := range protectedFixtures {
		t.Run(tc.name, func(t *testing.T) {
			setHomeDiscoveryFixture(t, nil, nil, nil)
			vault := filepath.Join(homeDiscoveryUsersDir, "vault")
			if err := os.Mkdir(vault, 0o700); err != nil {
				t.Fatal(err)
			}
			setHomeProtection(t, tc, vault)
			setLaunchdFixture(t, nil, nil, nil, nil)
			launchdUserHomes = userHomes
			recs, status, err := collectLaunchd(t, t.Context())
			if err != nil {
				t.Fatalf("collect: %v", err)
			}
			wantProtectedCounters(t, status, tc)
			if !tc.protected {
				issues, _ := status.Data["source_issues"].([]map[string]any)
				if status.Data["partial"] != true || len(issues) != 1 || issues[0]["kind"] != "home_unreadable" || issues[0]["path"] != vault {
					t.Fatalf("status = %v, want partial with one home_unreadable issue for %s", status.Data, vault)
				}
				return
			}
			if status.Data["partial"] != false || status.Data["source_issues"] != nil || status.Data["source_errors"] != nil {
				t.Fatalf("status = %v, want not partial, no source issue and no source error", status.Data)
			}
			if len(recs) != 1 {
				t.Fatalf("records = %v, want one excluded_entry", recs)
			}
			wantProtectedFields(t, recs[0], tc, vault, "lstat: lstat "+vault+": operation not permitted")
		})
	}
}

// setTCCProtection replaces the tcc_grants seams of the protected-path
// rule: the flags and root answers come from tc.
func setTCCProtection(t *testing.T, tc protectedFixture) {
	t.Helper()
	oldLstat, oldFlags, oldRoot := tccGrantsLstat, tccGrantsEntryFlags, tccGrantsRootWithFullDiskAccess
	t.Cleanup(func() {
		tccGrantsLstat, tccGrantsEntryFlags, tccGrantsRootWithFullDiskAccess = oldLstat, oldFlags, oldRoot
	})
	tccGrantsEntryFlags = func(context.Context, string) (uint32, error) { return tc.flags, tc.flagsErr }
	tccGrantsRootWithFullDiskAccess = func() bool { return tc.rootFDA }
}

// A TCC database that macOS protects is an excluded_entry after its scope
// outcome (scope_state protected_by_macos): not partial, no
// collection_error, no source error. Without root or Full Disk Access, EPERM
// stays a blocked scope and a failed source with uf_datavault_error.
func TestTCCGrantsExcludesProtectedDatabase(t *testing.T) {
	for _, step := range []string{"lstat", "stage"} {
		for _, tc := range protectedFixtures {
			t.Run(step+"/"+tc.name, func(t *testing.T) {
				dbPath := createTCCFixture(t, tccTempDir(t))
				withTCCSeams(t, dbPath, nil)
				setTCCProtection(t, tc)
				denied := &os.PathError{Op: "open", Path: dbPath, Err: syscall.EPERM}
				var file map[string]any
				if step == "lstat" {
					tccGrantsLstat = func(ctx context.Context, path string) (os.FileInfo, error) {
						if path == dbPath {
							return nil, denied
						}
						return tccLstat(ctx, path)
					}
				} else {
					fi, err := os.Lstat(dbPath)
					if err != nil {
						t.Fatal(err)
					}
					file = collection.FileObjectFromInfo(dbPath, collection.FileSourceFstatat, fi, collection.FileObjectOptions{})
					orig := tccStageComponent
					t.Cleanup(func() { tccStageComponent = orig })
					tccStageComponent = func(ctx context.Context, component string, fi os.FileInfo, stagingDir string) (string, int64, error) {
						if component == dbPath {
							return "", 0, denied
						}
						return orig(ctx, component, fi, stagingDir)
					}
				}
				records, _, err := streamTCCGrants(t, t.Context(), func(types.Record) error { return nil })
				if err != nil {
					t.Fatalf("Stream: %v", err)
				}
				status := records[len(records)-1]
				wantProtectedCounters(t, status, tc)
				outcomes := tccRecords(records, "tcc_scope_outcome")
				errs := tccRecords(records, "collection_error")
				if !tc.protected {
					if status.Data["partial"] != true || len(errs) != 1 || errs[0].Data["uf_datavault_error"] != tc.flagsErr.Error() {
						t.Fatalf("status = %v, errors = %v; want partial and one collection_error with uf_datavault_error", status.Data, errs)
					}
					if len(outcomes) != 1 || outcomes[0].Data["scope_state"] != tccScopeBlocked {
						t.Errorf("outcomes = %v, want one blocked scope", outcomes)
					}
					return
				}
				if status.Data["partial"] != false || status.Data["source_errors"] != nil || len(errs) != 0 {
					t.Fatalf("status = %v, errors = %v; want not partial, no source error, no collection_error", status.Data, errs)
				}
				if len(outcomes) != 1 || outcomes[0].Data["scope_state"] != "protected_by_macos" {
					t.Fatalf("outcomes = %v, want one protected_by_macos scope", outcomes)
				}
				excluded := records[len(records)-2]
				stage := "lstat"
				if step == "stage" {
					stage = "stage"
				}
				wantProtectedFields(t, excluded, tc, dbPath, stage+": "+denied.Error())
				if got, present := excluded.Data["file"]; file == nil && present || file != nil && !reflect.DeepEqual(got, file) {
					t.Errorf("file = %v (present %v), want %v", got, present, file)
				}
			})
		}
	}
}

// A home that macOS protects is not a TCC scope and not a source issue: it
// is an excluded_entry, both when the shared discovery classified it and
// when the no-follow walk of tcc_grants got EPERM on it.
func TestTCCGrantsExcludesProtectedHome(t *testing.T) {
	for _, tc := range protectedFixtures {
		t.Run(tc.name, func(t *testing.T) {
			system := createTCCFixture(t, tccTempDir(t))
			home := filepath.Join(tccTempDir(t), "vault")
			withTCCSeams(t, system, nil)
			tccUserHomes = func(context.Context) ([]userHome, []dsclDiscoveryIssue) {
				return []userHome{{Home: home, UID: 501, Username: "alice"}}, nil
			}
			setTCCProtection(t, tc)
			denied := &os.PathError{Op: "lstat", Path: home, Err: syscall.EPERM}
			tccGrantsLstat = func(ctx context.Context, path string) (os.FileInfo, error) {
				if path == home {
					return nil, denied
				}
				return tccLstat(ctx, path)
			}
			records, _, err := streamTCCGrants(t, t.Context(), func(types.Record) error { return nil })
			if err != nil {
				t.Fatalf("Stream: %v", err)
			}
			status := records[len(records)-1]
			wantProtectedCounters(t, status, tc)
			if !tc.protected {
				issues, _ := status.Data["source_issues"].([]map[string]any)
				if status.Data["partial"] != true || len(issues) != 1 || issues[0]["kind"] != "home_unreadable" {
					t.Fatalf("status = %v, want partial with one home_unreadable issue", status.Data)
				}
				return
			}
			if status.Data["partial"] != false || status.Data["source_issues"] != nil || status.Data["source_errors"] != nil {
				t.Fatalf("status = %v, want not partial, no source issue, no source error", status.Data)
			}
			var excluded []types.Record
			for _, rec := range records {
				if rec.Data["record_kind"] == collection.ExcludedRecordKind {
					excluded = append(excluded, rec)
				}
			}
			if len(excluded) != 1 || excluded[0].Username != "alice" {
				t.Fatalf("excluded = %v, want one excluded_entry for alice", excluded)
			}
			wantProtectedFields(t, excluded[0], tc, home, "lstat: "+denied.Error())
		})
	}
}

// A launch item directory that macOS protects is an excluded_entry: not
// partial, no collection_error, no source error. Without root or Full Disk
// Access, EPERM stays a failed source with uf_datavault_error.
func TestLaunchItemsExcludesProtectedDirectory(t *testing.T) {
	for _, tc := range protectedFixtures {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, "Library", "LaunchAgents")
			setLaunchdFixture(t, nil, nil, []userHome{{Home: home, UID: 501, Username: "alice"}}, nil)
			oldRead, oldFlags, oldRoot := launchItemsReadDir, launchItemsEntryFlags, launchItemsRootWithFullDiskAccess
			t.Cleanup(func() {
				launchItemsReadDir, launchItemsEntryFlags, launchItemsRootWithFullDiskAccess = oldRead, oldFlags, oldRoot
			})
			denied := &os.PathError{Op: "open", Path: dir, Err: syscall.EPERM}
			launchItemsReadDir = func(path string) ([]os.DirEntry, error) {
				if path == dir {
					return nil, denied
				}
				return os.ReadDir(path)
			}
			launchItemsEntryFlags = func(_ context.Context, path string) (uint32, error) {
				switch path {
				case dir:
					return tc.flags, tc.flagsErr
				case home: // the home is not a data vault
					return 0, nil
				}
				t.Errorf("EntryFlags(%q), want %q or its home", path, dir)
				return 0, errors.New("unexpected path")
			}
			launchItemsRootWithFullDiskAccess = func() bool { return tc.rootFDA }
			recs, status, err := collectLaunchd(t, t.Context())
			if err != nil {
				t.Fatalf("collect: %v", err)
			}
			wantProtectedCounters(t, status, tc)
			var rec types.Record
			for _, r := range recs {
				if r.Data["path"] == dir {
					rec = r
				}
			}
			if !tc.protected {
				if status.Data["partial"] != true || rec.Data["record_kind"] != "collection_error" || rec.Data["uf_datavault_error"] != tc.flagsErr.Error() {
					t.Fatalf("status = %v, record = %v; want partial and a collection_error with uf_datavault_error", status.Data, rec.Data)
				}
				return
			}
			if status.Data["partial"] != false || status.Data["source_errors"] != nil {
				t.Fatalf("status = %v, want not partial and no source error", status.Data)
			}
			if rec.Username != "alice" {
				t.Errorf("username = %q, want alice", rec.Username)
			}
			wantProtectedFields(t, rec, tc, dir, "list: "+denied.Error())
		})
	}
}

// An EPERM below a data-vault home names the home when Kangal cannot read
// the flags of the denied entry. A home that is not a data vault leaves the
// rule of the denied entry: a failure without root or Full Disk Access.
func TestMacOSProtectionBelowNamesDataVaultHome(t *testing.T) {
	home := "/Users/vault"
	dir := home + "/Library/LaunchAgents"
	denied := &os.PathError{Op: "open", Path: dir, Err: syscall.EPERM}
	for _, tc := range []struct {
		name       string
		homeFlags  uint32
		wantOK     bool
		wantDenied string
	}{
		{name: "data-vault home", homeFlags: collection.UFDataVault, wantOK: true, wantDenied: home},
		{name: "home without the flag", wantDenied: dir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flags := func(_ context.Context, path string) (uint32, error) {
				if path == home {
					return tc.homeFlags, nil
				}
				return 0, errors.New("fixture: parent is in a data vault")
			}
			protection, path, ok := macOSProtectionBelow(t.Context(), denied, dir, home, flags, func() bool { return false })
			if ok != tc.wantOK || path != tc.wantDenied || protection.DataVault() != tc.wantOK {
				t.Fatalf("macOSProtectionBelow = %+v, %q, %v; want ok %v, path %q", protection, path, ok, tc.wantOK, tc.wantDenied)
			}
		})
	}
}

// A BTM store that macOS protects is an excluded_entry, at the lstat and at
// the read: not partial, no collection_error, no source error. Without root
// or Full Disk Access, EPERM stays a failed source with uf_datavault_error.
func TestBTMLoginItemsExcludesProtectedStore(t *testing.T) {
	for _, step := range []string{"lstat", "read"} {
		for _, tc := range protectedFixtures {
			t.Run(step+"/"+tc.name, func(t *testing.T) {
				home := t.TempDir()
				store := filepath.Join(home, btmLoginItemsRelPath)
				if err := os.MkdirAll(filepath.Dir(store), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(store, []byte("fixture"), 0o600); err != nil {
					t.Fatal(err)
				}
				setBTMLoginItemTargets(t, btmLoginItemTarget{Home: home, BTMPath: store, Username: "alice", Kind: btmLoginItemSourceBTMUserFile})
				oldLstat, oldRead, oldFlags, oldRoot := btmLoginItemsLstat, btmLoginItemsReadStore, btmLoginItemsEntryFlags, btmLoginItemsRootWithFullDiskAccess
				t.Cleanup(func() {
					btmLoginItemsLstat, btmLoginItemsReadStore, btmLoginItemsEntryFlags, btmLoginItemsRootWithFullDiskAccess = oldLstat, oldRead, oldFlags, oldRoot
				})
				denied := &os.PathError{Op: "open", Path: store, Err: syscall.EPERM}
				var file map[string]any
				if step == "lstat" {
					btmLoginItemsLstat = func(string) (os.FileInfo, error) { return nil, denied }
				} else {
					btmLoginItemsReadStore = func(path string, fi os.FileInfo) (fileMetadata, []byte, error) {
						meta := buildFileMetadata(path, fi)
						file = meta.toMap()
						return meta, nil, denied
					}
				}
				btmLoginItemsEntryFlags = func(_ context.Context, path string) (uint32, error) {
					if path == store {
						return tc.flags, tc.flagsErr
					}
					return 0, nil // the home is not a data vault
				}
				btmLoginItemsRootWithFullDiskAccess = func() bool { return tc.rootFDA }
				recs, status := collectBTMWithTimeout(t)
				wantProtectedCounters(t, status, tc)
				if len(recs) != 1 {
					t.Fatalf("records = %v, want one record for the store", recs)
				}
				if !tc.protected {
					if status.Data["partial"] != true || recs[0].Data["record_kind"] != "collection_error" || recs[0].Data["uf_datavault_error"] != tc.flagsErr.Error() {
						t.Fatalf("status = %v, record = %v; want partial and a collection_error with uf_datavault_error", status.Data, recs[0].Data)
					}
					return
				}
				if status.Data["partial"] != false || status.Data["source_errors"] != nil {
					t.Fatalf("status = %v, want not partial and no source error", status.Data)
				}
				if recs[0].Username != "alice" {
					t.Errorf("username = %q, want alice", recs[0].Username)
				}
				wantProtectedFields(t, recs[0], tc, store, step+": "+denied.Error())
				// The excluded_entry keeps the store keys of the failure.
				if recs[0].Data["source_type"] != string(btmLoginItemSourceBTMUserFile) {
					t.Errorf("excluded_entry = %v, want source_type %s", recs[0].Data, btmLoginItemSourceBTMUserFile)
				}
				if got, present := recs[0].Data["file"]; file == nil && present || file != nil && !reflect.DeepEqual(got, file) {
					t.Errorf("file = %v (present %v), want %v", got, present, file)
				}
			})
		}
	}
}

// A keychain discovery path that macOS protects (a home, a Keychains
// directory, a data-protection store) is an excluded_entry: not partial,
// no collection_error, no source error, no discovery_issue record. Without
// root or Full Disk Access, EPERM stays a failed source with
// uf_datavault_error.
func TestKeychainItemsExcludesProtectedPath(t *testing.T) {
	for _, tc := range protectedFixtures {
		t.Run(tc.name, func(t *testing.T) {
			oldFlags, oldRoot := keychainItemsEntryFlags, keychainItemsRootWithFullDiskAccess
			t.Cleanup(func() { keychainItemsEntryFlags, keychainItemsRootWithFullDiskAccess = oldFlags, oldRoot })
			home := "/Users/alice"
			root := home + "/Library/Keychains"
			keychainItemsEntryFlags = func(_ context.Context, path string) (uint32, error) {
				if path == root {
					return tc.flags, tc.flagsErr
				}
				return 0, nil // the home is not a data vault
			}
			keychainItemsRootWithFullDiskAccess = func() bool { return tc.rootFDA }
			denied := &os.PathError{Op: "open", Path: root, Err: syscall.EPERM}
			issue := keychainReadIssue(t.Context(), keychainDiscoveryIssue{Kind: "error", Stage: "filesystem_discovery", Path: root, Username: "alice", UID: 501, Message: denied.Error(), Source: root}, "list", home, denied)
			module := keychainItemsModule{discover: func(context.Context) ([]keychainStore, []keychainDiscoveryIssue, keychainDiscoveryCoverage) {
				return nil, []keychainDiscoveryIssue{issue}, keychainDiscoveryCoverage{UserDiscoveryComplete: true}
			}}
			recs, err := streamKeychainRecords(t.Context(), module)
			if err != nil {
				t.Fatalf("Stream: %v", err)
			}
			status := recs[len(recs)-1]
			wantProtectedCounters(t, status, tc)
			if len(recs) != 2 {
				t.Fatalf("records = %v, want one record for the path and the status", recs)
			}
			if !tc.protected {
				if status.Data["partial"] != true || recs[0].Data["record_kind"] != "collection_error" || recs[0].Data["uf_datavault_error"] != tc.flagsErr.Error() {
					t.Fatalf("status = %v, record = %v; want partial and a collection_error with uf_datavault_error", status.Data, recs[0].Data)
				}
				return
			}
			if status.Data["partial"] != false || status.Data["source_errors"] != nil {
				t.Fatalf("status = %v, want not partial and no source error", status.Data)
			}
			if recs[0].Username != "alice" {
				t.Errorf("username = %q, want alice", recs[0].Username)
			}
			wantProtectedFields(t, recs[0], tc, root, "list: "+denied.Error())
		})
	}
}

// setPluginProtection replaces the plugin seams of the protected-path rule:
// the flags of the denied path come from tc, and every home is not a data
// vault.
func setPluginProtection(t *testing.T, tc protectedFixture, denied string) {
	t.Helper()
	oldFlags, oldRoot := pluginEntryFlags, pluginRootWithFullDiskAccess
	t.Cleanup(func() { pluginEntryFlags, pluginRootWithFullDiskAccess = oldFlags, oldRoot })
	pluginEntryFlags = func(_ context.Context, path string) (uint32, error) {
		if path == denied {
			return tc.flags, tc.flagsErr
		}
		return 0, nil
	}
	pluginRootWithFullDiskAccess = func() bool { return tc.rootFDA }
}

// A /Users entry whose no-follow stat gives EPERM is an excluded_entry
// issue when macOS protects it, and an error issue otherwise.
func TestPluginHomesExcludesProtectedHome(t *testing.T) {
	for _, tc := range protectedFixtures {
		t.Run(tc.name, func(t *testing.T) {
			old := pluginUsersDir
			t.Cleanup(func() { pluginUsersDir = old })
			var denied string
			pluginUsersDir.lstat = func(ctx context.Context, dir *os.File, name string, stat *unix.Stat_t) error {
				if denied == "" {
					denied = filepath.Join("/Users", name)
				}
				if filepath.Join("/Users", name) == denied {
					return syscall.EPERM
				}
				return old.lstat(ctx, dir, name, stat)
			}
			oldFlags, oldRoot := pluginEntryFlags, pluginRootWithFullDiskAccess
			t.Cleanup(func() { pluginEntryFlags, pluginRootWithFullDiskAccess = oldFlags, oldRoot })
			pluginEntryFlags = func(_ context.Context, path string) (uint32, error) {
				if path != denied {
					t.Errorf("EntryFlags(%q), want %q", path, denied)
				}
				return tc.flags, tc.flagsErr
			}
			pluginRootWithFullDiskAccess = func() bool { return tc.rootFDA }
			_, issues := discoverPluginHomes(t.Context())
			if denied == "" {
				t.Skip("the users directory has no entry to deny")
			}
			var found *pluginDiscoveryIssue
			for i := range issues {
				if issues[i].Path == denied {
					found = &issues[i]
				}
			}
			if found == nil {
				t.Fatalf("issues = %+v, want one for %s", issues, denied)
			}
			if (found.Excluded != nil) != tc.protected {
				t.Fatalf("issue = %+v, want excluded %v", found, tc.protected)
			}
			if tc.protected {
				rec := types.Record{Data: found.Excluded.Fields}
				rec.Data["record_kind"], rec.Data["path"] = collection.ExcludedRecordKind, found.Excluded.Path
				wantProtectedFields(t, rec, tc, denied, "lstat: lstat "+denied+": operation not permitted")
				if found.Excluded.Counter != tc.counter {
					t.Errorf("counter = %q, want %q", found.Excluded.Counter, tc.counter)
				}
			}
		})
	}
}

// A plugin root that macOS protects keeps its source_status record and is
// an excluded_entry: not partial, no collection_error, no source error.
// Without root or Full Disk Access, EPERM stays a failed source with
// uf_datavault_error.
func TestPluginRootsExcludeProtectedRoot(t *testing.T) {
	home := "/Users/alice"
	root := func(sub string) string { return filepath.Join(home, "Library", sub) }
	for _, module := range []string{"preference_panes", "spotlight_importers", "quicklook_plugins"} {
		for _, tc := range protectedFixtures {
			t.Run(module+"/"+tc.name, func(t *testing.T) {
				var path string
				open := func(_ context.Context, p string, _ bool) (*os.File, error) {
					return nil, &os.PathError{Op: "open", Path: p, Err: syscall.EPERM}
				}
				var m testPlannedModule
				switch module {
				case "preference_panes":
					path = root("PreferencePanes")
					m = preferencePanesModule{openPath: open, roots: func(context.Context) ([]preferencePaneRoot, []pluginDiscoveryIssue) {
						return []preferencePaneRoot{{Path: path, Scope: "user", Username: "alice", Home: home}}, nil
					}}
				case "spotlight_importers":
					path = root("Spotlight")
					d := newSpotlightImportersModule()
					d.openPath, d.fixtureRoots = open, []documentPluginRoot{{path: path, scope: "user", username: "alice", home: home}}
					m = d
				default:
					path = root("QuickLook")
					d := newQuicklookPluginsModule()
					d.openPath, d.fixtureRoots = open, []documentPluginRoot{{path: path, scope: "user", username: "alice", home: home}}
					m = d
				}
				setPluginProtection(t, tc, path)
				recs, err := collectSystemTestModule(t.Context(), m, newDocumentPluginTestHandles())
				if err != nil {
					t.Fatalf("collect: %v", err)
				}
				status := recs[len(recs)-1]
				wantProtectedCounters(t, status, tc)
				var last types.Record
				for _, rec := range recs[:len(recs)-1] {
					if rec.Data["record_kind"] != "source_status" {
						last = rec
					}
				}
				if !tc.protected {
					if status.Data["partial"] != true || last.Data["record_kind"] != "collection_error" || last.Data["uf_datavault_error"] != tc.flagsErr.Error() {
						t.Fatalf("status = %v, record = %v; want partial and a collection_error with uf_datavault_error", status.Data, last.Data)
					}
					return
				}
				if status.Data["partial"] != false || status.Data["source_errors"] != nil || status.Data["source_read_errors"] != 0 {
					t.Fatalf("status = %v, want not partial, no source error, source_read_errors 0", status.Data)
				}
				if last.Username != "alice" {
					t.Errorf("username = %q, want alice", last.Username)
				}
				wantProtectedFields(t, last, tc, path, "open: open "+path+": operation not permitted")
			})
		}
	}
}

// A ByHost directory that macOS protects is an excluded_entry: not partial,
// no collection_error, no source error. Without root or Full Disk Access,
// EPERM stays a failed source with uf_datavault_error.
func TestTALAppsRelaunchExcludesProtectedByHost(t *testing.T) {
	for _, tc := range protectedFixtures {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, talByHostDir)
			setTALHomes(t, home)
			oldRead, oldFlags, oldRoot := talReadDir, talEntryFlags, talRootWithFullDiskAccess
			t.Cleanup(func() { talReadDir, talEntryFlags, talRootWithFullDiskAccess = oldRead, oldFlags, oldRoot })
			denied := &os.PathError{Op: "open", Path: dir, Err: syscall.EPERM}
			talReadDir = func(string) ([]os.DirEntry, error) { return nil, denied }
			talEntryFlags = func(_ context.Context, path string) (uint32, error) {
				if path == dir {
					return tc.flags, tc.flagsErr
				}
				return 0, nil // the home is not a data vault
			}
			talRootWithFullDiskAccess = func() bool { return tc.rootFDA }
			recs, status := collectTALWithStatus(t)
			wantProtectedCounters(t, status, tc)
			if len(recs) != 1 {
				t.Fatalf("records = %v, want one record for the ByHost directory", recs)
			}
			if !tc.protected {
				if status.Data["partial"] != true || recs[0].Data["record_kind"] != "collection_error" || recs[0].Data["uf_datavault_error"] != tc.flagsErr.Error() {
					t.Fatalf("status = %v, record = %v; want partial and a collection_error with uf_datavault_error", status.Data, recs[0].Data)
				}
				return
			}
			if status.Data["partial"] != false || status.Data["source_errors"] != nil {
				t.Fatalf("status = %v, want not partial and no source error", status.Data)
			}
			wantProtectedFields(t, recs[0], tc, dir, "list: "+denied.Error())
		})
	}
}

// An EPERM in Kangal's own staging (the staging directory or the staged
// copy) is not a path that macOS protects: the scope stays a failed source,
// also as root with Full Disk Access.
func TestTCCGrantsOwnStagingEPERMStaysAFailure(t *testing.T) {
	dbPath := createTCCFixture(t, tccTempDir(t))
	withTCCSeams(t, dbPath, nil)
	setTCCProtection(t, protectedFixtures[2]) // flags unknown, root with Full Disk Access
	orig := tccStageComponent
	t.Cleanup(func() { tccStageComponent = orig })
	tccStageComponent = func(_ context.Context, _ string, _ os.FileInfo, stagingDir string) (string, int64, error) {
		return "", 0, &os.PathError{Op: "open", Path: filepath.Join(stagingDir, "TCC.db"), Err: syscall.EPERM}
	}
	records, _, err := streamTCCGrants(t, t.Context(), func(types.Record) error { return nil })
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	status := records[len(records)-1]
	if len(tccRecords(records, collection.ExcludedRecordKind)) != 0 || status.Data["partial"] != true || len(tccRecords(records, "collection_error")) != 1 {
		t.Fatalf("status = %v; want partial with one collection_error and no excluded_entry", status.Data)
	}
}

// A listing that fails after the open loses entries: EPERM from readdir
// stays a failure, also as root with Full Disk Access. "readdir" is the op
// that os.File.ReadDir gives on darwin (os/dir_darwin.go).
func TestMacOSProtectionListingEPERMStaysAFailure(t *testing.T) {
	flags := func(context.Context, string) (uint32, error) { return collection.UFDataVault, nil }
	root := func() bool { return true }
	listing := &os.PathError{Op: "readdir", Path: "/Users/a/Library/LaunchAgents", Err: syscall.EPERM}
	if _, _, ok := macOSProtection(t.Context(), listing, listing.Path, flags, root); ok {
		t.Error("readdir EPERM is classified as protected, want a failure")
	}
	open := &os.PathError{Op: "open", Path: listing.Path, Err: syscall.EPERM}
	if _, denied, ok := macOSProtection(t.Context(), open, open.Path, flags, root); !ok || denied != open.Path {
		t.Errorf("open EPERM = %v, %q; want protected at the path", ok, denied)
	}
}
