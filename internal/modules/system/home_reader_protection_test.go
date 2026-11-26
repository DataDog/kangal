// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

// recordAt returns the first record whose path (or source_path) is path and
// whose record_kind is one of kinds.
func recordAt(recs []types.Record, path string, kinds ...string) (types.Record, bool) {
	for _, r := range recs {
		if r.Data["path"] != path && r.Data["source_path"] != path {
			continue
		}
		for _, kind := range kinds {
			if r.Data["record_kind"] == kind {
				return r, true
			}
		}
	}
	return types.Record{}, false
}

// wantProtectedOutcome checks the outcome of one denied path for a case of
// protectedFixtures. A protected path is one excluded_entry with readError,
// with no source error for it. Otherwise the path is a collection_error with
// uf_datavault_error, and source_errors has it.
func wantProtectedOutcome(t *testing.T, recs []types.Record, status types.Record, tc protectedFixture, path, readError string) types.Record {
	t.Helper()
	wantProtectedCounters(t, status, tc)
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if !tc.protected {
		rec, ok := recordAt(recs, path, "collection_error")
		if !ok || rec.Data["uf_datavault_error"] != tc.flagsErr.Error() {
			t.Fatalf("record = %v (found %v); want a collection_error for %s with uf_datavault_error", rec.Data, ok, path)
		}
		if status.Data["partial"] != true {
			t.Errorf("partial = %v, want true", status.Data["partial"])
		}
		return rec
	}
	if _, failed := sourceErrors[path]; failed {
		t.Errorf("source_errors = %v, want no entry for %s", sourceErrors, path)
	}
	if rec, ok := recordAt(recs, path, "collection_error"); ok {
		t.Errorf("collection_error %v for a protected path", rec.Data)
	}
	rec, ok := recordAt(recs, path, collection.ExcludedRecordKind)
	if !ok {
		t.Fatalf("%d records; want an excluded_entry for %s", len(recs), path)
	}
	wantProtectedFields(t, rec, tc, path, readError)
	return rec
}

// protectionFlags returns an entryFlags seam: the flags of tc for path, and
// no data vault for home.
func protectionFlags(t *testing.T, tc protectedFixture, path, home string) func(context.Context, string) (uint32, error) {
	return func(_ context.Context, p string) (uint32, error) {
		switch p {
		case path:
			return tc.flags, tc.flagsErr
		case home:
			return 0, nil
		}
		t.Errorf("EntryFlags(%q), want %q or its home", p, path)
		return 0, errors.New("unexpected path")
	}
}

// A ByHost directory that macOS protects is an excluded_entry of
// connected_devices: no collection_error and no source error for it.
// Without root or Full Disk Access, EPERM stays a failed source with
// uf_datavault_error.
func TestConnectedDevicesExcludesProtectedByHost(t *testing.T) {
	for _, tc := range protectedFixtures {
		t.Run(tc.name, func(t *testing.T) {
			home := "/Users/fixture-connected"
			dir := filepath.Join(home, "Library", "Preferences", "ByHost")
			setHomeDiscoveryFixture(t, []userHome{{Home: home, UID: 501, Username: "alice"}}, nil, nil)
			oldRead, oldFlags, oldRoot := displayHistoryReadDir, connectedDevicesEntryFlags, connectedDevicesRootWithFullDiskAccess
			t.Cleanup(func() {
				displayHistoryReadDir, connectedDevicesEntryFlags, connectedDevicesRootWithFullDiskAccess = oldRead, oldFlags, oldRoot
			})
			denied := &os.PathError{Op: "open display-history directory without following symlinks", Path: dir, Err: syscall.EPERM}
			displayHistoryReadDir = func(_ context.Context, path string, _ int) ([]string, error) {
				if path != dir {
					t.Errorf("display history listing of %q, want %q", path, dir)
				}
				return nil, denied
			}
			connectedDevicesEntryFlags = protectionFlags(t, tc, dir, home)
			connectedDevicesRootWithFullDiskAccess = func() bool { return tc.rootFDA }
			m := stubConnectedDevices(t, nil, errors.New("skip"), nil, errors.New("skip"))
			m.displayHistoryPaths = nil
			recs, err := collectConnectedDevices(t, t.Context(), m)
			if err != nil {
				t.Fatalf("collect: %v", err)
			}
			status := recs[len(recs)-1]
			rec := wantProtectedOutcome(t, recs, status, tc, dir, "read_dir: "+denied.Error())
			if tc.protected && rec.Username != "alice" {
				t.Errorf("username = %q, want alice", rec.Username)
			}
		})
	}
}

// A per-user loginwindow plist that macOS protects, at the lstat or at the
// open, is an excluded_entry of login_hooks. The read keeps the file object
// of the lstat. Without root or Full Disk Access, the lstat EPERM stays a
// placeholder file record and the open EPERM a file record with read_error:
// both are partial, with uf_datavault_error.
func TestLoginHooksExcludesProtectedPreferencePlist(t *testing.T) {
	for _, stage := range []string{"lstat", "read"} {
		for _, tc := range protectedFixtures {
			t.Run(stage+"/"+tc.name, func(t *testing.T) {
				home := t.TempDir()
				prefs := filepath.Join(home, "Library", "Preferences")
				if err := os.MkdirAll(prefs, 0o755); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(prefs, appleLoginwindowPlist)
				if err := os.WriteFile(path, []byte("fixture"), 0o644); err != nil {
					t.Fatal(err)
				}
				oldLstat, oldRead, oldFlags, oldRoot := loginHooksLstat, loginHooksReadFile, loginHooksEntryFlags, loginHooksRootWithFullDiskAccess
				t.Cleanup(func() {
					loginHooksLstat, loginHooksReadFile, loginHooksEntryFlags, loginHooksRootWithFullDiskAccess = oldLstat, oldRead, oldFlags, oldRoot
				})
				var readError string
				switch stage {
				case "lstat":
					denied := &os.PathError{Op: "lstat", Path: path, Err: syscall.EPERM}
					readError = "lstat: " + denied.Error()
					loginHooksLstat = func(p string) (os.FileInfo, error) {
						if p == path {
							return nil, denied
						}
						return os.Lstat(p)
					}
				case "read":
					readError = "read: preference plist read failed: open " + path + " (O_NOFOLLOW): operation not permitted"
					loginHooksReadFile = func(p string, _ os.FileInfo, _ int) ([]byte, []string, error) {
						return nil, nil, fmt.Errorf("open %s (O_NOFOLLOW): %w", p, syscall.EPERM)
					}
				}
				loginHooksEntryFlags = protectionFlags(t, tc, path, home)
				loginHooksRootWithFullDiskAccess = func() bool { return tc.rootFDA }
				m := testHooksModule(nil, nil, nil)
				m.targetsResolver = func(context.Context) hooksTargets {
					return hooksTargets{PreferencePaths: []prefTarget{{Path: path, Scope: scopeUserPreference, SourceType: sourceLoginwindowPrefs, ShortName: "alice", Home: home}}}
				}
				recs := collectLoginHooks(t, m)
				status := recs[len(recs)-1]
				wantProtectedCounters(t, status, tc)
				if !tc.protected {
					rec, ok := recordAt(recs, path, string(kindFile))
					if !ok || rec.Data["uf_datavault_error"] != tc.flagsErr.Error() || status.Data["partial"] != true {
						t.Fatalf("file record = %v (found %v), partial = %v; want a partial file record with uf_datavault_error", rec.Data, ok, status.Data["partial"])
					}
					return
				}
				if status.Data["partial"] != false || status.Data["source_issues"] != nil {
					t.Fatalf("status = %v, want not partial and no source issue", status.Data)
				}
				if rec, ok := recordAt(recs, path, string(kindFile)); ok {
					t.Errorf("file record %v for a protected path", rec.Data)
				}
				rec, ok := recordAt(recs, path, collection.ExcludedRecordKind)
				if !ok {
					t.Fatalf("%d records; want an excluded_entry for %s", len(recs), path)
				}
				wantProtectedFields(t, rec, tc, path, readError)
				if rec.Username != "alice" {
					t.Errorf("username = %q, want alice", rec.Username)
				}
				file, _ := rec.Data["file"].(map[string]any)
				if (stage == "read") != (file != nil) {
					t.Errorf("file = %v, want the lstat file object only for the read stage", rec.Data["file"])
				}
			})
		}
	}
}

// A per-user LaunchAgents directory or plist that macOS protects is an
// excluded_entry of dyld_environment, at the listing open and at the
// lstat: not partial, no source error. Without root or Full Disk Access,
// EPERM stays a failed source with uf_datavault_error.
func TestDyldEnvironmentExcludesProtectedLaunchdPaths(t *testing.T) {
	for _, stage := range []string{"read_dir", "lstat"} {
		for _, tc := range protectedFixtures {
			t.Run(stage+"/"+tc.name, func(t *testing.T) {
				_, overrides := prepareDyldEnvironmentTest(t)
				overrides.launchdPlists = nil
				home := t.TempDir()
				dir := filepath.Join(home, "Library", "LaunchAgents")
				plist := filepath.Join(dir, "com.example.agent.plist")
				writeDyldPlist(t, plist, map[string]any{"Label": "com.example.agent"})
				setHomeDiscoveryFixture(t, []userHome{{Home: home, UID: 501, Username: "alice"}}, nil, nil)
				oldRead, oldLstat, oldFlags, oldRoot := dyldReadDir, dyldLstat, dyldEntryFlags, dyldRootWithFullDiskAccess
				t.Cleanup(func() {
					dyldReadDir, dyldLstat, dyldEntryFlags, dyldRootWithFullDiskAccess = oldRead, oldLstat, oldFlags, oldRoot
				})
				denied, deniedErr := dir, error(&os.PathError{Op: "open", Path: dir, Err: syscall.EPERM})
				if stage == "lstat" {
					denied, deniedErr = plist, &os.PathError{Op: "lstat", Path: plist, Err: syscall.EPERM}
				}
				dyldReadDir = func(path string) ([]os.DirEntry, error) {
					switch {
					case path != dir:
						// Keep the host launchd directories out of the test.
						return nil, &os.PathError{Op: "open", Path: path, Err: syscall.ENOENT}
					case stage == "read_dir":
						return nil, deniedErr
					}
					return os.ReadDir(path)
				}
				dyldLstat = func(path string) (os.FileInfo, error) {
					if stage == "lstat" && path == plist {
						return nil, deniedErr
					}
					return os.Lstat(path)
				}
				dyldEntryFlags = protectionFlags(t, tc, denied, home)
				dyldRootWithFullDiskAccess = func() bool { return tc.rootFDA }
				recs := collectDyldEnvironment(t, overrides)
				status := dyldStatusRecord(t, recs)
				rec := wantProtectedOutcome(t, recs, status, tc, denied, stage+": "+deniedErr.Error())
				if tc.protected {
					if status.Data["partial"] != false {
						t.Errorf("status = %v, want not partial", status.Data)
					}
					if rec.Username != "alice" {
						t.Errorf("username = %q, want alice", rec.Username)
					}
				}
			})
		}
	}
}

// A home that macOS protects in the nested shell startup scan is not
// forwarded by dyld_environment: shell_startup_files records it, and no DYLD
// evidence is lost. dyld_environment stays complete (decision D15). The
// nested status still counts the home.
func TestDyldEnvironmentDoesNotForwardProtectedShellHome(t *testing.T) {
	for _, tc := range protectedFixtures {
		if !tc.protected {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			_, overrides := prepareDyldEnvironmentTest(t)
			home, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			setShellStartupProtection(t, tc, home, true, func(_ context.Context, path string) (uint32, error) {
				if path == home {
					return tc.flags, tc.flagsErr
				}
				return 0, errors.New("fixture: the home cannot be listed")
			})
			overrides.shellStartupTargets = func(context.Context) shellStartupTargets {
				return shellStartupTargets{Homes: []shellHome{{Home: home, Username: "alice"}}}
			}
			recs := collectDyldEnvironment(t, overrides)
			status := dyldStatusRecord(t, recs)
			nested, _ := status.Data["shell_startup_status"].(map[string]any)
			if nested[tc.counter] != 1 {
				t.Fatalf("shell_startup_status %s = %v, want 1: the nested scan must exclude the home", tc.counter, nested[tc.counter])
			}
			for _, r := range recs {
				if r.Data["record_kind"] == collection.StatusRecordKind {
					continue
				}
				if r.Data["path"] == home || r.Data["source_path"] == home || r.Data["home"] == home || r.SourcePath == home {
					t.Errorf("record %v names the protected home, want none in dyld_environment", r.Data)
				}
			}
			if status.Data["partial"] != false {
				t.Errorf("partial = %v, want false", status.Data["partial"])
			}
			for _, counter := range []string{collection.DataVaultCounter, collection.ProtectedByMacOSCounter, "shell_entries_excluded"} {
				if status.Data[counter] != 0 {
					t.Errorf("status %s = %v, want 0", counter, status.Data[counter])
				}
			}
		})
	}
}

// setShellStartupProtection replaces the shell startup seams: an lstat of a
// path directly in the home fails with EPERM when homeDenied is true, the
// ZDOTDIR lookup read of the .zshenv of the home fails with EPERM, and
// flags gives the flags lookup.
func setShellStartupProtection(t *testing.T, tc protectedFixture, home string, homeDenied bool, flags func(context.Context, string) (uint32, error)) {
	t.Helper()
	oldLstat, oldRead, oldFlags, oldRoot := shellStartupLstat, shellStartupReadZDotDirFile, shellStartupEntryFlags, shellStartupRootWithFullDiskAccess
	t.Cleanup(func() {
		shellStartupLstat, shellStartupReadZDotDirFile, shellStartupEntryFlags, shellStartupRootWithFullDiskAccess = oldLstat, oldRead, oldFlags, oldRoot
	})
	shellStartupLstat = func(path string) (os.FileInfo, error) {
		if homeDenied && filepath.Dir(path) == home {
			return nil, &os.PathError{Op: "lstat", Path: path, Err: syscall.EPERM}
		}
		return os.Lstat(path)
	}
	shellStartupReadZDotDirFile = func(path string) ([]byte, error) {
		if path == filepath.Join(home, ".zshenv") {
			return nil, &os.PathError{Op: "open", Path: path, Err: syscall.EPERM}
		}
		return readShellFileBestEffort(path)
	}
	shellStartupEntryFlags = flags
	shellStartupRootWithFullDiskAccess = func() bool { return tc.rootFDA }
}

// excludedRecords returns the excluded_entry records of recs.
func excludedRecords(recs []types.Record) []types.Record {
	var out []types.Record
	for _, r := range recs {
		if r.Data["record_kind"] == collection.ExcludedRecordKind {
			out = append(out, r)
		}
	}
	return out
}

// A home that macOS protects is one excluded_entry of shell_startup_files,
// with the fields of the home failure and the EPERM of its .zshenv lookup:
// no collection_error, not partial. Without root or Full Disk Access, the
// home stays a failed source with uf_datavault_error, and the lookup keeps
// its own collection_error.
func TestShellStartupExcludesProtectedHome(t *testing.T) {
	for _, tc := range protectedFixtures {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			zshenv := filepath.Join(home, ".zshenv")
			setShellStartupProtection(t, tc, home, true, func(_ context.Context, path string) (uint32, error) {
				if path == home {
					return tc.flags, tc.flagsErr
				}
				// The listing of the denied home fails.
				return 0, errors.New("fixture: the home cannot be listed")
			})
			recs, err := collectSystemTestModule(t.Context(), makeShellMod([]string{home}, nil), nil)
			if err != nil {
				t.Fatalf("Stream: %v", err)
			}
			status, _ := splitShellRecords(t, recs)
			readError := "lstat: " + (&os.PathError{Op: "lstat", Path: zshenv, Err: syscall.EPERM}).Error()
			rec := wantProtectedOutcome(t, recs, status, tc, home, readError)
			if !tc.protected {
				if _, ok := recordAt(recs, zshenv, "collection_error"); !ok {
					t.Errorf("no zdotdir_lookup collection_error for %s", zshenv)
				}
				return
			}
			if status.Data["partial"] != false || status.Data["home_read_errors"] != 0 {
				t.Errorf("status = %v, want not partial and no home read error", status.Data)
			}
			if n := len(excludedRecords(recs)); n != 1 {
				t.Errorf("excluded_entry records = %d, want 1 for the home", n)
			}
			unchecked, _ := rec.Data["unchecked_files"].([]string)
			if len(unchecked) == 0 || unchecked[0] != zshenv || rec.Data["home_user"] != filepath.Base(home) || rec.Username != filepath.Base(home) {
				t.Errorf("excluded_entry = %s %v, want the account and unchecked_files from %s", rec.Username, rec.Data, zshenv)
			}
			if want := "open " + zshenv + ": operation not permitted"; rec.Data["zdotdir_lookup_error"] != want {
				t.Errorf("zdotdir_lookup_error = %v, want %q", rec.Data["zdotdir_lookup_error"], want)
			}
		})
	}
}

// A .zshenv that macOS protects in a home that Kangal can search is an
// excluded_entry at the zdotdir_lookup stage. The other candidates are
// still checked. Without root or Full Disk Access, it stays a
// collection_error with uf_datavault_error.
func TestShellStartupExcludesProtectedZshenv(t *testing.T) {
	for _, tc := range protectedFixtures {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			zshenv := filepath.Join(home, ".zshenv")
			if err := os.WriteFile(filepath.Join(home, ".zshrc"), []byte("export A=1\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			setShellStartupProtection(t, tc, home, false, protectionFlags(t, tc, zshenv, home))
			recs, err := collectSystemTestModule(t.Context(), makeShellMod([]string{home}, nil), nil)
			if err != nil {
				t.Fatalf("Stream: %v", err)
			}
			status, _ := splitShellRecords(t, recs)
			wantProtectedOutcome(t, recs, status, tc, zshenv, "zdotdir_lookup: open "+zshenv+": operation not permitted")
			if _, ok := recordAt(recs, filepath.Join(home, ".zshrc"), shellStartupKindFile); !ok {
				t.Errorf("no file record for .zshrc; the other candidates must still be checked")
			}
			if tc.protected && status.Data["partial"] != false {
				t.Errorf("status = %v, want not partial", status.Data)
			}
		})
	}
}
