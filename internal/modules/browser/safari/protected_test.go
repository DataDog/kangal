// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

// protectedFixture is one case of the macOS protected-path rule
// (collection.MacOSProtectionAt). The names have no comma: the homes
// override splits on commas, and the home is below the test directory.
type protectedFixture struct {
	name      string
	flags     uint32
	flagsErr  error
	rootFDA   bool
	protected bool
	counter   string
}

var protectedFixtures = []protectedFixture{
	{name: "data vault", flags: collection.UFDataVault, protected: true, counter: collection.DataVaultCounter},
	{name: "protected for root with Full Disk Access", rootFDA: true, protected: true, counter: collection.ProtectedByMacOSCounter},
	{name: "flags unknown and root with Full Disk Access", flagsErr: errors.New("fixture flags error"), rootFDA: true, protected: true, counter: collection.ProtectedByMacOSCounter},
	{name: "no root with Full Disk Access", flagsErr: errors.New("fixture flags error")},
}

// setSafariProtection points the homes at home and replaces the flags and
// root seams: the flags of denied come from tc, and every other path (the
// home) has no flag.
func setSafariProtection(t *testing.T, tc protectedFixture, home, denied string) {
	t.Helper()
	oldHomes, oldFlags, oldRoot := safariHomesOverride, safariEntryFlags, safariRootWithFullDiskAccess
	t.Cleanup(func() {
		safariHomesOverride, safariEntryFlags, safariRootWithFullDiskAccess = oldHomes, oldFlags, oldRoot
	})
	safariHomesOverride = home
	safariEntryFlags = func(_ context.Context, path string) (uint32, error) {
		if path == denied {
			return tc.flags, tc.flagsErr
		}
		return 0, nil
	}
	safariRootWithFullDiskAccess = func() bool { return tc.rootFDA }
}

// checkSafariProtected runs mod and checks the outcome for path: an
// excluded_entry with the username that is not partial for a protected
// case, otherwise a collection_error with uf_datavault_error that sets
// partial.
func checkSafariProtected(t *testing.T, mod registry.Module, tc protectedFixture, path, username, readError string) {
	t.Helper()
	recs, status := collectValid(t, mod)
	for _, counter := range []string{collection.DataVaultCounter, collection.ProtectedByMacOSCounter} {
		want := 0
		if tc.protected && counter == tc.counter {
			want = 1
		}
		if status[counter] != want {
			t.Errorf("status %s = %v, want %d", counter, status[counter], want)
		}
	}
	var rec types.Record
	for _, r := range recs {
		if r.Data["path"] == path {
			rec = r
		}
	}
	if !tc.protected {
		if status["partial"] != true || rec.Data["record_kind"] != collection.ErrorRecordKind || rec.Data["uf_datavault_error"] != tc.flagsErr.Error() {
			t.Fatalf("status = %v, record = %v; want partial and a collection_error with uf_datavault_error", status, rec.Data)
		}
		return
	}
	if status["partial"] != false || status["source_errors"] != nil {
		t.Fatalf("status = %v, want not partial and no source error", status)
	}
	if rec.Data["record_kind"] != collection.ExcludedRecordKind || rec.Data["read_error"] != readError || rec.Username != username {
		t.Fatalf("record = %+v, want the excluded_entry of %s for %s with read_error %q", rec, path, username, readError)
	}
	wantVault := any(tc.flags&collection.UFDataVault != 0)
	if tc.flagsErr != nil {
		wantVault = nil
	}
	if v, ok := rec.Data["uf_datavault"]; !ok || v != wantVault {
		t.Errorf("uf_datavault = %v (present %v), want %v", v, ok, wantVault)
	}
}

// A Safari artifact whose Lstat macOS denies is an excluded_entry: not
// partial, no collection_error.
func TestSafariStatArtifactExcludesProtectedPath(t *testing.T) {
	for _, tc := range protectedFixtures {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			path := filepath.Join(home, "Library", "Safari", "Downloads.plist")
			setSafariProtection(t, tc, home, path)
			denied := &os.PathError{Op: "lstat", Path: path, Err: syscall.EPERM}
			old := safariLstat
			t.Cleanup(func() { safariLstat = old })
			safariLstat = func(p string) (os.FileInfo, error) {
				if p == path {
					return nil, denied
				}
				return os.Lstat(p)
			}
			checkSafariProtected(t, downloadsModule{}, tc, path, filepath.Base(home), "stat: "+denied.Error())
		})
	}
}

// An Extensions directory that macOS protects, at the Lstat or at the
// open, is an excluded_entry: not partial.
func TestSafariExtensionsExcludesProtectedDirectory(t *testing.T) {
	for _, step := range []string{"stat", "read_dir"} {
		for _, tc := range protectedFixtures {
			t.Run(step+"/"+tc.name, func(t *testing.T) {
				home := t.TempDir()
				dir := filepath.Join(home, "Library", "Safari", "Extensions")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				setSafariProtection(t, tc, home, dir)
				denied := &os.PathError{Op: "open", Path: dir, Err: syscall.EPERM}
				oldLstat, oldOpen := safariLstat, safariOpenDirSame
				t.Cleanup(func() { safariLstat, safariOpenDirSame = oldLstat, oldOpen })
				if step == "stat" {
					safariLstat = func(p string) (os.FileInfo, error) {
						if p == dir {
							return nil, denied
						}
						return os.Lstat(p)
					}
				} else {
					safariOpenDirSame = func(string, os.FileInfo) (*os.File, error) { return nil, denied }
				}
				checkSafariProtected(t, extensionsModule{}, tc, dir, filepath.Base(home), step+": "+denied.Error())
			})
		}
	}
}
