// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

// protectedFixture is one case of the macOS protected-path rule
// (collection.MacOSProtectionAt): the flags lookup result and the root with
// Full Disk Access answer. The names have no comma: the homes override
// splits on commas, and the home is below the test directory.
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

// setChromeProtection replaces the flags and root seams: the flags of
// denied come from tc, and every other path (the home) has no flag.
func setChromeProtection(t *testing.T, tc protectedFixture, denied string) {
	t.Helper()
	oldFlags, oldRoot := chromeEntryFlags, chromeRootWithFullDiskAccess
	t.Cleanup(func() { chromeEntryFlags, chromeRootWithFullDiskAccess = oldFlags, oldRoot })
	chromeEntryFlags = func(_ context.Context, path string) (uint32, error) {
		if path == denied {
			return tc.flags, tc.flagsErr
		}
		return 0, nil
	}
	chromeRootWithFullDiskAccess = func() bool { return tc.rootFDA }
}

// runProtected runs module and checks the outcome for path: an
// excluded_entry with the username that is not partial for a protected
// case, otherwise a collection_error with uf_datavault_error that sets
// partial.
func runProtected(t *testing.T, module registry.Module, tc protectedFixture, path, username, readError string) {
	t.Helper()
	records, err := collectDataRecords(t, t.Context(), module)
	if err != nil {
		t.Fatalf("Stream = %v", err)
	}
	status := collectStatus(t, module)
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
	for _, r := range records {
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

func setChromeHomes(t *testing.T, homes string) {
	t.Helper()
	old := chromeHomesOverride
	chromeHomesOverride = homes
	t.Cleanup(func() { chromeHomesOverride = old })
}

// A Chrome variant directory or a Preferences entry that macOS protects is
// an excluded_entry of profile discovery: not partial.
func TestChromeProfileDiscoveryExcludesProtectedPath(t *testing.T) {
	for _, step := range []string{"variant", "preferences"} {
		for _, tc := range protectedFixtures {
			t.Run(step+"/"+tc.name, func(t *testing.T) {
				home := t.TempDir()
				chromeDir := filepath.Join(home, "Library", "Application Support", "Google", "Chrome")
				prefs := filepath.Join(chromeDir, "Default", "Preferences")
				if err := os.MkdirAll(filepath.Dir(prefs), 0o755); err != nil {
					t.Fatal(err)
				}
				setChromeHomes(t, home)
				oldRead, oldLstat := profileReadDir, profileLstat
				t.Cleanup(func() { profileReadDir, profileLstat = oldRead, oldLstat })
				var path, readError string
				if step == "variant" {
					path = chromeDir
					denied := fmt.Errorf("open directory %s: %w", chromeDir, unix.EPERM)
					readError = "profile_discovery: " + denied.Error()
					profileReadDir = func(ctx context.Context, p string) ([]os.DirEntry, error) {
						if p == chromeDir {
							return nil, denied
						}
						return readDirNoFollow(ctx, p)
					}
				} else {
					path = prefs
					denied := &os.PathError{Op: "lstat", Path: prefs, Err: syscall.EPERM}
					readError = "profile_discovery: " + denied.Error()
					profileLstat = func(string) (os.FileInfo, error) { return nil, denied }
				}
				setChromeProtection(t, tc, path)
				runProtected(t, cookiesModule{}, tc, path, filepath.Base(home), readError)
			})
		}
	}
}

// A browser root that macOS protects is an excluded_entry of
// chrome_downloads: not partial.
func TestChromeDownloadsExcludesProtectedRoot(t *testing.T) {
	for _, tc := range protectedFixtures {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			root := filepath.Join(home, "Library", "Application Support", "Google", "Chrome")
			denied := fmt.Errorf("open directory component %q: %w", "Chrome", unix.EPERM)
			old := downloadsOpenRoot
			t.Cleanup(func() { downloadsOpenRoot = old })
			downloadsOpenRoot = func(path string) (*os.File, error) {
				if path == root {
					return nil, denied
				}
				return nil, os.ErrNotExist
			}
			setChromeProtection(t, tc, root)
			runProtected(t, downloadsModule{homes: []string{home}}, tc, root, filepath.Base(home), "browser_discovery: "+denied.Error())
		})
	}
}

// A Chrome variant directory whose open macOS denies is an excluded_entry
// of chrome_notifications: not partial.
func TestChromeNotificationsExcludesProtectedVariant(t *testing.T) {
	for _, tc := range protectedFixtures {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			chromeDir := filepath.Join(home, "Library", "Application Support", "Google", "Chrome")
			setChromeHomes(t, home)
			old := notificationsOpenVariantDir
			t.Cleanup(func() { notificationsOpenVariantDir = old })
			notificationsOpenVariantDir = func(path string) notificationOpenedDir {
				if path == chromeDir {
					return notificationOpenedDir{status: "open_failed", err: unix.EPERM}
				}
				return notificationOpenedDir{status: "stat_failed", err: os.ErrNotExist}
			}
			setChromeProtection(t, tc, chromeDir)
			runProtected(t, notificationsModule{}, tc, chromeDir, filepath.Base(home), "chrome_variant_directory_open: "+unix.EPERM.Error())
		})
	}
}
