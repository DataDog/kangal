// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package ide

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

// protectedFixture is one case of the macOS protected-path rule
// (collection.MacOSProtectionAt): the flags lookup result and the root with
// Full Disk Access answer.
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
	{name: "flags unknown, root with Full Disk Access", flagsErr: errors.New("fixture flags error"), rootFDA: true, protected: true, counter: collection.ProtectedByMacOSCounter},
	{name: "no root with Full Disk Access", flagsErr: errors.New("fixture flags error")},
}

// setExtensionProtection replaces the flags and root seams: the flags of
// denied come from tc, and every other path (the home) has no flag.
func setExtensionProtection(t *testing.T, tc protectedFixture, denied string) {
	t.Helper()
	oldFlags, oldRoot := extensionEntryFlags, extensionRootWithFullDiskAccess
	t.Cleanup(func() { extensionEntryFlags, extensionRootWithFullDiskAccess = oldFlags, oldRoot })
	extensionEntryFlags = func(_ context.Context, path string) (uint32, error) {
		if path == denied {
			return tc.flags, tc.flagsErr
		}
		return 0, nil
	}
	extensionRootWithFullDiskAccess = func() bool { return tc.rootFDA }
}

// checkProtectedOutcome checks the status and the record of path: an
// excluded_entry that is not partial for a protected case, otherwise a
// collection_error with uf_datavault_error that sets partial.
func checkProtectedOutcome(t *testing.T, recs []types.Record, status map[string]any, tc protectedFixture, path, readError string) types.Record {
	t.Helper()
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
		return rec
	}
	if status["partial"] != false || status["source_errors"] != nil {
		t.Fatalf("status = %v, want not partial and no source error", status)
	}
	if rec.Data["record_kind"] != collection.ExcludedRecordKind || rec.Data["read_error"] != readError {
		t.Fatalf("record = %v, want the excluded_entry of %s with read_error %q", rec.Data, path, readError)
	}
	wantVault := any(tc.flags&collection.UFDataVault != 0)
	if tc.flagsErr != nil {
		wantVault = nil
	}
	if v, ok := rec.Data["uf_datavault"]; !ok || v != wantVault {
		t.Errorf("uf_datavault = %v (present %v), want %v", v, ok, wantVault)
	}
	return rec
}

// An extensions root that macOS protects, at the stat or at the open of
// the listing, is an excluded_entry: not partial, no collection_error.
func TestVSCodeExtensionsExcludesProtectedRoot(t *testing.T) {
	for _, step := range []string{"stat", "read_dir"} {
		for _, tc := range protectedFixtures {
			t.Run(step+"/"+tc.name, func(t *testing.T) {
				home := t.TempDir()
				root := filepath.Join(home, ".vscode", "extensions")
				if err := os.MkdirAll(root, 0o755); err != nil {
					t.Fatal(err)
				}
				withExtensionHomes(t, home)
				setExtensionProtection(t, tc, root)
				denied := &os.PathError{Op: "open", Path: root, Err: syscall.EPERM}
				oldStat, oldRead := extensionStat, extensionReadDir
				t.Cleanup(func() { extensionStat, extensionReadDir = oldStat, oldRead })
				if step == "stat" {
					extensionStat = func(path string) (os.FileInfo, error) {
						if path == root {
							return nil, denied
						}
						return os.Stat(path)
					}
				} else {
					extensionReadDir = func(string) ([]os.DirEntry, error) { return nil, denied }
				}
				recs, status := collectExtensions(t)
				checkProtectedOutcome(t, recs, status, tc, root, step+": "+denied.Error())
			})
		}
	}
}

// A listing that fails after the open stays a failure (readdir), also as
// root with Full Disk Access.
func TestVSCodeExtensionsListingEPERMStaysAFailure(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".vscode", "extensions")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	withExtensionHomes(t, home)
	setExtensionProtection(t, protectedFixtures[0], root)
	old := extensionReadDir
	t.Cleanup(func() { extensionReadDir = old })
	extensionReadDir = func(string) ([]os.DirEntry, error) {
		return nil, &os.PathError{Op: "readdir", Path: root, Err: syscall.EPERM}
	}
	_, status := collectExtensions(t)
	if status["partial"] != true || status[collection.DataVaultCounter] != 0 {
		t.Fatalf("status = %v, want partial and no data vault", status)
	}
}

// An extensions.json whose open macOS denies is an excluded_entry with its
// file object.
func TestVSCodeExtensionsExcludesProtectedIndex(t *testing.T) {
	for _, tc := range protectedFixtures {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			root := filepath.Join(home, ".vscode", "extensions")
			index := filepath.Join(root, "extensions.json")
			writeTestFile(t, index, "[]")
			withExtensionHomes(t, home)
			setExtensionProtection(t, tc, index)
			fi, err := os.Lstat(index)
			if err != nil {
				t.Fatal(err)
			}
			denied := &os.PathError{Op: "open", Path: index, Err: syscall.EPERM}
			old := extensionLoadIndex
			t.Cleanup(func() { extensionLoadIndex = old })
			extensionLoadIndex = func(string) (map[string]map[string]any, []byte, os.FileInfo, error) {
				return nil, nil, fi, denied
			}
			recs, status := collectExtensions(t)
			rec := checkProtectedOutcome(t, recs, status, tc, index, "read: "+denied.Error())
			if tc.protected {
				if file, ok := rec.Data["file"].(map[string]any); !ok || file["path"] != index {
					t.Errorf("file = %v, want the file object of %s", rec.Data["file"], index)
				}
			}
		})
	}
}
