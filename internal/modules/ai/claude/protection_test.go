// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package claude

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/sysretry"
	"github.com/DataDog/kangal/internal/types"
)

// protectedCase is one case of the macOS protected-path rule
// (collection.MacOSProtectionFor): the flags lookup result and the root
// with Full Disk Access answer.
type protectedCase struct {
	name      string
	flags     uint32
	flagsErr  error
	rootFDA   bool
	protected bool
	counter   string
}

var protectedCases = []protectedCase{
	{name: "data vault", flags: collection.UFDataVault, protected: true, counter: collection.DataVaultCounter},
	{name: "protected for root with Full Disk Access", rootFDA: true, protected: true, counter: collection.ProtectedByMacOSCounter},
	{name: "flags unknown, root with Full Disk Access", flagsErr: errors.New("fixture flags error"), rootFDA: true, protected: true, counter: collection.ProtectedByMacOSCounter},
	{name: "no root with Full Disk Access", flagsErr: errors.New("fixture flags error")},
}

// setProtection makes the open of the child directory deniedName fail with
// EPERM, and answers the flags and root checks from tc for deniedPath. The
// flags lookup of the home answers "no flag".
func setProtection(t *testing.T, tc protectedCase, home, deniedName, deniedPath string) {
	t.Helper()
	oldOpenat, oldFlags, oldRoot := transcriptsOpenat, transcriptsEntryFlags, transcriptsRootWithFullDiskAccess
	t.Cleanup(func() {
		transcriptsOpenat, transcriptsEntryFlags, transcriptsRootWithFullDiskAccess = oldOpenat, oldFlags, oldRoot
	})
	transcriptsOpenat = func(ctx context.Context, dirfd int, name string, flags int, mode uint32) (int, error) {
		if name == deniedName {
			return -1, unix.EPERM
		}
		return sysretry.Openat(ctx, dirfd, name, flags, mode)
	}
	transcriptsEntryFlags = func(_ context.Context, path string) (uint32, error) {
		switch path {
		case deniedPath:
			return tc.flags, tc.flagsErr
		case home:
			return 0, nil
		}
		t.Errorf("EntryFlags(%q) on a path that is not denied", path)
		return 0, errors.New("not denied")
	}
	transcriptsRootWithFullDiskAccess = func() bool { return tc.rootFDA }
}

// A .claude/projects directory that macOS protects is an excluded_entry:
// not partial, no collection_error, no source error, both counters
// present. Without root or Full Disk Access, EPERM stays a failed source
// with uf_datavault_error.
func TestProtectedProjectsDirectoryIsExcluded(t *testing.T) {
	for _, tc := range protectedCases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			projects := filepath.Join(home, claudeDirName, projectsDirName)
			makeProjectDir(t, home, "-p")
			setHomes(t, home)
			setProtection(t, tc, home, projectsDirName, projects)
			recs := collect(t)
			status := statusRecord(t, recs).Data
			for _, counter := range []string{collection.DataVaultCounter, collection.ProtectedByMacOSCounter} {
				want := 0
				if tc.protected && counter == tc.counter {
					want = 1
				}
				if status[counter] != want {
					t.Errorf("status %s = %v, want %d", counter, status[counter], want)
				}
			}
			failures := byKind(recs, collection.ErrorRecordKind)
			excluded := byKind(recs, collection.ExcludedRecordKind)
			if !tc.protected {
				if status["partial"] != true || len(failures) != 1 || failures[0].Data["uf_datavault_error"] != tc.flagsErr.Error() || len(excluded) != 0 {
					t.Fatalf("status = %v, failures = %v; want partial and one collection_error with uf_datavault_error", status, failures)
				}
				return
			}
			if status["partial"] != false || status["source_errors"] != nil || len(failures) != 0 || status["source_read_errors"] != 0 || status["directory_errors"] != 0 {
				t.Fatalf("status = %v, failures = %v; want not partial, no failure", status, failures)
			}
			if reasons := collection.PartialReasons(status); len(reasons) != 0 {
				t.Errorf("PartialReasons = %v, want none (no Full Disk Access hint)", reasons)
			}
			if len(excluded) != 1 {
				t.Fatalf("excluded_entry records = %v, want one", excluded)
			}
			rec := excluded[0].Data
			wantVault := any(tc.flags&collection.UFDataVault != 0)
			if tc.flagsErr != nil {
				wantVault = nil
				if rec["uf_datavault_error"] != tc.flagsErr.Error() {
					t.Errorf("uf_datavault_error = %v, want %q", rec["uf_datavault_error"], tc.flagsErr)
				}
			}
			if rec["path"] != projects || rec["read_error"] != reasonDirUnreadable+": "+unix.EPERM.Error() || rec["uf_datavault"] != wantVault {
				t.Errorf("excluded_entry = %v, want path %s, read_error %q, uf_datavault %v", rec, projects, reasonDirUnreadable+": "+unix.EPERM.Error(), wantVault)
			}
			if file, ok := rec["file"].(map[string]any); !ok || file["path"] != projects {
				t.Errorf("excluded_entry file = %v, want the file object of %s", rec["file"], projects)
			}
			if len(byKind(recs, recordKindNotCollected)) != 1 {
				t.Errorf("not_collected_entry records = %d, want 1 (the evidence stays)", len(byKind(recs, recordKindNotCollected)))
			}
		})
	}
}

// A listing that fails after the open (readdir) stays a failure, also for
// a data vault as root with Full Disk Access (D10).
func TestProtectedListingEPERMStaysAFailure(t *testing.T) {
	home := t.TempDir()
	makeProjectDir(t, home, "-p")
	setHomes(t, home)
	setProtection(t, protectedCases[1], home, "", "")
	oldRead := transcriptsReadDir
	t.Cleanup(func() { transcriptsReadDir = oldRead })
	transcriptsReadDir = func(f *os.File) ([]os.DirEntry, error) {
		return nil, &os.PathError{Op: "readdir", Path: f.Name(), Err: syscall.EPERM}
	}
	transcriptsEntryFlags = func(context.Context, string) (uint32, error) {
		t.Error("EntryFlags ran for a readdir EPERM")
		return collection.UFDataVault, nil
	}
	recs := collect(t)
	status := statusRecord(t, recs).Data
	if status["partial"] != true || len(byKind(recs, collection.ExcludedRecordKind)) != 0 || len(byKind(recs, collection.ErrorRecordKind)) == 0 {
		t.Fatalf("status = %v; want partial with a collection_error and no excluded_entry", status)
	}
}

// After a cancellation the rule does not classify: the flags lookup would
// fail with the cause.
func TestProtectedRuleDoesNotClassifyAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errors.New("fixture stop"))
	oldFlags := transcriptsEntryFlags
	t.Cleanup(func() { transcriptsEntryFlags = oldFlags })
	transcriptsEntryFlags = func(context.Context, string) (uint32, error) {
		t.Error("EntryFlags ran after a cancellation")
		return collection.UFDataVault, nil
	}
	var recs []types.Record
	st := &collectStats{status: collection.NewStatus(collection.StatusEnvelope{Module: moduleName, Category: category}, func(r types.Record) error {
		recs = append(recs, r)
		return nil
	}), ctx: ctx, home: "/Users/a"}
	if err := recordNotCollected(st, "/Users/a/.claude", reasonDirUnreadable, unix.EPERM, false, nil); err != nil {
		t.Fatalf("recordNotCollected: %v", err)
	}
	if len(recs) != 1 || recs[0].Data["record_kind"] != collection.ErrorRecordKind {
		t.Fatalf("records = %v, want one collection_error", recs)
	}
}
