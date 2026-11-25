// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/DataDog/kangal/internal/types"
)

func TestMacOSProtectionFor(t *testing.T) {
	eperm := &fs.PathError{Op: "open", Path: "/Library/Caches/x", Err: syscall.EPERM}
	vault := func() (uint32, error) { return UFDataVault | 0x8, nil }
	noFlag := func() (uint32, error) { return 0, nil }
	flagsFail := func() (uint32, error) { return 0, errors.New("no listing") }
	yes := func() bool { return true }
	no := func() bool { return false }
	for _, tc := range []struct {
		name       string
		err        error
		flags      func() (uint32, error)
		rootFDA    func() bool
		want       bool
		wantKind   FilesystemIssueKind
		wantVault  bool
		wantFlagEr string
	}{
		{"UF_DATAVAULT without root or Full Disk Access", eperm, vault, no, true, FilesystemIssueDataVault, true, ""},
		{"wrapped EPERM with UF_DATAVAULT", fmt.Errorf("walk: %w", eperm), vault, no, true, FilesystemIssueDataVault, true, ""},
		{"no flag, root with Full Disk Access", eperm, noFlag, yes, true, FilesystemIssueProtectedByMacOS, false, ""},
		{"flags unknown, root with Full Disk Access", eperm, flagsFail, yes, true, FilesystemIssueProtectedByMacOS, false, "no listing"},
		{"no flag, no root or Full Disk Access", eperm, noFlag, no, false, "", false, ""},
		// The caller adds the flags error to the failure (FailureFields).
		{"flags unknown, no root or Full Disk Access", eperm, flagsFail, no, false, "", false, "no listing"},
		{"EACCES", &fs.PathError{Op: "open", Path: "/x", Err: syscall.EACCES}, vault, yes, false, "", false, ""},
		{"nil error", nil, vault, yes, false, "", false, ""},
	} {
		got, ok := MacOSProtectionFor(tc.err, tc.flags, tc.rootFDA)
		if ok != tc.want || got.Kind != tc.wantKind || got.DataVault() != tc.wantVault || got.FlagsError != tc.wantFlagEr {
			t.Errorf("%s: MacOSProtectionFor = %+v, %v; want kind %q, data vault %v, flags error %q, %v",
				tc.name, got, ok, tc.wantKind, tc.wantVault, tc.wantFlagEr, tc.want)
		}
	}
	called := false
	check := func() bool { called = true; return true }
	MacOSProtectionFor(syscall.EACCES, func() (uint32, error) { called = true; return 0, nil }, check)
	if called {
		t.Error("MacOSProtectionFor ran a check for an error that is not EPERM")
	}
}

func TestMacOSProtectionExclusion(t *testing.T) {
	vault := MacOSProtection{Kind: FilesystemIssueDataVault}
	got := vault.Exclusion(ProtectedRead{Path: "/Library/Caches/x"})
	if got.Counter != DataVaultCounter || got.Reason != DataVaultReason || got.Path != "/Library/Caches/x" ||
		got.Username != "" || len(got.Fields) != 1 || got.Fields["uf_datavault"] != true {
		t.Errorf("data vault exclusion = %+v", got)
	}
	file := map[string]any{"path": "/private/var/db/lockdown", "source": FileSourceLstat}
	protected := MacOSProtection{Kind: FilesystemIssueProtectedByMacOS}
	got = protected.Exclusion(ProtectedRead{Path: "/private/var/db/lockdown", Username: "_usbmuxd", Stage: "open", Error: "operation not permitted", File: file})
	if got.Counter != ProtectedByMacOSCounter || got.Reason != ProtectedByMacOSReason || got.Username != "_usbmuxd" ||
		got.Fields["uf_datavault"] != false || got.Fields["uf_datavault_error"] != nil ||
		got.Fields["read_error"] != "open: operation not permitted" || got.Fields["file"] == nil {
		t.Errorf("protected exclusion = %+v", got)
	}
	// Flags that Kangal could not read are not known: uf_datavault is null.
	unknown := MacOSProtection{Kind: FilesystemIssueProtectedByMacOS, FlagsError: "no listing"}
	got = unknown.Exclusion(ProtectedRead{Path: "/p", Error: "operation not permitted"})
	if value, ok := got.Fields["uf_datavault"]; !ok || value != nil || got.Fields["uf_datavault_error"] != "no listing" ||
		got.Fields["read_error"] != "operation not permitted" {
		t.Errorf("unknown flags exclusion = %+v; want uf_datavault null", got)
	}
	if fields := unknown.FailureFields(); fields["uf_datavault_error"] != "no listing" || len(fields) != 1 {
		t.Errorf("FailureFields = %v", fields)
	}
	if fields := protected.FailureFields(); fields != nil {
		t.Errorf("FailureFields without a flags error = %v, want nil", fields)
	}
}

func TestFilesystemIssueExclusion(t *testing.T) {
	if _, ok := FilesystemIssueExclusion(FilesystemIssue{Kind: FilesystemIssueFirmlinkNotPresent, Path: "/x"}, nil); ok {
		t.Error("firmlink_not_present gave an exclusion")
	}
	if _, ok := FilesystemIssueExclusion(FilesystemIssue{Kind: FilesystemIssueWalk, Path: "/x"}, nil); ok {
		t.Error("walk gave an exclusion")
	}
	got, ok := FilesystemIssueExclusion(FilesystemIssue{Kind: FilesystemIssueDataVault, Path: "/v", Error: "operation not permitted"}, nil)
	if !ok || got.Counter != DataVaultCounter || got.Fields["uf_datavault"] != true || got.Fields["read_error"] != "operation not permitted" ||
		got.Fields["uf_datavault_error"] != nil || got.Fields["filesystem_observation"] != nil {
		t.Errorf("data vault exclusion = %+v, %v", got, ok)
	}
	got, ok = FilesystemIssueExclusion(FilesystemIssue{Kind: FilesystemIssueProtectedByMacOS, Path: "/p", Error: "operation not permitted"}, nil)
	if value, present := got.Fields["uf_datavault"]; !ok || got.Counter != ProtectedByMacOSCounter || !present || value != nil || got.Fields["uf_datavault_error"] != filesystemFlagsNotObserved {
		t.Errorf("protected exclusion = %+v, %v", got, ok)
	}
}

func TestEntryFlagsReadsTheParentListing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "entry")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	// UF_NODUMP (0x1) is a flag that a user can set.
	if err := syscall.Chflags(path, 0x1); err != nil {
		t.Fatal(err)
	}
	flags, err := EntryFlags(t.Context(), path)
	if err != nil || flags != 0x1 {
		t.Fatalf("EntryFlags = %#x, %v; want 0x1", flags, err)
	}
	if _, err := EntryFlags(t.Context(), filepath.Join(dir, "missing")); err == nil {
		t.Fatal("EntryFlags(missing) error = nil, want not listed")
	}
	stopErr := errors.New("stop")
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(stopErr)
	if _, err := EntryFlags(ctx, path); !errors.Is(err, stopErr) {
		t.Fatalf("EntryFlags(cancelled) error = %v, want the cause", err)
	}
}

func TestFilesystemSummaryKeptEvidenceIssuesAreNotPartial(t *testing.T) {
	for _, tc := range []struct {
		name        string
		summary     FilesystemSummary
		wantPartial bool
	}{
		{"protected paths only", FilesystemSummary{
			IssueCount: 3, KeptEvidenceIssueCount: 3,
			Excluded: map[string]int{DataVaultCounter: 1, ProtectedByMacOSCounter: 1},
			Issues: []FilesystemIssue{
				{Kind: FilesystemIssueDataVault, Path: "/Library/Caches/com.apple.aned", Error: "operation not permitted"},
				{Kind: FilesystemIssueProtectedByMacOS, Path: "/private/var/db/lockdown", Error: "operation not permitted"},
				{Kind: FilesystemIssueFirmlinkNotPresent, Path: "/System/Volumes/Data/AppleInternal", Error: "firmlink not present on this Mac"},
			},
		}, false},
		{"kept issues beyond the sample", FilesystemSummary{IssueCount: 5, KeptEvidenceIssueCount: 5}, false},
		{"one walk issue beyond the sample", FilesystemSummary{IssueCount: 5, KeptEvidenceIssueCount: 4}, true},
	} {
		var records []map[string]any
		st := NewStatus(StatusEnvelope{Module: "m", Category: "c"}, func(r types.Record) error {
			records = append(records, r.Data)
			return nil
		})
		st.AddFilesystemSummary(tc.summary)
		if err := st.Finish(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
		data := records[len(records)-1]
		if data["partial"] != tc.wantPartial {
			t.Errorf("%s: partial = %v, want %v", tc.name, data["partial"], tc.wantPartial)
		}
		if data[DataVaultCounter] != tc.summary.Excluded[DataVaultCounter] ||
			data[ProtectedByMacOSCounter] != tc.summary.Excluded[ProtectedByMacOSCounter] {
			t.Errorf("%s: excluded counts = %v, %v", tc.name, data[DataVaultCounter], data[ProtectedByMacOSCounter])
		}
		if reasons := PartialReasons(data); !tc.wantPartial && len(tc.summary.Issues) == tc.summary.IssueCount && len(reasons) != 0 {
			t.Errorf("%s: PartialReasons = %v, want none (no Full Disk Access hint)", tc.name, reasons)
		}
	}
}

// MacOSProtectionAt names the denied path of the *fs.PathError, names a
// data-vault home when the flags of the denied entry are unknown, keeps a
// failed listing (readdir) as a failure, and does not classify after a
// cancellation.
func TestMacOSProtectionAt(t *testing.T) {
	home := "/Users/a"
	dir := home + "/Library/X"
	open := &fs.PathError{Op: "open", Path: dir, Err: syscall.EPERM}
	root := func() bool { return true }
	noRoot := func() bool { return false }
	flagsBy := func(byPath map[string]uint32) func(context.Context, string) (uint32, error) {
		return func(_ context.Context, path string) (uint32, error) {
			if flags, ok := byPath[path]; ok {
				return flags, nil
			}
			return 0, errors.New("fixture: no listing")
		}
	}
	cancelled, cancel := context.WithCancelCause(t.Context())
	cancel(errors.New("fixture stop"))
	for _, tc := range []struct {
		name       string
		ctx        context.Context
		err        error
		path, home string
		flags      map[string]uint32
		rootFDA    func() bool
		wantOK     bool
		wantDenied string
		wantVault  bool
	}{
		{name: "data vault at the PathError path", ctx: t.Context(), err: fmt.Errorf("list: %w", open), path: "/other", flags: map[string]uint32{dir: UFDataVault}, rootFDA: noRoot, wantOK: true, wantDenied: dir, wantVault: true},
		{name: "relative PathError path keeps path", ctx: t.Context(), err: &fs.PathError{Op: "open", Path: "X", Err: syscall.EPERM}, path: dir, flags: map[string]uint32{dir: 0}, rootFDA: root, wantOK: true, wantDenied: dir},
		{name: "flags unknown, data-vault home", ctx: t.Context(), err: open, path: dir, home: home, flags: map[string]uint32{home: UFDataVault}, rootFDA: noRoot, wantOK: true, wantDenied: home, wantVault: true},
		{name: "flags unknown, home without the flag, no root", ctx: t.Context(), err: open, path: dir, home: home, flags: map[string]uint32{home: 0}, rootFDA: noRoot, wantDenied: dir},
		{name: "flags unknown, no home, root with Full Disk Access", ctx: t.Context(), err: open, path: dir, rootFDA: root, wantOK: true, wantDenied: dir},
		{name: "readdir stays a failure", ctx: t.Context(), err: &fs.PathError{Op: "readdir", Path: dir, Err: syscall.EPERM}, path: dir, flags: map[string]uint32{dir: UFDataVault}, rootFDA: root, wantDenied: dir},
		{name: "cancelled", ctx: cancelled, err: open, path: dir, flags: map[string]uint32{dir: UFDataVault}, rootFDA: root, wantDenied: dir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			protection, denied, ok := MacOSProtectionAt(tc.ctx, tc.err, tc.path, tc.home, flagsBy(tc.flags), tc.rootFDA)
			if ok != tc.wantOK || denied != tc.wantDenied || protection.DataVault() != tc.wantVault {
				t.Fatalf("MacOSProtectionAt = %+v, %q, %v; want ok %v, denied %q, data vault %v", protection, denied, ok, tc.wantOK, tc.wantDenied, tc.wantVault)
			}
		})
	}
}
