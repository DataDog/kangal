// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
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
		{"EACCES", &fs.PathError{Op: "open", Path: "/x", Err: syscall.EACCES}, vault, yes, false, "", false, ""},
		{"nil error", nil, vault, yes, false, "", false, ""},
	} {
		got, ok := MacOSProtectionFor(tc.err, tc.flags, tc.rootFDA)
		if ok != tc.want || got.Kind != tc.wantKind || got.DataVault != tc.wantVault || got.FlagsError != tc.wantFlagEr {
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

func TestMacOSProtectionRecordFields(t *testing.T) {
	vault := MacOSProtection{Kind: FilesystemIssueDataVault, DataVault: true}
	if vault.Counter() != DataVaultCounter || vault.Reason() != DataVaultReason {
		t.Errorf("data vault counter, reason = %q, %q", vault.Counter(), vault.Reason())
	}
	if got := vault.Fields(""); len(got) != 1 || got["uf_datavault"] != true {
		t.Errorf("data vault fields = %v", got)
	}
	protected := MacOSProtection{Kind: FilesystemIssueProtectedByMacOS, FlagsError: "no listing"}
	if protected.Counter() != ProtectedByMacOSCounter || protected.Reason() != ProtectedByMacOSReason {
		t.Errorf("protected counter, reason = %q, %q", protected.Counter(), protected.Reason())
	}
	got := protected.Fields("open: operation not permitted")
	if got["uf_datavault"] != false || got["uf_datavault_error"] != "no listing" || got["read_error"] != "open: operation not permitted" {
		t.Errorf("protected fields = %v", got)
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
	flags, err := EntryFlags(path)
	if err != nil || flags != 0x1 {
		t.Fatalf("EntryFlags = %#x, %v; want 0x1", flags, err)
	}
	if _, err := EntryFlags(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("EntryFlags(missing) error = nil, want not listed")
	}
}

func TestFilesystemSummaryKeptEvidenceIssuesAreNotPartial(t *testing.T) {
	for _, tc := range []struct {
		name        string
		summary     FilesystemSummary
		wantPartial bool
	}{
		{"protected paths only", FilesystemSummary{
			DataVaultsNotDescended: 1, ProtectedByMacOSNotDescended: 1,
			IssueCount: 3, KeptEvidenceIssueCount: 3,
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
		if data["data_vaults_not_descended"] != tc.summary.DataVaultsNotDescended ||
			data["protected_by_macos_not_descended"] != tc.summary.ProtectedByMacOSNotDescended {
			t.Errorf("%s: not-descended counts = %v, %v", tc.name, data["data_vaults_not_descended"], data["protected_by_macos_not_descended"])
		}
		if reasons := PartialReasons(data); !tc.wantPartial && len(tc.summary.Issues) == tc.summary.IssueCount && len(reasons) != 0 {
			t.Errorf("%s: PartialReasons = %v, want none (no Full Disk Access hint)", tc.name, reasons)
		}
	}
}
