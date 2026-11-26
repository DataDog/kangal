// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// UFDataVault is the UF_DATAVAULT file flag (xnu bsd/sys/stat.h). macOS
// lets only an Apple service with a matching entitlement read a directory
// that has this flag. Root with Full Disk Access also gets EPERM.
const UFDataVault = 0x00000080

const (
	// DataVaultCounter counts the excluded paths that macOS denied and that
	// have the UF_DATAVAULT flag.
	DataVaultCounter = "data_vaults_excluded"
	// DataVaultReason is the excluded_entry reason for a data vault.
	DataVaultReason = "protected by macOS (data vault, UF_DATAVAULT flag); only its Apple service can read it"
	// ProtectedByMacOSCounter counts the excluded paths that macOS denied to
	// root with Full Disk Access and that have no UF_DATAVAULT flag.
	ProtectedByMacOSCounter = "protected_by_macos_excluded"
	// ProtectedByMacOSReason is the excluded_entry reason for such a path.
	ProtectedByMacOSReason = "protected by macOS (no UF_DATAVAULT flag); root with Full Disk Access cannot read it"
)

// MacOSProtection tells why macOS denied a read that root with Full Disk
// Access cannot get. Kind is FilesystemIssueDataVault or
// FilesystemIssueProtectedByMacOS.
type MacOSProtection struct {
	Kind FilesystemIssueKind
	// FlagsError is the error text when Kangal could not read the flags of
	// the entry. The entry is then not known to be a data vault.
	FlagsError string
}

// DataVault tells if the entry has the UF_DATAVAULT flag.
func (p MacOSProtection) DataVault() bool {
	return p.Kind == FilesystemIssueDataVault
}

// MacOSProtectionFor tells if err, from the open or stat of a path, is a
// macOS protection that Kangal cannot get past on a live system:
//
//   - err is EPERM and the entry has the UF_DATAVAULT flag: a data vault;
//   - err is EPERM, the entry has no UF_DATAVAULT flag, and the process runs
//     as root with Full Disk Access: protected by macOS.
//
// Otherwise the result is false and err stays a failure: without root or
// Full Disk Access, EPERM is a privacy denial that the user can fix. An
// Endpoint Security (EDR) block also gives EPERM; such a path is not a data
// vault. MacOSProtectionFor calls entryFlags and
// rootWithFullDiskAccess only for EPERM, so a caller pays for them only on
// the failure path. When the result is false after EPERM and entryFlags
// failed, FlagsError still has the error, so that the caller can add it to
// the failure (FailureFields).
func MacOSProtectionFor(err error, entryFlags func() (uint32, error), rootWithFullDiskAccess func() bool) (MacOSProtection, bool) {
	if !errors.Is(err, syscall.EPERM) {
		return MacOSProtection{}, false
	}
	flags, flagsErr := entryFlags()
	if flagsErr == nil && flags&UFDataVault != 0 {
		return MacOSProtection{Kind: FilesystemIssueDataVault}, true
	}
	var protection MacOSProtection
	if flagsErr != nil {
		protection.FlagsError = flagsErr.Error()
	}
	if !rootWithFullDiskAccess() {
		return protection, false
	}
	protection.Kind = FilesystemIssueProtectedByMacOS
	return protection, true
}

// MacOSProtectionAt applies MacOSProtectionFor to err, the error of a read
// of path. home is the account home that holds path, or "" for none.
//
// The denied path is the path of the *fs.PathError in err when it is
// absolute, for example an ancestor that a no-follow walk opened, otherwise
// path. entryFlags reads the flags of the denied entry in the listing of its
// parent. When Kangal cannot read these flags, for example because the
// parent is in a data vault, and home has the UF_DATAVAULT flag, the denied
// path is home: the EPERM comes from the home.
//
// The result is false after a cancellation of ctx (the flags lookup then
// fails with the cause), and for a listing that failed after the open: the
// module loses entries that it had read, so the error stays a failure, as in
// the walker. On darwin os.File.ReadDir names this step "readdir"
// (os/dir_darwin.go). entryFlags and rootWithFullDiskAccess run only for
// EPERM.
func MacOSProtectionAt(ctx context.Context, err error, path, home string, entryFlags func(context.Context, string) (uint32, error), rootWithFullDiskAccess func() bool) (MacOSProtection, string, bool) {
	denied := path
	if context.Cause(ctx) != nil {
		return MacOSProtection{}, denied, false
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		if pathErr.Op == "readdir" {
			return MacOSProtection{}, denied, false
		}
		if filepath.IsAbs(pathErr.Path) {
			denied = pathErr.Path
		}
	}
	protection, ok := MacOSProtectionFor(err, func() (uint32, error) {
		return entryFlags(ctx, denied)
	}, rootWithFullDiskAccess)
	if protection.FlagsError == "" || home == "" || denied == home {
		return protection, denied, ok
	}
	if homeProtection, homeOK := MacOSProtectionFor(err, func() (uint32, error) {
		return entryFlags(ctx, home)
	}, func() bool { return false }); homeOK && homeProtection.DataVault() {
		return homeProtection, home, true
	}
	return protection, denied, ok
}

// RootWithFullDiskAccess tells if the process runs as root (effective UID
// 0) and has Full Disk Access. HasFullDiskAccess probes one time for each
// process. A caller keeps it in a function variable so that a test can
// replace it.
func RootWithFullDiskAccess() bool {
	return os.Geteuid() == 0 && HasFullDiskAccess()
}

// Counter returns the _excluded counter of the protection.
func (p MacOSProtection) Counter() string {
	if p.DataVault() {
		return DataVaultCounter
	}
	return ProtectedByMacOSCounter
}

// Reason returns the excluded_entry reason of the protection.
func (p MacOSProtection) Reason() string {
	if p.DataVault() {
		return DataVaultReason
	}
	return ProtectedByMacOSReason
}

// ProtectedRead is a read of a path that macOS denied (MacOSProtectionFor).
type ProtectedRead struct {
	// Path is the denied path. Username is the account of the path, or "".
	Path, Username string
	// Stage is the step that got the error, for example "open", "lstat" or
	// "list". read_error is then "<stage>: <error>", as the error of a
	// collection_error. Stage can be empty.
	Stage string
	// Error is the error text of the denied step. It can be empty.
	Error string
	// File is the file metadata object of Path (FileObject) from a stat
	// before the denial, or nil when Kangal did not stat the path.
	File map[string]any
}

// Exclusion returns the excluded_entry of read: the counter and reason of
// the protection, the username, and these fields:
//
//   - uf_datavault: the flag; null when Kangal could not read the flags;
//   - uf_datavault_error: why Kangal could not read the flags, if so;
//   - read_error: "<stage>: <error>" when read.Error is not empty;
//   - file: read.File when it is not nil.
//
// A caller can add more fields to the returned Fields map.
func (p MacOSProtection) Exclusion(read ProtectedRead) Exclusion {
	fields := map[string]any{"uf_datavault": p.DataVault()}
	if p.FlagsError != "" {
		fields["uf_datavault"] = nil
		fields["uf_datavault_error"] = p.FlagsError
	}
	if read.Error != "" {
		text := read.Error
		if read.Stage != "" {
			text = read.Stage + ": " + text
		}
		fields["read_error"] = text
	}
	if read.File != nil {
		fields["file"] = read.File
	}
	return Exclusion{Counter: p.Counter(), Path: read.Path, Reason: p.Reason(), Username: read.Username, Fields: fields}
}

// FailureFields returns the fields that a caller adds to the failure of a
// path when MacOSProtectionFor gave false: uf_datavault_error when Kangal
// could not read the flags, otherwise nil.
func (p MacOSProtection) FailureFields() map[string]any {
	if p.FlagsError == "" {
		return nil
	}
	return map[string]any{"uf_datavault_error": p.FlagsError}
}

// filesystemFlagsNotObserved is the uf_datavault_error of a protected
// directory whose file flags the walker did not observe.
const filesystemFlagsNotObserved = "the walker did not observe the file flags of the entry"

// FilesystemIssueExclusion returns the excluded_entry of a walker issue for
// a directory that macOS protects (kind data_vault or protected_by_macos).
// The walker kept the entry and did not enter the directory. candidate is
// the observed entry or nil; its observation goes in
// filesystem_observation. For another kind, the result is false.
func FilesystemIssueExclusion(issue FilesystemIssue, candidate *FilesystemCandidate) (Exclusion, bool) {
	if issue.Kind != FilesystemIssueDataVault && issue.Kind != FilesystemIssueProtectedByMacOS {
		return Exclusion{}, false
	}
	protection := MacOSProtection{Kind: issue.Kind}
	if !protection.DataVault() && (candidate == nil || !candidate.Metadata().Has(FilesystemMetadataFlags)) {
		protection.FlagsError = filesystemFlagsNotObserved
	}
	exclusion := protection.Exclusion(ProtectedRead{Path: issue.Path, Error: issue.Error})
	if candidate != nil {
		exclusion.Fields["filesystem_observation"] = candidate.ObservationData()
	}
	return exclusion, true
}
