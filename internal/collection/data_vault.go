// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"errors"
	"os"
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
	// DataVault is true when the entry has the UF_DATAVAULT flag.
	DataVault bool
	// FlagsError is the error text when Kangal could not read the flags of
	// the entry. DataVault is then false.
	FlagsError string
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
// Endpoint Security (EDR) block also gives EPERM; such a path has
// DataVault false. MacOSProtectionFor calls entryFlags and
// rootWithFullDiskAccess only for EPERM, so a caller pays for them only on
// the failure path.
func MacOSProtectionFor(err error, entryFlags func() (uint32, error), rootWithFullDiskAccess func() bool) (MacOSProtection, bool) {
	if !errors.Is(err, syscall.EPERM) {
		return MacOSProtection{}, false
	}
	flags, flagsErr := entryFlags()
	if flagsErr == nil && flags&UFDataVault != 0 {
		return MacOSProtection{Kind: FilesystemIssueDataVault, DataVault: true}, true
	}
	if !rootWithFullDiskAccess() {
		return MacOSProtection{}, false
	}
	protection := MacOSProtection{Kind: FilesystemIssueProtectedByMacOS}
	if flagsErr != nil {
		protection.FlagsError = flagsErr.Error()
	}
	return protection, true
}

// RootWithFullDiskAccess tells if the process runs as root (effective UID
// 0) and has Full Disk Access.
func RootWithFullDiskAccess() bool {
	return os.Geteuid() == 0 && HasFullDiskAccess()
}

// Counter returns the _excluded counter of the protection.
func (p MacOSProtection) Counter() string {
	if p.DataVault {
		return DataVaultCounter
	}
	return ProtectedByMacOSCounter
}

// Reason returns the excluded_entry reason of the protection.
func (p MacOSProtection) Reason() string {
	if p.DataVault {
		return DataVaultReason
	}
	return ProtectedByMacOSReason
}

// Fields returns the excluded_entry fields of the protection: uf_datavault,
// uf_datavault_error when Kangal could not read the flags, and read_error
// when readError is not empty.
func (p MacOSProtection) Fields(readError string) map[string]any {
	fields := map[string]any{"uf_datavault": p.DataVault}
	if p.FlagsError != "" {
		fields["uf_datavault_error"] = p.FlagsError
	}
	if readError != "" {
		fields["read_error"] = readError
	}
	return fields
}
