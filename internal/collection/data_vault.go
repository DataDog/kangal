// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"errors"
	"path/filepath"
	"strings"
	"syscall"
)

// dataVaultHomes are the homes of macOS service accounts that are macOS data
// vaults. The kernel sandbox lets only the owning Apple daemon read a data
// vault: root with Full Disk Access also gets EPERM. A module that walks
// every account home does not try to open these homes.
var dataVaultHomes = []string{
	"/private/var/db/appinstalld",          // _appinstalld
	"/private/var/db/installcoordinationd", // _installcoordinationd
	"/private/var/db/lockdown",             // _usbmuxd
}

const (
	// DataVaultReason is the excluded_entry reason for a data-vault home.
	DataVaultReason = "protected by macOS (data vault); only its Apple service can read it"
	// DataVaultCounter counts the data-vault homes that a module excluded.
	DataVaultCounter = "data_vault_homes_excluded"
)

// IsDataVaultHome tells if path is a data-vault home. It maps the /var, /tmp
// and /etc aliases to /private first.
func IsDataVaultHome(path string) bool {
	path = filepath.Clean(path)
	for _, alias := range []string{"/var", "/tmp", "/etc"} {
		if path == alias || strings.HasPrefix(path, alias+string(filepath.Separator)) {
			path = "/private" + path
			break
		}
	}
	for _, vault := range dataVaultHomes {
		if path == vault {
			return true
		}
	}
	return false
}

// IsDataVaultDenial tells if err, from the open of an account home, comes
// from a macOS data vault that is not in the list above: err is EPERM, the
// home belongs to a service account, and the process has Full Disk Access.
// Without Full Disk Access, EPERM is a privacy denial and stays a failure.
// It calls serviceHome and fullDiskAccess only when the earlier checks
// pass.
func IsDataVaultDenial(err error, serviceHome, fullDiskAccess func() bool) bool {
	return errors.Is(err, syscall.EPERM) && serviceHome() && fullDiskAccess()
}
