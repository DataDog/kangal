// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"os"
	"sync"

	"github.com/rs/zerolog/log"
)

// fullDiskAccessProbePath is the system TCC database. macOS privacy
// protection lets a process read it only with Full Disk Access. It is a
// variable so that a test can use a different file.
var fullDiskAccessProbePath = "/Library/Application Support/com.apple.TCC/TCC.db"

var (
	fullDiskAccessOnce   sync.Once
	fullDiskAccessResult bool
)

// HasFullDiskAccess tells if the process has macOS Full Disk Access. It opens
// the system TCC database read-only one time for each process and closes it
// at once. It does not read, write or lock the file. A permission error means
// no Full Disk Access. Any other error gives an unknown result, which is
// also false.
func HasFullDiskAccess() bool {
	fullDiskAccessOnce.Do(func() {
		fullDiskAccessResult = probeFullDiskAccess(fullDiskAccessProbePath)
	})
	return fullDiskAccessResult
}

func probeFullDiskAccess(path string) bool {
	file, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		log.Debug().Err(err).Str("path", path).Msg("full disk access probe: open failed; Full Disk Access is not confirmed")
		return false
	}
	if closeErr := file.Close(); closeErr != nil {
		log.Debug().Err(closeErr).Str("path", path).Msg("full disk access probe: close failed")
	}
	return true
}
