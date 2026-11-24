// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProbeFullDiskAccess(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	readable := filepath.Join(dir, "TCC.db")
	if err := os.WriteFile(readable, []byte("db"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if !probeFullDiskAccess(readable) {
		t.Errorf("probeFullDiskAccess(readable) = false, want true")
	}
	if probeFullDiskAccess(filepath.Join(dir, "missing.db")) {
		t.Errorf("probeFullDiskAccess(missing) = true, want false: an unknown result is not Full Disk Access")
	}
	if os.Geteuid() == 0 {
		return
	}
	denied := filepath.Join(dir, "denied.db")
	if err := os.WriteFile(denied, []byte("db"), 0o000); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if probeFullDiskAccess(denied) {
		t.Errorf("probeFullDiskAccess(denied) = true, want false")
	}
}
