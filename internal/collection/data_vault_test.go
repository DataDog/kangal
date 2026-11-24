// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"fmt"
	"io/fs"
	"syscall"
	"testing"
)

func TestIsDataVaultHome(t *testing.T) {
	for path, want := range map[string]bool{
		"/var/db/lockdown":                     true,
		"/private/var/db/lockdown/":            true,
		"/var/db/appinstalld":                  true,
		"/private/var/db/installcoordinationd": true,
		"/var/db/lockdown/sub":                 false,
		"/var/db":                              false,
		"/Users/alice":                         false,
	} {
		if got := IsDataVaultHome(path); got != want {
			t.Errorf("IsDataVaultHome(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestIsDataVaultDenial(t *testing.T) {
	eperm := &fs.PathError{Op: "open", Path: "/var/db/x", Err: syscall.EPERM}
	yes := func() bool { return true }
	no := func() bool { return false }
	for _, tc := range []struct {
		name              string
		err               error
		service, fullDisk func() bool
		want              bool
	}{
		{"EPERM service home with Full Disk Access", eperm, yes, yes, true},
		{"wrapped EPERM", fmt.Errorf("open home: %w", eperm), yes, yes, true},
		{"no Full Disk Access", eperm, yes, no, false},
		{"user home", eperm, no, yes, false},
		{"EACCES", &fs.PathError{Op: "open", Path: "/var/db/x", Err: syscall.EACCES}, yes, yes, false},
		{"nil error", nil, yes, yes, false},
	} {
		if got := IsDataVaultDenial(tc.err, tc.service, tc.fullDisk); got != tc.want {
			t.Errorf("%s: IsDataVaultDenial = %v, want %v", tc.name, got, tc.want)
		}
	}
	called := false
	IsDataVaultDenial(nil, func() bool { called = true; return true }, func() bool { called = true; return true })
	if called {
		t.Error("IsDataVaultDenial called a check for an error that is not EPERM")
	}
}
