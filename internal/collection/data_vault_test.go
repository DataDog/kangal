// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import "testing"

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
