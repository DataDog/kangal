// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package registry

import "testing"

func setRegistryState(t testing.TB, testModules map[string]Module, testGroups map[string][]string) {
	t.Helper()

	regMu.Lock()
	originalModules := modules
	originalGroups := groups
	if testModules != nil {
		modules = testModules
	}
	if testGroups != nil {
		groups = testGroups
	}
	regMu.Unlock()

	t.Cleanup(func() {
		regMu.Lock()
		modules = originalModules
		groups = originalGroups
		regMu.Unlock()
	})
}
