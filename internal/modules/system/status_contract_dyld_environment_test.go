// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

// TestDyldEnvironmentStatusContract checks the standard collection_status
// record on an empty fixture: no launchd plist, an empty app root, no shell
// startup target and no launchctl value.
func TestDyldEnvironmentStatusContract(t *testing.T) {
	_, overrides := prepareDyldEnvironmentTest(t)
	m := dyldEnvironmentModule{overrides: overrides}
	statustest.Completed(t, "dyld_environment", m, newDyldTestCollectionRun(t))
	statustest.SinkFailure(t, m, newDyldTestCollectionRun(t), 1)
}
