// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package ide

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

func TestIDEAutomationStatusContract(t *testing.T) {
	statustest.Completed(t, "ide_automation", ideAutomation{}, newIDEAutomationTestRun(t, &fakeIDEFilesystemHandle{}))
	statustest.SinkFailure(t, ideAutomation{}, newIDEAutomationTestRun(t, &fakeIDEFilesystemHandle{}), 1)
}
