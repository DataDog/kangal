// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package packages

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

func TestNPMPackagesStatusContract(t *testing.T) {
	statustest.Completed(t, "npm_packages", module{}, newNPMTestRun(t, &fakeNPMFilesystemHandle{}))
	statustest.SinkFailure(t, module{}, newNPMTestRun(t, &fakeNPMFilesystemHandle{}), 1)
}
