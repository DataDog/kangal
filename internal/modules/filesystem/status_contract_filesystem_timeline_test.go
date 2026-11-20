// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package filesystem

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

func TestFilesystemTimelineStatusContract(t *testing.T) {
	statustest.Completed(t, "filesystem_timeline", module{}, newTimelineTestRun(t, &fakeTimelineFilesystemHandle{}))
	statustest.SinkFailure(t, module{}, newTimelineTestRun(t, &fakeTimelineFilesystemHandle{}), 1)
}
