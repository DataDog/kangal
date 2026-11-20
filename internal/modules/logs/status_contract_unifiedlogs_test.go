// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package logs

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
)

func TestStatusContractUnifiedLogs(t *testing.T) {
	t.Run("completed", func(t *testing.T) {
		handle := fakeHandle(t, "", "", collection.UnifiedLogSummary{})
		statustest.Completed(t, "unifiedlogs", module{}, newUnifiedLogTestRun(t, handle))
	})
	t.Run("sink failure", func(t *testing.T) {
		handle := fakeHandle(t, "", "", collection.UnifiedLogSummary{})
		statustest.SinkFailure(t, module{}, newUnifiedLogTestRun(t, handle), 1)
	})
}
