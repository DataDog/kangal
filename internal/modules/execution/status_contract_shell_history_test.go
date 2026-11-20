// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

func TestStatusContractShellHistory(t *testing.T) {
	m := shellHistoryFixtureModule()
	rec := statustest.Completed(t, "shell_history", m, newTestCollectionRun(m))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false for a run without homes", rec.Data["partial"])
	}
}

func TestStatusContractShellHistorySinkFailure(t *testing.T) {
	m := shellHistoryFixtureModule()
	statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
}
