// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

// minimalProcessModule lists one process and no descriptor. A ps snapshot
// without a row is a failed run, so the fixture has one row.
func minimalProcessModule() processModule {
	return processModule{
		psStructuredRunner: runnerFrom("  100     1     0     0     0     0     0     0 root root Ss   Fri Jul 31 10:00:00 2026     18-06:00:00 /sbin/launchd\n"),
		psArgsRunner:       runnerFrom(psArgsRow(100, 0, "Fri Jul 31 10:00:00 2026", "/sbin/launchd")),
		lsofRunner:         runnerFrom(""),
	}
}

func TestStatusContractProcess(t *testing.T) {
	m := minimalProcessModule()
	rec := statustest.Completed(t, "process", m, newTestCollectionRun(m))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false", rec.Data["partial"])
	}
}

func TestStatusContractProcessSinkFailure(t *testing.T) {
	m := minimalProcessModule()
	statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
}
