// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

// TestCronJobsStatusContract checks the standard collection_status record on
// an empty fixture: every source is absent and crontab -l does not run.
func TestCronJobsStatusContract(t *testing.T) {
	setCronTargets(t, cronFixtureTargets(t.TempDir()))
	m := cronJobsModule{crontabDisabled: true}
	statustest.Completed(t, "cron_jobs", m, newTestCollectionRun(m))
	statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
}
