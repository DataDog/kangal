// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

func TestStatusContractPreferencePanes(t *testing.T) {
	m := prefRoots()
	status := statustest.Completed(t, "preference_panes", m, prefTestRun(t, m, &prefTestSHA{}, &prefTestSign{}))
	for _, key := range []string{"roots_count", "roots_scanned_count", "roots_excluded", "entries_count", "matched_entries_count", "bundles_emitted", "evidence_partial_emitted", "source_read_errors", "home_discovery_errors", "chunks_emitted"} {
		if status.Data[key] != 0 {
			t.Errorf("collection_status.%s = %v, want 0", key, status.Data[key])
		}
	}
}

func TestStatusContractPreferencePanesSinkFailure(t *testing.T) {
	m := prefRoots()
	statustest.SinkFailure(t, m, prefTestRun(t, m, &prefTestSHA{}, &prefTestSign{}), 1)
}
