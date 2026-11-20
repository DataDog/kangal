// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

func emptyDocumentPluginModule(m documentPluginModule) documentPluginModule {
	m.fixtureRoots = []documentPluginRoot{}
	return m
}

func TestStatusContractSpotlightImporters(t *testing.T) {
	m := emptyDocumentPluginModule(newSpotlightImportersModule())
	status := statustest.Completed(t, "spotlight_importers", m, newSystemTestRun(m, newDocumentPluginTestHandles()))
	for _, key := range []string{"roots_count", "roots_scanned_count", "roots_excluded", "entries_count", "candidate_entries_count", "bundles_emitted", "evidence_partial_emitted", "source_read_errors", "home_discovery_errors", "chunks_emitted", "event_time_fallback_count"} {
		if status.Data[key] != 0 {
			t.Errorf("collection_status.%s = %v, want 0", key, status.Data[key])
		}
	}
	if status.Data["scope"] != "installed_bundles_in_declared_roots" || status.Data["home_scope"] != "discovered_local_accounts" {
		t.Errorf("collection_status scope = %v, home_scope = %v", status.Data["scope"], status.Data["home_scope"])
	}
}

func TestStatusContractSpotlightImportersSinkFailure(t *testing.T) {
	m := emptyDocumentPluginModule(newSpotlightImportersModule())
	statustest.SinkFailure(t, m, newSystemTestRun(m, newDocumentPluginTestHandles()), 1)
}
