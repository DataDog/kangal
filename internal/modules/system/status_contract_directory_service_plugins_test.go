// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

func emptyDirectoryPluginsModule() directoryPluginsModule {
	return directoryPluginsModule{
		roots: []directoryPluginRoot{},
		report: func(context.Context) map[string]any {
			return map[string]any{"evidence_partial": false, "errors": []string{}}
		},
	}
}

func TestStatusContractDirectoryServicePlugins(t *testing.T) {
	m := emptyDirectoryPluginsModule()
	run := pluginTestRun(t, m, &pluginTestSHA{}, &pluginTestSign{})
	status := statustest.Completed(t, "directory_service_plugins", m, run)
	for _, key := range []string{"roots_count", "roots_scanned_count", "roots_excluded", "entries_count", "bundles_emitted", "evidence_partial_emitted", "source_read_errors", "chunks_emitted", "command_errors"} {
		if status.Data[key] != 0 {
			t.Errorf("collection_status.%s = %v, want 0", key, status.Data[key])
		}
	}
	if status.Data["loaded_reports_emitted"] != 1 || status.Data["partial"] != false {
		t.Errorf("collection_status = %#v, want loaded_reports_emitted 1 and partial false", status.Data)
	}
}

func TestStatusContractDirectoryServicePluginsSinkFailure(t *testing.T) {
	m := emptyDirectoryPluginsModule()
	statustest.SinkFailure(t, m, pluginTestRun(t, m, &pluginTestSHA{}, &pluginTestSign{}), 1)
}
