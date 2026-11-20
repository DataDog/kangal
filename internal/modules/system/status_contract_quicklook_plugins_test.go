// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

func TestStatusContractQuicklookPlugins(t *testing.T) {
	m := emptyDocumentPluginModule(newQuicklookPluginsModule())
	statustest.Completed(t, "quicklook_plugins", m, newSystemTestRun(m, newDocumentPluginTestHandles()))
}

func TestStatusContractQuicklookPluginsSinkFailure(t *testing.T) {
	m := emptyDocumentPluginModule(newQuicklookPluginsModule())
	statustest.SinkFailure(t, m, newSystemTestRun(m, newDocumentPluginTestHandles()), 1)
}
