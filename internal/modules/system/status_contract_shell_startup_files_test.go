// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

// TestShellStartupFilesStatusContract checks the standard collection_status
// record on an empty fixture: no home and one empty system root.
func TestShellStartupFilesStatusContract(t *testing.T) {
	root := t.TempDir()
	m := shellStartupModule{targetsResolver: func(context.Context) shellStartupTargets {
		return shellStartupTargets{SystemRoots: []string{root}, ReportDiscovery: true}
	}}
	statustest.Completed(t, "shell_startup_files", m, newTestCollectionRun(m))
	statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
}
