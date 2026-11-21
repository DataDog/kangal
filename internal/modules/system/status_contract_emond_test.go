// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"path/filepath"
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

// TestEmondStatusContract checks the standard collection_status record on an
// empty fixture: both configured directories are absent.
func TestEmondStatusContract(t *testing.T) {
	base := t.TempDir()
	setEmondDirs(t, filepath.Join(base, "rules"), filepath.Join(base, "clients"))
	m := emondModule{}
	statustest.Completed(t, "emond", m, newTestCollectionRun(m))
	statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
}
