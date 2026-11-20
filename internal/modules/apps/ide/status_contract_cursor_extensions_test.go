// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package ide

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

// TestStatusContractCursorExtensions runs cursor_extensions on a home without
// an extensions root. The module must end with one valid completed status
// record and must stop after a sink failure.
func TestStatusContractCursorExtensions(t *testing.T) {
	withExtensionHomes(t, t.TempDir())
	mod := cursorModule{}
	rec := statustest.Completed(t, "cursor_extensions", mod, newExtensionTestRun())
	if rec.Data["partial"] != false || rec.Data["artifacts_excluded"] != 1 {
		t.Errorf("partial = %v, artifacts_excluded = %v, want false and 1 (status %#v)", rec.Data["partial"], rec.Data["artifacts_excluded"], rec.Data)
	}
	statustest.SinkFailure(t, mod, newExtensionTestRun(), 1)
}
