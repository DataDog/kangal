// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

// TestStatusContractNotifications runs safari_notifications on a home without Safari files.
// The module must end with one valid completed status record and must stop
// after a sink failure.
func TestStatusContractNotifications(t *testing.T) {
	withSafariHomes(t, t.TempDir())
	mod := notificationsModule{}
	rec := statustest.Completed(t, "safari_notifications", mod, newTestCollectionRun(t, mod))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false for a home without Safari files (status %#v)", rec.Data["partial"], rec.Data)
	}
	statustest.SinkFailure(t, mod, newTestCollectionRun(t, mod), 1)
}
