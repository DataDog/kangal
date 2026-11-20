// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package filesystem

import (
	"context"
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

// emptyFSEventsModule finds no store, so the run emits only its status.
func emptyFSEventsModule() fseventsModule {
	return fseventsModule{storesResolver: func(context.Context) ([]string, error) { return nil, nil }}
}

func TestStatusContractFSEvents(t *testing.T) {
	rec := statustest.Completed(t, "fsevents", emptyFSEventsModule(), newTestRun(t))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false for a run without stores", rec.Data["partial"])
	}
}

func TestStatusContractFSEventsSinkFailure(t *testing.T) {
	statustest.SinkFailure(t, emptyFSEventsModule(), newTestRun(t), 1)
}
