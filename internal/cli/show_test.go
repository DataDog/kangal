// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/orchestration"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

func TestShowModulePassesRunAndStampsCollectionID(t *testing.T) {
	snapshot := collection.NewSnapshot(
		"show-collection",
		time.Date(2026, time.August, 14, 10, 0, 0, 0, time.UTC),
		"test-host",
	)
	var receivedRun *collection.Run
	module := collectTestModule{
		name: "shown_module",
		stream: func(_ context.Context, gotRun *collection.Run, emit func(types.Record) error) error {
			receivedRun = gotRun
			return emit(types.Record{
				Module:   "shown_module",
				Category: "test",
				Tool:     "kangal",
				Data:     map[string]any{"record_kind": "test_record"},
			})
		},
	}
	plan, err := orchestration.Build([]registry.Module{module}, 1, nil)
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	var out bytes.Buffer
	if err := showModule(t.Context(), plan, snapshot, &out); err != nil {
		t.Fatalf("showModule() error = %v, want nil", err)
	}
	if receivedRun == nil || receivedRun.Snapshot().CollectionID() != "show-collection" {
		t.Fatalf("Stream() run snapshot = %#v, want show collection", receivedRun)
	}

	var record types.Record
	if err := json.Unmarshal(out.Bytes(), &record); err != nil {
		t.Fatalf("decode shown record: %v", err)
	}
	if got := record.CollectionID; got != "show-collection" {
		t.Errorf("record collection ID = %q, want show-collection", got)
	}
}

func TestShowModuleRejectsNilPlan(t *testing.T) {
	err := showModule(t.Context(), nil, collection.Snapshot{}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("showModule() error = nil, want required-plan error")
	}
}
