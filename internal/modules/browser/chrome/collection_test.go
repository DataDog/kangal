// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"context"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

func newTestCollectionRun(t testing.TB, module registry.Module) *collection.Run {
	t.Helper()
	planOption, err := collection.WithModulePlans(map[string]collection.ModulePlan{
		module.Name(): module.Plan(),
	})
	if err != nil {
		t.Fatalf("WithModulePlans: %v", err)
	}
	return collection.NewRun(
		collection.NewSnapshot("test-collection", time.Unix(0, 0), "snapshot-host"),
		planOption,
	)
}

func collectTestRecords(t testing.TB, ctx context.Context, module registry.Module) ([]types.Record, error) {
	t.Helper()
	var records []types.Record
	err := module.Stream(ctx, newTestCollectionRun(t, module), func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	return records, err
}

// collectDataRecords runs module, checks its status record and returns the
// records without the status record.
func collectDataRecords(t testing.TB, ctx context.Context, module registry.Module) ([]types.Record, error) {
	t.Helper()
	records, err := collectTestRecords(t, ctx, module)
	if verr := statustest.Validate(records); verr != nil {
		t.Errorf("%s: status record: %v", module.Name(), verr)
	}
	if n := len(records); n > 0 && records[n-1].Data["record_kind"] == collection.StatusRecordKind {
		records = records[:n-1]
	}
	return records, err
}

// collectStatus runs module and returns its status record.
func collectStatus(t testing.TB, module registry.Module) map[string]any {
	t.Helper()
	records, err := collectTestRecords(t, context.Background(), module)
	if err != nil {
		t.Fatalf("%s: Stream = %v", module.Name(), err)
	}
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("%s: status record: %v", module.Name(), verr)
	}
	return records[len(records)-1].Data
}
