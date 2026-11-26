// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
	"context"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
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

// withSafariHomes points home discovery at homes (comma-separated) for the
// test.
func withSafariHomes(t testing.TB, homes string) {
	t.Helper()
	old := safariHomesOverride
	safariHomesOverride = homes
	t.Cleanup(func() { safariHomesOverride = old })
}
