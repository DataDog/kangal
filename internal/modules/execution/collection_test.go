// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"context"
	"fmt"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

func newTestCollectionRun(module registry.Module) *collection.Run {
	snapshot := collection.NewSnapshot(
		"test-collection",
		time.Unix(1, 0),
		"test-host",
	)
	return newTestCollectionRunWithSnapshot(module, snapshot)
}

func newTestCollectionRunWithSnapshot(module registry.Module, snapshot collection.Snapshot) *collection.Run {
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{
		module.Name(): module.Plan(),
	})
	if err != nil {
		panic(fmt.Sprintf("build test module plan: %v", err))
	}
	return collection.NewRun(snapshot, plans)
}

func collectTestModule(ctx context.Context, module registry.Module) ([]types.Record, error) {
	var records []types.Record
	err := module.Stream(ctx, newTestCollectionRun(module), func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	return records, err
}
