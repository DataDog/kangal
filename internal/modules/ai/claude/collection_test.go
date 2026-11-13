// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package claude

import (
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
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
