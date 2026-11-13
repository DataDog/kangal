// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package registry

import (
	"context"
	"slices"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

// Ensure registry behaves sanely with a dummy module.
type dummy struct{}

func (dummy) Name() string        { return "dummy" }
func (dummy) Description() string { return "d" }
func (dummy) Category() string    { return "test" }
func (dummy) Plan() collection.ModulePlan {
	return collection.ModulePlan{}
}
func (dummy) Stream(_ context.Context, _ *collection.Run, _ func(types.Record) error) error {
	return nil
}

func TestRegisterGetAll(t *testing.T) {
	setRegistryState(t, make(map[string]Module), make(map[string][]string))

	Register(dummy{})
	Register(testModule{name: "another"})
	Register(dummy{})

	if _, ok := Get("dummy"); !ok {
		t.Fatal("expected to get dummy")
	}
	if len(All()) == 0 {
		t.Fatal("expected non-empty registry")
	}
	if got := ResolveModules([]string{"all"}); !slices.Equal(got, []string{"dummy", "another"}) {
		t.Fatalf("ResolveModules(all) = %v, want [dummy another]", got)
	}
	if got, ok := GroupMembers("all"); !ok || !slices.Equal(got, []string{"another", "dummy"}) {
		t.Fatalf("GroupMembers(all) = %v, %v; want [another dummy], true", got, ok)
	}
}
