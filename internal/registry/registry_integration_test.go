// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package registry_test

import (
	"context"
	"reflect"
	"slices"
	"testing"

	_ "github.com/DataDog/kangal/internal/modules/activity"
	_ "github.com/DataDog/kangal/internal/modules/ai/claude"
	_ "github.com/DataDog/kangal/internal/modules/apps/ide"
	_ "github.com/DataDog/kangal/internal/modules/browser/chrome"
	_ "github.com/DataDog/kangal/internal/modules/browser/safari"
	_ "github.com/DataDog/kangal/internal/modules/execution"
	_ "github.com/DataDog/kangal/internal/modules/filesystem"
	_ "github.com/DataDog/kangal/internal/modules/logs"
	_ "github.com/DataDog/kangal/internal/modules/network"
	_ "github.com/DataDog/kangal/internal/modules/packages"
	_ "github.com/DataDog/kangal/internal/modules/system"

	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

type legacyCollector interface {
	Collect(context.Context) ([]types.Record, error)
}

func TestGroupMembersRegistered(t *testing.T) {
	for _, group := range []string{"all", "execution", "filesystem", "forensic/persistence", "triage"} {
		members, ok := registry.GroupMembers(group)
		if !ok {
			t.Fatalf("group %q not registered", group)
		}
		if len(members) == 0 {
			t.Fatalf("group %q has no members", group)
		}
		for _, name := range members {
			if _, ok := registry.Get(name); !ok {
				t.Errorf("group %q contains unregistered module %q", group, name)
			}
		}
	}
}

func TestFilesystemTimelineRegisteredInFilesystemAndAll(t *testing.T) {
	module, ok := registry.Get("filesystem_timeline")
	if !ok {
		t.Fatal("filesystem_timeline is not registered")
	}
	if module.Category() != "filesystem" {
		t.Errorf("filesystem_timeline category = %q, want filesystem", module.Category())
	}
	for _, group := range []string{"filesystem", "all"} {
		members, ok := registry.GroupMembers(group)
		if !ok {
			t.Fatalf("group %q not registered", group)
		}
		if !slices.Contains(members, "filesystem_timeline") {
			t.Errorf("group %q members = %v, want filesystem_timeline", group, members)
		}
	}
}

func TestRegisteredModulesDoNotExposeLegacyCollect(t *testing.T) {
	for _, module := range registry.All() {
		if exposesLegacyCollect(module) {
			t.Errorf("module %q exposes legacy Collect; use Plan and Stream only", module.Name())
		}
	}
}

func exposesLegacyCollect(module any) bool {
	typ := reflect.TypeOf(module)
	if typ == nil {
		return false
	}
	legacy := reflect.TypeFor[legacyCollector]()
	return typ.Implements(legacy) || (typ.Kind() != reflect.Pointer && reflect.PointerTo(typ).Implements(legacy))
}

type valueLegacyCollector struct{}

func (valueLegacyCollector) Collect(context.Context) ([]types.Record, error) { return nil, nil }

type pointerLegacyCollector struct{}

func (*pointerLegacyCollector) Collect(context.Context) ([]types.Record, error) { return nil, nil }

func TestExposesLegacyCollect(t *testing.T) {
	for _, tt := range []struct {
		name   string
		module any
		want   bool
	}{
		{name: "nil"},
		{name: "no legacy method", module: struct{}{}},
		{name: "pointer without legacy method", module: &struct{}{}},
		{name: "value receiver", module: valueLegacyCollector{}, want: true},
		{name: "value receiver via pointer", module: &valueLegacyCollector{}, want: true},
		{name: "pointer receiver registered as value", module: pointerLegacyCollector{}, want: true},
		{name: "pointer receiver registered as pointer", module: &pointerLegacyCollector{}, want: true},
		{name: "typed nil pointer", module: (*pointerLegacyCollector)(nil), want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := exposesLegacyCollect(tt.module); got != tt.want {
				t.Fatalf("exposesLegacyCollect(%T) = %v, want %v", tt.module, got, tt.want)
			}
		})
	}
}

func TestSpotlightImportersRegisteredInGroups(t *testing.T) {
	for _, group := range []string{"system", "all", "forensic/persistence", "triage"} {
		members, ok := registry.GroupMembers(group)
		if !ok || !slices.Contains(members, "spotlight_importers") {
			t.Fatalf("group %s missing spotlight_importers", group)
		}
	}
}

func TestQuicklookPluginsRegisteredInGroups(t *testing.T) {
	for _, group := range []string{"system", "all", "forensic/persistence", "triage"} {
		members, ok := registry.GroupMembers(group)
		if !ok || !slices.Contains(members, "quicklook_plugins") {
			t.Fatalf("group %s missing quicklook_plugins", group)
		}
	}
}

func TestFSEventsRegisteredInFilesystemAndAll(t *testing.T) {
	module, ok := registry.Get("fsevents")
	if !ok {
		t.Fatal("fsevents module is not registered")
	}
	if got := module.Category(); got != "filesystem" {
		t.Errorf("fsevents category = %q, want filesystem", got)
	}
	for _, group := range []string{"filesystem", "all"} {
		members, ok := registry.GroupMembers(group)
		if !ok {
			t.Fatalf("group %q not registered", group)
		}
		if !slices.Contains(members, "fsevents") {
			t.Errorf("group %q members = %v, want fsevents", group, members)
		}
	}
}
