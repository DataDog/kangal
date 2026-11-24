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
	_ "github.com/DataDog/kangal/internal/modules/ai/codex"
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

var wantForensicPersistence = []string{
	"at_jobs",
	"authorization_plugins",
	"btm_login_items",
	"chrome_extensions",
	"chrome_notifications",
	"configuration_profiles",
	"cron_jobs",
	"cursor_extensions",
	"dyld_environment",
	"emond",
	"git_hooks",
	"ide_automation",
	"kernel_extensions",
	"launch_items",
	"login_hooks",
	"pam_modules",
	"preference_panes",
	"quicklook_plugins",
	"directory_service_plugins",
	"safari_extensions",
	"safari_notifications",
	"shell_startup_files",
	"spotlight_importers",
	"system_extensions",
	"tal_apps_relaunch",
	"tcc_grants",
	"vscode_extensions",
}

var wantLive = []string{
	"process",
	"network_connections",
	"neighbor_cache",
	"utmpx",
}

func TestLiveGroupMembers(t *testing.T) {
	raw, ok := registry.GetGroup("live")
	if !ok {
		t.Fatal("group live not registered")
	}
	if !slices.Equal(raw, wantLive) {
		t.Fatalf("live = %v, want %v", raw, wantLive)
	}
	for _, name := range raw {
		if _, ok := registry.Get(name); !ok {
			t.Errorf("live contains unregistered module %q", name)
		}
	}
}

func TestForensicPersistenceGroupUnchanged(t *testing.T) {
	raw, ok := registry.GetGroup("forensic/persistence")
	if !ok {
		t.Fatal("group forensic/persistence not registered")
	}
	if !slices.Equal(raw, wantForensicPersistence) {
		t.Fatalf("forensic/persistence = %v, want %v", raw, wantForensicPersistence)
	}
}

// forensic/peripherals holds the modules that show attached devices, wireless
// devices and the hosts on the local network.
func TestForensicPeripheralsGroupMembers(t *testing.T) {
	want := []string{"connected_devices", "wireless_devices", "neighbor_cache", "network_connections"}
	raw, ok := registry.GetGroup("forensic/peripherals")
	if !ok {
		t.Fatal("group forensic/peripherals not registered")
	}
	if !slices.Equal(raw, want) {
		t.Fatalf("forensic/peripherals = %v, want %v", raw, want)
	}
	for _, name := range raw {
		if _, ok := registry.Get(name); !ok {
			t.Errorf("forensic/peripherals contains unregistered module %q", name)
		}
	}
}

func TestTriageGroupListsModulesInOrder(t *testing.T) {
	raw, ok := registry.GetGroup("triage")
	if !ok {
		t.Fatal("group triage not registered")
	}
	want := append([]string(nil), wantLive...)
	for _, name := range wantForensicPersistence {
		if name == "git_hooks" || name == "ide_automation" {
			continue
		}
		want = append(want, name)
	}
	want = append(want,
		"install_history",
		"firewall",
		"chrome_cookies",
		"chrome_downloads",
		"chrome_history",
		"keychain_items",
		"safari_downloads",
		"safari_history",
		"shell_history",
	)
	if !slices.Equal(raw, want) {
		t.Fatalf("triage = %v\nwant %v", raw, want)
	}
	for _, name := range raw {
		if _, isGroup := registry.GetGroup(name); isGroup {
			t.Errorf("triage refers to group %q; list the modules", name)
		}
		if _, ok := registry.Get(name); !ok {
			t.Errorf("triage contains unregistered module %q", name)
		}
	}
	if got := registry.ResolveModules([]string{"triage"}); !slices.Equal(got, want) {
		t.Fatalf("ResolveModules(triage) = %v, want %v", got, want)
	}
}

func TestCategoriesAreModulePackageGroups(t *testing.T) {
	cats := registry.Categories()
	for _, want := range []string{"activity", "browser", "browser/chrome", "browser/safari", "system", "logs"} {
		if !slices.Contains(cats, want) {
			t.Errorf("Categories() = %v, missing %q", cats, want)
		}
	}
	for _, named := range []string{"all", "live", "triage", "forensic/persistence", "forensic/peripherals"} {
		if slices.Contains(cats, named) {
			t.Errorf("Categories() contains named group %q", named)
		}
		if registry.IsCategory(named) {
			t.Errorf("IsCategory(%q) = true, want false", named)
		}
	}
	if !registry.IsCategory("browser/chrome") {
		t.Error("IsCategory(browser/chrome) = false, want true")
	}
}

func TestTCCSplitRegistration(t *testing.T) {
	for _, tc := range []struct {
		module, category string
		groups           []string
		notGroups        []string
	}{
		{"tcc_grants", "system", []string{"all", "system", "forensic/persistence", "triage"}, nil},
		{"sudo_history", "execution", []string{"all", "execution"}, []string{"triage", "forensic/persistence"}},
	} {
		m, ok := registry.Get(tc.module)
		if !ok {
			t.Fatalf("module %q is not registered", tc.module)
		}
		if m.Category() != tc.category {
			t.Errorf("%s category = %q, want %q", tc.module, m.Category(), tc.category)
		}
		for _, g := range tc.groups {
			if members, _ := registry.GroupMembers(g); !slices.Contains(members, tc.module) {
				t.Errorf("group %q lacks %s", g, tc.module)
			}
		}
		for _, g := range tc.notGroups {
			if members, _ := registry.GroupMembers(g); slices.Contains(members, tc.module) {
				t.Errorf("group %q has %s, want none", g, tc.module)
			}
		}
	}
	if _, ok := registry.Get("tcc_sudo"); ok {
		t.Error("tcc_sudo is registered, want it removed with no alias")
	}
	for _, g := range registry.AllGroups() {
		if members, _ := registry.GroupMembers(g); slices.Contains(members, "tcc_sudo") {
			t.Errorf("group %q has tcc_sudo, want none", g)
		}
	}
}

func TestCodexTranscriptsRegisteredInSourceGroupsOnly(t *testing.T) {
	module, ok := registry.Get("codex_transcripts")
	if !ok {
		t.Fatal("codex_transcripts is not registered")
	}
	if module.Category() != "ai" {
		t.Errorf("codex_transcripts category = %q, want ai", module.Category())
	}
	for _, group := range []string{"ai", "ai/codex", "all"} {
		members, ok := registry.GroupMembers(group)
		if !ok || !slices.Contains(members, "codex_transcripts") {
			t.Errorf("group %q members = %v, want codex_transcripts", group, members)
		}
	}
	// The transcripts are large, so no static group lists the module, as for
	// claude_transcripts.
	for _, group := range []string{"forensic/persistence", "forensic/peripherals", "live", "triage"} {
		members, _ := registry.GroupMembers(group)
		if slices.Contains(members, "codex_transcripts") {
			t.Errorf("static group %q lists codex_transcripts", group)
		}
	}
	if got := registry.ShortName("ai/codex"); got != "codex" {
		t.Errorf("ShortName(ai/codex) = %q, want codex", got)
	}
}

// firewall is in its package category, in all and in triage. No other named
// group lists it.
func TestFirewallRegistration(t *testing.T) {
	m, ok := registry.Get("firewall")
	if !ok {
		t.Fatal("module firewall is not registered")
	}
	if m.Category() != "network" {
		t.Errorf("firewall category = %q, want network", m.Category())
	}
	for _, group := range []string{"all", "network", "triage"} {
		if members, _ := registry.GroupMembers(group); !slices.Contains(members, "firewall") {
			t.Errorf("group %q lacks firewall", group)
		}
	}
	for _, group := range []string{"live", "forensic/persistence", "forensic/peripherals"} {
		if members, _ := registry.GroupMembers(group); slices.Contains(members, "firewall") {
			t.Errorf("group %q has firewall, want none", group)
		}
	}
}
