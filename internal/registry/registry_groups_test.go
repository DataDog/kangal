// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package registry

import (
	"context"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

func TestRecursiveGroupExpansion(t *testing.T) {
	setRegistryState(t, nil, map[string][]string{
		"browser/safari": {"safari_history", "safari_downloads"},
		"browser":        {"browser/safari", "chrome_history"},
		"all":            {"browser", "system"},
		"system":         {"quarantine", "launchitems"},
	})

	tests := []struct {
		name     string
		input    []string
		expected []string
	}{
		{
			name:     "simple module",
			input:    []string{"safari_history"},
			expected: []string{"safari_history"},
		},
		{
			name:     "single level group",
			input:    []string{"browser/safari"},
			expected: []string{"safari_history", "safari_downloads"},
		},
		{
			name:     "nested group - two levels",
			input:    []string{"browser"},
			expected: []string{"safari_history", "safari_downloads", "chrome_history"},
		},
		{
			name:     "nested group - three levels",
			input:    []string{"all"},
			expected: []string{"safari_history", "safari_downloads", "chrome_history", "quarantine", "launchitems"},
		},
		{
			name:     "multiple inputs with deduplication",
			input:    []string{"safari_history", "browser/safari"},
			expected: []string{"safari_history", "safari_downloads"},
		},
		{
			name:     "mixed modules and groups",
			input:    []string{"system", "safari_history"},
			expected: []string{"quarantine", "launchitems", "safari_history"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ResolveModules(tt.input)

			// Check length
			if len(result) != len(tt.expected) {
				t.Errorf("ResolveModules() returned %d modules, expected %d\nGot: %v\nExpected: %v",
					len(result), len(tt.expected), result, tt.expected)
				return
			}

			// Check all expected modules are present (order doesn't matter for deduplication)
			resultMap := make(map[string]bool)
			for _, mod := range result {
				resultMap[mod] = true
			}

			for _, expected := range tt.expected {
				if !resultMap[expected] {
					t.Errorf("ResolveModules() missing expected module: %s\nGot: %v\nExpected: %v",
						expected, result, tt.expected)
				}
			}
		})
	}
}

func TestRecursiveGroupExpansionCycle(t *testing.T) {
	setRegistryState(t, nil, map[string][]string{
		"group_a": {"group_b"},
		"group_b": {"group_c"},
		"group_c": {"group_a"}, // Circular reference
	})

	// Should not panic or hang due to cycle protection.
	result := ResolveModules([]string{"group_a"})

	// Should return empty since it's all groups with no actual modules
	if len(result) != 0 {
		t.Errorf("Expected empty result for circular reference, got: %v", result)
	}
}

func TestGroupMembersSorted(t *testing.T) {
	setRegistryState(t, map[string]Module{
		"at_jobs":        testModule{name: "at_jobs"},
		"chrome_history": testModule{name: "chrome_history"},
		"login_hooks":    testModule{name: "login_hooks"},
	}, map[string][]string{
		"triage":               {"forensic/persistence", "chrome_history"},
		"forensic/persistence": {"login_hooks", "at_jobs"},
	})

	got, diagnostics, ok := GroupMembersWithDiagnostics("triage")
	if !ok {
		t.Fatal("triage group not registered")
	}
	want := []string{"at_jobs", "chrome_history", "login_hooks"}
	if !slices.Equal(got, want) {
		t.Fatalf("GroupMembers(triage) = %v, want %v", got, want)
	}
	if len(diagnostics.UnknownModules) != 0 || len(diagnostics.Cycles) != 0 {
		t.Fatalf("diagnostics = %+v, want none", diagnostics)
	}
}

func TestGroupMembersDiagnostics(t *testing.T) {
	setRegistryState(t, map[string]Module{
		"known": testModule{name: "known"},
	}, map[string][]string{
		"group": {"known", "missing", "group"},
	})

	got, diagnostics, ok := GroupMembersWithDiagnostics("group")
	if !ok {
		t.Fatal("group not registered")
	}
	if want := []string{"known", "missing"}; !slices.Equal(got, want) {
		t.Fatalf("GroupMembersWithDiagnostics(group) = %v, want %v", got, want)
	}
	if want := []UnknownGroupModule{{Group: "group", Module: "missing"}}; !slices.Equal(diagnostics.UnknownModules, want) {
		t.Fatalf("UnknownModules = %+v, want %+v", diagnostics.UnknownModules, want)
	}
	if len(diagnostics.Cycles) != 1 {
		t.Fatalf("Cycles = %+v, want one cycle", diagnostics.Cycles)
	}
	if diagnostics.Cycles[0].Group != "group" {
		t.Fatalf("Cycles[0].Group = %q, want group", diagnostics.Cycles[0].Group)
	}
	if want := []string{"group", "group"}; !slices.Equal(diagnostics.Cycles[0].Path, want) {
		t.Fatalf("Cycles[0].Path = %v, want %v", diagnostics.Cycles[0].Path, want)
	}
}

// Test module for dynamic group testing
type testModule struct {
	name string
}

func (tm testModule) Name() string        { return tm.name }
func (tm testModule) Description() string { return "test" }
func (tm testModule) Category() string    { return "test" }
func (tm testModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{}
}
func (tm testModule) Stream(_ context.Context, _ *collection.Run, _ func(types.Record) error) error {
	return nil
}

func TestDynamicGroupBuilding(t *testing.T) {
	// Manually test the path parsing logic
	testCases := []struct {
		name           string
		packagePath    string
		moduleName     string
		expectedGroups []string
	}{
		{
			name:           "single level - thirdparty",
			packagePath:    "github.com/DataDog/kangal/internal/modules/thirdparty",
			moduleName:     "npm_packages",
			expectedGroups: []string{"thirdparty"},
		},
		{
			name:           "two levels - browser/safari",
			packagePath:    "github.com/DataDog/kangal/internal/modules/browser/safari",
			moduleName:     "safari_history",
			expectedGroups: []string{"browser", "browser/safari"},
		},
		{
			name:           "three levels - security/tcc/permissions",
			packagePath:    "github.com/DataDog/kangal/internal/modules/security/tcc/permissions",
			moduleName:     "tcc_perms",
			expectedGroups: []string{"security", "security/tcc", "security/tcc/permissions"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			gotGroups := make(map[string][]string)

			// Simulate the path parsing logic from Register()
			if idx := strings.Index(tc.packagePath, "/internal/modules/"); idx != -1 {
				groupPath := tc.packagePath[idx+len("/internal/modules/"):]
				parts := strings.Split(groupPath, "/")

				for i := 1; i <= len(parts); i++ {
					groupName := strings.Join(parts[:i], "/")
					gotGroups[groupName] = append(gotGroups[groupName], tc.moduleName)
				}
			}

			// Verify all expected groups were created
			for _, expectedGroup := range tc.expectedGroups {
				if mods, ok := gotGroups[expectedGroup]; !ok {
					t.Errorf("Expected group %s to exist", expectedGroup)
				} else if len(mods) == 0 {
					t.Errorf("Expected group %s to have modules", expectedGroup)
				} else if mods[0] != tc.moduleName {
					t.Errorf("Expected group %s to contain module %s, got %s",
						expectedGroup, tc.moduleName, mods[0])
				}
			}

			// Verify no extra groups were created
			if len(gotGroups) != len(tc.expectedGroups) {
				t.Errorf("Expected %d groups, got %d: %v",
					len(tc.expectedGroups), len(gotGroups), gotGroups)
			}
		})
	}
}

func TestForensicPersistenceGroup(t *testing.T) {
	mods, ok := GroupMembers("forensic/persistence")
	if !ok {
		t.Fatal("forensic/persistence group not registered")
	}
	want := expectedPersistenceModules()
	if !slices.Equal(mods, want) {
		t.Fatalf("forensic/persistence = %v, want %v", mods, want)
	}
}

func TestTriageGroupMembers(t *testing.T) {
	got, ok := GroupMembers("triage")
	if !ok {
		t.Fatal("triage group not registered")
	}

	want := []string{"process", "network_connections", "neighbor_cache", "utmpx"}
	for _, name := range expectedPersistenceModules() {
		if name != "git_hooks" && name != "ide_automation" {
			want = append(want, name)
		}
	}
	want = append(want, "install_history", "firewall", "chrome_cookies", "chrome_downloads", "chrome_history", "keychain_items", "safari_downloads", "safari_history", "shell_history")
	sort.Strings(want)
	if !slices.Equal(got, want) {
		t.Fatalf("triage = %v, want %v", got, want)
	}
}

func expectedPersistenceModules() []string {
	mods := []string{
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
	sort.Strings(mods)
	return mods
}

func TestGetModulePackagePath(t *testing.T) {
	tm := testModule{name: "test"}
	path := getModulePackagePath(tm)

	// Should return the package path of the test
	if path != "github.com/DataDog/kangal/internal/registry" {
		t.Errorf("Expected package path to be 'github.com/DataDog/kangal/internal/registry', got: %s", path)
	}
}
