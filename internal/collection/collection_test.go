// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"slices"
	"testing"
	"time"
)

func TestNormalizeModulePlanCanonicalizesEmptyRequirements(t *testing.T) {
	tests := []struct {
		name string
		plan ModulePlan
	}{
		{name: "zero value"},
		{
			name: "empty slices",
			plan: ModulePlan{
				Filesystem: []FilesystemInterest{},
				UnifiedLog: []UnifiedLogInterest{},
				Lazy:       []LazyService{},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			normalized, err := NormalizeModulePlan(tt.plan)
			if err != nil {
				t.Fatalf("NormalizeModulePlan() error = %v, want nil", err)
			}
			if normalized.Filesystem != nil || normalized.UnifiedLog != nil || normalized.Lazy != nil {
				t.Errorf("normalized plan = %+v, want canonical nil slices", normalized)
			}
		})
	}
}

func TestNormalizeModulePlan(t *testing.T) {
	plan := ModulePlan{
		Filesystem: []FilesystemInterest{
			FilesystemInterestTimeline,
			FilesystemInterestGitHooks,
			FilesystemInterestNPMManifests,
			FilesystemInterestGitHooks,
			FilesystemInterestIDEArtifacts,
		},
		UnifiedLog: []UnifiedLogInterest{
			UnifiedLogInterestConnectedDevices,
			UnifiedLogInterestAll,
			UnifiedLogInterestConnectedDevices,
		},
		Lazy: []LazyService{
			LazyServiceBundle,
			LazyServiceNotarization,
			LazyServiceSHA1,
			LazyServiceCodeSign,
			LazyServiceSHA1,
		},
	}

	got, err := NormalizeModulePlan(plan)
	if err != nil {
		t.Fatalf("NormalizeModulePlan() error = %v, want nil", err)
	}

	wantFilesystem := []FilesystemInterest{
		FilesystemInterestGitHooks,
		FilesystemInterestNPMManifests,
		FilesystemInterestIDEArtifacts,
		FilesystemInterestTimeline,
	}
	if !slices.Equal(got.Filesystem, wantFilesystem) {
		t.Errorf("Filesystem = %v, want %v", got.Filesystem, wantFilesystem)
	}
	wantUnifiedLog := []UnifiedLogInterest{UnifiedLogInterestAll}
	if !slices.Equal(got.UnifiedLog, wantUnifiedLog) {
		t.Errorf("UnifiedLog = %v, want %v", got.UnifiedLog, wantUnifiedLog)
	}
	wantLazy := []LazyService{
		LazyServiceSHA1,
		LazyServiceCodeSign,
		LazyServiceNotarization,
		LazyServiceBundle,
	}
	if !slices.Equal(got.Lazy, wantLazy) {
		t.Errorf("Lazy = %v, want %v", got.Lazy, wantLazy)
	}
}

func TestNormalizeModulePlanClonesRequirements(t *testing.T) {
	plan := ModulePlan{
		Filesystem: []FilesystemInterest{FilesystemInterestGitHooks},
		UnifiedLog: []UnifiedLogInterest{UnifiedLogInterestSudoCommands, UnifiedLogInterestConnectedDevices},
		Lazy:       []LazyService{LazyServiceSHA1},
	}

	got, err := NormalizeModulePlan(plan)
	if err != nil {
		t.Fatalf("NormalizeModulePlan() error = %v, want nil", err)
	}

	plan.Filesystem[0] = FilesystemInterestTimeline
	plan.UnifiedLog[0] = UnifiedLogInterestAll
	plan.Lazy[0] = LazyServiceBundle
	if want := []FilesystemInterest{FilesystemInterestGitHooks}; !slices.Equal(got.Filesystem, want) {
		t.Errorf("Filesystem after input mutation = %v, want %v", got.Filesystem, want)
	}
	if want := []UnifiedLogInterest{UnifiedLogInterestConnectedDevices, UnifiedLogInterestSudoCommands}; !slices.Equal(got.UnifiedLog, want) {
		t.Errorf("UnifiedLog after input mutation = %v, want %v", got.UnifiedLog, want)
	}
	if want := []LazyService{LazyServiceSHA1}; !slices.Equal(got.Lazy, want) {
		t.Errorf("Lazy after input mutation = %v, want %v", got.Lazy, want)
	}
}

func TestNormalizeModulePlanRejectsInvalidRequirements(t *testing.T) {
	tests := []struct {
		name    string
		plan    ModulePlan
		wantErr string
	}{
		{
			name:    "filesystem",
			plan:    ModulePlan{Filesystem: []FilesystemInterest{255}},
			wantErr: "invalid filesystem interest filesystem_interest(255)",
		},
		{
			name:    "unified log",
			plan:    ModulePlan{UnifiedLog: []UnifiedLogInterest{255}},
			wantErr: "invalid unified log interest unified_log_interest(255)",
		},
		{
			name:    "lazy service",
			plan:    ModulePlan{Lazy: []LazyService{255}},
			wantErr: "invalid lazy service lazy_service(255)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeModulePlan(tt.plan)
			if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("NormalizeModulePlan() error = %v, want %q", err, tt.wantErr)
			}
			if got.Filesystem != nil || got.UnifiedLog != nil || got.Lazy != nil {
				t.Errorf("NormalizeModulePlan() plan after error = %+v, want zero plan", got)
			}
		})
	}
}

func TestPlanRequirementStrings(t *testing.T) {
	tests := []struct {
		name string
		got  string
		want string
	}{
		{name: "filesystem git hooks", got: FilesystemInterestGitHooks.String(), want: "git_hooks"},
		{name: "filesystem npm manifests", got: FilesystemInterestNPMManifests.String(), want: "npm_manifests"},
		{name: "filesystem IDE artifacts", got: FilesystemInterestIDEArtifacts.String(), want: "ide_artifacts"},
		{name: "filesystem timeline", got: FilesystemInterestTimeline.String(), want: "timeline"},
		{name: "filesystem invalid", got: FilesystemInterest(255).String(), want: "filesystem_interest(255)"},
		{name: "unified log all", got: UnifiedLogInterestAll.String(), want: "all"},
		{name: "unified log connected devices", got: UnifiedLogInterestConnectedDevices.String(), want: "connected_devices"},
		{name: "unified log sudo commands", got: UnifiedLogInterestSudoCommands.String(), want: "sudo_commands"},
		{name: "unified log invalid", got: UnifiedLogInterest(255).String(), want: "unified_log_interest(255)"},
		{name: "lazy SHA-1", got: LazyServiceSHA1.String(), want: "sha1"},
		{name: "lazy code signing", got: LazyServiceCodeSign.String(), want: "codesign"},
		{name: "lazy notarization", got: LazyServiceNotarization.String(), want: "notarization"},
		{name: "lazy bundle", got: LazyServiceBundle.String(), want: "bundle"},
		{name: "lazy invalid", got: LazyService(255).String(), want: "lazy_service(255)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("String() = %q, want %q", tt.got, tt.want)
			}
		})
	}
}

// The installed capability table is observable only through the typed
// accessors, which distinguish three outcomes: a declared requirement whose
// handle was not installed, a selected module that never declared the
// requirement, and a module that is not part of the run at all.
func TestWithModulePlansAuthorizesOnlyDeclaredRequirements(t *testing.T) {
	lazy := []LazyService{LazyServiceSHA1}
	plans := map[string]ModulePlan{
		"declared":    {Lazy: lazy},
		"independent": {},
	}
	option, err := WithModulePlans(plans)
	if err != nil {
		t.Fatalf("WithModulePlans() error = %v, want nil", err)
	}
	run := NewRun(NewSnapshot("test", time.Unix(0, 0), "host"), option)

	// Changing the caller's slice after installation must not revoke the
	// declaration the run already recorded.
	lazy[0] = LazyServiceBundle

	tests := []struct {
		name       string
		moduleName string
		wantErr    string
	}{
		{
			name:       "declared requirement survives caller mutation",
			moduleName: "declared",
			wantErr:    "shared sha1 service is unavailable",
		},
		{
			name:       "selected module without the declaration",
			moduleName: "independent",
			wantErr:    `module "independent" did not declare lazy service sha1`,
		},
		{
			name:       "module outside the run",
			moduleName: "unknown",
			wantErr:    `module "unknown" is not selected for this run`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handle, err := run.SHA1(tt.moduleName)
			if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("SHA1(%q) error = %v, want %q", tt.moduleName, err, tt.wantErr)
			}
			if handle != nil {
				t.Errorf("SHA1(%q) handle = %#v, want nil", tt.moduleName, handle)
			}
		})
	}
}

func TestWithModulePlansRejectsInvalidTablesDeterministically(t *testing.T) {
	tests := []struct {
		name    string
		plans   map[string]ModulePlan
		wantErr string
	}{
		{
			name:    "empty module name",
			plans:   map[string]ModulePlan{"": {}},
			wantErr: "module plan name must not be empty",
		},
		{
			name: "alphabetical validation order",
			plans: map[string]ModulePlan{
				"z_module": {Lazy: []LazyService{255}},
				"a_module": {Filesystem: []FilesystemInterest{255}},
			},
			wantErr: `module "a_module" plan: invalid filesystem interest filesystem_interest(255)`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			option, err := WithModulePlans(tt.plans)
			if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("WithModulePlans() error = %v, want %q", err, tt.wantErr)
			}
			if option != nil {
				t.Errorf("WithModulePlans() option = %#v, want nil after error", option)
			}
		})
	}
}

func TestSnapshotRetainsConstructionMetadata(t *testing.T) {
	startedAt := time.Date(2026, time.August, 14, 10, 30, 0, 0, time.FixedZone("test", 2*60*60))
	snapshot := NewSnapshot("collection-123", startedAt, "test-host")

	if got := snapshot.CollectionID(); got != "collection-123" {
		t.Errorf("CollectionID() = %q, want collection-123", got)
	}
	if got := snapshot.StartedAt(); !got.Equal(startedAt) || got.Location() != time.UTC {
		t.Errorf("StartedAt() = %v (%v), want %v in UTC", got, got.Location(), startedAt)
	}
	if got := snapshot.Hostname(); got != "test-host" {
		t.Errorf("Hostname() = %q, want test-host", got)
	}
}

func TestRunReturnsSnapshot(t *testing.T) {
	snapshot := NewSnapshot(
		"collection-456",
		time.Date(2026, time.August, 14, 8, 30, 0, 0, time.UTC),
		"another-host",
	)
	run := NewRun(snapshot)

	got := run.Snapshot()
	if got.CollectionID() != snapshot.CollectionID() {
		t.Errorf("Snapshot().CollectionID() = %q, want %q", got.CollectionID(), snapshot.CollectionID())
	}
	if !got.StartedAt().Equal(snapshot.StartedAt()) {
		t.Errorf("Snapshot().StartedAt() = %v, want %v", got.StartedAt(), snapshot.StartedAt())
	}
	if got.Hostname() != snapshot.Hostname() {
		t.Errorf("Snapshot().Hostname() = %q, want %q", got.Hostname(), snapshot.Hostname())
	}
}
