// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package orchestration

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

type testModule struct {
	name      string
	plan      collection.ModulePlan
	planCalls *atomic.Int64
	stream    func(context.Context, *collection.Run, func(types.Record) error) error
}

func (m testModule) Name() string      { return m.name }
func (testModule) Description() string { return "orchestration test module" }
func (testModule) Category() string    { return "test" }
func (m testModule) Plan() collection.ModulePlan {
	if m.planCalls != nil {
		m.planCalls.Add(1)
	}
	return m.plan
}
func (m testModule) Stream(ctx context.Context, run *collection.Run, emit func(types.Record) error) error {
	if m.stream == nil {
		return nil
	}
	return m.stream(ctx, run, emit)
}

func TestBuildCallsPlanOnceAndOwnsNormalizedCopies(t *testing.T) {
	var calls atomic.Int64
	filesystem := []collection.FilesystemInterest{
		collection.FilesystemInterestNPMManifests,
		collection.FilesystemInterestGitHooks,
		collection.FilesystemInterestNPMManifests,
	}
	module := testModule{
		name:      "git_hooks",
		planCalls: &calls,
		plan: collection.ModulePlan{
			Filesystem: filesystem,
			Lazy: []collection.LazyService{
				collection.LazyServiceCodeSign,
				collection.LazyServiceSHA1,
				collection.LazyServiceSHA1,
			},
		},
	}
	providers := resourceProviders{
		filesystem:  inertSourceFactory,
		sha1:        inertLazyFactory,
		codeSigning: inertLazyFactory,
	}

	plan, err := build([]registry.Module{module}, 1, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}
	filesystem[0] = collection.FilesystemInterestTimeline

	if got := calls.Load(); got != 1 {
		t.Fatalf("Plan() calls = %d, want 1", got)
	}
	if got, want := plan.filesystemInterests, []collection.FilesystemInterest{
		collection.FilesystemInterestGitHooks,
		collection.FilesystemInterestNPMManifests,
	}; !slices.Equal(got, want) {
		t.Errorf("filesystem interests = %v, want %v", got, want)
	}
	if got, want := plan.lazyServices, []collection.LazyService{
		collection.LazyServiceSHA1,
		collection.LazyServiceCodeSign,
	}; !slices.Equal(got, want) {
		t.Errorf("lazy services = %v, want %v", got, want)
	}
	if got := plan.modules[0].plan.Filesystem[0]; got != collection.FilesystemInterestGitHooks {
		t.Errorf("owned module plan changed to %v after caller mutation", got)
	}
}

func TestBuildMergesUnifiedLogAllBySubsumption(t *testing.T) {
	modules := []registry.Module{
		testModule{name: "all_logs", plan: collection.ModulePlan{UnifiedLog: []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll}}},
		testModule{name: "devices", plan: collection.ModulePlan{UnifiedLog: []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices}}},
	}
	plan, err := build(modules, 2, resourceProviders{unifiedLog: inertUnifiedLogSourceFactory}, nil)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}
	if got, want := plan.unifiedLogInterests, []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll}; !slices.Equal(got, want) {
		t.Fatalf("unified log interests = %v, want %v", got, want)
	}
}

func TestBuildRejectsModuleWithMultipleBlockingLiveSources(t *testing.T) {
	module := testModule{name: "bridge", plan: collection.ModulePlan{
		Filesystem: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests},
		UnifiedLog: []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices},
	}}
	providers := resourceProviders{filesystem: inertSourceFactory, unifiedLog: inertUnifiedLogSourceFactory}
	_, err := build([]registry.Module{module}, 1, providers, nil)
	want := `module "bridge" plan declares multiple blocking live sources (filesystem+unified_log); declare at most one`
	if err == nil || err.Error() != want {
		t.Fatalf("build() error = %q, want %q", err, want)
	}
}

func TestBuildRejectsInvalidRequirementBeforeProvidersRun(t *testing.T) {
	var providerCalls atomic.Int64
	providers := resourceProviders{
		filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
			providerCalls.Add(1)
			return &testLiveSource{}, nil, nil
		},
	}
	module := testModule{name: "invalid", plan: collection.ModulePlan{
		Filesystem: []collection.FilesystemInterest{255},
	}}

	_, err := build([]registry.Module{module}, 1, providers, nil)
	if err == nil || !strings.Contains(err.Error(), "invalid filesystem interest") {
		t.Fatalf("build() error = %v, want invalid-interest error", err)
	}
	if got := providerCalls.Load(); got != 0 {
		t.Fatalf("provider calls = %d, want 0 before execution", got)
	}
}

func TestBuildRejectsEmptyAndDuplicateModuleNamesBeforePlansRun(t *testing.T) {
	tests := []struct {
		name    string
		modules func(*atomic.Int64) []registry.Module
		wantErr string
	}{
		{
			name: "empty",
			modules: func(calls *atomic.Int64) []registry.Module {
				return []registry.Module{testModule{name: "", planCalls: calls}}
			},
			wantErr: "module at index 0 has an empty name",
		},
		{
			name: "duplicate",
			modules: func(calls *atomic.Int64) []registry.Module {
				return []registry.Module{
					testModule{name: "duplicate", planCalls: calls},
					testModule{name: "duplicate", planCalls: calls},
				}
			},
			wantErr: `duplicate module name "duplicate" at indexes 0 and 1`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var planCalls atomic.Int64
			_, err := build(tt.modules(&planCalls), 1, resourceProviders{}, nil)
			if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("build() error = %v, want %q", err, tt.wantErr)
			}
			if got := planCalls.Load(); got != 0 {
				t.Errorf("Plan() calls = %d, want 0 before module identity validation", got)
			}
		})
	}
}

func TestBuildRejectsMissingProvidersDeterministically(t *testing.T) {
	modules := []registry.Module{
		testModule{name: "filesystem", plan: collection.ModulePlan{
			Filesystem: []collection.FilesystemInterest{collection.FilesystemInterestGitHooks},
		}},
		testModule{name: "unified_log", plan: collection.ModulePlan{
			UnifiedLog: []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices},
		}},
		testModule{name: "lazy", plan: collection.ModulePlan{
			Lazy: []collection.LazyService{
				collection.LazyServiceSHA1,
				collection.LazyServiceNotarization,
			},
		}},
	}

	_, err := build(modules, len(modules), resourceProviders{}, nil)
	want := "missing shared resource provider(s): filesystem, unified_log, sha1, notarization"
	if err == nil || err.Error() != want {
		t.Fatalf("build() error = %q, want %q", err, want)
	}
}

func TestBuildRejectsLiveCohortLargerThanConcurrency(t *testing.T) {
	const concurrency = 6
	var streamCalls atomic.Int64
	modules := make([]registry.Module, 0, concurrency+1)
	for i := 0; i < concurrency+1; i++ {
		modules = append(modules, testModule{
			name: fmt.Sprintf("filesystem_%d", i),
			plan: filesystemPlan(),
			stream: func(context.Context, *collection.Run, func(types.Record) error) error {
				streamCalls.Add(1)
				return nil
			},
		})
	}

	_, err := build(modules, concurrency, resourceProviders{filesystem: inertSourceFactory}, nil)
	if err == nil || !strings.Contains(err.Error(), "live-source cohort of 7 modules") {
		t.Fatalf("build() error = %v, want oversized-cohort error", err)
	}
	if !strings.Contains(err.Error(), "--concurrency 7 or higher, or 0 for unlimited") {
		t.Fatalf("build() error lacks recovery guidance: %v", err)
	}
	if got := streamCalls.Load(); got != 0 {
		t.Fatalf("Stream() calls = %d, want 0", got)
	}
}

func TestBuildAllowsLiveCohortAtExactLimitAndUnlimited(t *testing.T) {
	modules := []registry.Module{
		testModule{name: "first", plan: filesystemPlan()},
		testModule{name: "second", plan: filesystemPlan()},
	}
	providers := resourceProviders{filesystem: inertSourceFactory}
	for _, concurrency := range []int{2, 0} {
		t.Run(fmt.Sprintf("concurrency_%d", concurrency), func(t *testing.T) {
			if _, err := build(modules, concurrency, providers, nil); err != nil {
				t.Fatalf("build() error = %v, want nil", err)
			}
		})
	}
}

func filesystemPlan() collection.ModulePlan {
	return collection.ModulePlan{Filesystem: []collection.FilesystemInterest{collection.FilesystemInterestGitHooks}}
}

func unifiedLogPlan() collection.ModulePlan {
	return collection.ModulePlan{UnifiedLog: []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices}}
}

func inertSourceFactory(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
	return &testLiveSource{}, nil, nil
}

func inertUnifiedLogSourceFactory(context.Context, unifiedLogRequest) (liveSource, collection.RunOption, error) {
	return &testLiveSource{}, nil, nil
}

func inertLazyFactory(context.Context, *securityToolLimiter) (io.Closer, collection.RunOption, error) {
	return &testCloser{}, nil, nil
}

var _ registry.Module = testModule{}
