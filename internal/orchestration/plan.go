// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

// Package orchestration plans and executes one collection without hiding
// module work behind shared-resource workers.
package orchestration

import (
	"context"
	"fmt"
	"strings"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

type sourceMask uint8

const (
	sourceFilesystem sourceMask = 1 << iota
	sourceUnifiedLog
)

// ModuleRunner synchronously wraps one admitted module invocation. It must call
// stream exactly once before returning. Execute reports a contract error rather
// than deadlocking or running a module twice if a wrapper violates this rule.
// The CLI uses this seam only to retain per-module profiling while the
// orchestrator owns the Run, emitter, admission, and lifecycle.
type ModuleRunner func(context.Context, registry.Module, func(context.Context) error) error

// EmitFunc receives one streamed record through the module runner.
type EmitFunc func(record types.Record) error

type plannedModule struct {
	module  registry.Module
	name    string
	plan    collection.ModulePlan
	sources sourceMask
}

type admissionCohort struct {
	modules []int
	sources sourceMask
}

// Plan is an immutable, collection-scoped execution plan. Build calls each
// selected module's Plan method exactly once and owns the resulting copy.
type Plan struct {
	modules              []plannedModule
	cohorts              []admissionCohort
	filesystemInterests  []collection.FilesystemInterest
	unifiedLogInterests  []collection.UnifiedLogInterest
	lazyServices         []collection.LazyService
	requestedConcurrency int
	effectiveConcurrency int
	providers            resourceProviders
	modulePlansOption    collection.RunOption
	stats                *Stats
	observer             Observer
}

// Observer receives module and shared source events during Execute, for
// example for a progress display. Calls come from several goroutines. A
// failed module or source can follow a done event for the same name.
type Observer interface {
	ModuleStarted(name string)
	ModuleDone(name string)
	ModuleFailed(name string)
	// SourceStarted gives a live count of the source's entries or lines,
	// or nil when the source has no count.
	SourceStarted(name string, count func() int64)
	SourceDone(name string)
	SourceFailed(name string)
}

// SetObserver makes Execute report events to o. Call it before Execute.
func (p *Plan) SetObserver(o Observer) { p.observer = o }

// ModuleNames returns the planned module names in plan order.
func (p *Plan) ModuleNames() []string {
	names := make([]string, 0, len(p.modules))
	for _, m := range p.modules {
		names = append(names, m.name)
	}
	return names
}

// SourceConsumers returns, for each shared source that the plan uses, the
// modules that read it, in plan order.
func (p *Plan) SourceConsumers() map[string][]string {
	consumers := map[string][]string{}
	for _, m := range p.modules {
		if m.sources&sourceFilesystem != 0 {
			consumers["filesystem"] = append(consumers["filesystem"], m.name)
		}
		if m.sources&sourceUnifiedLog != 0 {
			consumers["unified_log"] = append(consumers["unified_log"], m.name)
		}
	}
	return consumers
}

// SourceNames returns the shared sources that the plan uses: "filesystem",
// "unified_log", or both.
func (p *Plan) SourceNames() []string {
	var names []string
	if len(p.filesystemInterests) > 0 {
		names = append(names, "filesystem")
	}
	if len(p.unifiedLogInterests) > 0 {
		names = append(names, "unified_log")
	}
	return names
}

// Build validates and merges the selected module plans before collection work
// or output creation begins. If stats is non-nil, Execute records module outcomes
// in it. A nil stats value disables outcome tracking.
func Build(modules []registry.Module, requestedConcurrency int, stats *Stats) (*Plan, error) {
	return build(modules, requestedConcurrency, defaultResourceProviders(), stats)
}

func build(modules []registry.Module, requestedConcurrency int, providers resourceProviders, stats *Stats) (*Plan, error) {
	if requestedConcurrency < 0 {
		return nil, fmt.Errorf("module concurrency must be greater than or equal to 0")
	}

	plan := &Plan{
		modules:              make([]plannedModule, 0, len(modules)),
		requestedConcurrency: requestedConcurrency,
		effectiveConcurrency: effectiveConcurrency(requestedConcurrency, len(modules)),
		providers:            providers,
		stats:                stats,
	}
	modulePlans := make(map[string]collection.ModulePlan, len(modules))
	moduleIndexes := make(map[string]int, len(modules))
	moduleNames := make([]string, len(modules))
	for i, module := range modules {
		if module == nil {
			return nil, fmt.Errorf("module at index %d is nil", i)
		}
		name := module.Name()
		if name == "" {
			return nil, fmt.Errorf("module at index %d has an empty name", i)
		}
		if previous, ok := moduleIndexes[name]; ok {
			return nil, fmt.Errorf("duplicate module name %q at indexes %d and %d", name, previous, i)
		}
		moduleIndexes[name] = i
		moduleNames[i] = name
	}

	for i, module := range modules {
		name := moduleNames[i]
		modulePlan, err := collection.NormalizeModulePlan(module.Plan())
		if err != nil {
			return nil, fmt.Errorf("module %q plan: %w", name, err)
		}
		planned := plannedModule{
			module: module,
			name:   name,
			plan:   modulePlan,
		}
		if len(modulePlan.Filesystem) > 0 {
			planned.sources |= sourceFilesystem
		}
		if len(modulePlan.UnifiedLog) > 0 {
			planned.sources |= sourceUnifiedLog
		}
		if planned.sources != 0 && planned.sources&(planned.sources-1) != 0 {
			return nil, fmt.Errorf(
				"module %q plan declares multiple blocking live sources (%s); declare at most one",
				name,
				planned.sources,
			)
		}
		plan.modules = append(plan.modules, planned)
		plan.filesystemInterests = append(plan.filesystemInterests, modulePlan.Filesystem...)
		plan.unifiedLogInterests = append(plan.unifiedLogInterests, modulePlan.UnifiedLog...)
		plan.lazyServices = append(plan.lazyServices, modulePlan.Lazy...)
		modulePlans[name] = modulePlan
	}
	modulePlansOption, err := collection.WithModulePlans(modulePlans)
	if err != nil {
		return nil, fmt.Errorf("build module capability table: %w", err)
	}
	plan.modulePlansOption = modulePlansOption

	merged, err := collection.NormalizeModulePlan(collection.ModulePlan{
		Filesystem: plan.filesystemInterests,
		UnifiedLog: plan.unifiedLogInterests,
		Lazy:       plan.lazyServices,
	})
	if err != nil {
		return nil, fmt.Errorf("merge module plans: %w", err)
	}
	plan.filesystemInterests = merged.Filesystem
	plan.unifiedLogInterests = merged.UnifiedLog
	plan.lazyServices = merged.Lazy
	plan.cohorts = buildCohorts(plan.modules)

	if err := plan.validateCohortSizes(); err != nil {
		return nil, err
	}
	if err := plan.validateProviders(); err != nil {
		return nil, err
	}

	return plan, nil
}

func effectiveConcurrency(requested, moduleCount int) int {
	if moduleCount == 0 {
		return 0
	}
	if requested == 0 || requested > moduleCount {
		return moduleCount
	}
	return requested
}

func buildCohorts(modules []plannedModule) []admissionCohort {
	if len(modules) == 0 {
		return nil
	}

	cohorts := make([]admissionCohort, 0, len(modules))
	cohortBySource := make(map[sourceMask]int, 2)
	for i, module := range modules {
		if module.sources == 0 {
			cohorts = append(cohorts, admissionCohort{modules: []int{i}})
			continue
		}
		if cohortIndex, ok := cohortBySource[module.sources]; ok {
			cohorts[cohortIndex].modules = append(cohorts[cohortIndex].modules, i)
			continue
		}
		cohortBySource[module.sources] = len(cohorts)
		cohorts = append(cohorts, admissionCohort{
			modules: []int{i},
			sources: module.sources,
		})
	}
	return cohorts
}

func (p *Plan) validateProviders() error {
	var missing []string
	if len(p.filesystemInterests) > 0 && p.providers.filesystem == nil {
		missing = append(missing, "filesystem")
	}
	if len(p.unifiedLogInterests) > 0 && p.providers.unifiedLog == nil {
		missing = append(missing, "unified_log")
	}
	for _, service := range p.lazyServices {
		if p.providers.lazyFactory(service) == nil {
			missing = append(missing, service.String())
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing shared resource provider(s): %s", strings.Join(missing, ", "))
	}
	return nil
}

func (p *Plan) validateCohortSizes() error {
	if p.effectiveConcurrency == 0 {
		return nil
	}
	for _, cohort := range p.cohorts {
		if cohort.sources == 0 || len(cohort.modules) <= p.effectiveConcurrency {
			continue
		}

		names := make([]string, 0, len(cohort.modules))
		for _, moduleIndex := range cohort.modules {
			names = append(names, p.modules[moduleIndex].name)
		}
		return fmt.Errorf(
			"module concurrency %d is smaller than the %s live-source cohort of %d modules (%s); use --concurrency %d or higher, or 0 for unlimited",
			p.requestedConcurrency,
			cohort.sources.String(),
			len(cohort.modules),
			strings.Join(names, ", "),
			len(cohort.modules),
		)
	}
	return nil
}

func (m sourceMask) String() string {
	var names []string
	if m&sourceFilesystem != 0 {
		names = append(names, "filesystem")
	}
	if m&sourceUnifiedLog != 0 {
		names = append(names, "unified_log")
	}
	return strings.Join(names, "+")
}
