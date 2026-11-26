// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package orchestration

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync/atomic"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"

	"github.com/rs/zerolog/log"
)

var (
	errPlanRequired         = errors.New("execution plan is required")
	errEmitterRequired      = errors.New("record emitter is required")
	errRunnerSkippedStream  = errors.New("module runner returned without invoking Stream")
	errRunnerRepeatedStream = errors.New("module runner invoked Stream more than once")
)

type prepareResult struct {
	mask sourceMask
	err  error
}

type sourceResult struct {
	mask sourceMask
	err  error
}

type moduleResult struct {
	index int
	err   error
}

type orderedError struct {
	order int
	err   error
}

type errorSet struct {
	items []orderedError
}

func (s *errorSet) add(order int, err error) {
	if err != nil {
		s.items = append(s.items, orderedError{order: order, err: err})
	}
}

func (s *errorSet) err() error {
	sort.SliceStable(s.items, func(i, j int) bool {
		return s.items[i].order < s.items[j].order
	})
	errs := make([]error, 0, len(s.items))
	for _, item := range s.items {
		errs = append(errs, item.err)
	}
	return errorsJoin(errs...)
}

func errorsJoin(errs ...error) error {
	nonNil := errs[:0]
	for _, err := range errs {
		if err != nil {
			nonNil = append(nonNil, err)
		}
	}
	return errors.Join(nonNil...)
}

// Execute constructs only the resources selected by the plan, then admits
// eligible modules without letting pending modules consume goroutines or
// module concurrency permits.
func (p *Plan) Execute(
	ctx context.Context,
	snapshot collection.Snapshot,
	emit EmitFunc,
	runner ModuleRunner,
) (returnErr error) {
	if p == nil {
		return errPlanRequired
	}
	if emit == nil {
		return errEmitterRequired
	}
	if len(p.modules) == 0 {
		return nil
	}
	if runner == nil {
		runner = func(ctx context.Context, _ registry.Module, stream func(context.Context) error) error {
			return stream(ctx)
		}
	}
	log.Debug().
		Int("module_count", len(p.modules)).
		Int("requested_concurrency", p.requestedConcurrency).
		Int("effective_concurrency", p.effectiveConcurrency).
		Strs("filesystem_interests", stringify(p.filesystemInterests)).
		Strs("unified_log_interests", stringify(p.unifiedLogInterests)).
		Strs("lazy_services", stringify(p.lazyServices)).
		Msg("starting planned collection")

	execCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	resources, err := p.instantiateResources(execCtx, snapshot)
	if err != nil {
		return err
	}
	defer func() {
		returnErr = errorsJoin(returnErr, resources.close())
	}()

	runOptions := make([]collection.RunOption, 0, 1+len(resources.runOptions))
	runOptions = append(runOptions, p.modulePlansOption)
	runOptions = append(runOptions, resources.runOptions...)
	run := collection.NewRun(snapshot, runOptions...)
	prepareResults := make(chan prepareResult, 2)
	sourceResults := make(chan sourceResult, 2)
	moduleResults := make(chan moduleResult, len(p.modules))

	preparingSources := 0
	for _, mask := range []sourceMask{sourceFilesystem, sourceUnifiedLog} {
		state := resources.source(mask)
		if state == nil {
			continue
		}
		preparingSources++
		go func(mask sourceMask, state *sourceState) {
			prepareResults <- prepareResult{mask: mask, err: state.source.Prepare(execCtx)}
		}(mask, state)
	}

	pending := append([]admissionCohort(nil), p.cohorts...)
	activeModules := 0
	runningSources := 0
	ctxDone := ctx.Done()
	var errs errorSet
	cancelled := false
	handlePrepareResult := func(result prepareResult) {
		preparingSources--
		state := resources.source(result.mask)
		if collection.CancelledFailure(ctx, result.err) {
			// A Prepare that fails only because the collection is cancelled
			// is not a source failure (R12): do not report the source or its
			// consumers as failed. The cancellation branch of the loop below
			// records the run's cancellation.
			state.status = resourceCancelled
			log.Debug().Err(result.err).Str("resource", state.name).Msg("shared resource preparation cancelled")
			return
		}
		if result.err != nil {
			state.status = resourceFailed
			if p.observer != nil {
				p.observer.SourceFailed(state.name)
			}
			p.recordSourceConsumerFailures(result.mask)
			err := fmt.Errorf("prepare %s source: %w", state.name, result.err)
			log.Error().Err(result.err).Str("resource", state.name).Msg("shared resource preparation failed")
			errs.add(resourceErrorOrder(result.mask), err)
			return
		}
		state.status = resourceReady
		log.Debug().Str("resource", state.name).Msg("shared resource ready")
	}
	handleModuleResult := func(result moduleResult) {
		activeModules--
		module := p.modules[result.index]
		if result.err == nil {
			if p.stats != nil {
				p.stats.RecordCompleted(module.name)
			}
			if p.observer != nil {
				p.observer.ModuleDone(module.name)
			}
			return
		}
		if p.stats != nil {
			p.stats.RecordFailure(module.name)
		}
		if p.observer != nil {
			p.observer.ModuleFailed(module.name)
		}
		log.Error().Err(result.err).Str("module", module.name).Msg("stream failed")
		errs.add(moduleErrorOrder(result.index), fmt.Errorf("%s stream: %w", module.name, result.err))
	}
	handleSourceResult := func(result sourceResult) {
		runningSources--
		state := resources.source(result.mask)
		if result.err == nil {
			if p.observer != nil {
				p.observer.SourceDone(state.name)
			}
			return
		}
		if collection.CancelledFailure(ctx, result.err) {
			// A worker that stops only because the collection is cancelled is
			// not a source failure (R12): do not report the source or its
			// consumers as failed. The cancellation branch of the loop records
			// the run's cancellation.
			state.status = resourceCancelled
			log.Debug().Err(result.err).Str("resource", state.name).Msg("shared resource worker cancelled")
			return
		}
		if p.observer != nil {
			p.observer.SourceFailed(state.name)
		}
		p.recordSourceConsumerFailures(result.mask)
		log.Error().Err(result.err).Str("resource", state.name).Msg("shared resource worker failed")
		errs.add(resourceRuntimeErrorOrder(result.mask), fmt.Errorf("run %s source: %w", state.name, result.err))
	}

	for len(pending) > 0 || activeModules > 0 || preparingSources > 0 || runningSources > 0 {
		madeProgress := false

		for {
			select {
			case result := <-prepareResults:
				handlePrepareResult(result)
				madeProgress = true
			default:
				goto prepareDrained
			}
		}
	prepareDrained:

		for {
			select {
			case result := <-moduleResults:
				handleModuleResult(result)
				madeProgress = true
			default:
				goto modulesDrained
			}
		}
	modulesDrained:

		for {
			select {
			case result := <-sourceResults:
				handleSourceResult(result)
				madeProgress = true
			default:
				goto sourcesDrained
			}
		}
	sourcesDrained:
		if !cancelled && ctx.Err() != nil {
			cancelled = true
			ctxDone = nil
			pending = nil
			cancel()
			errs.add(0, fmt.Errorf("schedule modules: %w", ctx.Err()))
			madeProgress = true
		}

		if !cancelled {
			remaining, admitted := p.admitEligibleCohorts(execCtx, run, resources, pending, activeModules, moduleResults, sourceResults, emit, runner, &runningSources)
			if admitted > 0 {
				activeModules += admitted
				madeProgress = true
			}
			if len(remaining) != len(pending) {
				madeProgress = true
			}
			pending = remaining
		}

		if len(pending) == 0 && activeModules == 0 && preparingSources == 0 && runningSources == 0 {
			break
		}
		if madeProgress {
			continue
		}

		select {
		case result := <-prepareResults:
			handlePrepareResult(result)
		case result := <-moduleResults:
			handleModuleResult(result)
		case result := <-sourceResults:
			handleSourceResult(result)
		case <-ctxDone:
			cancelled = true
			ctxDone = nil
			pending = nil
			cancel()
			errs.add(0, fmt.Errorf("schedule modules: %w", ctx.Err()))
		}
	}

	return errs.err()
}

func (p *Plan) recordSourceConsumerFailures(mask sourceMask) {
	for _, module := range p.modules {
		if module.sources&mask == 0 {
			continue
		}
		if p.stats != nil {
			p.stats.RecordFailure(module.name)
		}
		if p.observer != nil {
			p.observer.ModuleFailed(module.name)
		}
	}
}

func (p *Plan) admitEligibleCohorts(
	ctx context.Context,
	run *collection.Run,
	resources *executionResources,
	pending []admissionCohort,
	activeModules int,
	moduleResults chan<- moduleResult,
	sourceResults chan<- sourceResult,
	emit EmitFunc,
	runner ModuleRunner,
	runningSources *int,
) ([]admissionCohort, int) {
	remaining := make([]admissionCohort, 0, len(pending))
	admitted := 0
	for pendingIndex, cohort := range pending {
		if ctx.Err() != nil {
			remaining = append(remaining, pending[pendingIndex:]...)
			break
		}
		if !p.cohortDependenciesTerminal(resources, cohort) {
			remaining = append(remaining, cohort)
			continue
		}

		free := p.effectiveConcurrency - activeModules - admitted
		if len(cohort.modules) > free {
			remaining = append(remaining, cohort)
			continue
		}

		// Reserve the whole cohort before launching any Stream entrypoint.
		admitted += len(cohort.modules)
		entered := make(chan struct{}, len(cohort.modules))
		for _, moduleIndex := range cohort.modules {
			planned := p.modules[moduleIndex]
			go func(planned plannedModule) {
				if p.observer != nil {
					p.observer.ModuleStarted(planned.name)
				}
				var streamCalled atomic.Bool
				err := runner(ctx, planned.module, func(streamCtx context.Context) error {
					if !streamCalled.CompareAndSwap(false, true) {
						return errRunnerRepeatedStream
					}
					// Resource construction already registered this module's
					// bounded source queues, and Prepare verified them. Reaching
					// this boundary means the Stream call is the next operation
					// and it is safe to start the producer.
					entered <- struct{}{}
					return planned.module.Stream(streamCtx, run, emit)
				})
				if !streamCalled.Load() {
					// Unblock cohort startup, then surface the broken wrapper as
					// this module's execution error.
					entered <- struct{}{}
					err = errorsJoin(err, errRunnerSkippedStream)
				}
				p.releaseSources(resources, planned)
				moduleResults <- moduleResult{index: moduleIndex, err: err}
			}(planned)
		}
		for range cohort.modules {
			<-entered
		}

		// Resource construction registered every bounded consumer queue, and
		// Prepare verified readiness before admission. Start each explicit
		// producer only after every Stream entrypoint has been launched, so
		// immediate source output cannot outrun admission.
		for _, mask := range []sourceMask{sourceFilesystem, sourceUnifiedLog} {
			if cohort.sources&mask == 0 {
				continue
			}
			state := resources.source(mask)
			if state.status != resourceReady || state.started {
				continue
			}
			state.started = true
			(*runningSources)++
			log.Debug().Str("resource", state.name).Msg("starting shared resource worker")
			if p.observer != nil {
				var count func() int64
				if counted, ok := state.source.(interface{ Progress() int64 }); ok {
					count = counted.Progress
				}
				p.observer.SourceStarted(state.name, count)
			}
			go func(mask sourceMask, state *sourceState) {
				sourceResults <- sourceResult{mask: mask, err: state.source.Run(ctx)}
			}(mask, state)
		}
	}
	return remaining, admitted
}

func (p *Plan) cohortDependenciesTerminal(resources *executionResources, cohort admissionCohort) bool {
	for _, mask := range []sourceMask{sourceFilesystem, sourceUnifiedLog} {
		if cohort.sources&mask == 0 {
			continue
		}
		if resources.source(mask).status == resourcePreparing {
			return false
		}
	}
	return true
}

func (p *Plan) releaseSources(resources *executionResources, module plannedModule) {
	for _, mask := range []sourceMask{sourceFilesystem, sourceUnifiedLog} {
		if module.sources&mask != 0 {
			resources.source(mask).source.Release(module.name)
		}
	}
}

func resourceErrorOrder(mask sourceMask) int {
	if mask == sourceFilesystem {
		return 10
	}
	return 20
}

func resourceRuntimeErrorOrder(mask sourceMask) int {
	return resourceErrorOrder(mask) + 10_000
}

func moduleErrorOrder(index int) int {
	return 100 + index
}

type stringer interface {
	String() string
}

func stringify[T stringer](values []T) []string {
	if len(values) == 0 {
		return nil
	}
	result := make([]string, len(values))
	for i, value := range values {
		result[i] = value.String()
	}
	return result
}
