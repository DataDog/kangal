// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package orchestration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

type testLiveSource struct {
	prepare func(context.Context) error
	run     func(context.Context) error
	release func(string)
	close   func() error
}

func (s *testLiveSource) Prepare(ctx context.Context) error {
	if s.prepare == nil {
		return nil
	}
	return s.prepare(ctx)
}

func (s *testLiveSource) Run(ctx context.Context) error {
	if s.run == nil {
		return nil
	}
	return s.run(ctx)
}

func (s *testLiveSource) Release(moduleName string) {
	if s.release != nil {
		s.release(moduleName)
	}
}

func (s *testLiveSource) Close() error {
	if s.close == nil {
		return nil
	}
	return s.close()
}

type testCloser struct {
	close func() error
}

func (c *testCloser) Close() error {
	if c.close == nil {
		return nil
	}
	return c.close()
}

// testSHA1Handle is an identity-only stand-in used to prove which module a
// shared handle reaches; it performs no file work.
type testSHA1Handle struct{}

func (testSHA1Handle) Observe(context.Context, string) (collection.FileReference, error) {
	return collection.FileReference{}, errors.ErrUnsupported
}

func (testSHA1Handle) Digest(context.Context, collection.FileReference) (collection.SHA1Result, error) {
	return collection.SHA1Result{}, errors.ErrUnsupported
}

func TestExecuteZeroPlansConstructNoSharedResources(t *testing.T) {
	var providerCalls atomic.Int64
	var streamCalls atomic.Int64
	providers := resourceProviders{
		filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
			providerCalls.Add(1)
			return &testLiveSource{}, nil, nil
		},
		sha1: func(context.Context, *securityToolLimiter) (io.Closer, collection.RunOption, error) {
			providerCalls.Add(1)
			return &testCloser{}, nil, nil
		},
	}
	module := testModule{name: "zero", stream: func(context.Context, *collection.Run, func(types.Record) error) error {
		streamCalls.Add(1)
		return nil
	}}
	plan, err := build([]registry.Module{module}, 1, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}

	if err := executePlan(t.Context(), plan); err != nil {
		t.Fatalf("Execute() error = %v, want nil", err)
	}
	if got := providerCalls.Load(); got != 0 {
		t.Errorf("provider calls = %d, want 0", got)
	}
	if got := streamCalls.Load(); got != 1 {
		t.Errorf("Stream() calls = %d, want 1", got)
	}
}

func TestExecuteConstructsSharedResourcesOnceAndPassesOneRun(t *testing.T) {
	var sourceFactoryCalls atomic.Int64
	var lazyFactoryCalls atomic.Int64
	var sourceCloseCalls atomic.Int64
	var lazyCloseCalls atomic.Int64
	var releasesMu sync.Mutex
	var releases []string
	allReleased := make(chan struct{})
	var releaseOnce sync.Once
	source := &testLiveSource{
		run: func(ctx context.Context) error {
			select {
			case <-allReleased:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		release: func(name string) {
			releasesMu.Lock()
			releases = append(releases, name)
			count := len(releases)
			releasesMu.Unlock()
			if count == 2 {
				releaseOnce.Do(func() { close(allReleased) })
			}
		},
		close: func() error {
			sourceCloseCalls.Add(1)
			return nil
		},
	}
	sha1Handle := testSHA1Handle{}
	sha1Option, err := collection.WithSHA1Handle(sha1Handle)
	if err != nil {
		t.Fatalf("WithSHA1Handle() error = %v, want nil", err)
	}
	wantConsumerInterests := map[string][]collection.FilesystemInterest{
		"first":  {collection.FilesystemInterestGitHooks},
		"second": {collection.FilesystemInterestNPMManifests},
	}
	providers := resourceProviders{
		filesystem: func(_ context.Context, request filesystemRequest) (liveSource, collection.RunOption, error) {
			sourceFactoryCalls.Add(1)
			// Each consumer must carry only the interests its own module
			// declared; the merged union belongs to request.interests.
			if got, want := len(request.consumers), len(wantConsumerInterests); got != want {
				t.Errorf("filesystem consumers = %d, want %d", got, want)
			}
			for _, consumer := range request.consumers {
				want := wantConsumerInterests[consumer.moduleName]
				if !slices.Equal(consumer.filesystemInterests, want) {
					t.Errorf(
						"consumer %q filesystem interests = %v, want %v",
						consumer.moduleName, consumer.filesystemInterests, want,
					)
				}
			}
			return source, nil, nil
		},
		sha1: func(context.Context, *securityToolLimiter) (io.Closer, collection.RunOption, error) {
			lazyFactoryCalls.Add(1)
			return &testCloser{close: func() error {
				lazyCloseCalls.Add(1)
				return nil
			}}, sha1Option, nil
		},
	}

	receivedRuns := make(chan *collection.Run, 2)
	modules := []registry.Module{
		testModule{name: "first", plan: collection.ModulePlan{
			Filesystem: []collection.FilesystemInterest{collection.FilesystemInterestGitHooks},
			Lazy:       []collection.LazyService{collection.LazyServiceSHA1},
		}, stream: captureRun(receivedRuns)},
		testModule{name: "second", plan: collection.ModulePlan{
			Filesystem: []collection.FilesystemInterest{collection.FilesystemInterestNPMManifests},
			Lazy:       []collection.LazyService{collection.LazyServiceSHA1},
		}, stream: captureRun(receivedRuns)},
	}
	plan, err := build(modules, 2, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}
	if err := executePlan(t.Context(), plan); err != nil {
		t.Fatalf("Execute() error = %v, want nil", err)
	}

	firstRun := <-receivedRuns
	secondRun := <-receivedRuns
	if firstRun == nil {
		t.Fatal("first module run = nil, want non-nil")
	}
	if secondRun != firstRun {
		t.Errorf("module runs = %p and %p, want one shared pointer", firstRun, secondRun)
	}
	// The shared run carries every selected module's capability table, so each
	// selected module reaches the one installed handle and a module outside
	// the run does not.
	for _, moduleName := range []string{"first", "second"} {
		got, err := firstRun.SHA1(moduleName)
		if err != nil || got != sha1Handle {
			t.Errorf("SHA1(%q) = (%v, %v), want the installed shared handle", moduleName, got, err)
		}
	}
	if got, err := firstRun.SHA1("unknown"); err == nil || got != nil {
		t.Errorf("SHA1(unknown) = (%v, %v), want an error for a module outside the run", got, err)
	}
	if got := sourceFactoryCalls.Load(); got != 1 {
		t.Errorf("filesystem factory calls = %d, want 1", got)
	}
	if got := lazyFactoryCalls.Load(); got != 1 {
		t.Errorf("SHA-1 factory calls = %d, want 1", got)
	}
	if got := sourceCloseCalls.Load(); got != 1 {
		t.Errorf("filesystem Close calls = %d, want 1", got)
	}
	if got := lazyCloseCalls.Load(); got != 1 {
		t.Errorf("SHA-1 Close calls = %d, want 1", got)
	}
	releasesMu.Lock()
	defer releasesMu.Unlock()
	slices.Sort(releases)
	if want := []string{"first", "second"}; !slices.Equal(releases, want) {
		t.Errorf("released consumers = %v, want %v", releases, want)
	}
}

func TestWaitingCohortConsumesNoModuleSlots(t *testing.T) {
	const concurrency = 6
	prepareStarted := make(chan struct{})
	allowPrepare := make(chan struct{})
	stopSource := make(chan struct{})
	source := &testLiveSource{
		prepare: func(ctx context.Context) error {
			close(prepareStarted)
			select {
			case <-allowPrepare:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		run: func(ctx context.Context) error {
			select {
			case <-stopSource:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}
	providers := resourceProviders{filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
		return source, nil, nil
	}}

	dependentStarted := make(chan struct{}, 2)
	modules := []registry.Module{
		testModule{name: "fs_a", plan: filesystemPlan(), stream: signalAndReturn(dependentStarted)},
		testModule{name: "fs_b", plan: filesystemPlan(), stream: signalAndReturn(dependentStarted)},
	}
	independentStarted := make(chan struct{}, concurrency)
	allowIndependent := make(chan struct{})
	for i := 0; i < concurrency; i++ {
		modules = append(modules, testModule{
			name: fmt.Sprintf("independent_%d", i),
			stream: func(ctx context.Context, _ *collection.Run, _ func(types.Record) error) error {
				independentStarted <- struct{}{}
				select {
				case <-allowIndependent:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			},
		})
	}
	plan, err := build(modules, concurrency, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}

	result := make(chan error, 1)
	go func() { result <- executePlan(t.Context(), plan) }()
	waitSignal(t, prepareStarted, "filesystem preparation")
	waitSignals(t, independentStarted, concurrency, "independent modules")
	select {
	case <-dependentStarted:
		t.Fatal("filesystem consumer started before source readiness")
	case <-time.After(50 * time.Millisecond):
	}

	close(allowIndependent)
	close(allowPrepare)
	waitSignals(t, dependentStarted, 2, "filesystem consumers")
	close(stopSource)
	if err := waitResult(t, result); err != nil {
		t.Fatalf("Execute() error = %v, want nil", err)
	}
}

func TestLiveCohortAdmissionIsAtomicBeforeSourceStarts(t *testing.T) {
	firstCandidate := make(chan struct{})
	secondCandidate := make(chan struct{})
	allReleased := make(chan struct{})
	var releases atomic.Int64
	source := &testLiveSource{
		run: func(context.Context) error {
			// These unbuffered sends model immediate lossless fan-out. Partial
			// admission would deadlock on the consumer that was not launched.
			firstCandidate <- struct{}{}
			secondCandidate <- struct{}{}
			<-allReleased
			return nil
		},
		release: func(string) {
			if releases.Add(1) == 2 {
				close(allReleased)
			}
		},
	}
	providers := resourceProviders{filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
		return source, nil, nil
	}}
	modules := []registry.Module{
		testModule{name: "first", plan: filesystemPlan(), stream: func(context.Context, *collection.Run, func(types.Record) error) error {
			<-firstCandidate
			return nil
		}},
		testModule{name: "second", plan: filesystemPlan(), stream: func(context.Context, *collection.Run, func(types.Record) error) error {
			<-secondCandidate
			return nil
		}},
	}
	plan, err := build(modules, 2, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}
	if err := executePlan(t.Context(), plan); err != nil {
		t.Fatalf("Execute() error = %v, want nil", err)
	}
}

func TestSourceWaitsForEveryConsumerAtStreamBoundary(t *testing.T) {
	firstStreamStarted := make(chan struct{})
	secondRunnerStarted := make(chan struct{})
	allowSecondBoundary := make(chan struct{})
	sourceStarted := make(chan struct{})
	source := &testLiveSource{run: func(context.Context) error {
		close(sourceStarted)
		return nil
	}}
	providers := resourceProviders{filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
		return source, nil, nil
	}}
	waitForSource := func(ctx context.Context, started chan<- struct{}) error {
		if started != nil {
			started <- struct{}{}
		}
		select {
		case <-sourceStarted:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	modules := []registry.Module{
		testModule{name: "first", plan: filesystemPlan(), stream: func(ctx context.Context, _ *collection.Run, _ func(types.Record) error) error {
			return waitForSource(ctx, firstStreamStarted)
		}},
		testModule{name: "second", plan: filesystemPlan(), stream: func(ctx context.Context, _ *collection.Run, _ func(types.Record) error) error {
			return waitForSource(ctx, nil)
		}},
	}
	plan, err := build(modules, 2, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}
	snapshot := collection.NewSnapshot("test", time.Unix(0, 0), "host")
	runner := func(ctx context.Context, module registry.Module, stream func(context.Context) error) error {
		if module.Name() == "second" {
			close(secondRunnerStarted)
			select {
			case <-allowSecondBoundary:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return stream(ctx)
	}

	result := make(chan error, 1)
	go func() {
		result <- plan.Execute(t.Context(), snapshot, func(types.Record) error { return nil }, runner)
	}()
	waitSignal(t, secondRunnerStarted, "delayed runner")
	waitSignal(t, firstStreamStarted, "first Stream call")
	select {
	case <-sourceStarted:
		t.Fatal("source started before every consumer reached the Stream-call boundary")
	case <-time.After(50 * time.Millisecond):
	}

	close(allowSecondBoundary)
	waitSignal(t, sourceStarted, "source worker")
	if err := waitResult(t, result); err != nil {
		t.Fatalf("Execute() error = %v, want nil", err)
	}
}

func TestModulePermitIsHeldUntilSourceReleaseCompletes(t *testing.T) {
	releaseStarted := make(chan struct{})
	allowRelease := make(chan struct{})
	sourceFinished := make(chan struct{})
	laterStarted := make(chan struct{}, 1)
	source := &testLiveSource{
		run: func(context.Context) error {
			<-sourceFinished
			return nil
		},
		release: func(string) {
			close(releaseStarted)
			<-allowRelease
			close(sourceFinished)
		},
	}
	providers := resourceProviders{filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
		return source, nil, nil
	}}
	modules := []registry.Module{
		testModule{name: "filesystem", plan: filesystemPlan()},
		testModule{name: "later", stream: signalAndReturn(laterStarted)},
	}
	plan, err := build(modules, 1, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}

	resources := &executionResources{filesystem: &sourceState{
		name:   "filesystem",
		source: source,
		status: resourceReady,
	}}
	run := collection.NewRun(collection.NewSnapshot("test", time.Unix(0, 0), "host"))
	moduleResults := make(chan moduleResult, len(modules))
	sourceResults := make(chan sourceResult, 1)
	runningSources := 0
	remaining, admitted := plan.admitEligibleCohorts(
		t.Context(),
		run,
		resources,
		plan.cohorts,
		0,
		moduleResults,
		sourceResults,
		func(types.Record) error { return nil },
		func(ctx context.Context, _ registry.Module, stream func(context.Context) error) error {
			return stream(ctx)
		},
		&runningSources,
	)
	if admitted != 1 || len(remaining) != 1 {
		t.Fatalf("first admission = %d admitted, %d remaining; want 1, 1", admitted, len(remaining))
	}
	waitSignal(t, releaseStarted, "source release")
	select {
	case <-moduleResults:
		t.Fatal("module released its permit before source release completed")
	case <-time.After(50 * time.Millisecond):
	}

	close(allowRelease)
	select {
	case result := <-moduleResults:
		if result.index != 0 || result.err != nil {
			t.Fatalf("filesystem module result = %#v, want successful index 0", result)
		}
	case <-time.After(time.Second):
		t.Fatal("filesystem module did not release its permit")
	}
	remaining, admitted = plan.admitEligibleCohorts(
		t.Context(),
		run,
		resources,
		remaining,
		0,
		moduleResults,
		sourceResults,
		func(types.Record) error { return nil },
		func(ctx context.Context, _ registry.Module, stream func(context.Context) error) error {
			return stream(ctx)
		},
		&runningSources,
	)
	if admitted != 1 || len(remaining) != 0 {
		t.Fatalf("second admission = %d admitted, %d remaining; want 1, 0", admitted, len(remaining))
	}
	waitSignal(t, laterStarted, "later module")
}

func TestReadyCohortWaitsUntilEnoughSlotsAreFree(t *testing.T) {
	const cohortSize = 6
	blockIndependent := make(chan struct{})
	independentStarted := make(chan struct{})
	laterIndependentStarted := make(chan struct{})
	cohortStarted := make(chan struct{}, cohortSize)
	stopSource := make(chan struct{})
	source := &testLiveSource{run: func(context.Context) error {
		<-stopSource
		return nil
	}}
	providers := resourceProviders{filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
		return source, nil, nil
	}}
	modules := []registry.Module{
		testModule{name: "independent", stream: func(context.Context, *collection.Run, func(types.Record) error) error {
			close(independentStarted)
			<-blockIndependent
			return nil
		}},
	}
	for i := 0; i < cohortSize; i++ {
		modules = append(modules, testModule{name: fmt.Sprintf("fs_%d", i), plan: filesystemPlan(), stream: signalAndReturn(cohortStarted)})
	}
	modules = append(modules, testModule{name: "later_independent", stream: signalAndReturn(laterIndependentStarted)})
	plan, err := build(modules, cohortSize, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}
	result := make(chan error, 1)
	go func() { result <- executePlan(t.Context(), plan) }()
	waitSignal(t, independentStarted, "independent module")
	waitSignal(t, laterIndependentStarted, "later independent module")
	select {
	case <-cohortStarted:
		t.Fatal("part of the cohort started without all six permits")
	case <-time.After(50 * time.Millisecond):
	}
	close(blockIndependent)
	waitSignals(t, cohortStarted, cohortSize, "ready cohort")
	close(stopSource)
	if err := waitResult(t, result); err != nil {
		t.Fatalf("Execute() error = %v, want nil", err)
	}
}

func TestPrepareFailureAdmitsDependentsForStatusAndContinuesIndependentModules(t *testing.T) {
	errPrepare := errors.New("prepare failed")
	var dependentRan atomic.Bool
	var independentRan atomic.Bool
	var statusRecords atomic.Int64
	var runCalls atomic.Int64
	var releaseCalls atomic.Int64
	var closeCalls atomic.Int64
	source := &testLiveSource{
		prepare: func(context.Context) error { return errPrepare },
		run: func(context.Context) error {
			runCalls.Add(1)
			return nil
		},
		release: func(string) { releaseCalls.Add(1) },
		close: func() error {
			closeCalls.Add(1)
			return nil
		},
	}
	providers := resourceProviders{filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
		return source, nil, nil
	}}
	modules := []registry.Module{
		testModule{name: "dependent", plan: filesystemPlan(), stream: func(_ context.Context, _ *collection.Run, emit func(types.Record) error) error {
			dependentRan.Store(true)
			return emit(types.Record{Module: "dependent", Data: map[string]any{"status": "source_unavailable"}})
		}},
		testModule{name: "independent", stream: func(context.Context, *collection.Run, func(types.Record) error) error {
			independentRan.Store(true)
			return nil
		}},
	}
	stats := NewStats(nil)
	plan, err := build(modules, 2, providers, stats)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}
	snapshot := collection.NewSnapshot("test", time.Unix(0, 0), "host")
	err = plan.Execute(t.Context(), snapshot, func(types.Record) error {
		statusRecords.Add(1)
		return nil
	}, nil)
	if !errors.Is(err, errPrepare) {
		t.Fatalf("Execute() error = %v, want %v", err, errPrepare)
	}
	if !dependentRan.Load() {
		t.Fatal("dependent module did not run to surface source preparation failure")
	}
	if !independentRan.Load() {
		t.Fatal("independent module did not run after unrelated source failure")
	}
	if got := statusRecords.Load(); got != 1 {
		t.Errorf("dependent status records = %d, want 1", got)
	}
	if got := runCalls.Load(); got != 0 {
		t.Errorf("source Run calls = %d, want 0 after preparation failure", got)
	}
	if got := releaseCalls.Load(); got != 1 {
		t.Errorf("source Release calls = %d, want 1 for admitted dependent", got)
	}
	if got := closeCalls.Load(); got != 1 {
		t.Errorf("source Close calls = %d, want 1", got)
	}
	if got := stats.Completed(); !slices.Equal(got, []string{"independent"}) {
		t.Errorf("completed modules = %v, want [independent]", got)
	}
	if got := stats.Failed(); !slices.Equal(got, []string{"dependent"}) {
		t.Errorf("failed modules = %v, want [dependent]", got)
	}
}

func TestRuntimeSourceFailureMarksDependentModulesFailedOnce(t *testing.T) {
	errSource := errors.New("source runtime failed")
	source := &testLiveSource{run: func(context.Context) error { return errSource }}
	providers := resourceProviders{filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
		return source, nil, nil
	}}
	modules := []registry.Module{
		testModule{name: "dependent", plan: filesystemPlan(), stream: func(context.Context, *collection.Run, func(types.Record) error) error {
			return nil
		}},
		testModule{name: "independent", stream: func(context.Context, *collection.Run, func(types.Record) error) error {
			return nil
		}},
	}
	stats := NewStats(nil)
	plan, err := build(modules, 2, providers, stats)
	if err != nil {
		t.Fatalf("build() error = %v", err)
	}
	if err := executePlan(t.Context(), plan); !errors.Is(err, errSource) {
		t.Fatalf("Execute() error = %v, want %v", err, errSource)
	}
	if got := stats.Completed(); !slices.Equal(got, []string{"independent"}) {
		t.Errorf("completed modules = %v, want [independent]", got)
	}
	if got := stats.Failed(); !slices.Equal(got, []string{"dependent"}) {
		t.Errorf("failed modules = %v, want [dependent]", got)
	}
}

func TestFailedFilesystemSourceDoesNotBlockUnifiedLogCohort(t *testing.T) {
	errFilesystem := errors.New("filesystem prepare failed")
	allowUnifiedLogPrepare := make(chan struct{})
	stopUnifiedLog := make(chan struct{})
	filesystemConsumerStarted := make(chan struct{}, 1)
	unifiedLogConsumerStarted := make(chan struct{}, 1)
	var filesystemRunCalls atomic.Int64
	var unifiedLogRunCalls atomic.Int64
	var filesystemReleases atomic.Int64
	var unifiedLogReleases atomic.Int64
	providers := resourceProviders{
		filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
			return &testLiveSource{
				prepare: func(context.Context) error { return errFilesystem },
				run: func(context.Context) error {
					filesystemRunCalls.Add(1)
					return nil
				},
				release: func(string) { filesystemReleases.Add(1) },
			}, nil, nil
		},
		unifiedLog: func(context.Context, unifiedLogRequest) (liveSource, collection.RunOption, error) {
			return &testLiveSource{
				prepare: func(ctx context.Context) error {
					select {
					case <-allowUnifiedLogPrepare:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				},
				run: func(ctx context.Context) error {
					unifiedLogRunCalls.Add(1)
					select {
					case <-stopUnifiedLog:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				},
				release: func(string) { unifiedLogReleases.Add(1) },
			}, nil, nil
		},
	}
	modules := []registry.Module{
		testModule{name: "filesystem", plan: filesystemPlan(), stream: signalAndReturn(filesystemConsumerStarted)},
		testModule{name: "unified_log", plan: unifiedLogPlan(), stream: signalAndReturn(unifiedLogConsumerStarted)},
	}
	plan, err := build(modules, 2, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}

	result := make(chan error, 1)
	go func() { result <- executePlan(t.Context(), plan) }()
	select {
	case <-filesystemConsumerStarted:
	case <-time.After(time.Second):
		t.Fatal("failed-source consumer did not start while Unified Log prepared")
	}
	select {
	case <-unifiedLogConsumerStarted:
		t.Fatal("Unified Log consumer started before its source finished preparing")
	case <-time.After(50 * time.Millisecond):
	}
	close(allowUnifiedLogPrepare)
	waitSignal(t, unifiedLogConsumerStarted, "Unified Log consumer")
	close(stopUnifiedLog)
	err = waitResult(t, result)
	if !errors.Is(err, errFilesystem) {
		t.Fatalf("Execute() error = %v, want %v", err, errFilesystem)
	}
	if got := filesystemRunCalls.Load(); got != 0 {
		t.Errorf("filesystem Run calls = %d, want 0", got)
	}
	if got := unifiedLogRunCalls.Load(); got != 1 {
		t.Errorf("unified log Run calls = %d, want 1", got)
	}
	if got := filesystemReleases.Load(); got != 1 {
		t.Errorf("filesystem Release calls = %d, want 1", got)
	}
	if got := unifiedLogReleases.Load(); got != 1 {
		t.Errorf("unified log Release calls = %d, want 1", got)
	}
}

func TestRuntimeFailureReturnedOnceAndReleasesConsumers(t *testing.T) {
	errSource := errors.New("source failed")
	sourceFinished := make(chan struct{})
	var releases atomic.Int64
	source := &testLiveSource{
		run: func(context.Context) error {
			close(sourceFinished)
			return errSource
		},
		release: func(string) { releases.Add(1) },
	}
	providers := resourceProviders{filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
		return source, nil, nil
	}}
	stream := func(context.Context, *collection.Run, func(types.Record) error) error {
		<-sourceFinished
		return nil
	}
	modules := []registry.Module{
		testModule{name: "first", plan: filesystemPlan(), stream: stream},
		testModule{name: "second", plan: filesystemPlan(), stream: stream},
	}
	plan, err := build(modules, 2, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}
	err = executePlan(t.Context(), plan)
	if !errors.Is(err, errSource) {
		t.Fatalf("Execute() error = %v, want %v", err, errSource)
	}
	if got := strings.Count(err.Error(), errSource.Error()); got != 1 {
		t.Errorf("source error occurrences = %d, want 1: %v", got, err)
	}
	if got := releases.Load(); got != 2 {
		t.Errorf("consumer releases = %d, want 2", got)
	}
}

func TestCancellationWhileSourcePreparingUnblocksEverything(t *testing.T) {
	prepareStarted := make(chan struct{})
	var runCalls atomic.Int64
	var closeCalls atomic.Int64
	source := &testLiveSource{
		prepare: func(ctx context.Context) error {
			close(prepareStarted)
			<-ctx.Done()
			return ctx.Err()
		},
		run: func(context.Context) error {
			runCalls.Add(1)
			return nil
		},
		close: func() error {
			closeCalls.Add(1)
			return nil
		},
	}
	providers := resourceProviders{filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
		return source, nil, nil
	}}
	plan, err := build([]registry.Module{testModule{name: "dependent", plan: filesystemPlan()}}, 1, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() { result <- executePlan(ctx, plan) }()
	waitSignal(t, prepareStarted, "source preparation")
	cancel()
	err = waitResult(t, result)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Execute() error = %v, want context.Canceled", err)
	}
	if got := runCalls.Load(); got != 0 {
		t.Errorf("source Run calls = %d, want 0", got)
	}
	if got := closeCalls.Load(); got != 1 {
		t.Errorf("source Close calls = %d, want 1", got)
	}
}

// A Prepare that fails only because the collection is cancelled is not a
// source failure (R12): the source and its consumers are not reported as
// failed, and Execute still returns the cancellation.
func TestCancelledPrepareDoesNotFailSourceConsumers(t *testing.T) {
	prepareStarted := make(chan struct{})
	source := &testLiveSource{
		prepare: func(ctx context.Context) error {
			close(prepareStarted)
			<-ctx.Done()
			return context.Cause(ctx)
		},
	}
	providers := resourceProviders{filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
		return source, nil, nil
	}}
	stats := NewStats(nil)
	plan, err := build([]registry.Module{testModule{name: "dependent", plan: filesystemPlan()}}, 1, providers, stats)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}
	observer := &recordingObserver{}
	plan.SetObserver(observer)
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() { result <- executePlan(ctx, plan) }()
	waitSignal(t, prepareStarted, "source preparation")
	cancel()
	err = waitResult(t, result)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Execute() error = %v, want context.Canceled", err)
	}
	for _, unwanted := range []string{"source failed filesystem", "module failed dependent"} {
		if observer.has(unwanted) {
			t.Errorf("observer events have %q after a cancelled prepare: %v", unwanted, observer.snapshot())
		}
	}
	if failed := stats.Failed(); len(failed) != 0 {
		t.Errorf("stats failed modules = %v after a cancelled prepare, want none", failed)
	}
}

// A source Run that stops only because the collection is cancelled is not a
// source failure (R12): the source and its consumers are not reported as
// failed, and Execute still returns the cancellation.
func TestCancelledSourceRunDoesNotFailSourceConsumers(t *testing.T) {
	runStarted := make(chan struct{})
	source := &testLiveSource{
		run: func(ctx context.Context) error {
			close(runStarted)
			<-ctx.Done()
			return context.Cause(ctx)
		},
	}
	providers := resourceProviders{filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
		return source, nil, nil
	}}
	consumer := testModule{
		name: "dependent",
		plan: filesystemPlan(),
		stream: func(ctx context.Context, _ *collection.Run, _ func(types.Record) error) error {
			<-ctx.Done()
			return nil
		},
	}
	stats := NewStats(nil)
	plan, err := build([]registry.Module{consumer}, 1, providers, stats)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}
	observer := &recordingObserver{}
	plan.SetObserver(observer)
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() { result <- executePlan(ctx, plan) }()
	waitSignal(t, runStarted, "source run")
	cancel()
	err = waitResult(t, result)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Execute() error = %v, want context.Canceled", err)
	}
	for _, unwanted := range []string{"source failed filesystem", "module failed dependent"} {
		if observer.has(unwanted) {
			t.Errorf("observer events have %q after a cancelled source run: %v", unwanted, observer.snapshot())
		}
	}
	if failed := stats.Failed(); len(failed) != 0 {
		t.Errorf("stats failed modules = %v after a cancelled source run, want none", failed)
	}
}

func TestCleanupErrorsAreJoinedInDeterministicOrder(t *testing.T) {
	errSHA1 := errors.New("sha1 close")
	errCodeSign := errors.New("codesign close")
	providers := resourceProviders{
		sha1: func(context.Context, *securityToolLimiter) (io.Closer, collection.RunOption, error) {
			return &testCloser{close: func() error { return errSHA1 }}, nil, nil
		},
		codeSigning: func(context.Context, *securityToolLimiter) (io.Closer, collection.RunOption, error) {
			return &testCloser{close: func() error { return errCodeSign }}, nil, nil
		},
	}
	module := testModule{name: "lazy", plan: collection.ModulePlan{Lazy: []collection.LazyService{
		collection.LazyServiceSHA1,
		collection.LazyServiceCodeSign,
	}}}
	plan, err := build([]registry.Module{module}, 1, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}
	err = executePlan(t.Context(), plan)
	if !errors.Is(err, errSHA1) || !errors.Is(err, errCodeSign) {
		t.Fatalf("Execute() error = %v, want both cleanup errors", err)
	}
	if got := err.Error(); strings.Index(got, errCodeSign.Error()) > strings.Index(got, errSHA1.Error()) {
		t.Errorf("cleanup error order = %q, want reverse construction order", got)
	}
}

func TestAdmissionStopsBetweenCohortsAfterCancellation(t *testing.T) {
	modules := []registry.Module{
		testModule{name: "first"},
		testModule{name: "second"},
	}
	plan, err := build(modules, 2, resourceProviders{}, nil)
	if err != nil {
		t.Fatalf("build() error = %v, want nil", err)
	}
	ctx := &cancelAfterFirstCheck{Context: t.Context()}
	moduleResults := make(chan moduleResult, len(modules))
	sourceResults := make(chan sourceResult, 2)
	run := collection.NewRun(collection.NewSnapshot("test", time.Unix(0, 0), "host"))
	runningSources := 0

	remaining, admitted := plan.admitEligibleCohorts(
		ctx,
		run,
		&executionResources{},
		plan.cohorts,
		0,
		moduleResults,
		sourceResults,
		func(types.Record) error { return nil },
		func(ctx context.Context, _ registry.Module, stream func(context.Context) error) error {
			return stream(ctx)
		},
		&runningSources,
	)
	if admitted != 1 {
		t.Fatalf("admitted modules = %d, want 1", admitted)
	}
	if got := len(remaining); got != 1 || !slices.Equal(remaining[0].modules, []int{1}) {
		t.Fatalf("remaining cohorts = %#v, want only second", remaining)
	}
	select {
	case result := <-moduleResults:
		if result.index != 0 || result.err != nil {
			t.Fatalf("first module result = %#v, want successful index 0", result)
		}
	case <-time.After(time.Second):
		t.Fatal("first admitted module did not return")
	}
}

func TestModuleRunnerContractViolationsReturnWithoutDeadlock(t *testing.T) {
	tests := []struct {
		name       string
		runner     ModuleRunner
		wantErr    error
		streamRuns int64
	}{
		{
			name: "skipped stream",
			runner: func(context.Context, registry.Module, func(context.Context) error) error {
				return nil
			},
			wantErr: errRunnerSkippedStream,
		},
		{
			name: "repeated stream",
			runner: func(ctx context.Context, _ registry.Module, stream func(context.Context) error) error {
				return errorsJoin(stream(ctx), stream(ctx))
			},
			wantErr:    errRunnerRepeatedStream,
			streamRuns: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var streamRuns atomic.Int64
			module := testModule{name: "module", stream: func(context.Context, *collection.Run, func(types.Record) error) error {
				streamRuns.Add(1)
				return nil
			}}
			plan, err := build([]registry.Module{module}, 1, resourceProviders{}, nil)
			if err != nil {
				t.Fatalf("build() error = %v, want nil", err)
			}
			snapshot := collection.NewSnapshot("test", time.Unix(0, 0), "host")
			err = plan.Execute(t.Context(), snapshot, func(types.Record) error { return nil }, tt.runner)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Execute() error = %v, want %v", err, tt.wantErr)
			}
			if got := streamRuns.Load(); got != tt.streamRuns {
				t.Errorf("Stream() calls = %d, want %d", got, tt.streamRuns)
			}
		})
	}
}

type cancelAfterFirstCheck struct {
	context.Context
	checks atomic.Int64
}

func (c *cancelAfterFirstCheck) Err() error {
	if c.checks.Add(1) > 1 {
		return context.Canceled
	}
	return nil
}

func captureRun(runs chan<- *collection.Run) func(context.Context, *collection.Run, func(types.Record) error) error {
	return func(_ context.Context, run *collection.Run, _ func(types.Record) error) error {
		runs <- run
		return nil
	}
}

func signalAndReturn(started chan<- struct{}) func(context.Context, *collection.Run, func(types.Record) error) error {
	return func(context.Context, *collection.Run, func(types.Record) error) error {
		started <- struct{}{}
		return nil
	}
}

func executePlan(ctx context.Context, plan *Plan) error {
	snapshot := collection.NewSnapshot("test-collection", time.Unix(0, 0), "test-host")
	return plan.Execute(ctx, snapshot, func(types.Record) error { return nil }, nil)
}

func waitSignal(t *testing.T, signal <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func waitSignals(t *testing.T, signal <-chan struct{}, count int, what string) {
	t.Helper()
	for range count {
		waitSignal(t, signal, what)
	}
}

func waitResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("execution did not return")
		return nil
	}
}

// recordingObserver keeps the events that Execute reports.
type recordingObserver struct {
	mu      sync.Mutex
	events  []string
	counter func() int64
}

func (o *recordingObserver) add(event string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, event)
}

func (o *recordingObserver) ModuleStarted(name string) { o.add("module started " + name) }
func (o *recordingObserver) ModuleDone(name string)    { o.add("module done " + name) }
func (o *recordingObserver) ModuleFailed(name string)  { o.add("module failed " + name) }
func (o *recordingObserver) SourceStarted(name string, count func() int64) {
	o.mu.Lock()
	o.counter = count
	o.mu.Unlock()
	o.add("source started " + name)
}
func (o *recordingObserver) SourceDone(name string)   { o.add("source done " + name) }
func (o *recordingObserver) SourceFailed(name string) { o.add("source failed " + name) }

func (o *recordingObserver) snapshot() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.events)
}

func (o *recordingObserver) has(event string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Contains(o.events, event)
}

// The observer sees each module start and finish, a module error as
// failed, and a failed shared source as failed for its consumers too.
func TestExecuteReportsEventsToObserver(t *testing.T) {
	runErr := errors.New("walk failed")
	providers := resourceProviders{
		filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
			return &testLiveSource{run: func(context.Context) error { return runErr }}, nil, nil
		},
	}
	modules := []registry.Module{
		testModule{name: "ok"},
		testModule{name: "bad", stream: func(context.Context, *collection.Run, func(types.Record) error) error {
			return errors.New("bad stream")
		}},
		testModule{name: "consumer", plan: collection.ModulePlan{Filesystem: []collection.FilesystemInterest{collection.FilesystemInterestGitHooks}}},
	}
	plan, err := build(modules, 0, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v", err)
	}
	if got := plan.ModuleNames(); !slices.Equal(got, []string{"ok", "bad", "consumer"}) {
		t.Errorf("ModuleNames() = %v", got)
	}
	if got := plan.SourceNames(); !slices.Equal(got, []string{"filesystem"}) {
		t.Errorf("SourceNames() = %v, want [filesystem]", got)
	}
	if got := plan.SourceConsumers()["filesystem"]; !slices.Equal(got, []string{"consumer"}) {
		t.Errorf("SourceConsumers()[filesystem] = %v, want [consumer]", got)
	}
	observer := &recordingObserver{}
	plan.SetObserver(observer)
	if err := executePlan(t.Context(), plan); !errors.Is(err, runErr) {
		t.Errorf("executePlan() error = %v, want the walk failure", err)
	}

	for _, want := range []string{
		"module started ok", "module done ok",
		"module started bad", "module failed bad",
		"module started consumer",
		"source started filesystem", "source failed filesystem",
		"module failed consumer",
	} {
		if !observer.has(want) {
			t.Errorf("observer events have no %q: %v", want, observer.snapshot())
		}
	}
}

// countedSource is a live source with a live count, as the filesystem walk
// and the Unified Log source have.
type countedSource struct {
	testLiveSource
}

func (*countedSource) Progress() int64 { return 42 }

// A source that succeeds reports done, and its live count reaches the
// observer.
func TestExecuteReportsSourceDoneAndCountToObserver(t *testing.T) {
	providers := resourceProviders{
		filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
			return &countedSource{}, nil, nil
		},
	}
	modules := []registry.Module{
		testModule{name: "consumer", plan: collection.ModulePlan{Filesystem: []collection.FilesystemInterest{collection.FilesystemInterestGitHooks}}},
	}
	plan, err := build(modules, 0, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v", err)
	}
	observer := &recordingObserver{}
	plan.SetObserver(observer)
	if err := executePlan(t.Context(), plan); err != nil {
		t.Fatalf("executePlan() error = %v", err)
	}
	for _, want := range []string{"source started filesystem", "source done filesystem", "module started consumer", "module done consumer"} {
		if !observer.has(want) {
			t.Errorf("observer events have no %q: %v", want, observer.snapshot())
		}
	}
	observer.mu.Lock()
	counter := observer.counter
	observer.mu.Unlock()
	if counter == nil {
		t.Fatal("SourceStarted count = nil, want the source's live count")
	}
	if got := counter(); got != 42 {
		t.Errorf("SourceStarted count() = %d, want 42", got)
	}
}

var errPrepareFailed = errors.New("prepare failed")

// A source that fails to prepare reports failed, and so do its consumers.
func TestExecuteReportsPrepareFailureToObserver(t *testing.T) {
	providers := resourceProviders{
		filesystem: func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error) {
			return &testLiveSource{prepare: func(context.Context) error { return errPrepareFailed }}, nil, nil
		},
	}
	modules := []registry.Module{
		testModule{name: "consumer", plan: collection.ModulePlan{Filesystem: []collection.FilesystemInterest{collection.FilesystemInterestGitHooks}}},
	}
	plan, err := build(modules, 0, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v", err)
	}
	observer := &recordingObserver{}
	plan.SetObserver(observer)
	if err := executePlan(t.Context(), plan); !errors.Is(err, errPrepareFailed) {
		t.Errorf("executePlan() error = %v, want the prepare failure", err)
	}
	for _, want := range []string{"source failed filesystem", "module failed consumer"} {
		if !observer.has(want) {
			t.Errorf("observer events have no %q: %v", want, observer.snapshot())
		}
	}
	if observer.has("source started filesystem") {
		t.Errorf("a source that failed to prepare reported started: %v", observer.snapshot())
	}
}
