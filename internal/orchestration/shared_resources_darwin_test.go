// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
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

func TestPlanExecuteStreamsOneFilesystemWalkToMultipleModules(t *testing.T) {
	root := t.TempDir()
	idePath := filepath.Join(root, "project", "tasks.json")
	npmAnchorPath := filepath.Join(root, "project", "node_modules")
	packagePath := filepath.Join(root, "project", "node_modules", "example")
	writeFilesystemTestFile(t, idePath)
	writeFilesystemTestFile(t, filepath.Join(packagePath, "package.json"))

	var factoryCalls atomic.Int64
	var walkCalls atomic.Int64
	providers := resourceProviders{
		filesystem: func(ctx context.Context, request filesystemRequest) (liveSource, collection.RunOption, error) {
			factoryCalls.Add(1)
			source, handles, err := newFilesystemSource(
				ctx,
				request,
				func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
				func(_ context.Context, path string, fn fs.WalkDirFunc) error {
					walkCalls.Add(1)
					return filepath.WalkDir(path, fn)
				},
				2,
				filesystemIssueLimit,
			)
			if err != nil {
				return nil, nil, err
			}
			option, err := collection.WithFilesystemHandles(handles)
			if err != nil {
				return nil, nil, errors.Join(err, source.Close())
			}
			return source, option, nil
		},
	}

	var active atomic.Int64
	var maxActive atomic.Int64
	summaries := make(chan collection.FilesystemSummary, 2)
	modules := []registry.Module{
		filesystemStreamingTestModule(
			"ide",
			collection.FilesystemInterestIDEArtifacts,
			&active,
			&maxActive,
			summaries,
		),
		filesystemStreamingTestModule(
			"npm",
			collection.FilesystemInterestNPMManifests,
			&active,
			&maxActive,
			summaries,
		),
	}
	plan, err := build(modules, 2, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v", err)
	}
	records := make(chan types.Record, 8)
	snapshot := collection.NewSnapshot("test", time.Unix(0, 0).UTC(), "host")
	if err := plan.Execute(t.Context(), snapshot, func(record types.Record) error {
		records <- record
		return nil
	}, nil); err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	close(records)

	if got := factoryCalls.Load(); got != 1 {
		t.Errorf("filesystem provider calls = %d, want 1", got)
	}
	if got := walkCalls.Load(); got != 1 {
		t.Errorf("filesystem walk calls = %d, want 1", got)
	}
	if got := maxActive.Load(); got != 2 {
		t.Errorf("maximum active filesystem modules = %d, want 2 visible module permits", got)
	}
	for range modules {
		if summary := <-summaries; summary.QueueCapacity != 2 {
			t.Errorf("filesystem queue capacity = %d, want 2", summary.QueueCapacity)
		}
	}

	pathsByModule := make(map[string][]string)
	for record := range records {
		path, _ := record.Data["path"].(string)
		pathsByModule[record.Module] = append(pathsByModule[record.Module], path)
	}
	if got := pathsByModule["ide"]; len(got) != 1 || got[0] != idePath {
		t.Errorf("IDE paths = %v, want [%s]", got, idePath)
	}
	if got := pathsByModule["npm"]; len(got) != 2 || !containsPath(got, npmAnchorPath) || !containsPath(got, packagePath) {
		t.Errorf("npm paths = %v, want exactly %s and %s", got, npmAnchorPath, packagePath)
	}
}

func TestPlanExecuteSharesFilesystemSourceWithTimeline(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	taskPath := filepath.Join(root, "project", "tasks.json")
	writeFilesystemTestFile(t, taskPath)

	var factoryCalls atomic.Int64
	var walkCalls atomic.Int64
	providers := resourceProviders{
		filesystem: func(ctx context.Context, request filesystemRequest) (liveSource, collection.RunOption, error) {
			factoryCalls.Add(1)
			source, handles, err := newFilesystemSource(
				ctx,
				request,
				func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
				func(_ context.Context, path string, fn fs.WalkDirFunc) error {
					walkCalls.Add(1)
					if path != string(filepath.Separator) {
						return filepath.WalkDir(path, fn)
					}
					if err := fn(path, filesystemTestDirEntry{name: path, typeMode: fs.ModeDir}, nil); err != nil {
						return err
					}
					if err := fn(root, filesystemTestDirEntry{name: filepath.Base(root), typeMode: fs.ModeDir}, nil); !errors.Is(err, filepath.SkipDir) {
						return fmt.Errorf("broad root nested-partition result = %v, want SkipDir", err)
					}
					return nil
				},
				4,
				filesystemIssueLimit,
			)
			if err != nil {
				return nil, nil, err
			}
			source.discoverTimelineScope = func(context.Context) (filesystemTimelineScope, []collection.FilesystemIssue) {
				return filesystemTimelineScope{}, nil
			}
			option, err := collection.WithFilesystemHandles(handles)
			if err != nil {
				return nil, nil, errors.Join(err, source.Close())
			}
			return source, option, nil
		},
	}

	var active atomic.Int64
	var maxActive atomic.Int64
	summaries := make(chan collection.FilesystemSummary, 2)
	modules := []registry.Module{
		filesystemStreamingTestModule("ide", collection.FilesystemInterestIDEArtifacts, &active, &maxActive, summaries),
		filesystemStreamingTestModule("timeline", collection.FilesystemInterestTimeline, &active, &maxActive, summaries),
	}
	plan, err := build(modules, 2, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v", err)
	}
	records := make(chan types.Record, 16)
	snapshot := collection.NewSnapshot("test", time.Unix(0, 0).UTC(), "host")
	if err := plan.Execute(t.Context(), snapshot, func(record types.Record) error {
		records <- record
		return nil
	}, nil); err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	close(records)

	if got := factoryCalls.Load(); got != 1 {
		t.Errorf("filesystem provider calls = %d, want 1", got)
	}
	if got := walkCalls.Load(); got != 2 {
		t.Errorf("filesystem partition walks = %d, want broad root and one nested root", got)
	}
	if got := maxActive.Load(); got != 2 {
		t.Errorf("maximum active filesystem modules = %d, want 2", got)
	}
	for range modules {
		<-summaries
	}

	pathsByModule := make(map[string][]string)
	for record := range records {
		path, _ := record.Data["path"].(string)
		pathsByModule[record.Module] = append(pathsByModule[record.Module], path)
	}
	if got := pathsByModule["ide"]; !slices.Equal(got, []string{taskPath}) {
		t.Errorf("IDE paths = %v, want [%s]", got, taskPath)
	}
	timelinePaths := pathsByModule["timeline"]
	for _, want := range []string{string(filepath.Separator), root, filepath.Dir(taskPath), taskPath} {
		if !containsPath(timelinePaths, want) {
			t.Errorf("timeline paths = %v, missing %q", timelinePaths, want)
		}
	}
}

func TestPlanExecuteRunsOneUnifiedLogProcessForMultipleModules(t *testing.T) {
	stdout := strings.Join([]string{
		`{"timestamp":"2026-09-18 10:00:00.000000+0000","eventType":"logEvent","eventMessage":"ordinary entry"}`,
		`{"timestamp":"2026-09-18 10:00:01.000000+0000","eventType":"logEvent","eventMessage":"USB device connected","subsystem":"com.apple.iokit"}`,
		`{"finished":1,"count":2}`,
	}, "\n") + "\n"
	runner := &unifiedLogRunnerCapture{stdout: io.NopCloser(strings.NewReader(stdout))}
	var factoryCalls atomic.Int64
	providers := resourceProviders{
		unifiedLog: func(ctx context.Context, request unifiedLogRequest) (liveSource, collection.RunOption, error) {
			factoryCalls.Add(1)
			source, handles, err := newUnifiedLogSource(ctx, request, runner.run, 2, unifiedLogMaxLineBytes)
			if err != nil {
				return nil, nil, err
			}
			option, err := collection.WithUnifiedLogHandles(handles)
			if err != nil {
				return nil, nil, errors.Join(err, source.Close())
			}
			return source, option, nil
		},
	}

	modules := []registry.Module{
		unifiedLogStreamingTestModule("all_logs", collection.UnifiedLogInterestAll),
		unifiedLogStreamingTestModule("devices", collection.UnifiedLogInterestConnectedDevices),
	}
	plan, err := build(modules, 2, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v", err)
	}
	records := make(chan types.Record, 8)
	snapshot := collection.NewSnapshot("test", time.Date(2026, 9, 18, 10, 5, 0, 0, time.UTC), "host")
	if err := plan.Execute(t.Context(), snapshot, func(record types.Record) error {
		records <- record
		return nil
	}, nil); err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	close(records)

	if got := factoryCalls.Load(); got != 1 {
		t.Errorf("Unified Log provider calls = %d, want 1", got)
	}
	runner.mu.Lock()
	runnerCalls := runner.calls
	runner.mu.Unlock()
	if runnerCalls != 1 {
		t.Errorf("Unified Log runner calls = %d, want 1", runnerCalls)
	}
	recordsByModule := make(map[string][]types.Record)
	for record := range records {
		recordsByModule[record.Module] = append(recordsByModule[record.Module], record)
	}
	allRecords := recordsByModule["all_logs"]
	if len(allRecords) != 3 {
		t.Errorf("all_logs records = %d, want 3", len(allRecords))
	} else if allRecords[0].Data["message"] != "ordinary entry" ||
		allRecords[1].Data["message"] != "USB device connected" ||
		allRecords[2].Data["kind"] != "trailer" {
		t.Errorf("all_logs routing = %#v, want ordinary entry, USB entry, then trailer", allRecords)
	}
	deviceRecords := recordsByModule["devices"]
	if len(deviceRecords) != 1 {
		t.Errorf("devices records = %d, want 1", len(deviceRecords))
	} else if deviceRecords[0].Data["kind"] != "entry" || deviceRecords[0].Data["message"] != "USB device connected" {
		t.Errorf("devices routing = %#v, want only the USB entry", deviceRecords[0].Data)
	}
}

func TestPlanExecuteCoalescesSHA1AcrossModules(t *testing.T) {
	path := writeSHA1TestFile(t, resolvedSHA1TempDir(t), "shared", []byte("shared execution digest"))
	var hashCalls atomic.Int64
	hashStarted := make(chan struct{})
	releaseHash := make(chan struct{})
	var hashStartedOnce sync.Once
	var releaseHashOnce sync.Once
	t.Cleanup(func() { releaseHashOnce.Do(func() { close(releaseHash) }) })

	serviceReady := make(chan *fileSHA1Service, 1)
	providers := resourceProviders{
		sha1: func(ctx context.Context, _ *securityToolLimiter) (io.Closer, collection.RunOption, error) {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			service := newFileSHA1Service(0)
			service.hash = func(ctx context.Context, file *os.File) (string, int64, error) {
				hashCalls.Add(1)
				hashStartedOnce.Do(func() { close(hashStarted) })
				select {
				case <-releaseHash:
					return streamFileSHA1(ctx, file)
				case <-ctx.Done():
					return "", 0, ctx.Err()
				}
			}
			option, err := collection.WithSHA1Handle(service)
			if err != nil {
				return nil, nil, err
			}
			serviceReady <- service
			return service, option, nil
		},
	}

	ready := make(chan struct{})
	var readyCount atomic.Int64
	references := make(chan collection.FileReference, 2)
	module := func(name string) registry.Module {
		return testModule{
			name: name,
			plan: collection.ModulePlan{Lazy: []collection.LazyService{collection.LazyServiceSHA1}},
			stream: func(ctx context.Context, run *collection.Run, emit func(types.Record) error) error {
				handle, err := run.SHA1(name)
				if err != nil {
					return err
				}
				reference, err := handle.Observe(ctx, path)
				if err != nil {
					return err
				}
				references <- reference
				if readyCount.Add(1) == 2 {
					close(ready)
				}
				select {
				case <-ready:
				case <-ctx.Done():
					return ctx.Err()
				}
				result, err := handle.Digest(ctx, reference)
				if err != nil {
					return err
				}
				return emit(types.Record{Module: name, Data: map[string]any{"sha1": result.Digest}})
			},
		}
	}
	plan, err := build([]registry.Module{module("first"), module("second")}, 2, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v", err)
	}
	records := make(chan types.Record, 2)
	result := make(chan error, 1)
	go func() {
		snapshot := collection.NewSnapshot("test", time.Unix(0, 0).UTC(), "host")
		result <- plan.Execute(t.Context(), snapshot, func(record types.Record) error {
			records <- record
			return nil
		}, nil)
	}()

	var service *fileSHA1Service
	select {
	case service = <-serviceReady:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SHA-1 service construction")
	}
	var reference collection.FileReference
	select {
	case reference = <-references:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for a SHA-1 observation")
	}
	select {
	case <-hashStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the shared SHA-1 read")
	}
	awaitSHA1Waiters(t, service, newFileVersion(reference.Identity), 1, "second module")
	releaseHashOnce.Do(func() { close(releaseHash) })
	if err := waitResult(t, result); err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	close(records)

	if got := hashCalls.Load(); got != 1 {
		t.Errorf("SHA-1 file reads = %d, want 1", got)
	}
	var digest string
	count := 0
	for record := range records {
		count++
		got, _ := record.Data["sha1"].(string)
		if len(got) != 40 {
			t.Errorf("%s SHA-1 length = %d, want 40", record.Module, len(got))
		}
		if digest == "" {
			digest = got
		} else if got != digest {
			t.Errorf("%s SHA-1 = %q, want %q", record.Module, got, digest)
		}
	}
	if count != 2 {
		t.Errorf("SHA-1 result records = %d, want 2", count)
	}
}

func TestPlanExecuteDetachesFailedFilesystemConsumer(t *testing.T) {
	root := t.TempDir()
	const candidateCount = 32
	for i := range candidateCount {
		writeFilesystemTestFile(t, filepath.Join(root, fmt.Sprintf("dir-%02d", i), "tasks.json"))
	}
	var walkCalls atomic.Int64
	providers := resourceProviders{
		filesystem: func(ctx context.Context, request filesystemRequest) (liveSource, collection.RunOption, error) {
			source, handles, err := newFilesystemSource(
				ctx,
				request,
				func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
				func(_ context.Context, path string, fn fs.WalkDirFunc) error {
					walkCalls.Add(1)
					return filepath.WalkDir(path, fn)
				},
				1,
				filesystemIssueLimit,
			)
			if err != nil {
				return nil, nil, err
			}
			option, err := collection.WithFilesystemHandles(handles)
			if err != nil {
				return nil, nil, errors.Join(err, source.Close())
			}
			return source, option, nil
		},
	}

	sentinel := errors.New("stop first consumer")
	failing := testModule{
		name: "failing",
		plan: collection.ModulePlan{Filesystem: []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts}},
		stream: func(ctx context.Context, run *collection.Run, _ func(types.Record) error) error {
			handle, err := run.Filesystem("failing")
			if err != nil {
				return err
			}
			_, err = handle.Consume(ctx, collection.FilesystemCallbacks{Candidate: func(collection.FilesystemCandidate) error { return sentinel }})
			return err
		},
	}
	var successfulCandidates atomic.Int64
	successful := testModule{
		name: "successful",
		plan: collection.ModulePlan{Filesystem: []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts}},
		stream: func(ctx context.Context, run *collection.Run, _ func(types.Record) error) error {
			handle, err := run.Filesystem("successful")
			if err != nil {
				return err
			}
			_, err = handle.Consume(ctx, collection.FilesystemCallbacks{Candidate: func(collection.FilesystemCandidate) error {
				successfulCandidates.Add(1)
				return nil
			}})
			return err
		},
	}
	plan, err := build([]registry.Module{failing, successful}, 2, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	err = executePlan(ctx, plan)
	if !errors.Is(err, sentinel) {
		t.Fatalf("Execute() error = %v, want sentinel", err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Execute() reached its deadlock watchdog: %v", err)
	}
	if got := walkCalls.Load(); got != 1 {
		t.Errorf("filesystem walk calls = %d, want 1", got)
	}
	if got := successfulCandidates.Load(); got != candidateCount {
		t.Errorf("successful candidate count = %d, want %d", got, candidateCount)
	}
}

func TestPlanExecuteCancellationStopsRealFilesystemSourceAndConsumers(t *testing.T) {
	root := t.TempDir()
	var walkCalls atomic.Int64
	walkStarted := make(chan struct{})
	var walkStartedOnce sync.Once
	providers := resourceProviders{
		filesystem: func(ctx context.Context, request filesystemRequest) (liveSource, collection.RunOption, error) {
			source, handles, err := newFilesystemSource(
				ctx,
				request,
				func(context.Context) ([]string, []collection.FilesystemIssue) { return []string{root}, nil },
				func(context.Context, string, fs.WalkDirFunc) error {
					walkCalls.Add(1)
					walkStartedOnce.Do(func() { close(walkStarted) })
					<-ctx.Done()
					return context.Cause(ctx)
				},
				1,
				filesystemIssueLimit,
			)
			if err != nil {
				return nil, nil, err
			}
			option, err := collection.WithFilesystemHandles(handles)
			if err != nil {
				return nil, nil, errors.Join(err, source.Close())
			}
			return source, option, nil
		},
	}

	started := make(chan struct{}, 2)
	module := func(name string) registry.Module {
		return testModule{
			name: name,
			plan: collection.ModulePlan{Filesystem: []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts}},
			stream: func(ctx context.Context, run *collection.Run, _ func(types.Record) error) error {
				started <- struct{}{}
				handle, err := run.Filesystem(name)
				if err != nil {
					return err
				}
				_, err = handle.Consume(ctx, collection.FilesystemCallbacks{Candidate: func(collection.FilesystemCandidate) error { return nil }})
				return err
			},
		}
	}
	plan, err := build([]registry.Module{module("first"), module("second")}, 2, providers, nil)
	if err != nil {
		t.Fatalf("build() error = %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() { result <- executePlan(ctx, plan) }()
	waitSignals(t, started, 2, "filesystem consumer start")
	waitSignal(t, walkStarted, "filesystem source start")
	cancel()

	err = waitResult(t, result)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Execute() error = %v, want context.Canceled", err)
	}
	if got := walkCalls.Load(); got != 1 {
		t.Errorf("filesystem walk calls = %d, want 1", got)
	}
}

func filesystemStreamingTestModule(
	name string,
	interest collection.FilesystemInterest,
	active *atomic.Int64,
	maxActive *atomic.Int64,
	summaries chan<- collection.FilesystemSummary,
) registry.Module {
	return testModule{
		name: name,
		plan: collection.ModulePlan{Filesystem: []collection.FilesystemInterest{interest}},
		stream: func(ctx context.Context, run *collection.Run, emit func(types.Record) error) error {
			current := active.Add(1)
			observeMaximum(maxActive, current)
			defer active.Add(-1)
			handle, err := run.Filesystem(name)
			if err != nil {
				return err
			}
			summary, err := handle.Consume(ctx, collection.FilesystemCallbacks{Candidate: func(candidate collection.FilesystemCandidate) error {
				return emit(types.Record{Module: name, Data: map[string]any{"path": candidate.Path()}})
			}})
			if err == nil {
				summaries <- summary
			}
			return err
		},
	}
}

func unifiedLogStreamingTestModule(name string, interest collection.UnifiedLogInterest) registry.Module {
	return testModule{
		name: name,
		plan: collection.ModulePlan{UnifiedLog: []collection.UnifiedLogInterest{interest}},
		stream: func(ctx context.Context, run *collection.Run, emit func(types.Record) error) error {
			handle, err := run.UnifiedLog(name)
			if err != nil {
				return err
			}
			_, err = handle.Consume(ctx, func(item collection.UnifiedLogItem) error {
				return emit(types.Record{Module: name, Data: map[string]any{
					"kind":    item.Kind().String(),
					"message": item.Fields()["eventMessage"],
				}})
			})
			return err
		},
	}
}

func observeMaximum(maximum *atomic.Int64, value int64) {
	for {
		current := maximum.Load()
		if value <= current || maximum.CompareAndSwap(current, value) {
			return
		}
	}
}

func containsPath(paths []string, want string) bool {
	for _, path := range paths {
		if path == want {
			return true
		}
	}
	return false
}
