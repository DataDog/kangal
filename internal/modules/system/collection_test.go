// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- SHA-1 is the required forensic output contract.
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

type testPlannedModule interface {
	Name() string
	Plan() collection.ModulePlan
}

func TestArtifactEnrichmentModulePlans(t *testing.T) {
	tests := []struct {
		name   string
		module testPlannedModule
		want   []collection.LazyService
	}{
		{
			name:   "launch items",
			module: launchdModule{},
			want: []collection.LazyService{
				collection.LazyServiceSHA1,
				collection.LazyServiceCodeSign,
				collection.LazyServiceNotarization,
			},
		},
		{
			name:   "dyld environment",
			module: dyldEnvironmentModule{},
			want: []collection.LazyService{
				collection.LazyServiceSHA1,
				collection.LazyServiceCodeSign,
				collection.LazyServiceNotarization,
			},
		},
		{
			name:   "BTM login items",
			module: btmLoginItemsModule{},
			want: []collection.LazyService{
				collection.LazyServiceSHA1,
				collection.LazyServiceCodeSign,
				collection.LazyServiceBundle,
			},
		},
		{
			name:   "system extensions",
			module: systemExtensionsModule{},
			want: []collection.LazyService{
				collection.LazyServiceSHA1,
				collection.LazyServiceCodeSign,
				collection.LazyServiceNotarization,
				collection.LazyServiceBundle,
			},
		},
		{
			name:   "kernel extensions",
			module: kextModule{},
			want: []collection.LazyService{
				collection.LazyServiceSHA1,
				collection.LazyServiceCodeSign,
				collection.LazyServiceNotarization,
			},
		},
		{
			name:   "authorization plugins",
			module: authPluginsModule{},
			want: []collection.LazyService{
				collection.LazyServiceCodeSign,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			want := collection.ModulePlan{Lazy: test.want}
			if got := test.module.Plan(); !reflect.DeepEqual(got, want) {
				t.Fatalf("Plan() = %+v, want %+v", got, want)
			}
		})
	}
}

// The test handles lock their call lists, because the modules call them from
// several workers.
type systemTestSHA1Handle struct {
	mu           sync.Mutex
	ObserveCalls []string
	DigestCalls  []collection.FileReference
}

func (h *systemTestSHA1Handle) Observe(ctx context.Context, path string) (collection.FileReference, error) {
	if err := ctx.Err(); err != nil {
		return collection.FileReference{}, err
	}
	path = canonicalPath(path)
	info, err := os.Lstat(path)
	if err != nil {
		return collection.FileReference{}, err
	}
	if !info.Mode().IsRegular() {
		return collection.FileReference{}, fmt.Errorf("test SHA-1 target is not a regular file: %s", path)
	}
	h.mu.Lock()
	h.ObserveCalls = append(h.ObserveCalls, path)
	h.mu.Unlock()
	identity := collection.FileIdentity{Mode: 0o100644, LinkCount: 1, Size: info.Size()}
	return collection.FileReference{Path: path, OriginalPath: path, Identity: identity}, nil
}

func (h *systemTestSHA1Handle) Digest(ctx context.Context, reference collection.FileReference) (collection.SHA1Result, error) {
	if err := ctx.Err(); err != nil {
		return collection.SHA1Result{}, err
	}
	h.mu.Lock()
	h.DigestCalls = append(h.DigestCalls, reference.Clone())
	h.mu.Unlock()
	raw, err := os.ReadFile(reference.Path)
	if err != nil {
		return collection.SHA1Result{Reference: reference.Clone()}, err
	}
	sum := sha1.Sum(raw) // #nosec G401 -- SHA-1 is the required forensic output contract.
	return collection.SHA1Result{Digest: hex.EncodeToString(sum[:]), Reference: reference.Clone()}, nil
}

type systemTestCodeSignHandle struct {
	mu           sync.Mutex
	AppleResult  collection.AppleSignatureResult
	AppleErr     error
	AppleCalls   []string
	FileResult   collection.CodeSignResult
	FileErr      error
	BundleResult collection.CodeSignResult
	BundleErr    error
	FileCalls    []collection.FileReference
	BundleCalls  []string
	// Before, when set, runs at the start of each call with the target path.
	Before func(path string)
}

func (h *systemTestCodeSignHandle) before(path string) {
	if h.Before != nil {
		h.Before(path)
	}
}

func (h *systemTestCodeSignHandle) Inspect(ctx context.Context, reference collection.FileReference) (collection.CodeSignResult, error) {
	if err := ctx.Err(); err != nil {
		return collection.CodeSignResult{}, err
	}
	h.before(reference.Path)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.FileCalls = append(h.FileCalls, reference.Clone())
	return h.FileResult.Clone(), h.FileErr
}

func (h *systemTestCodeSignHandle) InspectBundle(ctx context.Context, path string) (collection.CodeSignResult, error) {
	if err := ctx.Err(); err != nil {
		return collection.CodeSignResult{}, err
	}
	h.before(path)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.BundleCalls = append(h.BundleCalls, path)
	return h.BundleResult.Clone(), h.BundleErr
}

type systemTestNotarizationHandle struct {
	mu           sync.Mutex
	FileResult   collection.NotarizationResult
	FileErr      error
	BundleResult collection.NotarizationResult
	BundleErr    error
	FileCalls    []collection.FileReference
	FileKinds    []collection.NotarizationAssessment
	BundleKinds  []collection.NotarizationAssessment
	BundleCalls  []string
}

func (h *systemTestNotarizationHandle) Assess(ctx context.Context, reference collection.FileReference, kind collection.NotarizationAssessment) (collection.NotarizationResult, error) {
	if err := ctx.Err(); err != nil {
		return collection.NotarizationResult{}, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.FileCalls = append(h.FileCalls, reference.Clone())
	h.FileKinds = append(h.FileKinds, kind)
	return h.FileResult.Clone(), h.FileErr
}

func (h *systemTestNotarizationHandle) AssessBundle(ctx context.Context, path string, kind collection.NotarizationAssessment) (collection.NotarizationResult, error) {
	if err := ctx.Err(); err != nil {
		return collection.NotarizationResult{}, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.BundleCalls = append(h.BundleCalls, path)
	h.BundleKinds = append(h.BundleKinds, kind)
	return h.BundleResult.Clone(), h.BundleErr
}

type systemTestBundleHandle struct {
	mu           sync.Mutex
	MetadataFunc func(context.Context, string) (collection.BundleMetadata, error)
	Calls        []string
}

func (h *systemTestBundleHandle) Metadata(ctx context.Context, path string) (collection.BundleMetadata, error) {
	if err := ctx.Err(); err != nil {
		return collection.BundleMetadata{}, err
	}
	h.mu.Lock()
	h.Calls = append(h.Calls, path)
	h.mu.Unlock()
	if h.MetadataFunc != nil {
		return h.MetadataFunc(ctx, path)
	}
	return testBundleMetadata(ctx, path)
}

func testBundleMetadata(ctx context.Context, path string) (collection.BundleMetadata, error) {
	var metadata collection.BundleMetadata
	raw, err := os.ReadFile(filepath.Join(path, "Contents", "Info.plist"))
	if err != nil {
		metadata.Error = err.Error()
		return metadata, nil
	}
	var info map[string]any
	if err := plist.NewDecoder(bytes.NewReader(raw)).Decode(&info); err != nil {
		metadata.Error = err.Error()
		return metadata, nil
	}
	executable, _ := info["CFBundleExecutable"].(string)
	if executable == "" {
		metadata.Error = "CFBundleExecutable is empty"
		return metadata, nil
	}
	sha1Handle := &systemTestSHA1Handle{}
	metadata.ExecutableReference, err = sha1Handle.Observe(ctx, filepath.Join(path, "Contents", "MacOS", executable))
	if err != nil {
		metadata.Error = err.Error()
	}
	return metadata, nil
}

type systemTestEnrichmentHandles struct {
	SHA1         collection.SHA1Handle
	CodeSign     *systemTestCodeSignHandle
	Notarization *systemTestNotarizationHandle
	Bundle       *systemTestBundleHandle
}

func newSystemTestEnrichmentHandles() *systemTestEnrichmentHandles {
	return &systemTestEnrichmentHandles{
		SHA1:         &systemTestSHA1Handle{},
		CodeSign:     &systemTestCodeSignHandle{},
		Notarization: &systemTestNotarizationHandle{},
		Bundle:       &systemTestBundleHandle{},
	}
}

func newSystemTestRun(module testPlannedModule, handles *systemTestEnrichmentHandles) *collection.Run {
	if handles == nil {
		handles = newSystemTestEnrichmentHandles()
	}
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{module.Name(): module.Plan()})
	if err != nil {
		panic(fmt.Sprintf("build test module plans: %v", err))
	}
	options := []collection.RunOption{plans}
	for _, service := range module.Plan().Lazy {
		switch service {
		case collection.LazyServiceSHA1:
			option, optionErr := collection.WithSHA1Handle(handles.SHA1)
			if optionErr != nil {
				panic(optionErr)
			}
			options = append(options, option)
		case collection.LazyServiceCodeSign:
			option, optionErr := collection.WithCodeSignHandle(handles.CodeSign)
			if optionErr != nil {
				panic(optionErr)
			}
			options = append(options, option)
		case collection.LazyServiceNotarization:
			option, optionErr := collection.WithNotarizationHandle(handles.Notarization)
			if optionErr != nil {
				panic(optionErr)
			}
			options = append(options, option)
		case collection.LazyServiceBundle:
			option, optionErr := collection.WithBundleHandle(handles.Bundle)
			if optionErr != nil {
				panic(optionErr)
			}
			options = append(options, option)
		}
	}
	snapshot := collection.NewSnapshot(
		"test-collection",
		time.Unix(0, 0),
		"test-host",
	)
	return collection.NewRun(snapshot, options...)
}

func collectSystemTestModule(ctx context.Context, module testPlannedModule, handles *systemTestEnrichmentHandles) ([]types.Record, error) {
	var records []types.Record
	streamer := module.(interface {
		Stream(context.Context, *collection.Run, func(types.Record) error) error
	})
	err := streamer.Stream(ctx, newSystemTestRun(module, handles), func(record types.Record) error {
		records = append(records, record)
		return nil
	})
	return records, err
}

func newTestCollectionRun(module testPlannedModule) *collection.Run {
	plans, err := collection.WithModulePlans(map[string]collection.ModulePlan{module.Name(): module.Plan()})
	if err != nil {
		panic(fmt.Sprintf("build test module plans: %v", err))
	}
	snapshot := collection.NewSnapshot(
		"test-collection",
		time.Unix(0, 0),
		"test-host",
	)
	return collection.NewRun(snapshot, plans)
}

func (h *systemTestCodeSignHandle) VerifyAppleBundle(ctx context.Context, path string) (collection.AppleSignatureResult, error) {
	if err := ctx.Err(); err != nil {
		return collection.AppleSignatureResult{}, err
	}
	h.before(path)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.AppleCalls = append(h.AppleCalls, path)
	return h.AppleResult, h.AppleErr
}

func (h *systemTestCodeSignHandle) VerifyAppleFile(ctx context.Context, reference collection.FileReference) (collection.AppleSignatureResult, error) {
	if err := ctx.Err(); err != nil {
		return collection.AppleSignatureResult{}, err
	}
	h.before(reference.Path)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.AppleCalls = append(h.AppleCalls, reference.Path)
	return h.AppleResult, h.AppleErr
}

// outOfOrderWork makes the checks of the first items finish last. Each item
// path holds "itemN", N from 0 to 7: the check of item N sleeps (8-N)*3 ms.
// It records the peak number of checks at the same time.
type outOfOrderWork struct {
	running, peak atomic.Int32
}

func (o *outOfOrderWork) delay(path string) {
	i := strings.LastIndex(path, "item")
	if i < 0 || i+4 >= len(path) {
		return
	}
	n := int(path[i+4] - '0')
	now := o.running.Add(1)
	defer o.running.Add(-1)
	for {
		old := o.peak.Load()
		if now <= old || o.peak.CompareAndSwap(old, now) {
			break
		}
	}
	time.Sleep(time.Duration(8-n) * 3 * time.Millisecond)
}

// assertOrder checks that the record paths have the base names of want in
// the same order, and that the checks ran at the same time.
func (o *outOfOrderWork) assertOrder(t *testing.T, paths, want []string) {
	t.Helper()
	got := make([]string, 0, len(paths))
	for _, path := range paths {
		got = append(got, filepath.Base(path))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("record order = %q, want %q", got, want)
	}
	if p := o.peak.Load(); p < 2 {
		t.Fatalf("peak checks at the same time = %d, want more than 1", p)
	}
}

// readDirOrder returns the entry names of dir in the order of the directory
// itself (not sorted), as a module that reads with (*os.File).ReadDir sees
// them.
func readDirOrder(t *testing.T, dir string) []string {
	t.Helper()
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	entries, err := f.ReadDir(-1)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}
