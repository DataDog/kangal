// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"

	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
)

const (
	defaultBundleCacheEntries  = 2048
	maxBundleInfoPlistBytes    = 4 << 20
	maxCachedBundleResultBytes = 8 << 10
)

type bundleMetadataKey struct {
	version fileVersion
	path    string
}

type bundleMetadataCall struct {
	done       chan struct{}
	waiters    int
	executable string
	err        error
}

type bundleMetadataCacheEntry struct {
	executable string
	err        string
}

// stableBundleMetadataError marks a deterministic result for one verified
// Info.plist generation. Operational read failures remain retryable.
type stableBundleMetadataError struct {
	message string
	err     error
}

func (e *stableBundleMetadataError) Error() string { return e.message }
func (e *stableBundleMetadataError) Unwrap() error { return e.err }

type bundleService struct {
	mu sync.Mutex

	cache      map[bundleMetadataKey]bundleMetadataCacheEntry
	cacheOrder []bundleMetadataKey
	cacheNext  int
	cacheLimit int
	inFlight   map[bundleMetadataKey]*bundleMetadataCall
	closed     bool

	readCore func(context.Context, string, collection.FileReference) (string, error)
}

func newBundleService(cacheLimit int) *bundleService {
	if cacheLimit < 0 {
		cacheLimit = 0
	}
	service := &bundleService{
		cache:      make(map[bundleMetadataKey]bundleMetadataCacheEntry),
		cacheLimit: cacheLimit,
		inFlight:   make(map[bundleMetadataKey]*bundleMetadataCall),
	}
	service.readCore = service.readExecutableName
	return service
}

func newBundleResource(ctx context.Context) (io.Closer, collection.RunOption, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	service := newBundleService(defaultBundleCacheEntries)
	option, err := collection.WithBundleHandle(service)
	if err != nil {
		return nil, nil, fmt.Errorf("install shared bundle service: %w", err)
	}
	return service, option, nil
}

func (s *bundleService) Metadata(ctx context.Context, path string) (collection.BundleMetadata, error) {
	if err := s.ensureOpen(); err != nil {
		return collection.BundleMetadata{}, err
	}
	if err := ctx.Err(); err != nil {
		return collection.BundleMetadata{}, err
	}
	identity, err := validateBundleDirectory(ctx, path, "bundle-metadata-preflight")
	if err != nil {
		return collection.BundleMetadata{Error: err.Error()}, err
	}

	infoPath := filepath.Join(path, "Contents", "Info.plist")
	opened, reference, err := openVerifiedFile(ctx, infoPath, collection.FileIdentity{})
	if err != nil {
		err = fmt.Errorf("observe bundle Info.plist: %w", err)
		return collection.BundleMetadata{Error: err.Error()}, err
	}
	if err := opened.validateAndClose(ctx, "bundle-info-observation"); err != nil {
		return collection.BundleMetadata{Error: err.Error()}, err
	}
	if err := revalidateFullPath(ctx, reference.Path, reference.Identity, "bundle-info-observation-full-path"); err != nil {
		return collection.BundleMetadata{Error: err.Error()}, err
	}
	key := bundleMetadataKey{version: newFileVersion(reference.Identity), path: reference.Path}

	for {
		entry, call, leader, err := s.lookup(key)
		if err != nil {
			return collection.BundleMetadata{}, err
		}
		if entry != nil {
			executable, coreErr := cachedBundleExecutable(*entry)
			return s.resolveExecutable(ctx, executable, coreErr, path, identity)
		}
		if !leader {
			select {
			case <-ctx.Done():
				return collection.BundleMetadata{}, ctx.Err()
			case <-call.done:
			}
			if errors.Is(call.err, errSecurityServiceClosed) {
				return collection.BundleMetadata{}, call.err
			}
			if errors.Is(call.err, context.Canceled) || errors.Is(call.err, context.DeadlineExceeded) {
				if ctx.Err() == nil {
					continue
				}
			}
			if err := validateFileForSecurityTool(ctx, reference, "bundle-info-in-flight-result"); err != nil {
				return collection.BundleMetadata{}, err
			}
			return s.resolveExecutable(ctx, call.executable, call.err, path, identity)
		}

		executable, callErr := s.readCore(ctx, path, reference)
		s.complete(key, call, executable, callErr)
		return s.resolveExecutable(ctx, executable, callErr, path, identity)
	}
}

// decodeBundleExecutable returns CFBundleExecutable detached from the decoder's
// copy of the plist. The plist decoder can return zero-copy strings backed by
// that copy. Other keys are parsed but not converted, so their value types
// cannot block executable resolution. The pinned plist decoder re-panics with a
// runtime error on some malformed binary plists. A panic would stop the whole
// collector, so the function returns a recovered panic as an error.
func decodeBundleExecutable(raw []byte) (executable string, decodeErr error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			executable, decodeErr = "", fmt.Errorf("plist decoder panic: %v", recovered)
		}
	}()
	var info struct {
		Executable string `plist:"CFBundleExecutable"`
	}
	if _, err := plist.Unmarshal(raw, &info); err != nil {
		return "", err
	}
	return strings.Clone(info.Executable), nil
}

// readExecutableName reopens the verified Info.plist, accepts at most
// maxBundleInfoPlistBytes, and returns its validated CFBundleExecutable
// basename. Size-limit, decode, and CFBundleExecutable validation failures
// return a *stableBundleMetadataError; read, identity, and cancellation
// failures stay retryable.
func (s *bundleService) readExecutableName(ctx context.Context, bundlePath string, reference collection.FileReference) (string, error) {
	opened, _, err := openVerifiedFile(ctx, reference.Path, reference.Identity)
	if err != nil {
		return "", err
	}
	raw, readErr := io.ReadAll(io.LimitReader(contextReader{ctx: ctx, reader: opened.file}, maxBundleInfoPlistBytes+1))
	validationErr := opened.validateAndClose(ctx, "bundle-info-post-read")
	if validationErr == nil {
		validationErr = revalidateFullPath(ctx, reference.Path, reference.Identity, "bundle-info-post-read-full-path")
	}
	if readErr != nil || validationErr != nil {
		err := errors.Join(readErr, validationErr)
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = errors.Join(ctxErr, err)
		}
		return "", err
	}
	if len(raw) > maxBundleInfoPlistBytes {
		return "", &stableBundleMetadataError{
			message: fmt.Sprintf("bundle Info.plist %q exceeds %d bytes", reference.Path, maxBundleInfoPlistBytes),
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	executable, err := decodeBundleExecutable(raw)
	if err != nil {
		return "", &stableBundleMetadataError{
			message: fmt.Sprintf("decode bundle Info.plist %q: %v", reference.Path, err),
			err:     err,
		}
	}
	if err := validateBundleExecutableName(executable); err != nil {
		return "", &stableBundleMetadataError{
			message: fmt.Sprintf("bundle %q: %v", bundlePath, err),
			err:     err,
		}
	}
	return executable, nil
}

func validateBundleExecutableName(name string) error {
	switch {
	case name == "":
		return errors.New("CFBundleExecutable is missing")
	case name == "." || name == "..":
		return fmt.Errorf("unsafe CFBundleExecutable %q", name)
	case strings.ContainsAny(name, "/\\\x00\r\n"):
		return fmt.Errorf("unsafe CFBundleExecutable %q", name)
	case filepath.Base(name) != name:
		return fmt.Errorf("unsafe CFBundleExecutable %q", name)
	default:
		return nil
	}
}

// resolveExecutable observes the bundle executable. The preflight bundle-directory
// identity is revalidated after the executable resolves, so a persistent bundle swap
// between the Info.plist read and the executable observation surfaces as an
// integrity error instead of a mixed-generation record.
func (s *bundleService) resolveExecutable(ctx context.Context, executable string, coreErr error, bundlePath string, identity collection.FileIdentity) (collection.BundleMetadata, error) {
	if coreErr != nil {
		return collection.BundleMetadata{Error: coreErr.Error()}, coreErr
	}
	executablePath := filepath.Join(bundlePath, "Contents", "MacOS", executable)
	opened, reference, err := openVerifiedFile(ctx, executablePath, collection.FileIdentity{})
	if err != nil {
		err = fmt.Errorf("observe bundle executable: %w", err)
		return collection.BundleMetadata{Error: err.Error()}, err
	}
	if err := opened.validateAndClose(ctx, "bundle-executable-observation"); err != nil {
		return collection.BundleMetadata{Error: err.Error()}, err
	}
	if err := revalidateFullPath(ctx, reference.Path, reference.Identity, "bundle-executable-observation-full-path"); err != nil {
		return collection.BundleMetadata{Error: err.Error()}, err
	}
	if err := revalidateFullDirectory(ctx, bundlePath, identity, "bundle-metadata-executable-post-resolve"); err != nil {
		return collection.BundleMetadata{Error: err.Error()}, err
	}
	return collection.BundleMetadata{ExecutableReference: reference}, nil
}

func (s *bundleService) lookup(key bundleMetadataKey) (*bundleMetadataCacheEntry, *bundleMetadataCall, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, nil, false, errSecurityServiceClosed
	}
	if entry, ok := s.cache[key]; ok {
		return &entry, nil, false, nil
	}
	if call, ok := s.inFlight[key]; ok {
		call.waiters++
		return nil, call, false, nil
	}
	call := &bundleMetadataCall{done: make(chan struct{})}
	s.inFlight[key] = call
	return nil, call, true, nil
}

func (s *bundleService) complete(key bundleMetadataKey, call *bundleMetadataCall, executable string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, ok := s.inFlight[key]; !ok || current != call {
		return
	}
	call.executable = executable
	call.err = err
	delete(s.inFlight, key)
	if !s.closed && bundleExecutableResultIsCacheable(executable, err) {
		s.cacheResult(key, executable, err)
	}
	close(call.done)
}

func (s *bundleService) ensureOpen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errSecurityServiceClosed
	}
	return nil
}

func bundleExecutableResultIsCacheable(executable string, err error) bool {
	if errorIsNonCacheableEnrichmentError(err) {
		return false
	}
	size := len(executable)
	if err != nil {
		var stableErr *stableBundleMetadataError
		if !errors.As(err, &stableErr) {
			return false
		}
		size += len(err.Error())
	}
	return size <= maxCachedBundleResultBytes
}

func (s *bundleService) cacheResult(key bundleMetadataKey, executable string, err error) {
	if s.cacheLimit == 0 {
		return
	}
	// Executable identity is independent of Info.plist identity and is therefore
	// always observed again. Only the validated executable name or the stable
	// error text is retained.
	entry := bundleMetadataCacheEntry{executable: executable}
	if err != nil {
		entry.err = err.Error()
	}
	if _, ok := s.cache[key]; ok {
		s.cache[key] = entry
		return
	}
	if len(s.cacheOrder) < s.cacheLimit {
		s.cacheOrder = append(s.cacheOrder, key)
	} else {
		delete(s.cache, s.cacheOrder[s.cacheNext])
		s.cacheOrder[s.cacheNext] = key
		s.cacheNext = (s.cacheNext + 1) % s.cacheLimit
	}
	s.cache[key] = entry
}

func cachedBundleExecutable(entry bundleMetadataCacheEntry) (string, error) {
	if entry.err == "" {
		return entry.executable, nil
	}
	return "", &stableBundleMetadataError{message: entry.err}
}

func (s *bundleService) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	for key, call := range s.inFlight {
		call.err = errSecurityServiceClosed
		delete(s.inFlight, key)
		close(call.done)
	}
	clear(s.cache)
	s.cacheOrder = nil
	s.cacheNext = 0
	return nil
}
