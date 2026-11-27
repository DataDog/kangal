// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/DataDog/kangal/internal/collection"
)

const (
	codeSignExecutable          = "/usr/bin/codesign"
	codeSignSource              = "codesign --display --verbose=4"
	codeSignTimeout             = 3 * time.Second
	defaultCodeSignCacheEntries = 2048
)

type codeSignKey struct {
	version fileVersion
	path    string
}

type codeSignCall struct {
	done    chan struct{}
	waiters int
	result  collection.CodeSignResult
	err     error
}

type codeSignCacheEntry struct {
	result collection.CodeSignResult
	err    string
}

type codeSignService struct {
	mu sync.Mutex

	cache      map[codeSignKey]codeSignCacheEntry
	cacheOrder []codeSignKey
	cacheNext  int
	cacheLimit int
	inFlight   map[codeSignKey]*codeSignCall
	closed     bool
	closedCh   chan struct{}

	limiter *securityToolLimiter
	run     securityCommandRunner
	timeout time.Duration
}

func newCodeSignService(cacheLimit int, limiter *securityToolLimiter) *codeSignService {
	if cacheLimit < 0 {
		cacheLimit = 0
	}
	if limiter == nil {
		limiter = newSecurityToolLimiter(defaultSecurityToolConcurrency)
	}
	return &codeSignService{
		cache:      make(map[codeSignKey]codeSignCacheEntry),
		cacheLimit: cacheLimit,
		inFlight:   make(map[codeSignKey]*codeSignCall),
		closedCh:   make(chan struct{}),
		limiter:    limiter,
		run:        runSecurityCommand,
		timeout:    codeSignTimeout,
	}
}

func newCodeSignResource(ctx context.Context, limiter *securityToolLimiter) (io.Closer, collection.RunOption, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	service := newCodeSignService(defaultCodeSignCacheEntries, limiter)
	option, err := collection.WithCodeSignHandle(service)
	if err != nil {
		return nil, nil, fmt.Errorf("install shared code-signing service: %w", err)
	}
	return service, option, nil
}

func (s *codeSignService) Inspect(ctx context.Context, reference collection.FileReference) (collection.CodeSignResult, error) {
	reference = reference.Clone()
	if err := s.ensureOpen(); err != nil {
		return collection.CodeSignResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return collection.CodeSignResult{}, err
	}
	if err := validateFileForSecurityTool(ctx, reference, "codesign-preflight"); err != nil {
		return collection.CodeSignResult{}, err
	}
	key := codeSignKey{version: newFileVersion(reference.Identity), path: reference.Path}

	for {
		entry, call, leader, err := s.lookupFile(key)
		if err != nil {
			return collection.CodeSignResult{}, err
		}
		if entry != nil {
			return cachedCodeSignResult(*entry)
		}
		if !leader {
			select {
			case <-ctx.Done():
				return collection.CodeSignResult{}, ctx.Err()
			case <-call.done:
			}
			if errors.Is(call.err, errSecurityServiceClosed) {
				return collection.CodeSignResult{}, call.err
			}
			if errors.Is(call.err, context.Canceled) || errors.Is(call.err, context.DeadlineExceeded) {
				if ctx.Err() == nil {
					continue
				}
			}
			if err := validateFileForSecurityTool(ctx, reference, "codesign-in-flight-result"); err != nil {
				return collection.CodeSignResult{}, err
			}
			return call.result.Clone(), call.err
		}

		result, callErr := s.inspectFileLeader(ctx, reference)
		s.completeFile(key, call, result, callErr)
		return result.Clone(), callErr
	}
}

func (s *codeSignService) inspectFileLeader(ctx context.Context, reference collection.FileReference) (collection.CodeSignResult, error) {
	if err := s.acquire(ctx); err != nil {
		return collection.CodeSignResult{}, err
	}
	defer s.limiter.release()

	opened, _, err := openVerifiedFile(ctx, reference.Path, reference.Identity)
	if err != nil {
		return collection.CodeSignResult{}, err
	}
	result, commandErr := s.runCodeSign(ctx, reference.Path)
	validationErr := opened.validateAndClose(ctx, "codesign-post-command")
	if validationErr == nil {
		validationErr = revalidateFullPath(ctx, reference.Path, reference.Identity, "codesign-post-command-full-path")
	}
	if validationErr != nil {
		joined := errors.Join(commandErr, validationErr)
		if joined != nil {
			result.Error = joined.Error()
		}
		result.Unsigned = false
		return result, joined
	}
	return result, commandErr
}

func (s *codeSignService) InspectBundle(ctx context.Context, path string) (collection.CodeSignResult, error) {
	if err := s.ensureOpen(); err != nil {
		return collection.CodeSignResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return collection.CodeSignResult{}, err
	}
	identity, err := validateBundleDirectory(ctx, path, "codesign-bundle-preflight")
	if err != nil {
		return collection.CodeSignResult{}, err
	}

	result, callErr := s.inspectBundleLeader(ctx, path, identity)
	return result.Clone(), callErr
}

func (s *codeSignService) inspectBundleLeader(ctx context.Context, path string, identity collection.FileIdentity) (collection.CodeSignResult, error) {
	if err := s.acquire(ctx); err != nil {
		return collection.CodeSignResult{}, err
	}
	defer s.limiter.release()
	opened, _, err := openVerifiedDirectory(ctx, path, identity)
	if err != nil {
		return collection.CodeSignResult{}, err
	}
	result, commandErr := s.runCodeSign(ctx, path)
	validationErr := opened.validateAndClose(ctx, "codesign-bundle-post-command")
	if validationErr == nil {
		validationErr = revalidateFullDirectory(ctx, path, identity, "codesign-bundle-post-command-full-path")
	}
	if validationErr != nil {
		joined := errors.Join(commandErr, validationErr)
		result.Error = joined.Error()
		result.Unsigned = false
		return result, joined
	}
	return result, commandErr
}

func (s *codeSignService) runCodeSign(ctx context.Context, path string) (collection.CodeSignResult, error) {
	timeout := s.timeout
	if timeout <= 0 {
		timeout = codeSignTimeout
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	output, err := s.run(callCtx, codeSignExecutable, "--display", "--verbose=4", path)
	result := parseCodeSignOutput(output.text)
	result.Source = codeSignSource
	if ctxErr := callCtx.Err(); ctxErr != nil {
		timeoutErr := commandAssessmentError("codesign", path, output, ctxErr)
		result.Error = timeoutErr.Error()
		return result, timeoutErr
	}
	if output.truncated {
		truncationErr := fmt.Errorf("codesign assessment for %q: %w", path, errSecurityToolOutputTruncated)
		assessmentErr := commandAssessmentError("codesign", path, output, err)
		joined := errors.Join(truncationErr, assessmentErr)
		result.Error = joined.Error()
		return result, joined
	}
	assessmentErr := commandAssessmentError("codesign", path, output, err)
	result.Unsigned = err != nil && appleSignatureDiagnostic(path, output.text) == "code object is not signed at all"
	if result.Error != "" {
		assessmentErr = errors.Join(assessmentErr, fmt.Errorf("codesign assessment for %q: %s", path, result.Error))
	}
	if assessmentErr != nil {
		result.Error = assessmentErr.Error()
	}
	return result, assessmentErr
}

func parseCodeSignOutput(output string) collection.CodeSignResult {
	var result collection.CodeSignResult
	var signatureLines int
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "Authority="):
			authority := strings.TrimSpace(strings.TrimPrefix(line, "Authority="))
			if authority != "" && !strings.EqualFold(authority, "(unavailable)") {
				result.Authorities = append(result.Authorities, strings.Clone(authority))
			}
		case strings.HasPrefix(line, "Identifier="):
			result.Identifier = strings.Clone(strings.TrimSpace(strings.TrimPrefix(line, "Identifier=")))
		case strings.HasPrefix(line, "TeamIdentifier="):
			teamID := strings.TrimSpace(strings.TrimPrefix(line, "TeamIdentifier="))
			if !strings.EqualFold(teamID, "not set") && !strings.EqualFold(teamID, "(unavailable)") {
				result.TeamID = strings.Clone(teamID)
			}
		case strings.HasPrefix(line, "Signature="):
			signatureLines++
			if strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(line, "Signature=")), "adhoc") {
				result.Adhoc = true
			}
		case strings.HasPrefix(line, "Signature size="):
			signatureLines++
		}
	}
	result.Signed = len(result.Authorities) > 0
	// A multiline internal executable name can inject metadata-looking lines.
	// A real signature has one descriptor and cannot be both ad hoc and CA-signed.
	if signatureLines > 1 || (result.Adhoc && result.Signed) {
		result.Error = "ambiguous codesign output: conflicting signature metadata"
		result.Adhoc = false
		result.Signed = false
	}
	return result
}

func (s *codeSignService) lookupFile(key codeSignKey) (*codeSignCacheEntry, *codeSignCall, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, nil, false, errSecurityServiceClosed
	}
	if entry, ok := s.cache[key]; ok {
		copy := entry
		copy.result = copy.result.Clone()
		return &copy, nil, false, nil
	}
	if call, ok := s.inFlight[key]; ok {
		call.waiters++
		return nil, call, false, nil
	}
	call := &codeSignCall{done: make(chan struct{})}
	s.inFlight[key] = call
	return nil, call, true, nil
}

func (s *codeSignService) completeFile(key codeSignKey, call *codeSignCall, result collection.CodeSignResult, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, ok := s.inFlight[key]; !ok || current != call {
		return
	}
	call.result = result.Clone()
	call.err = err
	delete(s.inFlight, key)
	if !s.closed && codeSignResultIsCacheable(result, err) {
		s.cacheResult(key, result, err)
	}
	close(call.done)
}

func (s *codeSignService) ensureOpen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errSecurityServiceClosed
	}
	return nil
}

func (s *codeSignService) acquire(ctx context.Context) error {
	if err := s.limiter.acquireUntil(ctx, s.closedCh); err != nil {
		return err
	}
	if err := s.ensureOpen(); err != nil {
		s.limiter.release()
		return err
	}
	return nil
}

func codeSignResultIsCacheable(result collection.CodeSignResult, err error) bool {
	if errorIsNonCacheableEnrichmentError(err) {
		return false
	}
	if !errorIsStableSecurityAssessment(err) {
		return false
	}
	size := len(result.Identifier) + len(result.TeamID) + len(result.Source) + len(result.Error)
	for _, authority := range result.Authorities {
		size += len(authority) + cachedAuthorityOverheadBytes
	}
	if err != nil {
		size += len(err.Error())
	}
	return size <= maxCachedSecurityResultBytes
}

func (s *codeSignService) cacheResult(key codeSignKey, result collection.CodeSignResult, err error) {
	if s.cacheLimit == 0 {
		return
	}
	entry := codeSignCacheEntry{result: result.Clone()}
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

func cachedCodeSignResult(entry codeSignCacheEntry) (collection.CodeSignResult, error) {
	result := entry.result.Clone()
	if entry.err == "" {
		return result, nil
	}
	return result, errors.New(entry.err)
}

func (s *codeSignService) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	close(s.closedCh)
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
