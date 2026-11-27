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
	notarizationExecutable          = "/usr/sbin/spctl"
	notarizationTimeout             = 3 * time.Second
	defaultNotarizationCacheEntries = 2048
)

type notarizationKey struct {
	version    fileVersion
	path       string
	assessment collection.NotarizationAssessment
}

type notarizationCall struct {
	done    chan struct{}
	waiters int
	result  collection.NotarizationResult
	err     error
}

type notarizationCacheEntry struct {
	result collection.NotarizationResult
	err    string
}

type notarizationService struct {
	mu sync.Mutex

	cache      map[notarizationKey]notarizationCacheEntry
	cacheOrder []notarizationKey
	cacheNext  int
	cacheLimit int
	inFlight   map[notarizationKey]*notarizationCall
	closed     bool
	closedCh   chan struct{}

	limiter *securityToolLimiter
	run     securityCommandRunner
	timeout time.Duration
}

func newNotarizationService(cacheLimit int, limiter *securityToolLimiter) *notarizationService {
	if cacheLimit < 0 {
		cacheLimit = 0
	}
	if limiter == nil {
		limiter = newSecurityToolLimiter(defaultSecurityToolConcurrency)
	}
	return &notarizationService{
		cache:      make(map[notarizationKey]notarizationCacheEntry),
		cacheLimit: cacheLimit,
		inFlight:   make(map[notarizationKey]*notarizationCall),
		closedCh:   make(chan struct{}),
		limiter:    limiter,
		run:        runSecurityCommand,
		timeout:    notarizationTimeout,
	}
}

func newNotarizationResource(ctx context.Context, limiter *securityToolLimiter) (io.Closer, collection.RunOption, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	service := newNotarizationService(defaultNotarizationCacheEntries, limiter)
	option, err := collection.WithNotarizationHandle(service)
	if err != nil {
		return nil, nil, fmt.Errorf("install shared notarization service: %w", err)
	}
	return service, option, nil
}

func (s *notarizationService) Assess(ctx context.Context, reference collection.FileReference, assessment collection.NotarizationAssessment) (collection.NotarizationResult, error) {
	if err := s.ensureOpen(); err != nil {
		return collection.NotarizationResult{}, err
	}
	if err := validateNotarizationAssessment(assessment); err != nil {
		return collection.NotarizationResult{}, err
	}
	reference = reference.Clone()
	if err := ctx.Err(); err != nil {
		return collection.NotarizationResult{}, err
	}
	if err := validateFileForSecurityTool(ctx, reference, "notarization-preflight"); err != nil {
		return collection.NotarizationResult{}, err
	}
	key := notarizationKey{version: newFileVersion(reference.Identity), path: reference.Path, assessment: assessment}

	for {
		entry, call, leader, err := s.lookupFile(key)
		if err != nil {
			return collection.NotarizationResult{}, err
		}
		if entry != nil {
			return cachedNotarizationResult(*entry)
		}
		if !leader {
			select {
			case <-ctx.Done():
				return collection.NotarizationResult{}, ctx.Err()
			case <-call.done:
			}
			if errors.Is(call.err, errSecurityServiceClosed) {
				return collection.NotarizationResult{}, call.err
			}
			if errors.Is(call.err, context.Canceled) || errors.Is(call.err, context.DeadlineExceeded) {
				if ctx.Err() == nil {
					continue
				}
			}
			if err := validateFileForSecurityTool(ctx, reference, "notarization-in-flight-result"); err != nil {
				return collection.NotarizationResult{}, err
			}
			return call.result.Clone(), call.err
		}

		result, callErr := s.assessFileLeader(ctx, reference, assessment)
		s.completeFile(key, call, result, callErr)
		return result.Clone(), callErr
	}
}

func (s *notarizationService) assessFileLeader(ctx context.Context, reference collection.FileReference, assessment collection.NotarizationAssessment) (collection.NotarizationResult, error) {
	if err := s.acquire(ctx); err != nil {
		return collection.NotarizationResult{}, err
	}
	defer s.limiter.release()
	opened, _, err := openVerifiedFile(ctx, reference.Path, reference.Identity)
	if err != nil {
		return collection.NotarizationResult{}, err
	}
	result, commandErr := s.runAssessment(ctx, reference.Path, assessment, false)
	validationErr := opened.validateAndClose(ctx, "notarization-post-command")
	if validationErr == nil {
		validationErr = revalidateFullPath(ctx, reference.Path, reference.Identity, "notarization-post-command-full-path")
	}
	if validationErr != nil {
		joined := errors.Join(commandErr, validationErr)
		result.Error = joined.Error()
		return result, joined
	}
	return result, commandErr
}

func (s *notarizationService) AssessBundle(ctx context.Context, path string, assessment collection.NotarizationAssessment) (collection.NotarizationResult, error) {
	if err := s.ensureOpen(); err != nil {
		return collection.NotarizationResult{}, err
	}
	if err := validateNotarizationAssessment(assessment); err != nil {
		return collection.NotarizationResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return collection.NotarizationResult{}, err
	}
	identity, err := validateBundleDirectory(ctx, path, "notarization-bundle-preflight")
	if err != nil {
		return collection.NotarizationResult{}, err
	}
	result, callErr := s.assessBundleLeader(ctx, path, identity, assessment)
	return result.Clone(), callErr
}

func (s *notarizationService) assessBundleLeader(ctx context.Context, path string, identity collection.FileIdentity, assessment collection.NotarizationAssessment) (collection.NotarizationResult, error) {
	if err := s.acquire(ctx); err != nil {
		return collection.NotarizationResult{}, err
	}
	defer s.limiter.release()
	opened, _, err := openVerifiedDirectory(ctx, path, identity)
	if err != nil {
		return collection.NotarizationResult{}, err
	}
	result, commandErr := s.runAssessment(ctx, path, assessment, true)
	validationErr := opened.validateAndClose(ctx, "notarization-bundle-post-command")
	if validationErr == nil {
		validationErr = revalidateFullDirectory(ctx, path, identity, "notarization-bundle-post-command-full-path")
	}
	if validationErr != nil {
		joined := errors.Join(commandErr, validationErr)
		result.Error = joined.Error()
		return result, joined
	}
	return result, commandErr
}

func (s *notarizationService) runAssessment(ctx context.Context, path string, assessment collection.NotarizationAssessment, bundle bool) (collection.NotarizationResult, error) {
	timeout := s.timeout
	if timeout <= 0 {
		timeout = notarizationTimeout
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := []string{"--assess", "--type", assessment.String(), "--verbose=4", "--ignore-cache", "--no-cache", path}
	kext := assessment == collection.NotarizationAssessmentKext
	if kext {
		// spctl has no kext type. The install type assesses a kext bundle
		// or binary (tested on macOS 26).
		args = []string{"--assess", "--type", "install", "-vv", "--ignore-cache", "--no-cache", path}
	}
	output, err := s.run(callCtx, notarizationExecutable, args...)
	result := parseNotarizationOutput(output.text)
	result.AssessmentTarget = path
	if kext {
		result.Output = output.text
	}
	if ctxErr := callCtx.Err(); ctxErr != nil {
		timeoutErr := commandAssessmentError("spctl", path, output, ctxErr)
		result.AssessmentStatus = "assessment_error"
		result.Error = timeoutErr.Error()
		return result, timeoutErr
	}
	if output.truncated {
		truncationErr := fmt.Errorf("notarization assessment for %q: %w", path, errSecurityToolOutputTruncated)
		assessmentErr := commandAssessmentError("spctl", path, output, err)
		joined := errors.Join(truncationErr, assessmentErr)
		result.AssessmentStatus = "assessment_error"
		result.Error = joined.Error()
		return result, joined
	}
	assessmentErr := commandAssessmentError("spctl", path, output, err)
	if kext {
		return kextAssessmentResult(result, output.text, err, assessmentErr)
	}
	lowerOutput := strings.ToLower(output.text)
	switch {
	case assessmentErr == nil && notarizationSource(result.Source):
		result.Notarized = true
		result.AssessmentStatus = "notarized"
	case assessmentErr == nil:
		result.AssessmentStatus = "indeterminate"
		result.Error = strings.TrimSpace(output.text)
		if result.Error == "" {
			result.Error = "spctl did not report notarization evidence"
		}
	case notarizationUnsupportedTarget(lowerOutput) || (!bundle && strings.Contains(lowerOutput, "rejected")):
		result.AssessmentStatus = "unsupported_target"
		result.Error = assessmentErr.Error()
	case bundle && errorIsStableSecurityAssessment(assessmentErr) && notarizationConfirmedRejection(lowerOutput):
		result.AssessmentStatus = "not_notarized"
		result.Error = assessmentErr.Error()
	default:
		result.AssessmentStatus = "assessment_error"
		result.Error = assessmentErr.Error()
	}
	return result, assessmentErr
}

// kextAssessmentResult maps the spctl install-type verdict of a kext. A
// rejection (exit 3) is a verdict only with a known source or origin line. A
// bare rejection, for example of an ad hoc signature, stays an
// assessment error. result.Output keeps the raw spctl output.
//
// apple_platform comes from the origin name only, which spctl does not
// verify on a rejection. The caller must confirm the Apple anchor.
func kextAssessmentResult(result collection.NotarizationResult, output string, runErr, assessmentErr error) (collection.NotarizationResult, error) {
	var exitErr processExitError
	rejected := errors.As(runErr, &exitErr) && exitErr.ExitCode() == 3
	switch {
	case assessmentErr == nil && notarizationSource(result.Source):
		result.Notarized = true
		result.AssessmentStatus = "notarized"
		return result, nil
	case assessmentErr == nil:
		result.AssessmentStatus = "indeterminate"
		result.Error = "spctl accepted the target without a notarized source"
		return result, nil
	case rejected && result.Source == "Developer ID":
		result.AssessmentStatus = "not_notarized"
		return result, nil
	case rejected && result.Source == "no usable signature":
		result.AssessmentStatus = "unsigned"
		return result, nil
	case rejected && result.Source == "" && notarizationOrigin(output) == "macOS Software Signing":
		result.AssessmentStatus = "apple_platform"
		return result, nil
	default:
		result.AssessmentStatus = "assessment_error"
		result.Error = assessmentErr.Error()
		return result, assessmentErr
	}
}

// notarizationOrigin returns the value of the first origin= line.
func notarizationOrigin(output string) string {
	for raw := range strings.SplitSeq(output, "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(raw), "origin="); ok {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func notarizationUnsupportedTarget(output string) bool {
	return strings.Contains(output, "does not seem to be an app") ||
		strings.Contains(output, "unsupported target") ||
		strings.Contains(output, "operation not supported") ||
		strings.Contains(output, "no suitable application")
}

func notarizationConfirmedRejection(output string) bool {
	hasNotarizationEvidence := strings.Contains(output, "source=unnotarized") || strings.Contains(output, "not notarized")
	if !hasNotarizationEvidence {
		return false
	}
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "rejected" || strings.HasSuffix(line, ": rejected") || strings.Contains(line, ": rejected (") {
			return true
		}
	}
	return false
}

func validateNotarizationAssessment(assessment collection.NotarizationAssessment) error {
	switch assessment {
	case collection.NotarizationAssessmentExecute, collection.NotarizationAssessmentKext:
		return nil
	default:
		return fmt.Errorf("invalid notarization assessment %s", assessment)
	}
}

func parseNotarizationOutput(output string) collection.NotarizationResult {
	var result collection.NotarizationResult
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "source=") {
			continue
		}
		result.Source = strings.Clone(strings.TrimSpace(line[len("source="):]))
		break
	}
	return result
}

func notarizationSource(source string) bool {
	return source == "Notarized Developer ID" || source == "Mac App Store"
}

func (s *notarizationService) lookupFile(key notarizationKey) (*notarizationCacheEntry, *notarizationCall, bool, error) {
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
	call := &notarizationCall{done: make(chan struct{})}
	s.inFlight[key] = call
	return nil, call, true, nil
}

func (s *notarizationService) completeFile(key notarizationKey, call *notarizationCall, result collection.NotarizationResult, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, ok := s.inFlight[key]; !ok || current != call {
		return
	}
	call.result = result.Clone()
	call.err = err
	delete(s.inFlight, key)
	if !s.closed && notarizationResultIsCacheable(result, err) {
		s.cacheResult(key, result, err)
	}
	close(call.done)
}

func (s *notarizationService) ensureOpen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errSecurityServiceClosed
	}
	return nil
}

func (s *notarizationService) acquire(ctx context.Context) error {
	if err := s.limiter.acquireUntil(ctx, s.closedCh); err != nil {
		return err
	}
	if err := s.ensureOpen(); err != nil {
		s.limiter.release()
		return err
	}
	return nil
}

func notarizationResultIsCacheable(result collection.NotarizationResult, err error) bool {
	if errorIsNonCacheableEnrichmentError(err) {
		return false
	}
	if !errorIsStableSecurityAssessment(err) {
		return false
	}
	size := len(result.AssessmentStatus) + len(result.AssessmentTarget) + len(result.Source) + len(result.Error) + len(result.Output)
	if err != nil {
		size += len(err.Error())
	}
	return size <= maxCachedSecurityResultBytes
}

func (s *notarizationService) cacheResult(key notarizationKey, result collection.NotarizationResult, err error) {
	if s.cacheLimit == 0 {
		return
	}
	entry := notarizationCacheEntry{result: result.Clone()}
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

func cachedNotarizationResult(entry notarizationCacheEntry) (collection.NotarizationResult, error) {
	result := entry.result.Clone()
	if entry.err == "" {
		return result, nil
	}
	return result, errors.New(entry.err)
}

func (s *notarizationService) Close() error {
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
