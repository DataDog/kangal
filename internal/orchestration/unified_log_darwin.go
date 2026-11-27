// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package orchestration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- SHA-1 is the required forensic evidence contract.
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/DataDog/kangal/internal/collection"
)

const (
	unifiedLogBinary        = "/usr/bin/log"
	unifiedLogQueueCapacity = 16
	unifiedLogMaxLineBytes  = 8 << 20
	unifiedLogStderrBytes   = 64 << 10
	unifiedLogWaitDelay     = 5 * time.Second

	// unifiedLogSudoPredicate reduces a focused query to sudo command
	// notices. sudo emits one authpriv notice per command with the acting
	// user, TTY, working directory, target user, and full COMMAND path plus
	// argv. A notice longer than syslog_maxlen is split: a long working
	// directory or ENV value can push COMMAND= out of the initial part,
	// which still carries its TTY or PWD field (anchored to the " : " or
	// " ; " separator sudo writes before it), and the "(command continued)"
	// parts carry no field prefix. The consuming module classifies every
	// routed line and reassembles the parts.
	unifiedLogSudoPredicate = `eventType == "logEvent" AND process == "sudo" AND (` +
		`eventMessage CONTAINS "COMMAND=" OR ` +
		`eventMessage CONTAINS " : TTY=" OR eventMessage CONTAINS " ; TTY=" OR ` +
		`eventMessage CONTAINS " : PWD=" OR eventMessage CONTAINS " ; PWD=" OR ` +
		`eventMessage CONTAINS "(command continued)")`

	// unifiedLogConnectedDevicesPredicate reduces a focused query before the
	// connected_devices module applies its stricter semantic filter. For a broad
	// source, or one that combines several focused interests, the provider
	// applies the equivalent match in Go before routing to that consumer.
	unifiedLogConnectedDevicesPredicate = `eventType == "logEvent" AND (` +
		`eventMessage CONTAINS[c] "USB device" OR eventMessage CONTAINS[c] "IOUSB" OR ` +
		`eventMessage CONTAINS[c] "Thunderbolt" OR eventMessage CONTAINS[c] "IOThunderbolt" OR ` +
		`eventMessage CONTAINS[c] "USB4" OR ` +
		`(` +
		`eventMessage CONTAINS[c] "IOHIDService" AND eventMessage CONTAINS[c] "transport:USB" AND ` +
		`(eventMessage CONTAINS[c] "added" OR eventMessage CONTAINS[c] "removed" OR eventMessage CONTAINS[c] "matched" OR eventMessage CONTAINS[c] "terminated")` +
		`) OR ` +
		`eventMessage CONTAINS[c] "IODisplay" OR eventMessage CONTAINS[c] "DisplayPort" OR ` +
		`eventMessage CONTAINS[c] "HDMI" OR eventMessage CONTAINS[c] "EDID" OR ` +
		`eventMessage CONTAINS[c] "Display:Hotplug" OR eventMessage CONTAINS[c] "hot plug" OR ` +
		`eventMessage CONTAINS[c] "Display:Persist" OR eventMessage CONTAINS[c] "Generating modes for display" OR ` +
		`eventMessage CONTAINS[c] "external display" OR eventMessage CONTAINS[c] "audio device" OR ` +
		`eventMessage CONTAINS[c] "IOAudio" OR eventMessage CONTAINS[c] "AppleHDA" OR ` +
		`(` +
		`(` +
		`eventMessage CONTAINS[c] "connected" OR eventMessage CONTAINS[c] "disconnected" OR ` +
		`eventMessage CONTAINS[c] "attached" OR eventMessage CONTAINS[c] "detached" OR ` +
		`eventMessage CONTAINS[c] "added" OR eventMessage CONTAINS[c] "removed" OR ` +
		`eventMessage CONTAINS[c] "matched" OR eventMessage CONTAINS[c] "terminated" OR ` +
		`eventMessage CONTAINS[c] "enumerate" OR eventMessage CONTAINS[c] "enumerated" OR ` +
		`eventMessage CONTAINS[c] "enumerating" OR eventMessage CONTAINS[c] "enumeration"` +
		`) AND (` +
		`subsystem CONTAINS[c] "IOUSB" OR subsystem CONTAINS[c] "IOThunderbolt" OR ` +
		`subsystem CONTAINS[c] "IODisplay" OR subsystem CONTAINS[c] "IOAudio" OR ` +
		`subsystem CONTAINS[c] "AppleHDA" OR category CONTAINS[c] "usb" OR ` +
		`category CONTAINS[c] "thunderbolt" OR category CONTAINS[c] "display" OR ` +
		`category CONTAINS[c] "audio" OR sender CONTAINS[c] "IOUSB" OR ` +
		`sender CONTAINS[c] "IOThunderbolt" OR sender CONTAINS[c] "IODisplay" OR ` +
		`sender CONTAINS[c] "IOAudio" OR sender CONTAINS[c] "AppleHDA" OR ` +
		`senderImagePath CONTAINS[c] "IOUSB" OR senderImagePath CONTAINS[c] "IOThunderbolt" OR ` +
		`senderImagePath CONTAINS[c] "IODisplay" OR senderImagePath CONTAINS[c] "IOAudio" OR ` +
		`senderImagePath CONTAINS[c] "AppleHDA" OR processImagePath CONTAINS[c] "IOUSB" OR ` +
		`processImagePath CONTAINS[c] "IOThunderbolt" OR processImagePath CONTAINS[c] "IODisplay" OR ` +
		`processImagePath CONTAINS[c] "IOAudio" OR processImagePath CONTAINS[c] "AppleHDA"` +
		`)` +
		`)` +
		`)`
)

var (
	errUnifiedLogNotPrepared   = errors.New("shared Unified Log source is not prepared")
	errUnifiedLogRunRepeated   = errors.New("shared Unified Log source Run called more than once")
	errUnifiedLogConsumeRepeat = errors.New("shared Unified Log handle Consume called more than once")
	errUnifiedLogReleased      = errors.New("shared Unified Log consumer was released")
	errUnifiedLogLastRelease   = errors.New("all shared Unified Log consumers were released")
)

type unifiedLogProcess struct {
	stdout io.ReadCloser
	wait   func() error
	stderr func() (string, bool)
}

type unifiedLogRunner func(context.Context, []string, []string) (*unifiedLogProcess, error)

type unifiedLogDelivery struct {
	item     collection.UnifiedLogItem
	terminal bool
	summary  collection.UnifiedLogSummary
}

// unifiedLogConsumerStats holds the producer's per-consumer counters. Routed
// and unroutable counters count source lines: gap controls are not source
// lines, and the malformed line a control stands for stays counted once as
// unroutableMalformed. Backpressure counters include gap-control waits.
type unifiedLogConsumerStats struct {
	routedLines         int
	routedEntries       int
	routedMalformed     int
	routedTrailers      int
	unroutableMalformed int
	backpressureEvents  int
	backpressureTime    time.Duration
}

type unifiedLogConsumer struct {
	moduleName string
	interests  []collection.UnifiedLogInterest
	queue      chan unifiedLogDelivery
	done       chan struct{}
	// stopped is closed once, when Consume returns an error.
	stopped  chan struct{}
	released atomic.Bool
	consumed atomic.Bool
	stats    unifiedLogConsumerStats
}

// reading reports whether the consumer's module still receives items: it is
// neither released nor stopped.
func (c *unifiedLogConsumer) reading() bool {
	if c.released.Load() {
		return false
	}
	select {
	case <-c.stopped:
		return false
	default:
		return true
	}
}

func (c *unifiedLogConsumer) detach() bool {
	if !c.released.CompareAndSwap(false, true) {
		return false
	}
	close(c.done)
	return true
}

type unifiedLogHandle struct {
	query    collection.UnifiedLogQuery
	consumer *unifiedLogConsumer
}

// Query returns an independent snapshot of the shared query, including a
// cloned scope set, so a consumer cannot mutate provider routing state.
func (h *unifiedLogHandle) Query() collection.UnifiedLogQuery {
	query := h.query
	query.Scopes = slices.Clone(h.query.Scopes)
	return query
}

func (h *unifiedLogHandle) Consume(ctx context.Context, fn func(collection.UnifiedLogItem) error) (collection.UnifiedLogSummary, error) {
	if fn == nil {
		return collection.UnifiedLogSummary{}, fmt.Errorf("Unified Log consumer callback is required")
	}
	if !h.consumer.consumed.CompareAndSwap(false, true) {
		return collection.UnifiedLogSummary{}, errUnifiedLogConsumeRepeat
	}
	summary, err := h.consume(ctx, fn)
	if err != nil {
		// The module reads no later item, so the provider skips this consumer.
		close(h.consumer.stopped)
	}
	return summary, err
}

func (h *unifiedLogHandle) consume(ctx context.Context, fn func(collection.UnifiedLogItem) error) (collection.UnifiedLogSummary, error) {
	for {
		select {
		case delivery := <-h.consumer.queue:
			if delivery.terminal {
				return delivery.summary, nil
			}
			if err := fn(delivery.item); err != nil {
				return collection.UnifiedLogSummary{}, err
			}
		case <-ctx.Done():
			return collection.UnifiedLogSummary{}, context.Cause(ctx)
		case <-h.consumer.done:
			return collection.UnifiedLogSummary{}, errUnifiedLogReleased
		}
	}
}

type unifiedLogSource struct {
	progress       atomic.Int64 // lines read so far, for the progress display
	ctx            context.Context
	cancel         context.CancelCauseFunc
	query          collection.UnifiedLogQuery
	args           []string
	env            []string
	runner         unifiedLogRunner
	lineCap        int
	onBackpressure func(string)
	consumers      []*unifiedLogConsumer
	byModule       map[string]*unifiedLogConsumer

	mu              sync.Mutex
	prepared        bool
	runStarted      bool
	activeConsumers int
	closed          bool
	runDone         chan struct{}
}

func newUnifiedLogResource(ctx context.Context, request unifiedLogRequest) (liveSource, collection.RunOption, error) {
	source, handles, err := newUnifiedLogSource(ctx, request, defaultUnifiedLogRunner, unifiedLogQueueCapacity, unifiedLogMaxLineBytes)
	if err != nil {
		return nil, nil, err
	}
	option, err := collection.WithUnifiedLogHandles(handles)
	if err != nil {
		_ = source.Close()
		return nil, nil, fmt.Errorf("install shared Unified Log handles: %w", err)
	}
	return source, option, nil
}

func newUnifiedLogSource(
	ctx context.Context,
	request unifiedLogRequest,
	runner unifiedLogRunner,
	queueCapacity int,
	lineCap int,
) (*unifiedLogSource, map[string]collection.UnifiedLogHandle, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if runner == nil {
		return nil, nil, fmt.Errorf("Unified Log runner is required")
	}
	if queueCapacity <= 0 {
		return nil, nil, fmt.Errorf("Unified Log queue capacity must be positive")
	}
	if lineCap <= 0 {
		return nil, nil, fmt.Errorf("Unified Log line cap must be positive")
	}
	if len(request.consumers) == 0 {
		return nil, nil, fmt.Errorf("Unified Log source requires at least one consumer")
	}
	for _, interest := range request.interests {
		switch interest {
		case collection.UnifiedLogInterestAll, collection.UnifiedLogInterestConnectedDevices, collection.UnifiedLogInterestSudoCommands:
		default:
			return nil, nil, fmt.Errorf("Unified Log source has unsupported interest %s", interest)
		}
	}

	scopes, err := unifiedLogQueryScopes(request.interests)
	if err != nil {
		return nil, nil, err
	}
	effectiveEnd := unifiedLogEffectiveEnd(request.end)
	args := unifiedLogArgs(scopes, effectiveEnd)
	query := collection.UnifiedLogQuery{
		Scope:      unifiedLogPrimaryScope(scopes),
		Scopes:     scopes,
		End:        effectiveEnd,
		Invocation: strings.Join(append([]string{unifiedLogBinary}, args...), " "),
	}
	sourceCtx, cancel := context.WithCancelCause(ctx)
	source := &unifiedLogSource{
		ctx:    sourceCtx,
		cancel: cancel,
		query:  query,
		args:   args,
		env: []string{
			"HOME=/var/empty",
			"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
			"LANG=C",
			"LC_ALL=C",
		},
		runner:          runner,
		lineCap:         lineCap,
		byModule:        make(map[string]*unifiedLogConsumer, len(request.consumers)),
		activeConsumers: len(request.consumers),
		runDone:         make(chan struct{}),
	}
	handles := make(map[string]collection.UnifiedLogHandle, len(request.consumers))
	for _, requested := range request.consumers {
		if requested.moduleName == "" {
			cancel(context.Canceled)
			return nil, nil, fmt.Errorf("Unified Log consumer module name must not be empty")
		}
		if _, exists := source.byModule[requested.moduleName]; exists {
			cancel(context.Canceled)
			return nil, nil, fmt.Errorf("duplicate Unified Log consumer %q", requested.moduleName)
		}
		if err := validateUnifiedLogConsumerInterests(requested.unifiedLogInterests); err != nil {
			cancel(context.Canceled)
			return nil, nil, fmt.Errorf("Unified Log consumer %q: %w", requested.moduleName, err)
		}
		if slices.Contains(requested.unifiedLogInterests, collection.UnifiedLogInterestAll) && unifiedLogPrimaryScope(scopes) != collection.UnifiedLogInterestAll {
			cancel(context.Canceled)
			return nil, nil, fmt.Errorf("Unified Log consumer %q requests all entries from a focused source", requested.moduleName)
		}
		consumer := &unifiedLogConsumer{
			moduleName: requested.moduleName,
			interests:  slices.Clone(requested.unifiedLogInterests),
			queue:      make(chan unifiedLogDelivery, queueCapacity),
			done:       make(chan struct{}),
			stopped:    make(chan struct{}),
		}
		source.consumers = append(source.consumers, consumer)
		source.byModule[consumer.moduleName] = consumer
		handles[consumer.moduleName] = &unifiedLogHandle{query: query, consumer: consumer}
	}
	return source, handles, nil
}

// unifiedLogQueryScopes resolves the ordered set of interests served by one
// source. All subsumes every focused interest. Two or more distinct focused
// interests are served by one combined-predicate invocation; routeDecision
// then applies each consumer's interest matchers in Go, so a focused consumer
// receives only entries that satisfy its own matchers.
func unifiedLogQueryScopes(interests []collection.UnifiedLogInterest) ([]collection.UnifiedLogInterest, error) {
	if slices.Contains(interests, collection.UnifiedLogInterestAll) {
		return []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll}, nil
	}
	var focused []collection.UnifiedLogInterest
	for _, interest := range []collection.UnifiedLogInterest{
		collection.UnifiedLogInterestConnectedDevices,
		collection.UnifiedLogInterestSudoCommands,
	} {
		if slices.Contains(interests, interest) {
			focused = append(focused, interest)
		}
	}
	if len(focused) == 0 {
		return nil, fmt.Errorf("Unified Log source has no supported interest")
	}
	return focused, nil
}

// unifiedLogPrimaryScope returns the Scope value for a query. It is the
// single interest when the invocation serves exactly one, and the zero value
// when a combined invocation serves several focused interests.
func unifiedLogPrimaryScope(scopes []collection.UnifiedLogInterest) collection.UnifiedLogInterest {
	if len(scopes) == 1 {
		return scopes[0]
	}
	return 0
}

func validateUnifiedLogConsumerInterests(interests []collection.UnifiedLogInterest) error {
	if len(interests) == 0 {
		return fmt.Errorf("at least one Unified Log interest is required")
	}
	for _, interest := range interests {
		switch interest {
		case collection.UnifiedLogInterestAll, collection.UnifiedLogInterestConnectedDevices, collection.UnifiedLogInterestSudoCommands:
		default:
			return fmt.Errorf("unsupported interest %s", interest)
		}
	}
	return nil
}

func unifiedLogArgs(scopes []collection.UnifiedLogInterest, end time.Time) []string {
	args := []string{
		"show",
		"--style", "ndjson",
		"--info",
		"--debug",
		"--end", end.UTC().Format("2006-01-02 15:04:05-0700"),
	}
	if len(scopes) == 1 && scopes[0] == collection.UnifiedLogInterestAll {
		return args
	}
	var predicates []string
	for _, scope := range scopes {
		switch scope {
		case collection.UnifiedLogInterestConnectedDevices:
			predicates = append(predicates, unifiedLogConnectedDevicesPredicate)
		case collection.UnifiedLogInterestSudoCommands:
			predicates = append(predicates, unifiedLogSudoPredicate)
		}
	}
	if len(predicates) == 1 {
		// A single focused interest keeps the exact historical predicate
		// string; no wrapping is needed.
		args = append(args, "--predicate", predicates[0])
		return args
	}
	// Multiple focused interests share one invocation with an OR-combined
	// predicate; routeDecision applies the per-interest matchers in Go.
	wrapped := make([]string, len(predicates))
	for i, p := range predicates {
		wrapped[i] = "(" + p + ")"
	}
	args = append(args, "--predicate", strings.Join(wrapped, " OR "))
	return args
}

// unifiedLogEffectiveEnd returns the smallest whole-second boundary that does
// not precede the snapshot. macOS log accepts whole seconds only. Rounding up
// avoids omitting evidence from the snapshot's fractional second while keeping
// one fixed command boundary.
func unifiedLogEffectiveEnd(snapshotEnd time.Time) time.Time {
	end := snapshotEnd.UTC()
	if end.Nanosecond() == 0 {
		return end
	}
	return end.Truncate(time.Second).Add(time.Second)
}

func (s *unifiedLogSource) Prepare(ctx context.Context) error {
	s.mu.Lock()
	if s.prepared {
		s.mu.Unlock()
		return nil
	}
	s.prepared = true
	s.mu.Unlock()

	// A Prepare that fails only because the caller or the collection context
	// is cancelled is not a source failure (R12). Return the cancellation,
	// not a PrepareError.
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if cause := context.Cause(s.ctx); cause != nil && !errors.Is(cause, errUnifiedLogLastRelease) {
		return cause
	}
	if err := s.ctx.Err(); err != nil {
		summary := collection.UnifiedLogSummary{
			QueueCapacity: cap(s.consumers[0].queue),
			PrepareError:  err.Error(),
		}
		s.finishConsumers(summary)
		return &collection.UnifiedLogSourceError{
			Phase: collection.UnifiedLogErrorPrepare,
			Err:   err,
		}
	}
	return nil
}

func (s *unifiedLogSource) Run(ctx context.Context) (returnErr error) {
	s.mu.Lock()
	if !s.prepared {
		s.mu.Unlock()
		return errUnifiedLogNotPrepared
	}
	if s.runStarted {
		s.mu.Unlock()
		return errUnifiedLogRunRepeated
	}
	s.runStarted = true
	s.mu.Unlock()
	defer close(s.runDone)

	stopRunCancellation := context.AfterFunc(ctx, func() {
		s.cancel(context.Cause(ctx))
	})
	defer stopRunCancellation()
	if s.noConsumers() {
		return nil
	}

	processCtx, stopProcess := context.WithCancelCause(s.ctx)
	defer stopProcess(nil)
	proc, err := s.runner(processCtx, slices.Clone(s.args), slices.Clone(s.env))
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		// A start that fails only because the collection was cancelled is not
		// a source failure (R12). Return the cancellation, not a StartError.
		if s.cancelledByCollection(err) {
			return context.Cause(s.ctx)
		}
		// Release can cancel the source after the initial consumer check but
		// before the process starts. This is a successful last-detach stop, not
		// an infrastructure start failure.
		if s.noConsumers() && errors.Is(context.Cause(processCtx), errUnifiedLogLastRelease) && errors.Is(err, errUnifiedLogLastRelease) {
			return nil
		}
		wrapped := fmt.Errorf("starting %s: %w", unifiedLogBinary, err)
		summary := collection.UnifiedLogSummary{StartError: wrapped.Error()}
		s.finishConsumers(summary)
		return &collection.UnifiedLogSourceError{
			Phase: collection.UnifiedLogErrorStart,
			Err:   wrapped,
		}
	}
	if proc == nil || proc.stdout == nil || proc.wait == nil || proc.stderr == nil {
		wrapped := fmt.Errorf("starting %s: runner returned an incomplete process", unifiedLogBinary)
		summary := collection.UnifiedLogSummary{StartError: wrapped.Error()}
		s.finishConsumers(summary)
		if proc != nil && proc.stdout != nil {
			_ = proc.stdout.Close()
		}
		return &collection.UnifiedLogSourceError{
			Phase: collection.UnifiedLogErrorStart,
			Err:   wrapped,
		}
	}

	summary, readErr := s.readAndRoute(processCtx, proc.stdout)
	if readErr != nil || s.ctx.Err() != nil {
		_ = proc.stdout.Close()
		stopProcess(readErr)
	}
	waitErr := proc.wait()
	stderr, stderrTruncated := proc.stderr()
	summary.Stderr = strings.TrimSpace(stderr)
	summary.StderrTruncated = stderrTruncated

	processCause := context.Cause(processCtx)
	lastRelease := s.noConsumers() && errors.Is(processCause, errUnifiedLogLastRelease)
	releaseOwnedRead := lastRelease && (readErr == nil || errors.Is(readErr, errUnifiedLogLastRelease) || errors.Is(readErr, context.Canceled))
	releaseOwnedWait := lastRelease && (waitErr == nil || errors.Is(waitErr, errUnifiedLogLastRelease))
	// A read or wait that fails only because the collection was cancelled (for
	// example the stopped process reports "signal: killed") is not a source
	// failure (R12). An independent failure stays a source error.
	cancelOwnedRead := s.cancelledByCollection(readErr)
	cancelOwnedWait := s.cancelledByCollection(waitErr)

	var sourceErrs []error
	if readErr != nil && !releaseOwnedRead && !cancelOwnedRead {
		wrapped := fmt.Errorf("reading %s output: %w", unifiedLogBinary, readErr)
		summary.ReadError = wrapped.Error()
		sourceErrs = append(sourceErrs, &collection.UnifiedLogSourceError{
			Phase: collection.UnifiedLogErrorRead,
			Err:   wrapped,
		})
	}
	if waitErr != nil && !releaseOwnedWait && !cancelOwnedWait {
		wrapped := fmt.Errorf("waiting for %s: %w", unifiedLogBinary, waitErr)
		summary.WaitError = wrapped.Error()
		sourceErrs = append(sourceErrs, &collection.UnifiedLogSourceError{
			Phase: collection.UnifiedLogErrorWait,
			Err:   wrapped,
		})
	}

	// A collection cancellation is different from a consumer release. Preserve
	// the caller's cancellation as the worker result even if module shutdown also
	// releases the last handle. A last release by itself is a successful stop.
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if lastRelease && len(sourceErrs) == 0 {
		// Suppress only failures that the explicit last-release cause owns. An
		// independent start, read, deadline, or wait failure remains an
		// orchestration error when it races with the final detach.
		return nil
	}
	if cause := context.Cause(s.ctx); cause != nil && len(sourceErrs) == 0 {
		return cause
	}
	s.finishConsumers(summary)
	return joinUnifiedLogSourceErrors(sourceErrs)
}

// cancelledByCollection reports whether err is caused only by the
// cancellation of the source context by the collection or the Run caller. A
// last release also cancels the source context; the release checks in Run own
// that case, so it is not a collection cancellation here.
func (s *unifiedLogSource) cancelledByCollection(err error) bool {
	if errors.Is(context.Cause(s.ctx), errUnifiedLogLastRelease) {
		return false
	}
	return collection.CancelledFailure(s.ctx, err)
}

func joinUnifiedLogSourceErrors(errs []error) error {
	switch len(errs) {
	case 0:
		return nil
	case 1:
		return errs[0]
	default:
		return errors.Join(errs...)
	}
}

// Progress returns the number of log lines read so far.
func (s *unifiedLogSource) Progress() int64 { return s.progress.Load() }

func (s *unifiedLogSource) readAndRoute(ctx context.Context, stdout io.Reader) (collection.UnifiedLogSummary, error) {
	summary := collection.UnifiedLogSummary{}
	reader := bufio.NewReaderSize(stdout, 64<<10)
	for {
		line, err := readUnifiedLogLine(reader, s.lineCap)
		if errors.Is(err, io.EOF) && !line.present {
			return summary, nil
		}
		if line.present {
			summary.SourceLines++
			s.progress.Add(1)
			item, fields, itemErr := newUnifiedLogItem(line)
			if itemErr != nil {
				return summary, itemErr
			}
			switch item.Kind() {
			case collection.UnifiedLogItemEntry:
				summary.SourceEntries++
			case collection.UnifiedLogItemMalformed:
				summary.SourceMalformed++
			case collection.UnifiedLogItemTrailer:
				summary.SourceTrailers++
				captureUnifiedLogTrailer(fields, &summary)
			}
			if routeErr := s.routeItem(ctx, item, fields); routeErr != nil {
				if errors.Is(routeErr, context.Canceled) && s.noConsumers() {
					return summary, nil
				}
				return summary, routeErr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return summary, nil
			}
			return summary, err
		}
	}
}

// routeItem offers one source line to the attached consumers in plan order.
// On a broad source, a sudo-interest consumer whose routing withholds a
// malformed line receives a payload-free gap control in its place, through the
// same bounded queue, so the line's position reaches its held notices before
// any later entry.
func (s *unifiedLogSource) routeItem(ctx context.Context, item collection.UnifiedLogItem, fields map[string]any) error {
	for _, consumer := range s.consumers {
		route, unroutable := s.routeDecision(consumer, item.Kind(), fields)
		switch {
		case unroutable:
			if err := s.withhold(ctx, consumer); err != nil {
				return err
			}
		case route:
			if err := s.deliver(ctx, consumer, item); err != nil {
				return err
			}
		}
	}
	return nil
}

// withhold counts a malformed line that this consumer's routing does not
// deliver. A sudo-interest consumer receives a gap control in its place.
func (s *unifiedLogSource) withhold(ctx context.Context, consumer *unifiedLogConsumer) error {
	consumer.stats.unroutableMalformed++
	if !slices.Contains(consumer.interests, collection.UnifiedLogInterestSudoCommands) {
		return nil
	}
	return s.sendGap(ctx, consumer)
}

// deliver sends one source line and counts it as routed. It skips, with no
// error, a consumer that is released or no longer reading.
func (s *unifiedLogSource) deliver(ctx context.Context, consumer *unifiedLogConsumer, item collection.UnifiedLogItem) error {
	if err := s.sendItem(ctx, consumer, unifiedLogDelivery{item: item}); err != nil {
		if errors.Is(err, errUnifiedLogReleased) {
			return nil
		}
		return err
	}
	consumer.stats.routedLines++
	switch item.Kind() {
	case collection.UnifiedLogItemEntry:
		consumer.stats.routedEntries++
	case collection.UnifiedLogItemMalformed:
		consumer.stats.routedMalformed++
	case collection.UnifiedLogItemTrailer:
		consumer.stats.routedTrailers++
	}
	return nil
}

// routeDecision reports whether a line routes to the consumer, and whether it
// is a malformed line that the consumer's routing withholds.
func (s *unifiedLogSource) routeDecision(consumer *unifiedLogConsumer, kind collection.UnifiedLogItemKind, fields map[string]any) (route bool, unroutable bool) {
	if slices.Contains(consumer.interests, collection.UnifiedLogInterestAll) {
		return true, false
	}
	// The log show predicate already selected the lines of a source scoped to
	// one focused interest, so its consumer receives every line, including
	// malformed lines and the trailer.
	if len(s.query.Scopes) == 1 && slices.Contains(consumer.interests, s.query.Scopes[0]) {
		return true, false
	}
	// A broad or combined source is filtered in Go by each consumer's interest
	// matchers. A consumer receives an entry that satisfies any of its own
	// matchers; one entry can satisfy the matchers of several interests.
	wantsDevices := slices.Contains(consumer.interests, collection.UnifiedLogInterestConnectedDevices)
	wantsSudo := slices.Contains(consumer.interests, collection.UnifiedLogInterestSudoCommands)
	switch kind {
	case collection.UnifiedLogItemEntry:
		route := wantsDevices && unifiedLogConnectedDeviceCandidate(fields)
		route = route || (wantsSudo && unifiedLogSudoCandidate(fields))
		return route, false
	case collection.UnifiedLogItemMalformed:
		// A combined source cannot classify a malformed line, so it routes the
		// line to every focused consumer. deliver skips one that is not reading.
		if len(s.query.Scopes) > 1 {
			return true, false
		}
		return false, wantsDevices || wantsSudo
	default:
		return false, false
	}
}

// unifiedLogSudoCandidate applies the sudo predicate's rules in Go for a broad
// or combined source. It matches a log event from sudo (a process of "sudo",
// or a process image path ending in /sudo) whose message has a COMMAND=
// segment, a TTY or PWD field after its " : " or " ; " separator (the initial
// part of a split notice may lack COMMAND=), or a "(command continued)" part.
func unifiedLogSudoCandidate(fields map[string]any) bool {
	if unifiedLogStringField(fields, "eventType") != "logEvent" {
		return false
	}
	process := unifiedLogStringField(fields, "process")
	if process == "" {
		// Without a process name, match the process image path.
		process = unifiedLogStringField(fields, "processImagePath")
		if !strings.HasSuffix(process, "/sudo") {
			return false
		}
	} else if process != "sudo" {
		return false
	}
	message := unifiedLogStringField(fields, "eventMessage")
	for _, marker := range []string{"COMMAND=", " : TTY=", " ; TTY=", " : PWD=", " ; PWD=", "(command continued)"} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

// sendGap delivers one gap control like any item: it waits for queue space,
// fails with the cancellation cause, and is skipped for a consumer that is
// released or no longer reading. It changes no routed counter.
func (s *unifiedLogSource) sendGap(ctx context.Context, consumer *unifiedLogConsumer) error {
	gap, err := collection.NewUnifiedLogItem(collection.UnifiedLogItemGap, nil, nil, "", collection.UnifiedLogRawEvidence{})
	if err != nil {
		return err
	}
	if err := s.sendItem(ctx, consumer, unifiedLogDelivery{item: gap}); err != nil && !errors.Is(err, errUnifiedLogReleased) {
		return err
	}
	return nil
}

// sendItem waits for queue space. It returns errUnifiedLogReleased for a
// consumer that is released or no longer reading, and the cancellation cause
// when ctx ends.
func (s *unifiedLogSource) sendItem(ctx context.Context, consumer *unifiedLogConsumer, delivery unifiedLogDelivery) error {
	if !consumer.reading() {
		return errUnifiedLogReleased
	}
	select {
	case consumer.queue <- delivery:
		return nil
	case <-consumer.done:
		return errUnifiedLogReleased
	case <-consumer.stopped:
		return errUnifiedLogReleased
	case <-ctx.Done():
		return context.Cause(ctx)
	default:
	}

	started := time.Now()
	consumer.stats.backpressureEvents++
	defer func() {
		consumer.stats.backpressureTime += time.Since(started)
	}()
	if s.onBackpressure != nil {
		s.onBackpressure(consumer.moduleName)
	}
	select {
	case consumer.queue <- delivery:
		return nil
	case <-consumer.done:
		return errUnifiedLogReleased
	case <-consumer.stopped:
		return errUnifiedLogReleased
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func (s *unifiedLogSource) finishConsumers(base collection.UnifiedLogSummary) {
	for _, consumer := range s.consumers {
		stats := consumer.stats
		summary := base
		summary.RoutedLines = stats.routedLines
		summary.RoutedEntries = stats.routedEntries
		summary.RoutedMalformed = stats.routedMalformed
		summary.RoutedTrailers = stats.routedTrailers
		summary.UnroutableMalformed = stats.unroutableMalformed
		summary.QueueCapacity = cap(consumer.queue)
		summary.BackpressureEvents = stats.backpressureEvents
		summary.BackpressureDuration = stats.backpressureTime
		delivery := unifiedLogDelivery{terminal: true, summary: summary}
		// Prefer an immediately available queue slot even when Prepare observed a
		// canceled source context. Dependents still need the terminal summary to
		// emit durable source status.
		select {
		case consumer.queue <- delivery:
			continue
		case <-consumer.done:
			continue
		default:
		}
		if s.onBackpressure != nil {
			s.onBackpressure(consumer.moduleName)
		}
		select {
		case consumer.queue <- delivery:
		case <-consumer.done:
		case <-consumer.stopped:
		case <-s.ctx.Done():
		}
	}
}

func (s *unifiedLogSource) Release(moduleName string) {
	consumer := s.byModule[moduleName]
	if consumer == nil || !consumer.detach() {
		return
	}
	s.mu.Lock()
	s.activeConsumers--
	last := s.activeConsumers == 0
	s.mu.Unlock()
	if last {
		s.cancel(errUnifiedLogLastRelease)
	}
}

func (s *unifiedLogSource) noConsumers() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeConsumers == 0
}

func (s *unifiedLogSource) Close() error {
	s.mu.Lock()
	if s.closed {
		started := s.runStarted
		s.mu.Unlock()
		if started {
			<-s.runDone
		}
		return nil
	}
	s.closed = true
	started := s.runStarted
	s.mu.Unlock()

	for _, consumer := range s.consumers {
		s.Release(consumer.moduleName)
	}
	s.cancel(context.Canceled)
	if started {
		<-s.runDone
	}
	return nil
}

type unifiedLogLine struct {
	raw     []byte
	rawInfo collection.UnifiedLogRawEvidence
	present bool
}

func readUnifiedLogLine(reader *bufio.Reader, limit int) (unifiedLogLine, error) {
	var hasher interface {
		Write([]byte) (int, error)
		Sum([]byte) []byte
	}
	var retained []byte
	total := 0
	present := false
	for {
		fragment, err := reader.ReadSlice('\n')
		if len(fragment) > 0 {
			present = true
		}
		if err == nil && len(fragment) > 0 && fragment[len(fragment)-1] == '\n' {
			fragment = fragment[:len(fragment)-1]
			if len(fragment) > 0 && fragment[len(fragment)-1] == '\r' {
				fragment = fragment[:len(fragment)-1]
			}
		}
		if len(fragment) > 0 {
			previousTotal := total
			total += len(fragment)
			if hasher != nil {
				_, _ = hasher.Write(fragment)
			} else if total > limit {
				hasher = sha1.New() // #nosec G401 -- SHA-1 is the required forensic evidence contract.
				_, _ = hasher.Write(retained)
				_, _ = hasher.Write(fragment)
			}
			if previousTotal < limit {
				take := min(len(fragment), limit-previousTotal)
				retained = append(retained, fragment[:take]...)
			}
		}

		switch err {
		case nil:
			return makeUnifiedLogLine(retained, total, hasher, present), nil
		case bufio.ErrBufferFull:
			continue
		case io.EOF:
			if !present {
				return unifiedLogLine{}, io.EOF
			}
			return makeUnifiedLogLine(retained, total, hasher, true), io.EOF
		default:
			return makeUnifiedLogLine(retained, total, hasher, present), err
		}
	}
}

func makeUnifiedLogLine(raw []byte, total int, hasher interface{ Sum([]byte) []byte }, present bool) unifiedLogLine {
	line := unifiedLogLine{raw: raw, present: present}
	if total > len(raw) {
		line.rawInfo = collection.UnifiedLogRawEvidence{
			Truncated:      true,
			OriginalLength: total,
			OriginalSHA1:   hex.EncodeToString(hasher.Sum(nil)),
		}
	}
	return line
}

func newUnifiedLogItem(line unifiedLogLine) (collection.UnifiedLogItem, map[string]any, error) {
	if line.rawInfo.Truncated {
		parseError := fmt.Sprintf("Unified Log line exceeded %d-byte retention limit", len(line.raw))
		item, err := collection.NewUnifiedLogItem(collection.UnifiedLogItemMalformed, nil, line.raw, parseError, line.rawInfo)
		return item, nil, err
	}

	var fields map[string]any
	if err := jsonv2.Unmarshal(line.raw, &fields, unifiedLogJSONOptions); err != nil || fields == nil {
		return decodeUnifiedLogItemV1(line.raw)
	}
	return unifiedLogEntryItem(line.raw, fields)
}

// unifiedLogJSONOptions decode one NDJSON line as the v1 decoder with
// UseNumber does: v1 semantics, and every number kept as its json.Number text.
// It is the fast path of newUnifiedLogItem. The decoded fields are the same as
// decodeUnifiedLogItemV1 gives; only the error texts differ, so an error goes
// to decodeUnifiedLogItemV1.
var unifiedLogJSONOptions = jsonv2.JoinOptions(json.DefaultOptionsV1(), jsonv2.WithUnmarshalers(
	jsonv2.UnmarshalFromFunc(func(dec *jsontext.Decoder, v *any) error {
		if *v != nil || dec.PeekKind() != jsontext.KindNumber {
			return errors.ErrUnsupported
		}
		value, err := dec.ReadValue()
		if err == nil {
			*v = json.Number(value)
		}
		return err
	}),
))

// decodeUnifiedLogItemV1 decodes one NDJSON line with the v1 decoder. Its
// error texts are the parse_error values of malformed items.
func decodeUnifiedLogItemV1(raw []byte) (collection.UnifiedLogItem, map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var fields map[string]any
	if err := decoder.Decode(&fields); err != nil {
		item, itemErr := collection.NewUnifiedLogItem(collection.UnifiedLogItemMalformed, nil, raw, err.Error(), collection.UnifiedLogRawEvidence{})
		return item, nil, itemErr
	}
	if fields == nil {
		item, itemErr := collection.NewUnifiedLogItem(collection.UnifiedLogItemMalformed, nil, raw, "decoded JSON value is null, want object", collection.UnifiedLogRawEvidence{})
		return item, nil, itemErr
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			err = errors.New("multiple JSON values on one NDJSON line")
		}
		item, itemErr := collection.NewUnifiedLogItem(collection.UnifiedLogItemMalformed, nil, raw, err.Error(), collection.UnifiedLogRawEvidence{})
		return item, nil, itemErr
	}
	return unifiedLogEntryItem(raw, fields)
}

func unifiedLogEntryItem(raw []byte, fields map[string]any) (collection.UnifiedLogItem, map[string]any, error) {
	kind := collection.UnifiedLogItemEntry
	if unifiedLogTrailer(fields) {
		kind = collection.UnifiedLogItemTrailer
	}
	item, err := collection.NewUnifiedLogItem(kind, fields, raw, "", collection.UnifiedLogRawEvidence{})
	return item, fields, err
}

func unifiedLogTrailer(fields map[string]any) bool {
	if _, hasTimestamp := fields["timestamp"]; hasTimestamp {
		return false
	}
	_, hasFinished := fields["finished"]
	return hasFinished
}

func captureUnifiedLogTrailer(fields map[string]any, summary *collection.UnifiedLogSummary) {
	finished, ok := fields["finished"].(json.Number)
	if !ok {
		return
	}
	finishedValue, err := finished.Int64()
	if err != nil || finishedValue != 1 {
		return
	}
	raw, present := fields["count"]
	if !present {
		return
	}
	if number, ok := raw.(json.Number); ok {
		if count, err := number.Int64(); err == nil {
			summary.SourceReportedCount = count
			summary.SourceCountSet = true
			return
		}
	}
	summary.SourceCountRaw = fmt.Sprintf("%v (%T)", raw, raw)
}

func unifiedLogConnectedDeviceCandidate(fields map[string]any) bool {
	if unifiedLogStringField(fields, "eventType") != "logEvent" {
		return false
	}
	message := strings.ToLower(unifiedLogStringField(fields, "eventMessage"))
	if containsAny(message,
		"usb device", "iousb", "thunderbolt", "iothunderbolt", "usb4",
		"iodisplay", "displayport", "hdmi", "edid", "display:hotplug",
		"hot plug", "display:persist", "generating modes for display",
		"external display", "audio device", "ioaudio", "applehda",
	) {
		return true
	}
	if strings.Contains(message, "iohidservice") &&
		strings.Contains(message, "transport:usb") &&
		containsAny(message, "added", "removed", "matched", "terminated") {
		return true
	}
	if !containsAny(message,
		"connected", "disconnected", "attached", "detached", "added", "removed",
		"matched", "terminated", "enumerate", "enumerated", "enumerating", "enumeration",
	) {
		return false
	}
	ioTerms := []string{"iousb", "iothunderbolt", "iodisplay", "ioaudio", "applehda"}
	if containsAny(strings.ToLower(unifiedLogStringField(fields, "subsystem")), ioTerms...) ||
		containsAny(strings.ToLower(unifiedLogStringField(fields, "sender")), ioTerms...) ||
		containsAny(strings.ToLower(unifiedLogStringField(fields, "senderImagePath")), ioTerms...) ||
		containsAny(strings.ToLower(unifiedLogStringField(fields, "processImagePath")), ioTerms...) {
		return true
	}
	return containsAny(
		strings.ToLower(unifiedLogStringField(fields, "category")),
		"usb", "thunderbolt", "display", "audio",
	)
}

func unifiedLogStringField(fields map[string]any, name string) string {
	value, _ := fields[name].(string)
	return value
}

func containsAny(value string, candidates ...string) bool {
	for _, candidate := range candidates {
		if strings.Contains(value, candidate) {
			return true
		}
	}
	return false
}

func defaultUnifiedLogRunner(ctx context.Context, args []string, env []string) (*unifiedLogProcess, error) {
	stderr := &boundedCommandBuffer{limit: unifiedLogStderrBytes}
	cmd := exec.CommandContext(ctx, unifiedLogBinary, args...)
	var killedByLastRelease atomic.Bool
	cmd.Cancel = func() error {
		err := cmd.Process.Kill()
		if err == nil && errors.Is(context.Cause(ctx), errUnifiedLogLastRelease) {
			killedByLastRelease.Store(true)
		}
		return err
	}
	cmd.Env = slices.Clone(env)
	cmd.Dir = "/"
	cmd.Stderr = stderr
	cmd.WaitDelay = unifiedLogWaitDelay
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("opening stdout: %w", err)
	}
	if err := cmd.Start(); err != nil {
		if errors.Is(err, context.Canceled) && errors.Is(context.Cause(ctx), errUnifiedLogLastRelease) {
			return nil, fmt.Errorf("%w: %v", errUnifiedLogLastRelease, err)
		}
		return nil, err
	}
	return &unifiedLogProcess{
		stdout: stdout,
		wait: func() error {
			err := cmd.Wait()
			if unifiedLogWaitWasReleaseKill(err, killedByLastRelease.Load()) {
				return fmt.Errorf("%w: %v", errUnifiedLogLastRelease, err)
			}
			return err
		},
		stderr: func() (string, bool) {
			output := stderr.output()
			return output.text, output.truncated
		},
	}, nil
}

func unifiedLogWaitWasReleaseKill(err error, killedByLastRelease bool) bool {
	if err == nil || !killedByLastRelease {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return true
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return false
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	return ok && status.Signaled() && status.Signal() == syscall.SIGKILL
}
