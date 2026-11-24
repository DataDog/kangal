// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"time"
)

// UnifiedLogItemKind identifies one item from the shared macOS Unified Log
// parser. Completion metadata is returned separately from Consume so it cannot
// be mistaken for source evidence. Kind values are stable: new kinds are
// appended.
type UnifiedLogItemKind uint8

const (
	// UnifiedLogItemEntry is one decoded log entry.
	UnifiedLogItemEntry UnifiedLogItemKind = iota + 1
	// UnifiedLogItemTrailer is the summary object emitted by log show.
	UnifiedLogItemTrailer
	// UnifiedLogItemMalformed preserves one line that could not be decoded.
	// A combined focused source delivers it, unchanged, as an unclassified
	// source diagnostic, to every consumer that is reading.
	UnifiedLogItemMalformed
	// UnifiedLogItemGap is an ordered control item, not source evidence. On a
	// broad source, the provider sends one to a sudo-interest consumer for each
	// malformed line that its routing does not deliver. The control is at the
	// position of that line. The consumer treats state held across that
	// position as possibly incomplete. It carries no decoded fields, raw bytes,
	// parse error or truncation metadata, and no source or routed counter
	// includes it.
	UnifiedLogItemGap
)

// String returns the stable item-kind name used in diagnostics.
func (k UnifiedLogItemKind) String() string {
	switch k {
	case UnifiedLogItemEntry:
		return "entry"
	case UnifiedLogItemTrailer:
		return "trailer"
	case UnifiedLogItemMalformed:
		return "malformed"
	case UnifiedLogItemGap:
		return "gap"
	default:
		return fmt.Sprintf("unified_log_item_kind(%d)", k)
	}
}

// UnifiedLogRawEvidence describes a bounded raw line. Raw contains the retained
// prefix. OriginalLength and OriginalSHA1 describe the complete source line
// when Truncated is true.
type UnifiedLogRawEvidence struct {
	Truncated      bool
	OriginalLength int
	OriginalSHA1   string
}

// UnifiedLogItem is one immutable shared-parser result. Fields returns a new
// top-level map for each call. Raw returns a read-only view of the provider's
// bounded line bytes so fan-out does not copy large evidence for each module.
// Consumers must not change the returned byte slice or nested JSON values.
type UnifiedLogItem struct {
	kind       UnifiedLogItemKind
	fields     map[string]any
	raw        []byte
	parseError string
	rawInfo    UnifiedLogRawEvidence
}

// NewUnifiedLogItem creates one provider-owned immutable item. The provider
// must not change fields or raw after this call.
func NewUnifiedLogItem(kind UnifiedLogItemKind, fields map[string]any, raw []byte, parseError string, rawInfo UnifiedLogRawEvidence) (UnifiedLogItem, error) {
	if kind < UnifiedLogItemEntry || kind > UnifiedLogItemGap {
		return UnifiedLogItem{}, fmt.Errorf("invalid Unified Log item kind %s", kind)
	}
	if kind == UnifiedLogItemGap {
		// A control must not carry anything a consumer could attribute as
		// evidence; an empty object or empty slice is still a payload.
		if fields != nil || raw != nil || parseError != "" || rawInfo != (UnifiedLogRawEvidence{}) {
			return UnifiedLogItem{}, fmt.Errorf("gap Unified Log item must not carry a payload")
		}
		return UnifiedLogItem{kind: kind}, nil
	}
	if kind == UnifiedLogItemMalformed {
		if parseError == "" {
			return UnifiedLogItem{}, fmt.Errorf("malformed Unified Log item requires a parse error")
		}
		if fields != nil {
			return UnifiedLogItem{}, fmt.Errorf("malformed Unified Log item must not contain decoded fields")
		}
	} else {
		if fields == nil {
			return UnifiedLogItem{}, fmt.Errorf("%s Unified Log item requires decoded fields", kind)
		}
		if parseError != "" {
			return UnifiedLogItem{}, fmt.Errorf("%s Unified Log item must not contain a parse error", kind)
		}
	}
	if rawInfo.Truncated {
		if rawInfo.OriginalLength <= len(raw) {
			return UnifiedLogItem{}, fmt.Errorf("truncated Unified Log item original length %d must exceed retained length %d", rawInfo.OriginalLength, len(raw))
		}
		if rawInfo.OriginalSHA1 == "" {
			return UnifiedLogItem{}, fmt.Errorf("truncated Unified Log item requires original SHA-1")
		}
	} else if rawInfo.OriginalLength != 0 || rawInfo.OriginalSHA1 != "" {
		return UnifiedLogItem{}, fmt.Errorf("complete Unified Log item must not contain truncation metadata")
	}
	return UnifiedLogItem{
		kind:       kind,
		fields:     fields,
		raw:        raw,
		parseError: parseError,
		rawInfo:    rawInfo,
	}, nil
}

// Kind returns the item kind.
func (i UnifiedLogItem) Kind() UnifiedLogItemKind { return i.kind }

// Fields returns a caller-owned top-level copy of the decoded JSON object.
// Nested JSON values remain read-only shared values.
func (i UnifiedLogItem) Fields() map[string]any { return maps.Clone(i.fields) }

// Raw returns a read-only view of the bounded source line without its line
// terminator. The view remains valid until Consume returns.
func (i UnifiedLogItem) Raw() []byte { return i.raw }

// ParseError returns the decoder error for a malformed item.
func (i UnifiedLogItem) ParseError() string { return i.parseError }

// RawEvidence returns bounded-line metadata.
func (i UnifiedLogItem) RawEvidence() UnifiedLogRawEvidence { return i.rawInfo }

// UnifiedLogQuery describes the one log show invocation selected for this
// collection. Scope is All when any selected module requests all retained log
// entries; otherwise it is the single focused interest. When the source
// combines multiple focused interests, Scopes lists every focused interest in
// the combined predicate and Scope is the zero value because no single
// interest describes the invocation.
type UnifiedLogQuery struct {
	// Scope is the single interest that describes the invocation, or zero for
	// a combined source.
	Scope UnifiedLogInterest
	// Scopes lists the interests served by this source in interest order: only
	// All for a broad source, one focused interest, or several for a combined
	// source.
	Scopes     []UnifiedLogInterest
	End        time.Time
	Invocation string
}

// UnifiedLogErrorPhase identifies where the shared source failed.
type UnifiedLogErrorPhase string

const (
	// UnifiedLogErrorPrepare means the provider could not make subscriptions ready.
	UnifiedLogErrorPrepare UnifiedLogErrorPhase = "prepare"
	// UnifiedLogErrorStart means the log show process could not start.
	UnifiedLogErrorStart UnifiedLogErrorPhase = "start"
	// UnifiedLogErrorRead means stdout ended with a non-EOF read error.
	UnifiedLogErrorRead UnifiedLogErrorPhase = "read"
	// UnifiedLogErrorWait means log show exited with an error.
	UnifiedLogErrorWait UnifiedLogErrorPhase = "wait"
)

// UnifiedLogSourceError is the typed error returned by the shared worker. The
// same phase is also present in each consumer summary so modules can emit
// durable status without returning the infrastructure error a second time.
type UnifiedLogSourceError struct {
	Phase UnifiedLogErrorPhase
	Err   error
}

func (e *UnifiedLogSourceError) Error() string {
	if e == nil {
		return "Unified Log source failed"
	}
	return fmt.Sprintf("Unified Log source %s failed: %v", e.Phase, e.Err)
}

// Unwrap returns the underlying process or stream error.
func (e *UnifiedLogSourceError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// UnifiedLogSummary is the terminal, consumer-specific result of one shared
// query. Source counters describe the single command. Routed counters describe
// only the source lines offered to this handle. UnroutableMalformed counts
// malformed source lines this handle's routing did not deliver; it stays zero
// on a combined focused source, which delivers every malformed line. A gap
// control sent in place of such a line is not a source, routed or malformed
// line and is not counted. Backpressure counters measure queue waits for every
// delivery, controls included. Errors are split by phase so modules can
// preserve source status without returning the provider error a second time.
type UnifiedLogSummary struct {
	SourceLines         int
	SourceEntries       int
	SourceMalformed     int
	SourceTrailers      int
	SourceReportedCount int64
	SourceCountSet      bool
	SourceCountRaw      string

	RoutedLines         int
	RoutedEntries       int
	RoutedMalformed     int
	RoutedTrailers      int
	UnroutableMalformed int

	QueueCapacity        int
	BackpressureEvents   int
	BackpressureDuration time.Duration

	Stderr          string
	StderrTruncated bool
	PrepareError    string
	StartError      string
	ReadError       string
	WaitError       string
}

// UnifiedLogHandle consumes the pre-registered bounded stream for one selected
// module. Consume invokes fn serially and returns only after the provider sends
// its terminal summary. A callback or context error stops this consumer; the
// orchestrator then detaches it through Release. On a broad source, a consumer
// that declares UnifiedLogInterestSudoCommands also receives UnifiedLogItemGap
// controls, which are not source lines.
type UnifiedLogHandle interface {
	Query() UnifiedLogQuery
	Consume(context.Context, func(UnifiedLogItem) error) (UnifiedLogSummary, error)
}

type unifiedLogHandlesOption map[string]UnifiedLogHandle

func (o unifiedLogHandlesOption) apply(run *Run) {
	run.unifiedLog = make(map[string]UnifiedLogHandle, len(o))
	for name, handle := range o {
		run.unifiedLog[name] = handle
	}
}

// WithUnifiedLogHandles installs one module-bound stream handle for each
// selected Unified Log consumer.
func WithUnifiedLogHandles(handles map[string]UnifiedLogHandle) (RunOption, error) {
	if len(handles) == 0 {
		return nil, fmt.Errorf("Unified Log handles must not be empty")
	}
	names := make([]string, 0, len(handles))
	for name := range handles {
		names = append(names, name)
	}
	slices.Sort(names)

	option := make(unifiedLogHandlesOption, len(handles))
	for _, name := range names {
		if name == "" {
			return nil, fmt.Errorf("Unified Log handle module name must not be empty")
		}
		handle := handles[name]
		if handle == nil || nilableValueIsNil(reflect.ValueOf(handle)) {
			return nil, fmt.Errorf("Unified Log handle for module %q must not be nil", name)
		}
		option[name] = handle
	}
	return option, nil
}

// UnifiedLog returns the calling module's pre-registered shared stream only
// when that module is selected and declared at least one Unified Log interest.
func (r *Run) UnifiedLog(moduleName string) (UnifiedLogHandle, error) {
	if r == nil {
		return nil, fmt.Errorf("collection run is required")
	}
	plan, ok := r.modulePlans[moduleName]
	if !ok {
		return nil, fmt.Errorf("module %q is not selected for this run", moduleName)
	}
	if len(plan.UnifiedLog) == 0 {
		return nil, fmt.Errorf("module %q did not declare a Unified Log interest", moduleName)
	}
	handle := r.unifiedLog[moduleName]
	if handle == nil {
		return nil, fmt.Errorf("shared Unified Log stream for module %q is unavailable", moduleName)
	}
	return handle, nil
}

// UnifiedLogFailure returns the failed phases of a shared log show source as
// OUT-7 `<phase>: <error>` text, or consumeErr when the summary records none.
// It returns nil when the source completed.
func UnifiedLogFailure(summary UnifiedLogSummary, consumeErr error) error {
	var failures []error
	for _, phase := range []struct {
		name    string
		message string
	}{
		{name: "prepare", message: summary.PrepareError},
		{name: "start", message: summary.StartError},
		{name: "read", message: summary.ReadError},
		{name: "wait", message: summary.WaitError},
	} {
		if phase.message != "" {
			failures = append(failures, fmt.Errorf("%s: %s", phase.name, phase.message))
		}
	}
	if len(failures) == 0 {
		return consumeErr
	}
	return errors.Join(failures...)
}
