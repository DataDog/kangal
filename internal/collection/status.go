// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DataDog/kangal/internal/types"
)

const (
	// StatusRecordKind is the record_kind of the one status record of a module.
	StatusRecordKind = "collection_status"
	// ErrorRecordKind is the record_kind of a record for one failed source.
	ErrorRecordKind = "collection_error"
	// StatusEventTimeDesc is the event_time_desc of every status record.
	StatusEventTimeDesc = "collection_time (status record)"
	// ErrorEventTimeDesc is the event_time_desc of every collection_error
	// record.
	ErrorEventTimeDesc = "collection_time (source error)"
	// ExcludedRecordKind is the record_kind of a record for one path that
	// the module does not collect by design.
	ExcludedRecordKind = "excluded_entry"
	// ExcludedEventTimeDesc is the event_time_desc of every excluded_entry
	// record.
	ExcludedEventTimeDesc = "collection_time (excluded entry)"
	// EvidencePartialCounter counts the records whose evidence_partial is
	// true. Emit writes it. Add must not write it.
	EvidencePartialCounter = "evidence_partial_emitted"
	// MaxStatusIssues is the largest number of entries in source_issues.
	MaxStatusIssues = 1024 // BOUNDS
	// TerminationCompleted means the module ran to its end.
	TerminationCompleted = "completed"
	// TerminationCancelled means the context stopped the module.
	TerminationCancelled = "cancelled"
	// TerminationFailed means the module returned a non-cancellation error.
	TerminationFailed = "failed"
)

// Partial reason causes. PartialReasons finds the cause from the error text.
const (
	// CausePrivacy means macOS privacy controls blocked the read
	// ("operation not permitted"). Full Disk Access can fix it.
	CausePrivacy = "privacy"
	// CauseRoot means file permissions blocked the read ("permission
	// denied"). A run as root can fix it.
	CauseRoot = "root"
	// CauseOther is every other cause.
	CauseOther = "other"
)

// maxStatusRecordBytes is the output event limit, the newline included. It
// is the same value as the output writer's limit. Above it, the writer
// splits a record into chunks.
const maxStatusRecordBytes = 920 << 10 // BOUNDS

// emptySourceErrorText replaces an empty error text. An empty value tells
// the analyst nothing.
const emptySourceErrorText = "the source failed without error text"

var (
	// errStatusFinished is the error for a call after Finish.
	errStatusFinished = errors.New("collection status: record after Finish")

	counterSuffixes = []string{"_emitted", "_errors", "_skipped", "_excluded", "_count", "_ms", "_bytes"}

	// reservedCounters are helper keys that Add must not write.
	reservedCounters = map[string]bool{
		"records_emitted":      true,
		"source_issue_count":   true,
		"source_errors":        true,
		EvidencePartialCounter: true,
	}

	// reservedKeys are helper keys that Set must not write. Every key with
	// the "source_" prefix is also reserved.
	reservedKeys = map[string]bool{
		"record_kind":     true,
		"termination":     true,
		"partial":         true,
		"records_emitted": true,
	}

	// keptEvidenceIssueKinds are the issue kinds that lose no evidence.
	keptEvidenceIssueKinds = map[string]bool{
		"shared_home":             true,
		"home_without_account":    true,
		"stderr":                  true,
		"reported_count_unparsed": true,
		// An enrichment step failed, but the record keeps the evidence it
		// enriches (for example at_jobs, when at -c fails and the record has
		// the spool file content).
		"enrichment": true,
		// macOS protects the directory: the walker keeps the entry and
		// records the path. A live collection cannot read its content.
		string(FilesystemIssueDataVault):        true,
		string(FilesystemIssueProtectedByMacOS): true,
		// A firmlink side that does not exist on this Mac; the side that
		// exists is still walked.
		string(FilesystemIssueFirmlinkNotPresent): true,
	}

	// extraFieldReservedKeys are the keys that the fields of Fail and
	// ExcludedWith must not have.
	extraFieldReservedKeys = map[string]bool{
		"record_kind":      true,
		"source":           true,
		"error":            true,
		"path":             true,
		"reason":           true,
		"stage":            true,
		"kind":             true,
		"evidence_partial": true,
	}
)

// StatusEnvelope holds the record fields that every status record of a
// module shares.
type StatusEnvelope struct {
	Module, Category, Hostname, CollectionID string
	// CollectedAt is the status Collected and EventTime. When it is zero,
	// NewStatus uses the current time.
	CollectedAt time.Time
	// SourcePath is optional.
	SourcePath string
}

// SinkError wraps an error from the record callback. After a SinkError, the
// module must not call the callback again.
type SinkError struct{ Err error }

func (e *SinkError) Error() string { return e.Err.Error() }

// Unwrap returns the callback error.
func (e *SinkError) Unwrap() error { return e.Err }

// Issue is one entry of source_issues. Account is optional.
type Issue struct{ Kind, Path, Error, Account string }

// Status builds the one collection_status record of a module run. It sends
// every record of the run through Emit and writes the status record in
// Finish. A Status is safe for concurrent use.
type Status struct {
	env StatusEnvelope
	fn  func(types.Record) error

	// emitMu makes the callback calls serial. mu protects the state below.
	// Emit holds emitMu and not mu while the callback runs.
	emitMu sync.Mutex
	mu     sync.Mutex

	sinkErr  *SinkError
	finished bool
	emitted  int
	// evidencePartial counts the emitted records whose evidence_partial is
	// true.
	evidencePartial int

	descriptive map[string]any
	counters    map[string]int
	helper      map[string]any

	sourceErrors map[string]string
	lastStage    string

	issues      []Issue
	issueCount  int
	lossyIssues bool

	filesystemLossy bool
	unifiedLogLossy bool
}

// NewStatus returns a Status for one module run. fn is the module's record
// callback.
func NewStatus(env StatusEnvelope, fn func(types.Record) error) *Status {
	if env.CollectedAt.IsZero() {
		env.CollectedAt = time.Now()
	}
	env.CollectedAt = env.CollectedAt.UTC()
	return &Status{
		env:          env,
		fn:           fn,
		descriptive:  map[string]any{},
		counters:     map[string]int{},
		helper:       map[string]any{},
		sourceErrors: map[string]string{},
	}
}

// Emit sends one record to the callback and counts it in records_emitted.
// Evidence chunk records count too. A record whose evidence_partial is true
// also counts in evidence_partial_emitted, which sets partial. After a
// callback error, Emit does not call the callback again and returns the same
// *SinkError.
func (s *Status) Emit(rec types.Record) error {
	s.emitMu.Lock()
	defer s.emitMu.Unlock()

	s.mu.Lock()
	sinkErr, finished := s.sinkErr, s.finished
	s.mu.Unlock()
	if sinkErr != nil {
		return sinkErr
	}
	if finished {
		return errStatusFinished
	}

	err := s.fn(rec)

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.sinkErr = &SinkError{Err: err}
		return s.sinkErr
	}
	s.emitted++
	if rec.Data["evidence_partial"] == true {
		s.evidencePartial++
	}
	return nil
}

// Failure is one whole source that failed (R1, R10). Source is the
// source_errors key. Path is optional; it is the record path and source
// path. Stage is optional; it is the first part of the error text. Username
// is optional; it is the collection_error envelope username. Fields are
// optional descriptive keys of the collection_error record, for example the
// raw output of a failed command. Fields must not have a reserved key:
// record_kind, source, error, path, reason, stage, kind or evidence_partial.
type Failure struct {
	Source, Path, Stage string
	Err                 error
	Username            string
	Fields              map[string]any
}

// Fail records one whole source that failed (R1, R10). It writes
// "<stage>: <err>" to source_errors[f.Source], joined like SourceError, and
// emits a collection_error record through Emit. The record has the status
// envelope, the event_time_desc ErrorEventTimeDesc, f.Path as its source
// path, f.Username as its username when not empty, and f.Fields as more
// keys. Fail panics when f.Fields has a reserved key. It does not change
// f.Fields. It returns the error of Emit.
func (s *Status) Fail(f Failure) error {
	checkExtraFields("Fail", f.Fields)
	text := emptySourceErrorText
	if f.Err != nil && f.Err.Error() != "" {
		text = f.Err.Error()
	}
	if f.Stage != "" {
		text = f.Stage + ": " + text
	}
	s.SourceError(f.Source, text)
	data := withExtraFields(f.Fields, map[string]any{"record_kind": ErrorRecordKind, "source": f.Source, "error": text})
	if f.Path != "" {
		data["path"] = f.Path
	}
	rec := s.envelopeRecord(f.Path, ErrorEventTimeDesc, data)
	if f.Username != "" {
		rec.Username = f.Username
	}
	return s.Emit(rec)
}

// SourceFailure is Fail with no username and no fields.
func (s *Status) SourceFailure(source, path, stage string, err error) error {
	return s.Fail(Failure{Source: source, Path: path, Stage: stage, Err: err})
}

// SourceFailureWith is Fail with fields and no username. fields can be nil.
func (s *Status) SourceFailureWith(source, path, stage string, err error, fields map[string]any) error {
	return s.Fail(Failure{Source: source, Path: path, Stage: stage, Err: err, Fields: fields})
}

// CancelledFailure reports whether err is a failure that the done ctx
// caused (R12): ctx is done, and err is context.Canceled,
// context.DeadlineExceeded, context.Cause(ctx), or a command that SIGKILL
// stopped ("signal: killed"). An error with one of these texts also counts.
// A command that a crash signal stopped (for example SIGSEGV or SIGABRT) is
// a real failure, also when ctx is done.
// A cause text shorter than minCauseMarker is matched only with errors.Is.
// Such a failure is not a source failure: the module does not record it
// with Fail or SourceError. Finish records the
// cancel cause. CancelledFailure is false while ctx is live, also for a
// DeadlineExceeded of the module's own timeout: that timeout is a source
// failure. It is false for a nil err.
func CancelledFailure(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() == nil {
		return false
	}
	if isContextError(ctx, err) {
		return true
	}
	// exec.CommandContext stops the command with SIGKILL. A crash signal
	// (for example SIGSEGV or SIGABRT) is a real failure of the command.
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ProcessState != nil && !exitErr.Exited() {
		ws, ok := exitErr.Sys().(syscall.WaitStatus)
		return ok && ws.Signaled() && ws.Signal() == syscall.SIGKILL
	}
	// An error that lost its type (for example a text kept from an
	// earlier step) is matched by its text.
	markers := []string{"signal: killed", context.Canceled.Error(), context.DeadlineExceeded.Error()}
	if cause := strings.TrimSpace(context.Cause(ctx).Error()); len(cause) >= minCauseMarker {
		markers = append(markers, cause)
	}
	text := err.Error()
	for _, marker := range markers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// minCauseMarker is the shortest cancel cause text that CancelledFailure
// matches as a substring. A shorter text, for example "" or "error", can
// occur in an unrelated error. errors.Is still finds a short cause.
const minCauseMarker = 8

// Exclusion is one path that the module does not collect by design (R6).
// Counter is the counter that counts it; it must end in _excluded. Path is
// the record path and source path. Reason tells why the path is excluded.
// Username is optional; it is the excluded_entry envelope username. Fields
// are optional descriptive keys of the excluded_entry record. Fields must
// not have a reserved key (see Failure).
type Exclusion struct {
	Counter, Path, Reason, Username string
	Fields                          map[string]any
}

// Exclude records one path that the module does not collect by design
// (R6). It adds 1 to e.Counter and emits an excluded_entry record through
// Emit with the status envelope, the event_time_desc ExcludedEventTimeDesc,
// e.Username as its username when not empty, and e.Fields as more keys. An
// excluded path does not set partial. Exclude panics when e.Counter does not
// end in _excluded or when e.Fields has a reserved key. It does not change
// e.Fields. It returns the error of Emit.
func (s *Status) Exclude(e Exclusion) error {
	if !strings.HasSuffix(e.Counter, "_excluded") || e.Counter == "_excluded" {
		panic(fmt.Sprintf("collection status: counter %q does not end in _excluded", e.Counter))
	}
	checkExtraFields("Exclude", e.Fields)
	s.Add(e.Counter, 1)
	data := withExtraFields(e.Fields, map[string]any{"record_kind": ExcludedRecordKind, "path": e.Path, "reason": e.Reason})
	rec := s.envelopeRecord(e.Path, ExcludedEventTimeDesc, data)
	if e.Username != "" {
		rec.Username = e.Username
	}
	return s.Emit(rec)
}

// Excluded is Exclude with no username and no fields.
func (s *Status) Excluded(counter, path, reason string) error {
	return s.Exclude(Exclusion{Counter: counter, Path: path, Reason: reason})
}

// ExcludedWith is Exclude with fields and no username. fields can be nil.
func (s *Status) ExcludedWith(counter, path, reason string, fields map[string]any) error {
	return s.Exclude(Exclusion{Counter: counter, Path: path, Reason: reason, Fields: fields})
}

// checkExtraFields panics when fields has a reserved key. The check runs
// before the call changes the status.
func checkExtraFields(caller string, fields map[string]any) {
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		if extraFieldReservedKeys[key] {
			panic(fmt.Sprintf("collection status: %s field %q is a reserved key", caller, key))
		}
	}
}

// withExtraFields returns a new map with fields and then the standard keys.
// A standard key is never replaced by a field.
func withExtraFields(fields, standard map[string]any) map[string]any {
	data := make(map[string]any, len(fields)+len(standard)+1)
	maps.Copy(data, fields)
	maps.Copy(data, standard)
	return data
}

// envelopeRecord returns a record with the status envelope. Collected and
// EventTime are the status CollectedAt.
func (s *Status) envelopeRecord(path, eventTimeDesc string, data map[string]any) types.Record {
	return types.Record{
		Module:        s.env.Module,
		Category:      s.env.Category,
		CollectionID:  s.env.CollectionID,
		Hostname:      s.env.Hostname,
		Collected:     s.env.CollectedAt,
		EventTime:     s.env.CollectedAt,
		EventTimeDesc: eventTimeDesc,
		SourcePath:    path,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// Add adds n to a counter. It creates the key also when n is 0. The name must
// end in _emitted, _errors, _skipped, _excluded, _count, _ms or _bytes. Add
// panics on a name without one of these suffixes, on a helper key and on a
// negative n.
func (s *Status) Add(counter string, n int) {
	if n < 0 {
		panic(fmt.Sprintf("collection status: counter %q gets the negative value %d", counter, n))
	}
	if reservedCounters[counter] {
		panic(fmt.Sprintf("collection status: counter %q is a helper key", counter))
	}
	if !hasCounterSuffix(counter) {
		panic(fmt.Sprintf("collection status: counter %q has no counter suffix (%s)", counter, strings.Join(counterSuffixes, ", ")))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.counters[counter] += n
}

// Set writes one descriptive key. Set panics on a helper key (record_kind,
// termination, partial, records_emitted and every source_ key) and on an
// integer value. Use Add for integers.
func (s *Status) Set(key string, v any) {
	if key == "" || reservedKeys[key] || strings.HasPrefix(key, "source_") {
		panic(fmt.Sprintf("collection status: key %q is a helper key", key))
	}
	if isInteger(v) {
		panic(fmt.Sprintf("collection status: key %q has an integer value; use Add", key))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.descriptive[key] = v
}

// SourceError records the error text of one failed source in source_errors.
// A second text for the same source is joined with "; ". Finish puts the
// error of a failed run under the last source given here.
func (s *Status) SourceError(source, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sourceErrorLocked(source, text)
}

func (s *Status) sourceErrorLocked(source, text string) {
	if text == "" {
		text = emptySourceErrorText
	}
	if prev, ok := s.sourceErrors[source]; ok {
		text = prev + "; " + text
	}
	s.sourceErrors[source] = text
	s.lastStage = source
}

// Issue adds one entry to source_issues. The sample keeps the first
// MaxStatusIssues entries. source_issue_count counts every entry.
func (s *Status) Issue(i Issue) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.issueCount++
	s.sampleIssueLocked(i)
}

func (s *Status) sampleIssueLocked(i Issue) {
	if !IssueKeepsEvidence(i.Kind) {
		s.lossyIssues = true
	}
	if len(s.issues) < MaxStatusIssues {
		s.issues = append(s.issues, i)
	}
}

// AddFilesystemSummary writes the shared walker summary under the OUT-4 key
// set. The walker issues join source_issues, and the walker issue count
// joins source_issue_count. sum.Excluded adds to its _excluded counters;
// data_vaults_excluded and protected_by_macos_excluded are always present.
// A prepare or walk error goes to source_errors["filesystem"].
func (s *Status) AddFilesystemSummary(sum FilesystemSummary) {
	s.mu.Lock()
	defer s.mu.Unlock()
	roots := slices.Clone(sum.Roots)
	if roots == nil {
		roots = []string{}
	}
	maps.Copy(s.helper, map[string]any{
		"source_roots":                      roots,
		"source_entries":                    sum.SourceEntries,
		"source_directories":                sum.SourceDirectories,
		"routed_candidates":                 sum.RoutedCandidates,
		"pruned_directories":                sum.PrunedDirectories,
		"symlinks_excluded":                 sum.SymlinksExcluded,
		"mount_boundaries_not_descended":    sum.MountBoundariesNotDescended,
		"firmlink_duplicates_not_descended": sum.FirmlinkDuplicatesNotDescended,
		"queue_capacity":                    sum.QueueCapacity,
		"backpressure_events":               sum.BackpressureEvents,
		"backpressure_duration_ms":          sum.BackpressureDuration.Milliseconds(),
	})
	// The paths that macOS protects count under the same counters in every
	// module. A path that the module took with the Exclusion callback
	// already counts through Exclude.
	for _, counter := range []string{DataVaultCounter, ProtectedByMacOSCounter} {
		s.counters[counter] += 0
	}
	for counter, n := range sum.Excluded {
		s.counters[counter] += n
	}
	for _, issue := range sum.Issues {
		s.sampleIssueLocked(Issue{Kind: string(issue.Kind), Path: issue.Path, Error: issue.Error})
	}
	s.issueCount += max(sum.IssueCount, len(sum.Issues))
	// An issue that keeps evidence (IssueKeepsEvidence) does not set
	// partial, also when the sample does not hold it.
	if sum.IssueCount > sum.KeptEvidenceIssueCount {
		s.filesystemLossy = true
	}
	if sum.PrepareError != "" {
		s.sourceErrorLocked("filesystem", "prepare: "+sum.PrepareError)
	}
	if sum.WalkError != "" {
		s.sourceErrorLocked("filesystem", "walk: "+sum.WalkError)
	}
}

// AddUnifiedLogSummary writes the Unified Log query and the provider summary
// under the OUT-4 key set. A failed phase goes to
// source_errors["unified_log"]. A reported count that is not an integer
// becomes an issue of kind reported_count_unparsed.
func (s *Status) AddUnifiedLogSummary(q UnifiedLogQuery, sum UnifiedLogSummary) {
	s.mu.Lock()
	defer s.mu.Unlock()
	scopes := make([]string, 0, len(q.Scopes))
	for _, interest := range q.Scopes {
		scopes = append(scopes, interest.String())
	}
	if len(scopes) == 0 && q.Scope != 0 {
		scopes = append(scopes, q.Scope.String())
	}
	if len(scopes) > 0 {
		s.helper["query_scope"] = strings.Join(scopes, ",")
	}
	if !q.End.IsZero() {
		s.helper["query_end"] = q.End.UTC().Format(time.RFC3339Nano)
	}
	maps.Copy(s.helper, map[string]any{
		"invocation":               q.Invocation,
		"source_lines_read":        sum.SourceLines,
		"source_entries":           sum.SourceEntries,
		"source_malformed":         sum.SourceMalformed,
		"source_trailers":          sum.SourceTrailers,
		"routed_lines":             sum.RoutedLines,
		"routed_entries":           sum.RoutedEntries,
		"routed_malformed":         sum.RoutedMalformed,
		"routed_trailers":          sum.RoutedTrailers,
		"unroutable_malformed":     sum.UnroutableMalformed,
		"queue_capacity":           sum.QueueCapacity,
		"backpressure_events":      sum.BackpressureEvents,
		"backpressure_duration_ms": sum.BackpressureDuration.Milliseconds(),
	})
	if sum.SourceCountSet {
		s.helper["source_reported_count"] = sum.SourceReportedCount
	}
	if sum.Stderr != "" {
		s.helper["stderr"] = sum.Stderr
	}
	if sum.StderrTruncated {
		s.helper["stderr_truncated"] = true
		s.unifiedLogLossy = true
	}
	if sum.SourceCountRaw != "" {
		s.issueCount++
		s.sampleIssueLocked(Issue{Kind: "reported_count_unparsed", Error: "log reported a count that is not an integer: " + sum.SourceCountRaw})
	}
	for _, phase := range []struct{ name, text string }{
		{"prepare", sum.PrepareError},
		{"start", sum.StartError},
		{"read", sum.ReadError},
		{"wait", sum.WaitError},
	} {
		if phase.text != "" {
			s.sourceErrorLocked("unified_log", phase.name+": "+phase.text)
		}
	}
}

// Finish writes the status record and returns the module's result. Call it
// once, on every exit path, with the module's error.
//
//  1. After a sink error, Finish does not call the callback. It returns
//     context.Cause(ctx) when ctx is done, else the sink error.
//  2. termination is cancelled when ctx is done, else failed when err is not
//     nil, else completed. The text of err goes to source_errors, unless
//     CancelledFailure(ctx, err) is true. When ctx is done with a custom cause (not exactly
//     context.Canceled or context.DeadlineExceeded), the cause text goes
//     to source_errors["context"] (R12).
//  3. On a callback error, Finish returns context.Cause(ctx) when ctx is
//     done, else the wrapped callback error.
//  4. After the status record, Finish returns context.Cause(ctx) when ctx is
//     done, else err.
func (s *Status) Finish(ctx context.Context, err error) error {
	s.emitMu.Lock()
	defer s.emitMu.Unlock()

	s.mu.Lock()
	if s.finished {
		s.mu.Unlock()
		return errStatusFinished
	}
	s.finished = true
	sinkErr := s.sinkErr
	var passed *SinkError
	if sinkErr == nil && errors.As(err, &passed) {
		sinkErr = passed
	}
	if sinkErr != nil {
		s.mu.Unlock()
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		return sinkErr
	}

	termination := TerminationCompleted
	switch {
	case ctx.Err() != nil:
		termination = TerminationCancelled
	case err != nil:
		termination = TerminationFailed
	}
	// Only a done run ctx makes err a cancellation. A context error while
	// ctx is live (for example the module's own command timeout) is a
	// source failure (R12).
	if err != nil && !CancelledFailure(ctx, err) {
		s.recordRunErrorLocked(err.Error())
	}
	if cause := context.Cause(ctx); customCause(cause) {
		s.sourceErrorLocked("context", cause.Error())
	}
	rec := s.recordLocked(termination)
	s.mu.Unlock()

	if emitErr := s.fn(rec); emitErr != nil {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		return fmt.Errorf("emit collection status: %w", emitErr)
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return err
}

// recordRunErrorLocked puts the text of the run error in source_errors. A
// text that a source error already holds is not added again. The stage is
// the last source given to SourceError, else the module name (U8).
func (s *Status) recordRunErrorLocked(text string) {
	for _, existing := range s.sourceErrors {
		if strings.Contains(existing, text) {
			return
		}
	}
	s.sourceErrorLocked(cmp.Or(s.lastStage, s.env.Module), text)
}

// customCause reports whether cause is a cancel cause with more text than
// termination: not nil and not exactly context.Canceled or
// context.DeadlineExceeded (R12).
func customCause(cause error) bool {
	//nolint:errorlint // R12 keeps every cause that is not exactly the plain sentinel.
	return cause != nil && cause != context.Canceled && cause != context.DeadlineExceeded
}

func isContextError(ctx context.Context, err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	cause := context.Cause(ctx)
	return cause != nil && errors.Is(err, cause)
}

// recordLocked builds the status record. Descriptive keys come first, then
// counters, then helper keys. A later key replaces an earlier key.
func (s *Status) recordLocked(termination string) types.Record {
	data := make(map[string]any, len(s.descriptive)+len(s.counters)+len(s.helper)+8)
	maps.Copy(data, s.descriptive)
	for key, n := range s.counters {
		data[key] = n
	}
	maps.Copy(data, s.helper)
	data["record_kind"] = StatusRecordKind
	data["termination"] = termination
	data["partial"] = s.partialLocked(termination)
	data["records_emitted"] = s.emitted
	data["source_issue_count"] = s.issueCount
	data[EvidencePartialCounter] = s.evidencePartial // always present, like every counter
	if len(s.sourceErrors) > 0 {
		data["source_errors"] = maps.Clone(s.sourceErrors)
	}

	rec := types.Record{
		Module:        s.env.Module,
		Category:      s.env.Category,
		CollectionID:  s.env.CollectionID,
		Hostname:      s.env.Hostname,
		Collected:     s.env.CollectedAt,
		EventTime:     s.env.CollectedAt,
		EventTimeDesc: StatusEventTimeDesc,
		SourcePath:    s.env.SourcePath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
	s.fitIssues(rec, s.issues)
	return rec
}

func (s *Status) partialLocked(termination string) bool {
	if termination != TerminationCompleted || len(s.sourceErrors) > 0 || s.lossyIssues ||
		s.filesystemLossy || s.unifiedLogLossy || s.evidencePartial > 0 {
		return true
	}
	for key, n := range s.counters {
		if n > 0 && (strings.HasSuffix(key, "_errors") || strings.HasSuffix(key, "_skipped")) {
			return true
		}
	}
	return false
}

// fitIssues writes the largest head of the issue sample that keeps the
// record under the output event limit (A4). It drops issues from the sample
// tail only. When the other fields alone are above the limit, the output
// writer splits the record into chunks in all cases, so fitIssues keeps the
// full sample: to cut it then only loses issues.
func (s *Status) fitIssues(rec types.Record, sample []Issue) {
	entries := make([]map[string]any, len(sample))
	for i, issue := range sample {
		entry := map[string]any{"kind": issue.Kind, "path": issue.Path, "error": issue.Error}
		if issue.Account != "" {
			entry["account"] = issue.Account
		}
		entries[i] = entry
	}
	put := func(n int) {
		delete(rec.Data, "source_issues")
		delete(rec.Data, "source_issues_truncated")
		if n > 0 {
			rec.Data["source_issues"] = entries[:n:n]
		}
		if s.issueCount > n {
			rec.Data["source_issues_truncated"] = true
		}
	}
	fits := func(n int) bool {
		put(n)
		line, err := rec.JSONLine()
		return err == nil && len(line)+1 <= maxStatusRecordBytes
	}
	if len(entries) == 0 || fits(len(entries)) || !fits(0) {
		put(len(entries))
		return
	}
	// The largest n in [0, len) that fits. fits(len) is false.
	n := sort.Search(len(entries), func(n int) bool { return !fits(n) }) - 1
	put(max(n, 0))
}

// IssueKeepsEvidence reports whether an issue of this kind loses no
// evidence. Such an issue does not set partial.
func IssueKeepsEvidence(kind string) bool {
	return keptEvidenceIssueKinds[kind]
}

func hasCounterSuffix(name string) bool {
	for _, suffix := range counterSuffixes {
		if len(name) > len(suffix) && strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func isInteger(v any) bool {
	if v == nil {
		return false
	}
	switch reflect.TypeOf(v).Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return true
	default:
		return false
	}
}

// Reason is one cause of a partial status record.
type Reason struct {
	// Cause is CausePrivacy, CauseRoot or CauseOther.
	Cause string
	// Source is the source name, the issue kind or the counter name.
	Source string
	// Path is the issue path, when there is one.
	Path string
	// Text is the error text, the counter value or a short description.
	Text string
}

// Reasons is the list of causes of a partial status record. PartialReasons
// groups it by cause: privacy first, then root, then other.
type Reasons []Reason

// PartialReasons returns the causes of a partial status record from its
// standard fields: termination, source_errors, the source_issues that lose
// evidence, the issues not in the sample, the _errors and _skipped counters
// above 0, evidence_partial_emitted above 0, and stderr_truncated. It accepts the data of a record before and
// after a JSON round trip.
func PartialReasons(data map[string]any) Reasons {
	var reasons Reasons
	if termination, ok := data["termination"].(string); ok && termination != TerminationCompleted {
		reasons = append(reasons, Reason{Cause: CauseOther, Source: "termination", Text: termination})
	}

	sourceErrors := stringMap(data["source_errors"])
	for _, source := range slices.Sorted(maps.Keys(sourceErrors)) {
		text := sourceErrors[source]
		reason := Reason{Cause: causeOf(text), Source: source, Text: text}
		if filepath.IsAbs(source) {
			reason.Path = source // a file or directory source (R3)
		}
		reasons = append(reasons, reason)
	}

	issues := issueList(data["source_issues"])
	for _, issue := range issues {
		if IssueKeepsEvidence(issue.Kind) {
			continue
		}
		reasons = append(reasons, Reason{Cause: causeOf(issue.Error), Source: issue.Kind, Path: issue.Path, Text: issue.Error})
	}
	if count, ok := integerValue(data["source_issue_count"]); ok && count > int64(len(issues)) {
		reasons = append(reasons, Reason{Cause: CauseOther, Source: "source_issues", Text: fmt.Sprintf("%d not listed", count-int64(len(issues)))})
	}

	for _, key := range slices.Sorted(maps.Keys(data)) {
		if !strings.HasSuffix(key, "_errors") && !strings.HasSuffix(key, "_skipped") && key != EvidencePartialCounter {
			continue
		}
		if n, ok := integerValue(data[key]); ok && n > 0 {
			reasons = append(reasons, Reason{Cause: CauseOther, Source: key, Text: integerText(data[key], n)})
		}
	}

	if data["stderr_truncated"] == true {
		reasons = append(reasons, Reason{Cause: CauseOther, Source: "stderr_truncated", Text: "stderr truncated"})
	}

	slices.SortStableFunc(reasons, func(a, b Reason) int { return causeRank(a.Cause) - causeRank(b.Cause) })
	return reasons
}

func causeOf(text string) string {
	lower := strings.ToLower(text)
	switch {
	case strings.Contains(lower, "operation not permitted"):
		return CausePrivacy
	case strings.Contains(lower, "permission denied"):
		return CauseRoot
	default:
		return CauseOther
	}
}

func causeRank(cause string) int {
	switch cause {
	case CausePrivacy:
		return 0
	case CauseRoot:
		return 1
	default:
		return 2
	}
}

// stringMap reads source_errors as map[string]string or map[string]any.
func stringMap(v any) map[string]string {
	switch m := v.(type) {
	case map[string]string:
		return m
	case map[string]any:
		out := make(map[string]string, len(m))
		for k, value := range m {
			if text, ok := value.(string); ok {
				out[k] = text
			} else {
				out[k] = fmt.Sprint(value)
			}
		}
		return out
	default:
		return nil
	}
}

// issueList reads source_issues as []map[string]any, []map[string]string or
// []any of maps.
func issueList(v any) []Issue {
	var entries []map[string]any
	switch list := v.(type) {
	case []map[string]any:
		entries = list
	case []map[string]string:
		for _, m := range list {
			entry := make(map[string]any, len(m))
			for k, value := range m {
				entry[k] = value
			}
			entries = append(entries, entry)
		}
	case []any:
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				entries = append(entries, m)
			}
		}
	}
	issues := make([]Issue, 0, len(entries))
	for _, entry := range entries {
		text := func(key string) string {
			s, _ := entry[key].(string)
			return s
		}
		issues = append(issues, Issue{Kind: text("kind"), Path: text("path"), Error: text("error"), Account: text("account")})
	}
	return issues
}

// integerText gives the decimal text of the integer v. n is
// integerValue(v). The text of an unsigned value above math.MaxInt64 stays
// exact.
func integerText(v any, n int64) string {
	if num, ok := v.(json.Number); ok {
		return num.String()
	}
	if v != nil {
		if rv := reflect.ValueOf(v); rv.CanUint() {
			return strconv.FormatUint(rv.Uint(), 10)
		}
	}
	return strconv.FormatInt(n, 10)
}

// integerValue reads an integer from Go integer types, a whole float64 or a
// json.Number. An unsigned value above math.MaxInt64 becomes math.MaxInt64,
// so it stays positive.
func integerValue(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if n == float64(int64(n)) {
			return int64(n), true
		}
		return 0, false
	case float32:
		if n == float32(int64(n)) {
			return int64(n), true
		}
		return 0, false
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
		if _, err := strconv.ParseUint(n.String(), 10, 64); err == nil {
			return math.MaxInt64, true
		}
		return 0, false
	case nil:
		return 0, false
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return rv.Int(), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return int64(min(rv.Uint(), math.MaxInt64)), true
	default:
		return 0, false
	}
}
