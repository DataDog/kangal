// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"context"
	"crypto/sha1" // #nosec G505 -- SHA-1 is the required forensic output contract.
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/recordcap"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

// sudo_history collects sudo command usage from the shared Unified Log
// source's sudo-command interest: the invocation may use a sudo-only
// predicate, a combined focused predicate, or an All query. Unified Log
// retention is bounded, so the absence of sudo evidence is never proof that
// a command was not run with sudo.
//
// The module emits one record per sudo notice and per continuation line.
// Split notices are reassembled from their "(command continued)" parts;
// rejection and error notices and exit events are emitted under their own
// evidence kinds. Each record keeps command_path, command_path_resolved,
// command_path_decoded, username (the acting user) and the log time, so an
// analyst can join the records with other evidence at query time.
const (
	sudoHistoryModuleName = "sudo_history"
	sudoHistoryCategory   = "execution"
)

// sudo log-format constants, from sudo's event log writer
// (lib/eventlog/eventlog.c, v1.9.17p2). sudo splits a notice longer than
// syslog_maxlen into an initial "%8s : %s" part and "%8s : (command
// continued) %s" parts. Each part breaks at the last space that fits,
// dropping the spaces at the break, or exactly at the budget when no space
// fits. A part that fills its budget is ambiguous: sudo can also drop spaces
// that follow a word ending exactly at the budget.
const (
	// sudoContinuationMarker starts the body of a continuation part. The
	// orchestration prefilter matches "(command continued)" independently
	// and must stay a superset of what this module recognizes.
	sudoContinuationMarker = "(command continued) "
	// sudoSyslogMaxLen is sudo's default syslog_maxlen (MAXSYSLOGLEN).
	sudoSyslogMaxLen = 960
	// sudoImagePath is the only process image that the module accepts as
	// sudo: a binary named sudo elsewhere can log sudo-format lines. Other
	// images are marked process_image_unverified.
	sudoImagePath = "/usr/bin/sudo"
	// sudoContinuationWindow bounds the log-time gap between parts of one
	// split notice; sudo emits them back to back.
	sudoContinuationWindow = 2 * time.Second
	// sudoMaxPendingNotices bounds the notices held for continuation parts.
	sudoMaxPendingNotices = 32
	// sudoMaxReassembledBytes bounds the retained reassembled message, from
	// which a record's command and argv are derived.
	sudoMaxReassembledBytes = 128 << 10
	// sudoMaxFragmentJoins bounds the retained per-boundary join marks of
	// one notice; later marks are counted, not kept.
	sudoMaxFragmentJoins = 1024
	// sudoMaxTrackedExecutions bounds the per-process execution digests kept
	// to corroborate exit events.
	sudoMaxTrackedExecutions = 1024
	// sudoRawLineChunkBytes is the raw bytes one evidence_chunk record
	// carries (the BOUNDS chunk size).
	sudoRawLineChunkBytes = 192 << 10
)

var (
	// sudoPathRE matches the initial non-space token of a COMMAND value.
	sudoPathRE = regexp.MustCompile(`^[^ ]+`)
	// sudoFieldKeyRE matches the KEY= prefix of one sudo log field.
	sudoFieldKeyRE = regexp.MustCompile(`^[A-Z]+=`)
	// sudoExitTrailerRE matches the SIGNAL and EXIT fields that sudo
	// appends after COMMAND on exit events (log_exit_status).
	sudoExitTrailerRE = regexp.MustCompile(`(?: ; SIGNAL=([A-Z0-9]+))?(?: ; EXIT=(-?[0-9]+))?$`)
)

type sudoHistoryModule struct{}

func (sudoHistoryModule) Name() string { return sudoHistoryModuleName }
func (sudoHistoryModule) Description() string {
	return "Collect sudo command usage from the Unified Log: executions, rejection and error notices, exit events, and reassembled long commands."
}
func (sudoHistoryModule) Category() string { return sudoHistoryCategory }

func (sudoHistoryModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{
		UnifiedLog: []collection.UnifiedLogInterest{
			collection.UnifiedLogInterestSudoCommands,
		},
	}
}

func init() { registry.Register(sudoHistoryModule{}) }

// Compile-time interface verification.
var _ registry.Module = sudoHistoryModule{}

// sudoHistoryUsage is one parsed sudo notice: a command execution, a
// reason-prefixed rejection or error notice, or an exit event.
type sudoHistoryUsage struct {
	actingUser  string
	tty         string
	cwd         string
	targetUser  string
	command     string
	commandPath string
	argv        string
	// reason is the text sudo puts before the fields of rejection and error
	// notices ("user NOT in sudoers", "3 incorrect password attempts").
	reason string
	// fields holds every KEY=value field except COMMAND.
	fields map[string]string
	// duplicates lists field keys that repeated; only the first is kept.
	duplicates []string
	// ambiguous marks a notice whose field boundaries are uncertain: a
	// repeated key, or more than one " COMMAND=" in the message.
	// A value an attacker chose (a working directory, ENV) can forge such
	// boundaries, so the command path of an ambiguous notice is not reliable.
	ambiguous bool
	// trailer is the SIGNAL/EXIT suffix when the command ends like an exit
	// event; it is applied only when corroborated.
	trailer *sudoExitTrailer
	// exitEvent marks a corroborated log_exit_status notice.
	exitEvent bool
	// exitTrailerAmbiguous marks an execution whose command ends like an
	// exit event that no accept notice corroborated: either arguments, or
	// an exit whose accept is no longer retained.
	exitTrailerAmbiguous bool
	// commandPathDecoded is commandPath with sudo's "#0nn" escapes
	// decoded, set only when decoding changes it.
	commandPathDecoded string
	// commandPathResolved is a relative command path joined to the logged
	// working directory.
	commandPathResolved string
	// cwdBoundaryUncertain marks a relative command that is not resolved
	// because a field other than USER follows PWD: an unescaped working
	// directory can hold " ; KEY=" and forge that field.
	cwdBoundaryUncertain bool
	// afterPWD lists the field keys parsed after PWD, in order.
	afterPWD []string
	// imagePath is the emitting process image; a binary named sudo
	// elsewhere can log sudo-format lines.
	imagePath string
	eventTime time.Time
	timeKnown bool
}

// sudoExitTrailer is the SIGNAL/EXIT suffix of an exit-event-shaped
// notice; command is the command line without it.
type sudoExitTrailer struct {
	command string
	fields  map[string]string
}

// applyExitTrailer turns a corroborated exit-shaped notice into an exit
// event: the suffix leaves the command and becomes SIGNAL/EXIT fields.
func (u *sudoHistoryUsage) applyExitTrailer() {
	u.command = u.trailer.command
	maps.Copy(u.fields, u.trailer.fields)
	u.exitEvent = true
	// The path token is unchanged (corroboration matched an execution with
	// a parsed path); argv loses the suffix.
	_ = u.splitCommand()
}

// matchPath is the command path used to resolve a relative path: decoded when sudo escaped it.
func (u sudoHistoryUsage) matchPath() string {
	if u.commandPathDecoded != "" {
		return u.commandPathDecoded
	}
	return u.commandPath
}

// sudoHasDotDot reports whether a path has a ".." component. Cleaning one
// lexically can cross a symlink: with link -> /opt/child, link/../tool
// names /opt/tool, not the tool beside link. The module never resolves
// links in a logged path, so such a path is never resolved.
func sudoHasDotDot(path string) bool {
	return slices.Contains(strings.Split(path, "/"), "..")
}

// sudoHistoryStats carries the counters and retained source metadata emitted
// on the terminal status record.
type sudoHistoryStats struct {
	sudoRouted    int // routed source lines; gap controls are not counted
	sudoEmitted   int
	sudoMalformed int // malformed lines with the complete raw line
	// sudoMalformedTruncated counts malformed lines that keep only a
	// prefix of the raw line.
	sudoMalformedTruncated int
	sudoUnparseable        int // parse errors; the record keeps the raw message
	sudoGaps               int // gap controls: undecodable lines the provider withheld
	sudoNotices            int
	sudoExits              int
	sudoContinuations      int
	sudoOrphans            int
	sudoReassembled        int
	sudoPendingBound       int
	logQuery               collection.UnifiedLogQuery
	logQuerySet            bool
	logSummary             collection.UnifiedLogSummary
	logSummarySet          bool
	sourceErrors           map[string]string // source name -> error text of a source without a collection_error record
	recordsEmitted         int               // records the sink accepted; it keeps evidence IDs unique
}

// noteSourceError records one failed source in the status record's
// source_errors map.
func (s *sudoHistoryStats) noteSourceError(source, msg string) {
	if s.sourceErrors == nil {
		s.sourceErrors = map[string]string{}
	}
	s.sourceErrors[source] = msg
}

// Stream implements the registry.Module streaming contract. It consumes the
// focused sudo Unified Log interest (emitting one record per sudo notice and
// continuation line) and exactly one terminal collection_status record on
// every exit where the callback remains usable.
//
// Error contract (finalize): a callback error stops the stream immediately
// without further callbacks and is returned as is; after cancellation the
// cause is returned, after at most one best-effort status emission; a
// source-terminal unified-log failure is recorded only in the status
// record's source_errors; a Consume handle error fails the run and is
// returned.
func (m sudoHistoryModule) Stream(ctx context.Context, run *collection.Run, sink func(types.Record) error) error {
	snapshot := run.Snapshot()
	collectedAt := snapshot.StartedAt().UTC()
	// The data records use the snapshot start as their collected time, so
	// the status uses the same time.
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      sudoHistoryModuleName,
		Category:    sudoHistoryCategory,
		Hostname:    snapshot.Hostname(),
		CollectedAt: collectedAt,
		SourcePath:  sudoRecordSourcePath,
	}, sink)
	stats := &sudoHistoryStats{}
	// The Status counts every record the sink accepts, and it counts the
	// records with evidence_partial: true. A rejection is typed so that
	// per-item fail-open handling cannot swallow it (ACQ-8).
	fn := func(rec types.Record) error {
		if err := st.Emit(rec); err != nil {
			return &sudoCallbackError{err: err}
		}
		stats.recordsEmitted++
		return nil
	}
	finalize := func(err error) error { return m.finalize(ctx, st, stats, err) }
	log.Debug().Msg("sudo_history: the collection started")

	handle, err := run.UnifiedLog(m.Name())
	if err != nil {
		stats.noteSourceError("unified_log", "acquire: "+err.Error())
		return finalize(fmt.Errorf("acquire: %w", err))
	}

	consumeErr := m.consumeSudoLog(ctx, handle, collectedAt, snapshot, stats, fn)
	log.Debug().
		Int("sudo_routed", stats.sudoRouted).
		Int("sudo_emitted", stats.sudoEmitted).
		Int("sudo_malformed", stats.sudoMalformed).
		Int("sudo_unparseable", stats.sudoUnparseable).
		Msg("sudo_history: the sudo log stream ended")

	if consumeErr != nil && consumeErr.isCallback {
		// Any callback rejection ends streaming, including after cancellation.
		return finalize(consumeErr)
	}
	if consumeErr != nil && !collection.CancelledFailure(ctx, consumeErr.err) {
		if !stats.logSummarySet {
			// Consume itself returned the error, so it is this module's own
			// handle error (a released or reused handle), returned (OUT-7).
			stats.noteSourceError("unified_log", "consume: "+consumeErr.Error())
			return finalize(fmt.Errorf("consume: %w", consumeErr.err))
		}
		// A provider failure (the summary's failed phase) is a failed source,
		// recorded only in the status record (OUT-7): AddUnifiedLogSummary
		// writes it to source_errors["unified_log"] as "<phase>: <error>".
		// The shared worker owns the typed infrastructure error. Cancellation
		// itself is never a source failure.
		log.Debug().Err(consumeErr).Msg("sudo_history: the sudo log source failed")
	}
	log.Debug().Int("sudo_emitted", stats.sudoEmitted).Msg("sudo_history: the collection finished")
	return finalize(nil)
}

// sudoCallbackError marks a sink rejection so per-item fail-open handling
// cannot swallow it (ACQ-8). It wraps the *collection.SinkError of the
// Status, so Finish knows it.
type sudoCallbackError struct{ err error }

func (e *sudoCallbackError) Error() string { return e.err.Error() }
func (e *sudoCallbackError) Unwrap() error { return e.err }

// finalize owns every exit path (OUT-4). It writes the module fields to st
// and lets Finish write the one status record. After a sink rejection,
// Finish does not call the sink again.
func (sudoHistoryModule) finalize(ctx context.Context, st *collection.Status, stats *sudoHistoryStats, err error) error {
	if ctx.Err() != nil {
		log.Debug().Err(context.Cause(ctx)).Msg("sudo_history: the collection was interrupted")
	}
	addSudoHistoryStatus(st, stats)
	return st.Finish(ctx, err)
}

// addSudoHistoryStatus writes the module counters, the Unified Log query and
// provider summary, and the failed sources without a collection_error record
// to st (OUT-4). Emit counts the records with evidence_partial: true. Finish
// keeps the record under the output limit.
func addSudoHistoryStatus(st *collection.Status, stats *sudoHistoryStats) {
	for counter, n := range map[string]int{
		"sudo_routed_count":                stats.sudoRouted,
		"sudo_commands_emitted":            stats.sudoEmitted,
		"sudo_malformed_emitted":           stats.sudoMalformed,
		"sudo_malformed_truncated_skipped": stats.sudoMalformedTruncated,
		"sudo_unparsed_count":              stats.sudoUnparseable,
		"sudo_gap_errors":                  stats.sudoGaps,
		"sudo_notices_emitted":             stats.sudoNotices,
		"sudo_exits_emitted":               stats.sudoExits,
		"sudo_attached_count":              stats.sudoContinuations,
		"sudo_orphaned_count":              stats.sudoOrphans,
		"sudo_reassembled_count":           stats.sudoReassembled,
		"sudo_pending_bound_count":         stats.sudoPendingBound,
	} {
		st.Add(counter, n)
	}
	switch {
	case stats.logSummarySet:
		// OUT-4 Unified Log keys, only when Consume returned the terminal
		// summary. A failed phase goes to source_errors (OUT-7).
		st.AddUnifiedLogSummary(stats.logQuery, stats.logSummary)
	case stats.logQuerySet:
		// The query keys without a summary. A combined query serves several
		// interests; query_scope lists them in interest order, joined by ",".
		query := stats.logQuery
		scopes := make([]string, 0, len(query.Scopes))
		for _, interest := range query.Scopes {
			scopes = append(scopes, interest.String())
		}
		if len(scopes) == 0 && query.Scope != 0 {
			scopes = append(scopes, query.Scope.String())
		}
		st.Set("query_scope", strings.Join(scopes, ","))
		st.Set("query_end", query.End.UTC().Format(time.RFC3339Nano))
		st.Set("invocation", query.Invocation)
	}
	// The Unified Log has no collection_error record: a failure is recorded
	// only here.
	for _, source := range slices.Sorted(maps.Keys(stats.sourceErrors)) {
		st.SourceError(source, stats.sourceErrors[source])
	}
}

// sudoConsumeError distinguishes callback aborts (stop the stream) from the
// other consume errors: the cancellation, a handle error (returned), and a
// provider failure from the summary (recorded in the status record).
type sudoConsumeError struct {
	err        error
	isCallback bool
}

func (e *sudoConsumeError) Error() string { return e.err.Error() }
func (e *sudoConsumeError) Unwrap() error { return e.err }

// consumeSudoLog drains the pre-registered focused sudo Unified Log queue and
// retains the query and terminal summary for the status record.
func (m sudoHistoryModule) consumeSudoLog(
	ctx context.Context,
	handle collection.UnifiedLogHandle,
	collectedAt time.Time,
	snapshot collection.Snapshot,
	stats *sudoHistoryStats,
	fn func(types.Record) error,
) *sudoConsumeError {
	stats.logQuery = handle.Query()
	stats.logQuerySet = true
	consumer := newSudoLogConsumer(collectedAt, snapshot, stats, fn)
	var callbackErr error
	summary, consumeErr := handle.Consume(ctx, func(item collection.UnifiedLogItem) error {
		if ctx.Err() != nil {
			return context.Cause(ctx) // not a callback rejection
		}
		// A gap control is not a routed source line.
		if item.Kind() != collection.UnifiedLogItemGap {
			stats.sudoRouted++
		}
		if err := consumer.handle(item); err != nil {
			callbackErr = err
			return err
		}
		return nil
	})
	stats.logSummary = summary
	// A failed or cancelled Consume has no terminal summary; the zero value
	// must not be published as one.
	stats.logSummarySet = consumeErr == nil
	if callbackErr == nil {
		// Held notices are completed once the source ends, fails, or is
		// cancelled; they captured their line evidence while the provider's
		// items were valid. After a cancellation the flush is best effort:
		// any callback rejection stops streaming without a later status
		// attempt.
		// A failed or cancelled source may have lost a held notice's
		// continuation (and its real COMMAND=), so such notices are marked
		// like any notice held across a gap (parse_ambiguous).
		if ctx.Err() != nil || collection.UnifiedLogFailure(summary, consumeErr) != nil {
			consumer.suspectGap()
		}
		callbackErr = consumer.flushAll(sudoCompletedSourceEnd)
	}
	if callbackErr != nil {
		if consumeErr != nil && !errors.Is(callbackErr, consumeErr) {
			log.Debug().Err(consumeErr).Msg("sudo_history: the sudo log source also failed before the callback error")
		}
		return &sudoConsumeError{err: callbackErr, isCallback: true}
	}
	if consumeErr != nil {
		// The cancellation and handle errors both flow through here; Stream
		// separates them via context.Cause.
		return &sudoConsumeError{err: consumeErr, isCallback: false}
	}
	if ctx.Err() == nil {
		// The provider delivers a source failure inside the summary with a
		// nil error; it is still a failed source, not an empty window.
		if failure := collection.UnifiedLogFailure(summary, nil); failure != nil {
			return &sudoConsumeError{err: failure, isCallback: false}
		}
	}
	return nil
}

// Reasons a held notice was completed, recorded as reassembly_completed_by.
const (
	sudoCompletedNextNotice   = "next_notice"
	sudoCompletedWindowGap    = "window_gap"
	sudoCompletedPendingBound = "pending_bound"
	sudoCompletedSourceEnd    = "source_end"
)

// sudoLogConsumer turns routed sudo log items into records. sudo splits a
// long notice into an initial part and "(command continued)" parts, so a
// notice from an identified process is held until its parts have arrived:
// the next notice from the same process, a log-time gap beyond
// sudoContinuationWindow, the pending bound, or the end of the source
// completes it. Every continuation line is also emitted as its own record,
// so reassembly never replaces source evidence.
type sudoLogConsumer struct {
	collectedAt time.Time
	snapshot    collection.Snapshot
	stats       *sudoHistoryStats
	fn          func(types.Record) error
	pending     []*sudoPendingNotice // arrival order
	// evicted remembers, for one continuation window, the processes whose
	// held notice was completed early at the pending bound, so their late
	// parts are labeled accurately.
	evicted map[string]time.Time
	// executed holds the SHA-256 of the latest execution command per
	// process (bounded, oldest first out) to corroborate exit events.
	executed      map[string][sha256.Size]byte
	executedOrder []string
}

func newSudoLogConsumer(collectedAt time.Time, snapshot collection.Snapshot, stats *sudoHistoryStats, fn func(types.Record) error) *sudoLogConsumer {
	return &sudoLogConsumer{
		collectedAt: collectedAt,
		snapshot:    snapshot,
		stats:       stats,
		fn:          fn,
		evicted:     map[string]time.Time{},
		executed:    map[string][sha256.Size]byte{},
	}
}

// sudoLine is one routed line's evidence, captured while the provider's item
// is valid: the decoded fields, the raw-line evidence, and the log time.
type sudoLine struct {
	fields    map[string]any
	raw       map[string]any
	eventTime time.Time
	timeKnown bool
}

func (c *sudoLogConsumer) capture(item collection.UnifiedLogItem) sudoLine {
	fields := item.Fields()
	eventTime, timeKnown := sudoEventTime(fields, c.collectedAt)
	return sudoLine{fields: fields, raw: sudoRawEvidence(item), eventTime: eventTime, timeKnown: timeKnown}
}

func (l sudoLine) message() string {
	message, _ := l.fields["eventMessage"].(string)
	return message
}

// sudoPendingNotice is one notice held for its continuation parts.
type sudoPendingNotice struct {
	key          string // boot UUID and process ID of the emitting sudo
	actingUser   string // every part of one notice repeats it
	line         sudoLine
	message      strings.Builder // reassembled message, bounded
	digest       hash.Hash       // SHA-256 over the complete reassembled message
	length       int             // complete reassembled length
	truncated    bool
	gapSuspected bool // a positional undecodable (malformed) line or gap control arrived while the notice was held, or it was completed at a failed or cancelled source end
	fragments    int
	joins        []string // per part boundary: "space" or "unknown", the first sudoMaxFragmentJoins
	joinsOmitted int      // part boundaries past sudoMaxFragmentJoins
	unknownJoin  bool     // some part boundary has a join that is not known
	unknownAt    int      // message offset of the latest such boundary
	lastBody     int      // body length of the latest part
	last         time.Time
	lastKnown    bool
}

// appendText adds reassembled text. The retained message is always a prefix
// of the complete message, at most sudoMaxReassembledBytes long and cut on a
// rune boundary; the length and digest cover everything.
func (p *sudoPendingNotice) appendText(s string) {
	p.digest.Write([]byte(s)) // hash.Hash writes never fail
	p.length += len(s)
	if p.truncated {
		return
	}
	if room := sudoMaxReassembledBytes - p.message.Len(); len(s) > room {
		for room > 0 && !utf8.RuneStart(s[room]) {
			room--
		}
		s, p.truncated = s[:room], true
	}
	p.message.WriteString(s)
}

// handle processes one routed item: malformed lines are emitted at once,
// continuation parts attach to the held notice of their process, and other
// notices are held (or, without process identity, emitted as logged).
func (c *sudoLogConsumer) handle(item collection.UnifiedLogItem) error {
	switch item.Kind() {
	case collection.UnifiedLogItemMalformed:
		// An undecodable line may be a lost part of a held notice, so it marks
		// the held notices as possibly incomplete.
		c.suspectGap()
		return c.emitMalformed(item)
	case collection.UnifiedLogItemGap:
		// The provider withheld an undecodable line here (a broad source
		// cannot attribute it); it may still be a lost part of a held notice. The control has no evidence to emit; it is
		// counted, and the run is partial.
		c.stats.sudoGaps++
		c.suspectGap()
		return nil
	case collection.UnifiedLogItemEntry:
	default:
		// Trailers carry no sudo evidence.
		return nil
	}

	line := c.capture(item)
	if err := c.flushStale(line.eventTime, line.timeKnown); err != nil {
		return err
	}
	message := line.message()
	key := sudoProcessKey(line.fields)
	actingUser, body, _ := strings.Cut(message, " : ")
	actingUser = strings.TrimSpace(actingUser)
	if text, ok := strings.CutPrefix(body, sudoContinuationMarker); ok {
		return c.attach(line, key, actingUser, text)
	}
	if key == "" {
		// Without process identity no continuation part can be attributed
		// to this notice; it is complete as logged.
		return c.emitNotice(line, message, nil, "")
	}
	if i := c.find(key); i >= 0 {
		if err := c.flush(i, sudoCompletedNextNotice); err != nil {
			return err
		}
	}
	if len(c.pending) >= sudoMaxPendingNotices {
		if err := c.flush(0, sudoCompletedPendingBound); err != nil {
			return err
		}
	}
	delete(c.evicted, key)
	p := &sudoPendingNotice{
		key: key, actingUser: actingUser, line: line, digest: sha256.New(),
		fragments: 1, lastBody: len(body), last: line.eventTime, lastKnown: line.timeKnown,
	}
	p.appendText(message)
	c.pending = append(c.pending, p)
	return nil
}

// suspectGap marks every held notice as possibly missing a part.
func (c *sudoLogConsumer) suspectGap() {
	for _, p := range c.pending {
		p.gapSuspected = true
	}
}

// attach adds one "(command continued)" part to the held notice of the same
// process, or emits it as an orphan with the reason none applies.
func (c *sudoLogConsumer) attach(line sudoLine, key, actingUser, text string) error {
	i := c.find(key)
	switch {
	case key == "":
		return c.emitOrphan(line, actingUser, text, "the log entry has no process identity")
	case i < 0:
		reason := "the module holds no sudo notice from the same process within the continuation window"
		if _, ok := c.evicted[key]; ok {
			reason = "the held notice of the same process was completed early at the pending bound"
		}
		return c.emitOrphan(line, actingUser, text, reason)
	case c.pending[i].actingUser != actingUser:
		return c.emitOrphan(line, actingUser, text, "the continuation user differs from the user of the held notice of the same process")
	}
	p := c.pending[i]
	// sudo drops the spaces at a break. A part that filled its budget was
	// cut mid-word, or it ended a word exactly at the budget and sudo
	// dropped the spaces that followed. The two look the same, so the text
	// is joined without a space and the notice is marked ambiguous (parse_ambiguous).
	join := "space"
	if p.lastBody >= sudoFragmentBudget(p.actingUser, p.fragments > 1) {
		join = "unknown"
		p.unknownJoin, p.unknownAt = true, p.length
	} else {
		p.appendText(" ")
	}
	p.appendText(text)
	if len(p.joins) < sudoMaxFragmentJoins {
		p.joins = append(p.joins, join)
	} else {
		p.joinsOmitted++
	}
	p.fragments++
	p.lastBody = len(text)
	p.last, p.lastKnown = line.eventTime, line.timeKnown
	c.stats.sudoContinuations++
	return c.emitContinuation(line, actingUser, text, p, "")
}

// flushStale completes held notices whose latest part is older than the
// continuation window at the current item's log time, and forgets pending
// bound evictions of the same age.
func (c *sudoLogConsumer) flushStale(at time.Time, known bool) error {
	if !known {
		return nil
	}
	for key, last := range c.evicted {
		if at.Sub(last) > sudoContinuationWindow {
			delete(c.evicted, key)
		}
	}
	// flush(i) removes entry i, so i only advances past kept entries.
	for i := 0; i < len(c.pending); {
		if p := c.pending[i]; p.lastKnown && at.Sub(p.last) > sudoContinuationWindow {
			if err := c.flush(i, sudoCompletedWindowGap); err != nil {
				return err
			}
			continue
		}
		i++
	}
	return nil
}

// find returns the index of the held notice of one process, or -1.
func (c *sudoLogConsumer) find(key string) int {
	return slices.IndexFunc(c.pending, func(p *sudoPendingNotice) bool { return p.key == key })
}

// flush completes and emits one held notice.
func (c *sudoLogConsumer) flush(i int, completedBy string) error {
	p := c.pending[i]
	c.pending = slices.Delete(c.pending, i, i+1)
	if completedBy == sudoCompletedPendingBound {
		c.stats.sudoPendingBound++
		log.Debug().Str("source", "unified_log").Int("pending_bound", sudoMaxPendingNotices).Msg("sudo_history: the pending bound completed the oldest held sudo notice early")
		if len(c.evicted) >= sudoMaxPendingNotices {
			clear(c.evicted)
		}
		c.evicted[p.key] = p.last
	}
	return c.emitNotice(p.line, p.message.String(), p, completedBy)
}

// flushAll completes every held notice in arrival order.
func (c *sudoLogConsumer) flushAll(completedBy string) error {
	for len(c.pending) > 0 {
		if err := c.flush(0, completedBy); err != nil {
			return err
		}
	}
	return nil
}

// rememberExecution records the latest execution command of one process.
func (c *sudoLogConsumer) rememberExecution(key, command string) {
	if key == "" {
		return
	}
	if _, exists := c.executed[key]; !exists {
		if len(c.executedOrder) >= sudoMaxTrackedExecutions {
			delete(c.executed, c.executedOrder[0])
			c.executedOrder = c.executedOrder[1:]
		}
		c.executedOrder = append(c.executedOrder, key)
	}
	c.executed[key] = sha256.Sum256([]byte(command))
}

// corroboratesExit reports whether the same process already logged an
// execution of exactly this command. sudo logs an exit event after the
// command's accept notice, from the same process; an exit-shaped suffix on a
// notice without that accept may be command-line arguments instead.
func (c *sudoLogConsumer) corroboratesExit(key, command string) bool {
	sum, ok := c.executed[key]
	return ok && sum == sha256.Sum256([]byte(command))
}

// emitMalformed emits a source line the provider could not decode. The
// record keeps the raw line, so it is not partial evidence (R4). Only a line
// that the provider cut to a prefix is partial.
func (c *sudoLogConsumer) emitMalformed(item collection.UnifiedLogItem) error {
	log.Debug().Str("source", "unified_log").Msg("sudo_history: a sudo log line is malformed, so the module emits its raw line")
	data := map[string]any{
		"evidence_kind": "sudo_log_line",
		"parse_error":   item.ParseError(),
	}
	if item.RawEvidence().Truncated {
		c.stats.sudoMalformedTruncated++
		data["evidence_partial"] = true
	} else {
		c.stats.sudoMalformed++
	}
	maps.Copy(data, sudoRawEvidence(item))
	rec := newSudoRecord(c.collectedAt, c.collectedAt,
		"collection_time (malformed unified log line)", sudoRecordSourcePath, c.snapshot.Hostname(), "",
		data)
	return c.emit(rec)
}

// emitNotice parses one complete notice (message is the reassembled text
// when p holds continuation parts) and emits its record. Rejection and
// error notices and corroborated exit events are emitted under their own
// evidence kinds.
func (c *sudoLogConsumer) emitNotice(line sudoLine, message string, p *sudoPendingNotice, completedBy string) error {
	usage, parseErr := parseSudoMessage(message)
	// The one-COMMAND rule holds only on a complete message: a notice cut at
	// the reassembly bound, held across a positional undecodable (malformed) line
	// or gap control, completed at a failed or cancelled source end, or forced out
	// by the pending bound may have lost the real COMMAND=, so its command
	// path is not reliable (parse_ambiguous).
	if p != nil && (p.truncated || p.gapSuspected || completedBy == sudoCompletedPendingBound) {
		usage.ambiguous = true
	}
	// An unknown join changes the command only when it falls inside the
	// COMMAND segment, or when a relative command is resolved against PWD.
	if p != nil && p.unknownJoin {
		cmdAt := strings.Index(message, "COMMAND=")
		if cmdAt < 0 || p.unknownAt > cmdAt || !filepath.IsAbs(usage.commandPath) {
			usage.ambiguous = true
		}
	}
	usage.eventTime, usage.timeKnown = line.eventTime, line.timeKnown
	usage.imagePath, _ = line.fields["processImagePath"].(string)
	key := sudoProcessKey(line.fields)
	exitEvent := parseErr == "" && usage.trailer != nil && c.corroboratesExit(key, usage.trailer.command)
	if exitEvent {
		usage.applyExitTrailer()
	}

	// The complete decoded object and bounded raw evidence are retained so
	// no source field or over-limit provenance is lost.
	data := map[string]any{
		"evidence_kind": "sudo_command",
		"acting_user":   usage.actingUser,
		"tty":           usage.tty,
		"cwd":           usage.cwd,
		"target_user":   usage.targetUser,
		"command":       usage.command,
		"command_path":  usage.commandPath,
		"argv":          usage.argv,
		"sudo_fields":   sudoFieldsMap(usage.fields),
		"raw_message":   line.message(),
		"log_fields":    maps.Clone(line.fields),
	}
	maps.Copy(data, line.raw)
	if usage.imagePath != "" {
		data["process_image_path"] = usage.imagePath
	}
	unverified := usage.imagePath != sudoImagePath
	if unverified {
		data["process_image_unverified"] = true
	}
	if usage.commandPathDecoded != "" {
		data["command_path_decoded"] = usage.commandPathDecoded
	}
	if usage.commandPathResolved != "" {
		data["command_path_resolved"] = usage.commandPathResolved
	}
	if usage.cwdBoundaryUncertain {
		data["cwd_boundary_uncertain"] = true
	}
	if usage.reason != "" {
		data["notice_reason"] = usage.reason
	}
	if usage.trailer != nil && !exitEvent {
		// Kept as an execution with the untrimmed command: the suffix may
		// be arguments, and no accept notice from this process matches.
		usage.exitTrailerAmbiguous = true
		data["exit_trailer_ambiguous"] = true
	}
	if usage.ambiguous {
		data["parse_ambiguous"] = true
		if len(usage.duplicates) > 0 {
			data["sudo_fields_duplicates"] = slices.Clone(usage.duplicates)
		}
	}
	if p != nil {
		data["reassembly_completed_by"] = completedBy
		if p.fragments > 1 || p.truncated {
			data["command_reassembled"] = p.fragments > 1
			data["command_fragments"] = p.fragments
			data["command_fragment_joins"] = p.joins
			if p.joinsOmitted > 0 {
				data["command_fragment_joins_omitted"] = p.joinsOmitted
			}
			data["reassembled_message_length"] = p.length
			data["reassembled_message_sha256"] = hex.EncodeToString(p.digest.Sum(nil))
			data["reassembled_message_truncated"] = p.truncated
		}
		if p.fragments > 1 {
			c.stats.sudoReassembled++
		}
		// A suspected gap (a positional undecodable (malformed) line or gap
		// control, or a failed or cancelled source end) is named only on a
		// notice that was reassembled; a single-part notice is marked
		// ambiguous above. Either may have lost a part, as may a notice
		// completed early at the pending bound, so each is partial evidence.
		if p.gapSuspected && p.fragments > 1 {
			data["reassembly_gap_suspected"] = true
		}
		if p.truncated || p.gapSuspected || completedBy == sudoCompletedPendingBound {
			data["evidence_partial"] = true
		}
		log.Debug().Str("source", "unified_log").Int("fragments", p.fragments).Int("length", p.length).
			Bool("truncated", p.truncated).Str("completed_by", completedBy).Msg("sudo_history: a held sudo notice is complete")
	}

	eventDesc := "unified log entry timestamp (sudo command execution)"
	if parseErr != "" {
		// Present but unparseable: emit the record with the parse error and
		// the complete message; never drop it. The record keeps the raw
		// message, so the parse error alone does not make the evidence
		// partial (R4). A cut raw line does.
		log.Debug().Str("source", "unified_log").Str("parse_error", parseErr).Msg("sudo_history: the module cannot parse a sudo notice, so it emits the raw message with the parse error")
		if truncated, _ := line.raw["raw_line_truncated"].(bool); truncated {
			data["evidence_partial"] = true
		}
		data["parse_error"] = parseErr
		if p != nil && p.fragments > 1 {
			data["reassembled_message"] = message
		}
	}
	switch {
	case parseErr != "" && usage.reason != "":
		// A rejection or error notice whose fields did not parse is still a
		// notice, never an execution.
		c.stats.sudoNotices++
		data["evidence_kind"] = "sudo_notice"
		eventDesc = "unified log entry timestamp (sudo rejection or error notice, not an execution)"
	case parseErr != "":
		c.stats.sudoUnparseable++
		c.stats.sudoEmitted++
		eventDesc = "unified log entry timestamp (unparsed sudo log entry)"
	case usage.reason != "":
		c.stats.sudoNotices++
		data["evidence_kind"] = "sudo_notice"
		eventDesc = "unified log entry timestamp (sudo rejection or error notice, not an execution)"
	case exitEvent:
		c.stats.sudoExits++
		// One sudo process logs one exit: retire its fingerprint so a
		// reused PID cannot corroborate a later exit-shaped command.
		delete(c.executed, key)
		c.executedOrder = slices.DeleteFunc(c.executedOrder, func(processKey string) bool { return processKey == key })
		data["evidence_kind"] = "sudo_command_exit"
		eventDesc = "unified log entry timestamp (sudo command exit, not a new execution)"
	default:
		c.stats.sudoEmitted++
		c.rememberExecution(key, usage.command)
	}
	if !line.timeKnown {
		eventDesc = "collection_time (log timestamp unknown)"
	}
	rec := newSudoRecord(c.collectedAt, line.eventTime,
		eventDesc, sudoRecordSourcePath, c.snapshot.Hostname(), usage.actingUser, data)
	return c.emit(rec)
}

// emitOrphan emits a continuation part that cannot be attached.
func (c *sudoLogConsumer) emitOrphan(line sudoLine, actingUser, text, reason string) error {
	c.stats.sudoOrphans++
	log.Debug().Str("source", "unified_log").Str("reason", reason).Msg("sudo_history: a sudo continuation line is an orphan, so the module emits a partial record")
	return c.emitContinuation(line, actingUser, text, nil, reason)
}

// emitContinuation emits one continuation line as source evidence: linked to
// its held notice when p is set, otherwise as an orphan with the reason.
func (c *sudoLogConsumer) emitContinuation(line sudoLine, actingUser, text string, p *sudoPendingNotice, orphanReason string) error {
	data := map[string]any{
		"evidence_kind":     "sudo_command_continuation",
		"acting_user":       actingUser,
		"continuation_text": text,
		"raw_message":       line.message(),
		"log_fields":        maps.Clone(line.fields),
		"orphan":            p == nil,
	}
	maps.Copy(data, line.raw)
	imagePath, _ := line.fields["processImagePath"].(string)
	if imagePath != "" {
		data["process_image_path"] = imagePath
	}
	if imagePath != sudoImagePath {
		data["process_image_unverified"] = true
	}
	if p != nil {
		continues := map[string]any{
			"boot_uuid":           p.line.fields["bootUUID"],
			"process_id":          p.line.fields["processID"],
			"first_fragment_time": nil,
		}
		if p.line.timeKnown {
			continues["first_fragment_time"] = p.line.eventTime.Format(time.RFC3339Nano)
		}
		data["fragment_index"] = p.fragments
		data["continues"] = continues
	} else {
		data["evidence_partial"] = true
		data["orphan_reason"] = orphanReason
	}
	eventDesc := "unified log entry timestamp (sudo command-line continuation part)"
	if !line.timeKnown {
		eventDesc = "collection_time (log timestamp unknown)"
	}
	rec := newSudoRecord(c.collectedAt, line.eventTime,
		eventDesc, sudoRecordSourcePath, c.snapshot.Hostname(), actingUser, data)
	return c.emit(rec)
}

// emit bounds one sudo record and emits it. A raw line that keeps the
// record over the guard leaves it and follows it in evidence_chunk records
// (OUT-6), so every retained byte is kept: the parent keeps the line's
// length and SHA-1, mirroring connected_devices' malformed-entry chunks.
func (c *sudoLogConsumer) emit(rec types.Record) error {
	var raw []byte
	if b64, _ := rec.Data["raw_line_base64"].(string); len(b64) > recordcap.PreviewBytes {
		if line, err := rec.JSONLine(); err == nil && len(line) > recordcap.MaxEncodedBytes {
			raw, _ = base64.StdEncoding.DecodeString(b64) // the module encoded it
			delete(rec.Data, "raw_line_base64")
			delete(rec.Data, "raw_line")
			rec.Data["evidence_chunked"] = true
			rec.Data["evidence_id"] = sudoSHA1Hex([]byte(fmt.Sprintf("unified_log|%d|%v", c.stats.recordsEmitted, rec.Data["raw_line_sha1"])))
			rec.Data["raw_line_chunk_count"] = (len(raw) + sudoRawLineChunkBytes - 1) / sudoRawLineChunkBytes
		}
	}
	recordcap.Cap(&rec, "log_fields", "sudo_fields")
	if err := c.fn(rec); err != nil || raw == nil {
		return err
	}
	count, _ := rec.Data["raw_line_chunk_count"].(int)
	for index := range count {
		start := index * sudoRawLineChunkBytes
		chunk := map[string]any{
			"record_kind":          "evidence_chunk",
			"evidence_chunked":     true,
			"evidence_id":          rec.Data["evidence_id"],
			"raw_line_chunk_index": index,
			"raw_line_chunk_count": count,
			"raw_line_base64":      base64.StdEncoding.EncodeToString(raw[start:min(start+sudoRawLineChunkBytes, len(raw))]),
		}
		if err := c.fn(newSudoRecord(c.collectedAt, rec.EventTime,
			rec.EventTimeDesc, rec.SourcePath, c.snapshot.Hostname(), rec.Username, chunk)); err != nil {
			return err
		}
	}
	return nil
}

// sudoFieldsMap converts parsed fields to the record representation.
func sudoFieldsMap(fields map[string]string) map[string]any {
	out := make(map[string]any, len(fields))
	for k, v := range fields {
		out[k] = v
	}
	return out
}

// sudoProcessKey identifies the emitting sudo process by boot UUID and
// process ID; it is empty when the entry carries no process ID.
func sudoProcessKey(fields map[string]any) string {
	pid, ok := fields["processID"]
	if !ok || pid == nil {
		return ""
	}
	boot, _ := fields["bootUUID"].(string)
	return boot + "/" + fmt.Sprint(pid)
}

// sudoFragmentBudget is the body length one syslog part may hold under the
// default syslog_maxlen. sudo subtracts its prefix with the unpadded user
// name: " : " for the initial part, " : (command continued) " afterwards.
func sudoFragmentBudget(actingUser string, continuation bool) int {
	prefix := len(" : ")
	if continuation {
		prefix += len(sudoContinuationMarker)
	}
	return sudoSyslogMaxLen - prefix - len(actingUser)
}

// sudoRawEvidence keeps the provider's raw line per OUT-6 while the item is
// valid: the retained bytes (the complete line, or the provider's prefix when
// it cut the line), with the complete line's length and SHA-1.
func sudoRawEvidence(item collection.UnifiedLogItem) map[string]any {
	raw := item.Raw()
	data := map[string]any{"raw_line_base64": base64.StdEncoding.EncodeToString(raw)}
	if utf8.Valid(raw) {
		data["raw_line"] = string(raw)
	}
	if info := item.RawEvidence(); info.Truncated {
		data["raw_line_truncated"] = true
		data["raw_line_original_length"] = info.OriginalLength
		data["raw_line_sha1"] = info.OriginalSHA1
		return data
	}
	data["raw_line_original_length"] = len(raw)
	data["raw_line_sha1"] = sudoSHA1Hex(raw)
	return data
}

// parseSudoMessage parses one sudo-format notice:
//
//	user : [reason[ : errstr] ; ]KEY=value ; ... ; COMMAND=path args[ ; SIGNAL=s][ ; EXIT=n]
//
// Fields are captured generically, so optional and version-specific fields
// (HOST, CHROOT, GROUP, TSID, ENV) never corrupt their neighbors; sudo omits
// fields that do not apply. Older sudo versions end ENV with a space instead
// of " ; ". The format is ambiguous when a value itself contains " ; KEY=":
// the first boundary wins, the notice is marked ambiguous when a key repeats
// or the message holds more than one " COMMAND=", and callers always retain the
// raw message. A command ending like an exit event (" ; SIGNAL=s",
// " ; EXIT=n") is recorded as a trailer but left in the command; only the
// caller can corroborate it. Malformed messages return the parse error; the
// caller emits them as partial evidence.
func parseSudoMessage(msg string) (sudoHistoryUsage, string) {
	var u sudoHistoryUsage
	actingUser, body, ok := strings.Cut(msg, " : ")
	if !ok {
		return u, "the module cannot parse the sudo eventMessage because it has no user separator"
	}
	u.actingUser = strings.TrimSpace(actingUser)
	u.fields = map[string]string{}
	if !sudoFieldKeyRE.MatchString(body) {
		// Rejection and error notices put their reason before the fields.
		end := sudoFieldBoundary(body)
		if end < 0 {
			return u, "the module cannot parse the sudo eventMessage because it has no COMMAND segment"
		}
		u.reason = body[:end]
		body = body[end+len(" ; "):]
	}
	haveCommand := false
	for body != "" {
		// Every iteration starts at a KEY= prefix.
		key, value, _ := strings.Cut(body, "=")
		if key == "COMMAND" {
			u.command, haveCommand = value, true
			break
		}
		end := sudoFieldBoundary(value)
		next := end + len(" ; ")
		if key == "ENV" {
			// The space-ended form can only occur inside this field, so
			// the boundary search stays within it.
			scan := value
			if end >= 0 {
				scan = value[:end]
			}
			if i := strings.Index(scan, " COMMAND="); i >= 0 {
				end, next = i, i+len(" ")
			}
		}
		if end < 0 {
			end, next = len(value), len(value)
		}
		if _, ok := u.fields["PWD"]; ok {
			u.afterPWD = append(u.afterPWD, key)
		}
		if _, dup := u.fields[key]; dup {
			u.duplicates = append(u.duplicates, key)
			u.ambiguous = true
		} else {
			u.fields[key] = value[:end]
		}
		body = value[next:]
	}
	u.tty, u.cwd, u.targetUser = u.fields["TTY"], u.fields["PWD"], u.fields["USER"]
	if !haveCommand {
		return u, "the module cannot parse the sudo eventMessage because it has no COMMAND segment"
	}
	// sudo writes exactly one COMMAND field. A second " COMMAND=" anywhere
	// in the message means a value an attacker chose (a working directory,
	// ENV) forged a boundary, wherever it sits and whichever delimiter it
	// uses, so the executed command is unknown.
	if strings.Count(msg, " COMMAND=") > 1 {
		u.ambiguous = true
	}
	if loc := sudoExitTrailerRE.FindStringSubmatchIndex(u.command); loc != nil && loc[0] < loc[1] {
		t := &sudoExitTrailer{command: u.command[:loc[0]], fields: map[string]string{}}
		if loc[2] >= 0 {
			t.fields["SIGNAL"] = u.command[loc[2]:loc[3]]
		}
		if loc[4] >= 0 {
			t.fields["EXIT"] = u.command[loc[4]:loc[5]]
		}
		u.trailer = t
	}
	if parseErr := u.splitCommand(); parseErr != "" {
		return u, parseErr
	}
	return u, ""
}

// splitCommand derives the command path, argv, and join paths from command.
func (u *sudoHistoryUsage) splitCommand() string {
	path := sudoPathRE.FindString(u.command)
	if path == "" {
		return "the module cannot parse the sudo eventMessage because the COMMAND path is empty"
	}
	// sudo logs the path unquoted; a quote in it is part of the file name.
	u.commandPath = path
	u.argv = u.command[len(path):]
	u.commandPathDecoded, u.commandPathResolved, u.cwdBoundaryUncertain = "", "", false
	if decoded := decodeSudoEscapes(u.commandPath); decoded != u.commandPath {
		u.commandPathDecoded = decoded
	}
	// sudo logs a command typed with a relative path as typed; it ran
	// relative to the logged working directory. sudo logs that directory
	// from getcwd (no symlinks), but a ".." in the typed path can still
	// cross one, so such a path is not resolved (sudoHasDotDot).
	// The logged PWD is escaped like the path, so it is decoded for
	// matching; u.cwd keeps the logged value as evidence.
	// "validate" and "list" are the operation names sudo -v and sudo -l
	// log as COMMAND; they are not paths.
	if p, cwd := u.matchPath(), decodeSudoEscapes(u.cwd); p != "validate" && p != "list" && !filepath.IsAbs(p) && filepath.IsAbs(cwd) && !sudoHasDotDot(p) {
		if slices.ContainsFunc(u.afterPWD, func(k string) bool { return k != "USER" }) {
			u.cwdBoundaryUncertain = true
		} else {
			u.commandPathResolved = filepath.Join(cwd, p)
		}
	}
	return ""
}

// sudoFieldBoundary returns the index of the first " ; " in s that starts a
// new KEY= field, or -1.
func sudoFieldBoundary(s string) int {
	for off := 0; ; {
		i := strings.Index(s[off:], " ; ")
		if i < 0 {
			return -1
		}
		i += off
		if sudoFieldKeyRE.MatchString(s[i+len(" ; "):]) {
			return i
		}
		off = i + 1
	}
}

// decodeSudoEscapes reverses sudo's "#0" octal escaping of control and blank
// characters (sudo 1.9.13+ writes a space in the command path as "#040").
// The encoding is variable-length and therefore ambiguous ("#011" is a tab
// or \x01 followed by "1"); the longest valid escape wins. Callers keep the
// raw value next to the decoded one.
func decodeSudoEscapes(s string) string {
	if !strings.Contains(s, "#0") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '#' && i+2 < len(s) && s[i+1] == '0' {
			if ch, n := sudoEscapeAt(s[i+2:]); n > 0 {
				b.WriteByte(ch)
				i += 2 + n
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// sudoEscapeAt decodes the octal digits after "#0". sudo escapes only
// control and blank characters, writing values below 010 with one digit,
// below 0100 with two, and DEL with three.
func sudoEscapeAt(digits string) (byte, int) {
	octal := func(n int) (int, bool) {
		if len(digits) < n {
			return 0, false
		}
		v := 0
		for _, c := range digits[:n] {
			if c < '0' || c > '7' {
				return 0, false
			}
			v = v*8 + int(c-'0')
		}
		return v, true
	}
	if v, ok := octal(3); ok && v == 0o177 {
		return 0o177, 3
	}
	if v, ok := octal(2); ok && v >= 0o10 && v <= 0o40 {
		return byte(v), 2
	}
	if v, ok := octal(1); ok && v >= 1 {
		return byte(v), 1
	}
	return 0, 0
}

// sudoEventTime extracts a log entry's timestamp, falling back to the
// labeled collection time when absent or unparseable.
func sudoEventTime(fields map[string]any, at time.Time) (time.Time, bool) {
	ts, _ := fields["timestamp"].(string)
	for _, layout := range []string{"2006-01-02 15:04:05.000000-0700", "2006-01-02 15:04:05-0700", time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, ts); err == nil {
			return t.UTC(), true
		}
	}
	return at, false
}

// sudoRecordSourcePath is the source path of every record: the Unified Log.
const sudoRecordSourcePath = "unified_log"

// newSudoRecord builds one sudo_history record.
func newSudoRecord(collectedAt, eventTime time.Time, eventDesc, sourcePath, hostname, username string, data map[string]any) types.Record {
	return types.Record{
		Module:        sudoHistoryModuleName,
		Category:      sudoHistoryCategory,
		Hostname:      hostname,
		Username:      username,
		Collected:     collectedAt,
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    sourcePath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// sudoSHA1Hex is the hex SHA-1 of raw (the required forensic output contract).
func sudoSHA1Hex(raw []byte) string {
	sum := sha1.Sum(raw) // #nosec G401 -- SHA-1 is the required forensic output contract.
	return hex.EncodeToString(sum[:])
}
