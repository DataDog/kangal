// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	processModuleName = "process"
	processCategory   = "execution"

	processKindProcess          = "process"
	descriptorOwnerKind         = "descriptor_owner"
	descriptorChunkKind         = "file_descriptor_chunk"
	processKindCollectionError  = collection.ErrorRecordKind
	processKindCollectionStatus = collection.StatusRecordKind
	// processKindDiagnostic is a parser or join diagnostic for one item of
	// ps or lsof output.
	processKindDiagnostic = "parser_diagnostic"
	// processKindUnrepresentable is the diagnostic of one record that the
	// module cannot emit within the record size limit.
	processKindUnrepresentable = "unrepresentable_record"

	processSourcePS     = "ps"
	processSourceLSOF   = "lsof"
	processSourceOutput = "output"

	// Stages in the source_errors text of a failed tool.
	processStagePSStructured = "ps structured"
	processStagePSArgs       = "ps args"
	processStageLSOF         = "run"

	// event_time_desc values
	processEventTimeProcess = "kernel process start time"
	processEventTimeError   = "process module collection snapshot start time"
	processEventTimeFD      = "process descriptor snapshot start time (FD/socket creation time unavailable)"
	processEventTimeMinimal = "process start time unavailable (ps args row without structured snapshot context)"

	// association_state values. An lsof source block is folded into a ps
	// process only when independent uid and command evidence corroborate the
	// PID join. association_reason preserves the more specific outcome.
	processAssociationMatched    = "matched"
	processAssociationMismatch   = "mismatch"
	processAssociationUnverified = "unverified"

	processAssociationReasonMatched               = "pid_uid_command_match"
	processAssociationReasonUIDMismatch           = "uid_mismatch"
	processAssociationReasonLSOFUIDUnavailable    = "lsof_uid_unavailable"
	processAssociationReasonPSUIDUnavailable      = "ps_uid_unavailable"
	processAssociationReasonCommandUncorroborated = "command_not_corroborated"
	processAssociationReasonLSOFOnly              = "pid_not_in_ps_snapshot"
	processAssociationReasonPSTruncated           = "ps_snapshot_truncated"
	argsChurnReason                               = "ps_args_pid_not_in_structured_snapshot"
	argsAssociationReasonMatched                  = "pid_uid_start_time_match"
	argsAssociationReasonUIDMismatch              = "ps_args_uid_mismatch"
	argsAssociationReasonStartTimeMismatch        = "ps_args_start_time_mismatch"
	argsAssociationReasonIdentityUnavailable      = "ps_args_identity_unavailable"
	argsAssociationReasonNotObserved              = "ps_args_not_observed"
	pidUnavailableReason                          = "lsof_pid_unavailable"
	pidAmbiguousReason                            = "lsof_pid_observation_ambiguous"

	descriptorStorageInline  = "inline"
	descriptorStorageChunked = "chunked"

	// processMaxRawEvidenceBytes caps bounded raw excerpts (duplicate args
	// rows) and the tool stderr in Debug logs.
	processMaxRawEvidenceBytes = 512

	// ps/lsof are read-only OS-vendor tools.
	processPSPath      = "/bin/ps"
	processLSOFPath    = "/usr/sbin/lsof"
	processPSTimeout   = 10 * time.Second
	processLSOFTimeout = 30 * time.Second

	// Every emitted record is JSON-encoded and checked against this ceiling.
	processMaxRecordEncodedBytes = 920 << 10

	// lsof pseudo-FDs that are not numeric descriptors. cwd is consumed as
	// working-directory metadata; the rest are excluded.
	processCWDPseudoFD = "cwd"
)

// processCommandResult holds the stdout/stderr of one tool invocation.
type processCommandResult struct {
	stdout []byte
	stderr string
}

// processRunner runs one of ps/lsof and returns its captured output.
type processRunner func(context.Context) (processCommandResult, error)

// processRunnerResult is the outcome of one concurrent tool invocation.
type processRunnerResult struct {
	res processCommandResult
	err error
}

// sourceError identifies which concurrent source produced an invocation
// failure while preserving errors.Is access to the underlying cause.
type sourceError struct {
	source string
	cause  error
}

func (e *sourceError) Error() string { return fmt.Sprintf("process: %s: %v", e.source, e.cause) }
func (e *sourceError) Unwrap() error { return e.cause }

func (e *sourceError) Is(target error) bool {
	other, ok := target.(*sourceError)
	return ok && e.source == other.source
}

func newSourceError(source string, cause error) error {
	if cause == nil {
		return nil
	}
	return &sourceError{source: source, cause: cause}
}

// processModule collects a bounded live snapshot of running processes (from
// ps) and their open numeric file descriptors (from lsof). ps and lsof are
// invoked concurrently so their snapshots are as close in time as possible.
type processModule struct {
	psStructuredRunner processRunner
	psArgsRunner       processRunner
	lsofRunner         processRunner
}

var _ registry.Module = processModule{}

func init() {
	registry.Register(processModule{})
}

func (processModule) Name() string { return processModuleName }

func (processModule) Description() string {
	return "Collect a bounded live snapshot of running processes and their open numeric file descriptors from ps and lsof."
}

func (processModule) Category() string { return processCategory }

func (processModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

// runProcessCommand runs a trusted OS-vendor tool with a timeout and captures
// stdout/stderr. It never composes shell syntax. The child environment is
// pinned to the C locale: ps and lsof localize weekday and month tokens
// (LC_ALL=fr_FR.UTF-8 yields "lun." and "sept.") that the parsers do not
// recognize, so the output format must be deterministic regardless of the
// host locale. Any inherited LC_ALL is stripped first so the pin does not
// depend on macOS's undocumented duplicate-environment resolution. TZ is
// deliberately not pinned: ps wall-clock lstart and Go's time.Local read the
// same inherited zone and the parser uses ParseInLocation.
func runProcessCommand(ctx context.Context, timeout time.Duration, name string, args ...string) (processCommandResult, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, name, args...)
	cmd.Env = append(slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return kv == "LC_ALL" || strings.HasPrefix(kv, "LC_ALL=")
	}), "LC_ALL=C")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	return processCommandResult{stdout: out, stderr: strings.TrimSpace(stderr.String())}, err
}

func defaultPSStructured() processRunner {
	return func(ctx context.Context) (processCommandResult, error) {
		return runProcessCommand(ctx, processPSTimeout, processPSPath,
			"-ww", "-A",
			"-o", "pid=", "-o", "ppid=",
			"-o", "ruid=", "-o", "uid=", "-o", "svuid=",
			"-o", "rgid=", "-o", "gid=", "-o", "svgid=",
			"-o", "ruser=", "-o", "user=",
			"-o", "stat=", "-o", "lstart=", "-o", "etime=",
			"-o", "comm=")
	}
}

func defaultPSArgs() processRunner {
	return func(ctx context.Context) (processCommandResult, error) {
		return runProcessCommand(ctx, processPSTimeout, processPSPath,
			"-ww", "-A", "-o", "pid=", "-o", "uid=", "-o", "lstart=", "-o", "args=")
	}
}

func defaultLSOFRunner() processRunner {
	return func(ctx context.Context) (processCommandResult, error) {
		return runProcessCommand(ctx, processLSOFTimeout, processLSOFPath,
			"-nP", "-F0pcLuftaPnsiod")
	}
}

// processStats holds the counters surfaced in the collection_status record.
type processStats struct {
	processesListed              int
	processesEmitted             int
	processesNotInPSSnapshot     int // unique PIDs absent from a complete ps snapshot
	processesPSSnapshotTruncated int // unique PIDs beyond a truncated structured snapshot
	psArgsRowsMatched            int
	psArgsRowsMismatched         int
	psArgsRowsUnverified         int
	fileDescriptorsListed        int
	fileDescriptorsEmitted       int
	fileDescriptorsMatched       int
	fileDescriptorsMismatched    int
	fileDescriptorsUnverified    int
	fileDescriptorsInline        int
	fileDescriptorsChunked       int
	descriptorChunksEmitted      int
	descriptorSetsChunked        int
	descriptorOwnersEmitted      int
	socketFDsExcluded            int
	pseudoFDsExcluded            int
	workingDirectoriesResolved   int
	orphanedCWD                  int
	parseErrors                  int
	parseUnparsed                int
	emissionErrors               int
	lsofStderr                   string // lsof stderr of the run, durable coverage evidence
	psStderr                     string // structured ps stderr of the run, kept in full
	psArgsStderr                 string // args ps stderr of the run, kept in full
	psSnapshotTruncated          bool
	uidUnavailableDiagEmitted    bool
	concurrentInvocation         bool
}

func newProcessStats() *processStats { return &processStats{concurrentInvocation: true} }

// Stream runs ps and lsof concurrently, joins their snapshots by PID, and
// emits process, descriptor_owner, file_descriptor_chunk, parser_diagnostic,
// unrepresentable_record, collection_error, and collection_status records. A
// structured ps failure with no usable row, context cancellation, an
// unrepresentable record, or a sink callback failure ends the module.
// Args-ps and lsof failures degrade to salvaged evidence: a failed tool with
// usable output gets a source error, and a failed tool without usable output
// gets a collection_error record.
func (m processModule) Stream(ctx context.Context, run *collection.Run, sink func(types.Record) error) error {
	log.Debug().Str("module", processModuleName).Msg("process: starting collection")

	psA := m.psStructuredRunner
	if psA == nil {
		psA = defaultPSStructured()
	}
	psB := m.psArgsRunner
	if psB == nil {
		psB = defaultPSArgs()
	}
	lsof := m.lsofRunner
	if lsof == nil {
		lsof = defaultLSOFRunner()
	}

	snapshot := run.Snapshot()
	snapshotStart := time.Now().UTC()
	state := &processRunState{
		snapshotStart: snapshotStart,
		hostname:      snapshot.Hostname(),
		collectionID:  snapshot.CollectionID(),
		stats:         newProcessStats(),
	}
	// The status time is the snapshot start: every data record has it as
	// its collected time.
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:       processModuleName,
		Category:     processCategory,
		Hostname:     state.hostname,
		CollectionID: state.collectionID,
		CollectedAt:  snapshotStart,
	}, sink)
	state.st = st

	emit := func(record types.Record) error {
		record.CollectionID = state.collectionID
		if err := validateRecordSize(record); err != nil {
			return err
		}
		if err := st.Emit(record); err != nil {
			return fmt.Errorf("process: emit %v record: %w", record.Data["record_kind"], err)
		}
		return nil
	}

	aCh := make(chan processRunnerResult, 1)
	bCh := make(chan processRunnerResult, 1)
	lCh := make(chan processRunnerResult, 1)

	launch := func(ch chan<- processRunnerResult, r processRunner) {
		res, err := r(ctx)
		ch <- processRunnerResult{res: res, err: err}
	}
	go launch(aCh, psA)
	go launch(bCh, psB)
	go launch(lCh, lsof)
	aRes, bRes, lRes := <-aCh, <-bCh, <-lCh

	collectErr := collect(ctx, state, aRes, bRes, lRes, emit)
	addProcessStatus(ctx, st, state, collectErr)
	// A fatal ps failure is already in source_errors. Finish gets its text
	// as the run error, so the text is not added again under lsof.
	finishErr := collectErr
	if collectErr != nil && state.fatalSourceText != "" {
		finishErr = &recordedRunError{text: state.fatalSourceText, err: collectErr}
	}
	// Finish returns the cause, the sink error or the status emit error. The
	// tool failures stay in the returned error for the caller.
	switch err := st.Finish(ctx, finishErr); {
	case err == nil:
		collectErr = nil
	case finishErr != nil && errors.Is(err, finishErr):
		// The run error itself: keep the full collect error.
	default:
		collectErr = joinSourceErrors(err, aRes, bRes, lRes)
	}
	finished := log.Debug().
		Str("module", processModuleName).
		Int("processes_listed", state.stats.processesListed).
		Int("processes_emitted", state.stats.processesEmitted).
		Int("file_descriptors_emitted", state.stats.fileDescriptorsEmitted).
		Int("parse_errors", state.stats.parseErrors).
		Int("parse_unparsed", state.stats.parseUnparsed).
		Int("emission_errors", state.stats.emissionErrors)
	if collectErr != nil {
		finished = finished.Err(collectErr)
	}
	finished.Msg("process: finished collection")
	return collectErr
}

type processRunState struct {
	snapshotStart time.Time
	hostname      string
	collectionID  string
	stats         *processStats
	st            *collection.Status
	// fatalSourceText is the source_errors text of a failed ps snapshot
	// that ends the run. Finish gets it as the run error text, so that the
	// text is not added again under another source.
	fatalSourceText string
}

// recordedRunError is a run error whose text the status already holds in
// source_errors. Its error text is that text; Unwrap returns the full error.
type recordedRunError struct {
	text string
	err  error
}

func (e *recordedRunError) Error() string { return e.text }
func (e *recordedRunError) Unwrap() error { return e.err }

// emitParseErrors surfaces parser failures durably: each failure becomes a
// parser_diagnostic record. A failure whose raw value stays in a record
// counts in parse_unparsed_count and does not set partial (R4). A failure
// whose raw value is cut or not kept counts in parse_errors, has
// evidence_partial and gets an issue.
func emitParseErrors(
	state *processRunState,
	source string,
	errs []processParseError,
	emit func(types.Record) error,
) error {
	for _, e := range errs {
		if err := emitDiagnostic(state, source, e, emit); err != nil {
			return err
		}
	}
	return nil
}

// emitDiagnostic counts one parser diagnostic and emits its record.
func emitDiagnostic(state *processRunState, source string, e processParseError, emit func(types.Record) error) error {
	logParseError(source, e)
	rec := newProcessDiagnosticRecord(state, source, e.class, e.message, e.pid, e.data)
	if e.rawKept() {
		state.stats.parseUnparsed += e.occurrences()
	} else {
		state.stats.parseErrors += e.occurrences()
		rec.Data["evidence_partial"] = true
		state.st.Issue(collection.Issue{Kind: e.class, Path: processToolPath(source), Error: e.message})
	}
	return emit(rec)
}

// processToolPath returns the tool path of a source.
func processToolPath(source string) string {
	if source == processSourceLSOF {
		return processLSOFPath
	}
	return processPSPath
}

// salvageStdout returns the stdout of a possibly-failed invocation with any
// unterminated tail segment dropped. A partial line is not whole evidence:
// when a drop occurs it is surfaced as a parser_diagnostic with
// evidence_partial and counted in parse_errors. Stderr never enters this path (it may carry
// private paths or argv); callers log it truncated at Debug.
func salvageStdout(
	state *processRunState,
	res processRunnerResult,
	source, class, message string,
	delimiter byte,
	trailingFraming string,
	emit func(types.Record) error,
) ([]byte, error) {
	if res.err == nil || len(res.res.stdout) == 0 {
		return res.res.stdout, nil
	}
	out, dropped := dropUnterminatedTail(res.res.stdout, delimiter, trailingFraming)
	if dropped {
		if err := emitDiagnostic(state, source, processParseError{class: class, message: message}, emit); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// collect parses the three concurrent results, joins them, and emits records.
func collect(
	ctx context.Context,
	state *processRunState,
	aRes, bRes, lRes processRunnerResult,
	emit func(types.Record) error,
) (resultErr error) {
	psStructuredErr := newSourceError("ps structured", aRes.err)
	joinDistinct := func(base, candidate error) error {
		if candidate == nil || errors.Is(base, candidate) {
			return base
		}
		return errors.Join(base, candidate)
	}
	var retainedFatal error
	defer func() {
		resultErr = joinDistinct(resultErr, retainedFatal)
		if resultErr != nil {
			resultErr = joinSourceErrors(resultErr, aRes, bRes, lRes)
		}
	}()

	// Stream has already awaited all three runners, so capture their bounded
	// status before any cancellation or diagnostic callback can return early.
	// This keeps the final status honest even when parsing never begins.
	state.stats.lsofStderr = lRes.res.stderr
	state.stats.psStderr = aRes.res.stderr
	state.stats.psArgsStderr = bRes.res.stderr
	if aRes.err != nil {
		state.stats.psSnapshotTruncated = true
		logToolFailure("ps structured", aRes.err, aRes.res.stderr)
	}
	if bRes.err != nil {
		logToolFailure("ps args", bRes.err, bRes.res.stderr)
	}
	if lRes.err != nil {
		logToolFailure(processSourceLSOF, lRes.err, lRes.res.stderr)
	}

	if err := ctx.Err(); err != nil {
		// No record after cancellation: the tool failures go to
		// source_errors only. A failure that the cancellation caused is
		// not a source failure (R12): Finish records the cancel cause.
		for _, failure := range []struct {
			source, stage string
			err           error
		}{
			{processSourcePS, processStagePSStructured, aRes.err},
			{processSourcePS, processStagePSArgs, bRes.err},
			{processSourceLSOF, processStageLSOF, lRes.err},
		} {
			if failure.err != nil && !collection.CancelledFailure(ctx, failure.err) {
				state.st.SourceError(failure.source, failure.stage+": "+sanitizeErr(failure.err))
			}
		}
		return err
	}

	// A failing tool may still have produced usable stdout; salvage it. A
	// killed process can also leave an unterminated tail segment, and a
	// partial line is not whole evidence: drop it and surface the drop.
	// stderr stays out of these paths; addProcessStatus keeps it in full in
	// the status record, and it is logged truncated at Debug.
	aStdout, err := salvageStdout(state, aRes, processSourcePS, "ps_truncated_tail",
		"ps structured output ended mid-line; the partial tail line was omitted", '\n', "", emit)
	if err != nil {
		return err
	}
	bStdout, err := salvageStdout(state, bRes, processSourcePS, "ps_args_truncated_tail",
		"ps args output ended mid-line; the partial tail line was omitted", '\n', "", emit)
	if err != nil {
		return err
	}
	lStdout, err := salvageStdout(state, lRes, processSourceLSOF, "lsof_truncated_tail",
		"lsof output ended mid-field; the partial tail field was omitted", 0, "\r\n", emit)
	if err != nil {
		return err
	}

	cores, orderedPIDs, psErrs := parsePSStructured(aStdout, state.snapshotStart)
	state.stats.processesListed = len(orderedPIDs)
	if err := emitParseErrors(state, processSourcePS, psErrs, emit); err != nil {
		return err
	}

	// Salvage-or-fail: structured ps owns the corroborated join backbone. A
	// failure always makes that snapshot truncated. With zero usable cores the
	// run remains fatal, but independently captured ps-args rows and lsof
	// source blocks are still representable as minimal process records and
	// unverified descriptor owners, so retain the fatal error and continue.
	// A structured ps snapshot without a usable row is a whole failed
	// source (R2). A failed invocation with usable rows is a source error
	// only, and its rows are parsed.
	if len(cores) == 0 {
		state.stats.psSnapshotTruncated = true
		failure := aRes.err
		if failure != nil {
			retainedFatal = psStructuredErr
		} else {
			failure = errors.New("ps structured output contained no usable rows")
			retainedFatal = newSourceError("ps structured", failure)
		}
		failure = errors.New(sanitizeErr(failure))
		state.fatalSourceText = processStagePSStructured + ": " + failure.Error()
		if emitErr := state.st.SourceFailure(processSourcePS, processPSPath, processStagePSStructured, failure); emitErr != nil {
			return emitErr
		}
	} else if aRes.err != nil {
		state.st.SourceError(processSourcePS, processStagePSStructured+": "+sanitizeErr(aRes.err))
	}

	validPIDs := make(map[int]struct{}, len(orderedPIDs))
	for _, pid := range orderedPIDs {
		validPIDs[pid] = struct{}{}
	}

	// args-ps failure is non-fatal in all cases: cores still emit, command
	// lines are absent where unsalvaged, and the failure is surfaced.
	argsByPID, minimalByPID, contestedByPID, argsErrs := parsePSArgs(bStdout, cores, state.stats.psSnapshotTruncated)
	state.stats.psArgsRowsMatched = len(argsByPID)
	for _, evidence := range minimalByPID {
		switch evidence.association.state {
		case processAssociationMismatch:
			state.stats.psArgsRowsMismatched++
		default:
			state.stats.psArgsRowsUnverified++
		}
	}
	if err := emitParseErrors(state, processSourcePS, argsErrs, emit); err != nil {
		return err
	}
	if err := toolFailure(state, processSourcePS, processStagePSArgs, bRes.err, len(bStdout) > 0); err != nil {
		return err
	}

	// lsof failure is non-fatal: whatever stdout it produced is parsed as
	// partial evidence and the failure is surfaced.
	var lsofObservations []lsofProcessObservation
	if err := toolFailure(state, processSourceLSOF, processStageLSOF, lRes.err, len(lStdout) > 0); err != nil {
		return err
	}
	if len(lStdout) > 0 {
		var lsofErrs []processParseError
		lsofObservations, lsofErrs = parseLsof(lStdout, state.stats)
		if err := emitParseErrors(state, processSourceLSOF, lsofErrs, emit); err != nil {
			return err
		}
	}

	matchedByPID, err := classifyLSOFObservations(state, cores, validPIDs, lsofObservations, emit)
	if err != nil {
		return err
	}
	if err := emitProcessRecords(ctx, state, cores, orderedPIDs, argsByPID, minimalByPID, contestedByPID,
		lsofObservations, matchedByPID, emit); err != nil {
		return err
	}
	if err := emitMinimalProcessRecords(ctx, state, minimalByPID, contestedByPID, emit); err != nil {
		return err
	}
	if err := emitDescriptorOwners(ctx, state, lsofObservations, emit); err != nil {
		return err
	}

	return nil
}

// toolFailure records a failed tool invocation (R2). A tool that printed
// usable output gets a source error only, and its output is parsed. A tool
// without usable output is a whole failed source with a collection_error
// record.
func toolFailure(state *processRunState, source, stage string, err error, usableOutput bool) error {
	if err == nil {
		return nil
	}
	text := sanitizeErr(err)
	if usableOutput {
		state.st.SourceError(source, stage+": "+text)
		return nil
	}
	return state.st.SourceFailure(source, processToolPath(source), stage, errors.New(text))
}

// joinSourceErrors preserves invocation-error provenance when another error
// terminates collection. Successful degraded runs remain nonfatal because the
// helper is called only after an independent terminal error exists.
func joinSourceErrors(base error, structured, args, lsof processRunnerResult) error {
	for _, sourceErr := range []error{
		newSourceError("ps structured", structured.err),
		newSourceError("ps args", args.err),
		newSourceError(processSourceLSOF, lsof.err),
	} {
		if sourceErr != nil && !errors.Is(base, sourceErr) {
			base = errors.Join(base, sourceErr)
		}
	}
	return base
}

// emitProcessRecords emits one process record per ordered PID. A corroborated
// lsof process observation is folded into that record; every other lsof block
// remains a separate descriptor_owner observation. This keeps PID-only joins
// from attaching either descriptors or cwd to the wrong ps process.
func emitProcessRecords(
	ctx context.Context,
	state *processRunState,
	cores map[int]processCore,
	orderedPIDs []int,
	argsByPID map[int]string,
	minimalByPID map[int]minimalProcessEvidence,
	contestedByPID map[int]bool,
	lsofObservations []lsofProcessObservation,
	matchedByPID map[int]int,
	emit func(types.Record) error,
) error {
	for _, pid := range orderedPIDs {
		if err := ctx.Err(); err != nil {
			return err
		}
		core := cores[pid]
		args, argsMatched := argsByPID[pid]
		commandAssociation := descriptorAssociation{
			state:  processAssociationUnverified,
			reason: argsAssociationReasonNotObserved,
		}
		if argsMatched {
			commandAssociation = descriptorAssociation{
				state:  processAssociationMatched,
				reason: argsAssociationReasonMatched,
			}
		} else if evidence, ok := minimalByPID[pid]; ok {
			commandAssociation = evidence.association
		}
		rec := newProcessRecord(state, core, args, argsMatched, commandAssociation)
		if contestedByPID[pid] {
			rec.Data["command_contested"] = true
		}
		if observationIndex, ok := matchedByPID[pid]; ok {
			observation := lsofObservations[observationIndex]
			putLSOFObservation(state, rec.Data, observation)
			parentEmitted, err := emitDescriptorSet(ctx, state, rec, observation, emit)
			if parentEmitted {
				state.stats.processesEmitted++
				if observation.cwd != "" {
					state.stats.workingDirectoriesResolved++
				}
			}
			if err != nil {
				return err
			}
		} else {
			if err := emitStandaloneRecord(state, rec, emit); err != nil {
				return err
			}
			state.stats.processesEmitted++
		}
	}
	return nil
}

// emitMinimalProcessRecords emits one minimal process record per args row that
// could not join the concurrent structured snapshot. The command line is the
// only identity evidence those PIDs have left, and argv belongs in evidence
// records, never in error-record messages.
func emitMinimalProcessRecords(
	ctx context.Context,
	state *processRunState,
	minimalByPID map[int]minimalProcessEvidence,
	contestedByPID map[int]bool,
	emit func(types.Record) error,
) error {
	if len(minimalByPID) == 0 {
		return nil
	}
	state.stats.processesListed += len(minimalByPID)
	for _, pid := range slices.Sorted(maps.Keys(minimalByPID)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		evidence := minimalByPID[pid]
		rec := newMinimalProcessRecord(state, pid, evidence)
		if contestedByPID[pid] {
			rec.Data["command_contested"] = true
		}
		if err := emitStandaloneRecord(state, rec, emit); err != nil {
			return err
		}
		state.stats.processesEmitted++
	}
	return nil
}

// emitDescriptorOwners emits one process-centered lsof observation for
// every block that could not be safely folded into a ps process. The owner
// record contains lsof evidence only; ps context is never copied into it.
func emitDescriptorOwners(
	ctx context.Context,
	state *processRunState,
	observations []lsofProcessObservation,
	emit func(types.Record) error,
) error {
	for _, observation := range observations {
		if observation.association.state == processAssociationMatched {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rec := newDescriptorOwner(state, observation)
		parentEmitted, err := emitDescriptorSet(ctx, state, rec, observation, emit)
		if parentEmitted {
			state.stats.descriptorOwnersEmitted++
			if observation.cwd != "" {
				state.stats.workingDirectoriesResolved++
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

type descriptorAssociation struct {
	state  string
	reason string
}

// classifyLSOFObservations applies the trust decision once per lsof process
// block. A repeated parseable PID is deliberately ambiguous: preserving each
// block separately is safer than combining their identity, cwd, or FDs by PID.
func classifyLSOFObservations(
	state *processRunState,
	cores map[int]processCore,
	validPIDs map[int]struct{},
	observations []lsofProcessObservation,
	emit func(types.Record) error,
) (map[int]int, error) {
	pidOccurrences := make(map[int]int)
	for _, observation := range observations {
		if observation.pidOK {
			pidOccurrences[observation.pid]++
		}
	}

	matchedByPID := make(map[int]int)
	seenChurned := make(map[int]struct{})
	seenTruncated := make(map[int]struct{})
	for i := range observations {
		observation := &observations[i]
		association := descriptorAssociation{
			state:  processAssociationUnverified,
			reason: pidUnavailableReason,
		}
		uidUnavailable := false
		_, inPS := validPIDs[observation.pid]
		if observation.pidOK && !inPS {
			if state.stats.psSnapshotTruncated {
				if _, ok := seenTruncated[observation.pid]; !ok {
					seenTruncated[observation.pid] = struct{}{}
					state.stats.processesPSSnapshotTruncated++
				}
			} else if _, ok := seenChurned[observation.pid]; !ok {
				seenChurned[observation.pid] = struct{}{}
				state.stats.processesNotInPSSnapshot++
			}
		}
		switch {
		case !observation.pidOK:
			// The parser already emitted lsof_unparseable_pid. Keep this
			// source block independent and do not manufacture PID 0 evidence.
		case pidOccurrences[observation.pid] > 1:
			association.reason = pidAmbiguousReason
		case inPS:
			association, uidUnavailable = corroborateProcessAssociation(observation.identity, cores[observation.pid])
		case state.stats.psSnapshotTruncated:
			association.reason = processAssociationReasonPSTruncated
		default:
			association.reason = processAssociationReasonLSOFOnly
		}
		if observation.pidOK && !inPS && observation.cwd != "" {
			state.stats.orphanedCWD++
		}
		observation.association = association
		descriptorCount := len(observation.descriptors)
		switch association.state {
		case processAssociationMatched:
			state.stats.fileDescriptorsMatched += descriptorCount
			matchedByPID[observation.pid] = i
		case processAssociationMismatch:
			state.stats.fileDescriptorsMismatched += descriptorCount
		default:
			state.stats.fileDescriptorsUnverified += descriptorCount
		}
		if uidUnavailable && !state.stats.uidUnavailableDiagEmitted {
			state.stats.uidUnavailableDiagEmitted = true
			if err := emitDiagnostic(state, processSourceLSOF, processParseError{
				class:   "lsof_uid_unavailable",
				message: "lsof could not resolve the user id for at least one process; process association remains unverified for that source block",
			}, emit); err != nil {
				return nil, err
			}
		}
	}
	return matchedByPID, nil
}

// corroborateProcessAssociation classifies a same-PID ps/lsof join. A uid
// match alone is insufficient because a PID may be reused by another process
// of the same user between the non-atomic snapshots. "matched" therefore
// requires both numeric uid corroboration and an exact match between lsof's
// kernel command name and the basename of ps comm. Command values that do not
// compare exactly remain unverified: lsof may expose a kernel-truncated or
// escaped name, so inequality is not strong enough evidence of mismatch.
// A numeric uid that matches neither ps candidate is an explicit mismatch.
func corroborateProcessAssociation(identity lsofIdentity, core processCore) (descriptorAssociation, bool) {
	unverified := func(reason string) (descriptorAssociation, bool) {
		return descriptorAssociation{state: processAssociationUnverified, reason: reason}, false
	}
	if identity.uid == "" {
		return unverified(processAssociationReasonLSOFUIDUnavailable)
	}
	if !core.realUIDOK || !core.effectiveUIDOK {
		return unverified(processAssociationReasonPSUIDUnavailable)
	}
	luid, err := strconv.Atoi(identity.uid)
	// Darwin renders the nobody UID (UINT32_MAX-1) as -2 in both ps and
	// lsof output. Keep that signed representation comparable; only lsof's
	// documented -1 value means that the UID is unavailable.
	if err != nil || luid == -1 {
		return descriptorAssociation{
			state:  processAssociationUnverified,
			reason: processAssociationReasonLSOFUIDUnavailable,
		}, true
	}
	if luid != core.realUID && luid != core.effectiveUID {
		return descriptorAssociation{
			state:  processAssociationMismatch,
			reason: processAssociationReasonUIDMismatch,
		}, false
	}
	if identity.command == "" || core.comm == "" || identity.command != filepath.Base(core.comm) {
		return unverified(processAssociationReasonCommandUncorroborated)
	}
	return descriptorAssociation{
		state:  processAssociationMatched,
		reason: processAssociationReasonMatched,
	}, false
}

// processParseError is a sanitized parse failure. The optional data map
// carries durable bounded evidence payloads (a raw excerpt, a field name and
// occurrence count) — the message stays evidence-safe; raw evidence lives in
// data fields, the process_start_time_raw precedent.
type processParseError struct {
	class   string
	message string
	pid     int
	data    map[string]any
}

// rawKept reports whether the raw value of the failure stays in a record
// (R4). The value of these classes stays in the process record or the
// diagnostic: an unparsed numeric field (<field>_raw), an unparsed or
// ambiguous lstart (process_start_time_raw), an unparsed args UID
// (ps_args_effective_uid_raw), and joins that lose no value. Every other
// class keeps its raw value only as an excerpt that is not truncated.
func (e processParseError) rawKept() bool {
	switch e.class {
	case "ps_unparseable_field", "ps_unparseable_lstart", "ps_ambiguous_lstart",
		"ps_args_unparseable_uid", "ps_args_unjoinable_pid", "lsof_uid_unavailable":
		return true
	}
	_, hasRaw := e.data["raw"]
	return hasRaw && e.data["raw_truncated"] != true
}

// logParseError mirrors a durable parser diagnostic to the debug log without
// copying raw evidence fields that may contain host data.
func logParseError(source string, e processParseError) {
	event := log.Debug().
		Str("source", source).
		Str("class", e.class).
		Int("occurrences", e.occurrences()).
		Str("diagnostic", e.message)
	if e.pid != 0 {
		event = event.Int("process_id", e.pid)
	}
	event.Msg("process: parser diagnostic")
}

// occurrences reports how many parse failures this diagnostic represents.
// Bounded per-(field,class) diagnostics count every occurrence so a format
// drift cannot flood the output while parse_errors still reflects the full
// extent.
func (e processParseError) occurrences() int {
	if c, ok := e.data["count"].(int); ok && c > 0 {
		return c
	}
	return 1
}

// psIdentityFieldNames names the structured ps numeric identity columns, for
// per-field conversion diagnostics. The PID column is not listed: it is
// validated separately as the join key.
var psIdentityFieldNames = []string{
	"parent_process_id",
	"real_uid",
	"effective_uid",
	"saved_uid",
	"real_gid",
	"effective_gid",
	"saved_gid",
}

// identityFieldDiag accumulates one bounded per-field conversion diagnostic:
// the occurrence count and the FIRST occurrence's raw token (a uid/gid token
// is evidence-safe, unlike argv).
type identityFieldDiag struct {
	count int
	raw   string
}

// parsePSStructured parses `ps -ww -A -o pid=,ppid=,ruid=,uid=,svuid=,
// rgid=,gid=,svgid=,ruser=,user=,stat=,lstart=,etime=,comm=` output. comm is
// the last field and may contain spaces, so it is captured as the remainder
// of the line. On BSD ps, `uid` is the effective UID (not `euid`) and `ruid`
// is the real UID; `svuid` is the saved UID. A failed integer conversion
// never emits a zero that never existed: the numeric field is omitted, the
// raw token is preserved in one bounded per-field diagnostic, and every
// occurrence is counted in the diagnostic and in parse_errors.
func parsePSStructured(out []byte, snapshotStart time.Time) (map[int]processCore, []int, []processParseError) {
	cores := make(map[int]processCore)
	var ordered []int
	var errs []processParseError
	fieldDiags := make(map[string]identityFieldDiag)
	var unparsed map[string]string
	parseIdentity := func(raw, field string) (int, bool) {
		v, err := strconv.Atoi(raw)
		if err != nil {
			if unparsed == nil {
				unparsed = make(map[string]string)
			}
			unparsed[field] = raw
			d := fieldDiags[field]
			d.count++
			if d.raw == "" {
				d.raw = raw
			}
			fieldDiags[field] = d
			return 0, false
		}
		return v, true
	}
	flushFieldDiags := func() {
		for _, field := range psIdentityFieldNames {
			d, ok := fieldDiags[field]
			if !ok {
				continue
			}
			errs = append(errs, processParseError{
				class:   "ps_unparseable_field",
				message: "ps structured field could not be parsed as an integer; the numeric value is omitted",
				data:    map[string]any{"field": field, "count": d.count, "raw": d.raw},
			})
		}
	}
	for line := range bytes.SplitSeq(out, []byte{'\n'}) {
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			continue
		}
		// A dropped line is still evidence: carry a bounded excerpt (structured
		// ps rows contain no argv, only comm, so the excerpt is evidence-safe),
		// marked when truncation occurred like every other capped raw field.
		lineExcerpt, lineExcerptTruncated := truncateRunes(string(line), processMaxRawEvidenceBytes)
		lineData := map[string]any{"raw": lineExcerpt}
		if lineExcerptTruncated {
			lineData["raw_truncated"] = true
		}
		// pid ppid ruid uid svuid rgid gid svgid ruser user stat | lstart(5) |
		// etime(1) = 17 fixed tokens. comm is the untouched remainder after
		// exactly one ps field separator, so repeated whitespace remains source
		// evidence instead of being collapsed by strings.Fields.
		fields, comm, ok := splitPSFixedFields(line, 17)
		if !ok {
			errs = append(errs, processParseError{class: "ps_line_too_short",
				message: "ps structured line has too few fields", data: lineData})
			continue
		}
		pid, perr := strconv.Atoi(fields[0])
		if perr != nil {
			errs = append(errs, processParseError{class: "ps_unparseable_pid",
				message: "ps structured line does not start with an integer PID", data: lineData})
			continue
		}
		unparsed = nil
		ppid, ppidOK := parseIdentity(fields[1], "parent_process_id")
		realUID, realUIDOK := parseIdentity(fields[2], "real_uid")
		effectiveUID, effectiveUIDOK := parseIdentity(fields[3], "effective_uid")
		savedUID, savedUIDOK := parseIdentity(fields[4], "saved_uid")
		realGID, realGIDOK := parseIdentity(fields[5], "real_gid")
		effectiveGID, effectiveGIDOK := parseIdentity(fields[6], "effective_gid")
		savedGID, savedGIDOK := parseIdentity(fields[7], "saved_gid")
		realUsername := fields[8]
		effectiveUsername := fields[9]
		statusRaw := fields[10]
		lstartRaw := strings.Join(fields[11:16], " ")
		etime := fields[16]
		// ps lstart is local wall-clock time with no zone. etime selects the
		// correct instant when a DST fallback makes the wall time repeat.
		startTime, startTimeOK, startTimeAmbiguous := parsePSStartTime(
			lstartRaw, etime, snapshotStart, time.Local,
		)
		core := processCore{
			pid:                pid,
			ppid:               ppid,
			ppidOK:             ppidOK,
			realUID:            realUID,
			realUIDOK:          realUIDOK,
			effectiveUID:       effectiveUID,
			effectiveUIDOK:     effectiveUIDOK,
			savedUID:           savedUID,
			savedUIDOK:         savedUIDOK,
			realGID:            realGID,
			realGIDOK:          realGIDOK,
			effectiveGID:       effectiveGID,
			effectiveGIDOK:     effectiveGIDOK,
			savedGID:           savedGID,
			savedGIDOK:         savedGIDOK,
			realUsername:       realUsername,
			effectiveUsername:  effectiveUsername,
			statusRaw:          statusRaw,
			lstartRaw:          lstartRaw,
			etime:              etime,
			comm:               comm,
			startTime:          startTime,
			startTimeOK:        startTimeOK,
			startTimeAmbiguous: startTimeAmbiguous,
			unparsedFields:     unparsed,
		}
		cores[pid] = core
		ordered = append(ordered, pid)
		if !startTimeOK {
			errs = append(errs, processParseError{class: "ps_unparseable_lstart",
				message: "ps lstart could not be parsed; start time omitted", pid: pid})
		} else if startTimeAmbiguous {
			errs = append(errs, processParseError{class: "ps_ambiguous_lstart",
				message: "ps lstart is ambiguous in the local time zone and elapsed time could not select one instant; raw start time retained", pid: pid})
		}
	}
	flushFieldDiags()
	return cores, ordered, errs
}

func isPSSpace(b byte) bool { return b == ' ' || b == '\t' }

// splitPSFixedFields extracts fixed whitespace-delimited tokens while keeping
// the last variable-width field byte-for-byte. ps inserts one separator before
// that final field; only that separator is removed. Additional spaces or tabs
// therefore remain part of comm/args evidence.
func splitPSFixedFields(line []byte, fixed int) ([]string, string, bool) {
	fields := make([]string, 0, fixed)
	pos := 0
	for pos < len(line) && isPSSpace(line[pos]) {
		pos++
	}
	for len(fields) < fixed {
		if pos >= len(line) {
			return nil, "", false
		}
		start := pos
		for pos < len(line) && !isPSSpace(line[pos]) {
			pos++
		}
		fields = append(fields, string(line[start:pos]))
		if len(fields) == fixed {
			if pos == len(line) {
				return fields, "", true
			}
			return fields, string(line[pos+1:]), true
		}
		for pos < len(line) && isPSSpace(line[pos]) {
			pos++
		}
	}
	return fields, "", true
}

const psLStartLayout = "Mon Jan 2 15:04:05 2006"

// parsePSStartTime resolves lstart in loc. During a repeated DST hour there
// are two valid instants with the same wall-clock representation; etime and
// the collection snapshot select the candidate closest to the observed age.
func parsePSStartTime(raw, elapsedRaw string, snapshotStart time.Time, loc *time.Location) (time.Time, bool, bool) {
	base, err := time.ParseInLocation(psLStartLayout, raw, loc)
	if err != nil {
		return time.Time{}, false, false
	}
	candidates := []time.Time{base}
	seen := map[int64]struct{}{base.Unix(): {}}
	for delta := -3 * time.Hour; delta <= 3*time.Hour; delta += 15 * time.Minute {
		candidate := base.Add(delta)
		if candidate.In(loc).Format(psLStartLayout) != raw {
			continue
		}
		if _, ok := seen[candidate.Unix()]; ok {
			continue
		}
		seen[candidate.Unix()] = struct{}{}
		candidates = append(candidates, candidate)
	}
	if len(candidates) == 1 {
		return base, true, false
	}
	elapsed, ok := parsePSElapsed(elapsedRaw)
	if !ok {
		return base, true, true
	}
	expected := snapshotStart.Add(-elapsed)
	best := candidates[0]
	bestDistance := durationAbs(best.Sub(expected))
	tied := false
	for _, candidate := range candidates[1:] {
		distance := durationAbs(candidate.Sub(expected))
		switch {
		case distance < bestDistance:
			best, bestDistance, tied = candidate, distance, false
		case distance == bestDistance:
			tied = true
		}
	}
	return best, true, tied
}

func durationAbs(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// parsePSElapsed parses ps etime: [[dd-]hh:]mm:ss.
func parsePSElapsed(raw string) (time.Duration, bool) {
	var days int64
	rest := raw
	if dash := strings.IndexByte(rest, '-'); dash >= 0 {
		if strings.IndexByte(rest[dash+1:], '-') >= 0 {
			return 0, false
		}
		var err error
		days, err = strconv.ParseInt(rest[:dash], 10, 64)
		if err != nil || days < 0 {
			return 0, false
		}
		rest = rest[dash+1:]
	}
	parts := strings.Split(rest, ":")
	if len(parts) != 2 && len(parts) != 3 {
		return 0, false
	}
	values := make([]int64, len(parts))
	for i, part := range parts {
		value, err := strconv.ParseInt(part, 10, 64)
		if err != nil || value < 0 {
			return 0, false
		}
		values[i] = value
	}
	var hours, minutes, seconds int64
	if len(values) == 2 {
		minutes, seconds = values[0], values[1]
	} else {
		hours, minutes, seconds = values[0], values[1], values[2]
	}
	if minutes >= 60 || seconds >= 60 || (days > 0 && hours >= 24) {
		return 0, false
	}
	maxSeconds := int64((time.Duration(1<<63 - 1)) / time.Second)
	if days > maxSeconds/(24*60*60) || hours > maxSeconds/(60*60) {
		return 0, false
	}
	totalSeconds := days*24*60*60 + hours*60*60 + minutes*60 + seconds
	if totalSeconds < 0 || totalSeconds > maxSeconds {
		return 0, false
	}
	return time.Duration(totalSeconds) * time.Second, true
}

// minimalProcessEvidence preserves a complete ps args row that cannot be
// joined to the concurrent structured snapshot. The association reason
// distinguishes normal snapshot churn from recovery beyond truncated output.
type minimalProcessEvidence struct {
	command         string
	association     descriptorAssociation
	effectiveUIDRaw string
	effectiveUID    int
	effectiveUIDOK  bool
	lstartRaw       string
}

// parsePSArgs parses `ps -ww -A -o pid= -o uid= -o lstart= -o args=` output.
// Darwin ps vis-escapes embedded control characters in args, so every physical
// line must be a complete record. PID, effective UID, and start wall time are
// compared with the independent structured snapshot before args are attached.
// A same-PID row that fails corroboration remains independent evidence.
func parsePSArgs(out []byte, cores map[int]processCore, structuredTruncated bool) (argsByPID map[int]string, minimalByPID map[int]minimalProcessEvidence, contestedByPID map[int]bool, errs []processParseError) {
	argsByPID = make(map[int]string, len(cores))
	seenPIDs := make(map[int]struct{})
	setContested := func(pid int) {
		if contestedByPID == nil {
			contestedByPID = make(map[int]bool)
		}
		contestedByPID[pid] = true
	}
	for line := range bytes.SplitSeq(out, []byte{'\n'}) {
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			continue
		}
		excerpt, excerptTruncated := truncateRunes(string(line), processMaxRawEvidenceBytes)
		lineData := map[string]any{"raw": excerpt}
		if excerptTruncated {
			lineData["raw_truncated"] = true
		}
		fields, command, ok := splitPSFixedFields(line, 7)
		if !ok {
			errs = append(errs, processParseError{
				class:   "ps_args_line_too_short",
				message: "ps args line has too few identity fields",
				data:    lineData,
			})
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil {
			errs = append(errs, processParseError{
				class:   "ps_args_unparseable_pid",
				message: "ps args line does not start with an integer PID",
				data:    lineData,
			})
			continue
		}
		if _, duplicate := seenPIDs[pid]; duplicate {
			errs = append(errs, processParseError{
				class:   "ps_args_duplicate_pid",
				message: "ps args row repeated a PID already recorded; the first row was kept",
				pid:     pid,
				data:    lineData,
			})
			setContested(pid)
			continue
		}
		seenPIDs[pid] = struct{}{}

		effectiveUID, uidErr := strconv.Atoi(fields[1])
		// ps uses the signed -2 representation for the nobody UID on Darwin.
		// It is valid identity evidence and must compare like the same field in
		// the structured ps snapshot.
		effectiveUIDOK := uidErr == nil
		if !effectiveUIDOK {
			errs = append(errs, processParseError{
				class:   "ps_args_unparseable_uid",
				message: "ps args effective UID could not be parsed; the args row remains independent",
				pid:     pid,
				data:    map[string]any{"raw": fields[1]},
			})
		}
		lstartRaw := strings.Join(fields[2:7], " ")
		evidence := minimalProcessEvidence{
			command:         command,
			effectiveUIDRaw: fields[1],
			effectiveUID:    effectiveUID,
			effectiveUIDOK:  effectiveUIDOK,
			lstartRaw:       lstartRaw,
		}
		core, inStructured := cores[pid]
		switch {
		case !inStructured:
			reason := processAssociationReasonPSTruncated
			if !structuredTruncated {
				reason = argsChurnReason
				errs = append(errs, processParseError{
					class:   "ps_args_unjoinable_pid",
					message: "ps args line's PID is not present in the ps structured snapshot",
					pid:     pid,
				})
			}
			evidence.association = descriptorAssociation{state: processAssociationUnverified, reason: reason}
		case !effectiveUIDOK || !core.effectiveUIDOK:
			evidence.association = descriptorAssociation{state: processAssociationUnverified, reason: argsAssociationReasonIdentityUnavailable}
		case effectiveUID != core.effectiveUID:
			evidence.association = descriptorAssociation{state: processAssociationMismatch, reason: argsAssociationReasonUIDMismatch}
		case lstartRaw != core.lstartRaw:
			evidence.association = descriptorAssociation{state: processAssociationMismatch, reason: argsAssociationReasonStartTimeMismatch}
		default:
			argsByPID[pid] = command
			continue
		}
		if minimalByPID == nil {
			minimalByPID = make(map[int]minimalProcessEvidence)
		}
		minimalByPID[pid] = evidence
	}
	return argsByPID, minimalByPID, contestedByPID, errs
}

// lsofFD is one numeric descriptor block from lsof -F0.
type lsofFD struct {
	fd          int
	sourceIndex int
	access      string
	fileType    string
	protocol    string
	name        string
	size        string
	offset      string
	inode       string
	device      string
}

// lsofIdentity is the per-process identity lsof reports in its block header
// (c command, L login name, u user id). Raw values are kept verbatim so no
// identity evidence is dropped to a parse failure. The values attach to the
// owning process or descriptor_owner; for a PID missing from the ps snapshot
// they are the sole identity source.
type lsofIdentity struct {
	command string
	login   string
	uid     string
}

// lsofProcessObservation preserves one source process block. Keeping identity,
// cwd, and numeric descriptors together prevents a repeated or malformed PID
// from collapsing two different lsof observations into one PID-keyed map.
type lsofProcessObservation struct {
	index       int
	pid         int
	pidOK       bool
	identity    lsofIdentity
	cwd         string
	descriptors []lsofFD
	association descriptorAssociation
}

// parseLsof parses `lsof -F0pcLuftaPnsiod` into ordered process observations.
// TCP/UDP FDs owned by network_connections and non-cwd pseudo-FDs are excluded
// and counted in stats. Unix sockets, ICMP, raw IP, and any other protocol stay
// here so file-type-based filtering cannot silently remove unique evidence.
func parseLsof(out []byte, stats *processStats) ([]lsofProcessObservation, []processParseError) {
	var observations []lsofProcessObservation
	var errs []processParseError
	var current *lsofProcessObservation
	var currentFD *lsofFD
	nextFDIndex := 0
	lastWasCwd := false // true when the preceding f field was cwd
	ensureObservation := func() *lsofProcessObservation {
		if current == nil {
			current = &lsofProcessObservation{index: len(observations)}
		}
		return current
	}
	flushFD := func() {
		if currentFD == nil {
			return
		}
		if strings.EqualFold(currentFD.protocol, "TCP") || strings.EqualFold(currentFD.protocol, "UDP") {
			stats.socketFDsExcluded++
			currentFD = nil
			return
		}
		observation := ensureObservation()
		observation.descriptors = append(observation.descriptors, *currentFD)
		currentFD = nil
	}
	flushObservation := func() {
		flushFD()
		if current == nil {
			return
		}
		slices.SortStableFunc(current.descriptors, func(a, b lsofFD) int {
			if a.fd != b.fd {
				return cmp.Compare(a.fd, b.fd)
			}
			return cmp.Compare(a.sourceIndex, b.sourceIndex)
		})
		observations = append(observations, *current)
		current = nil
	}
	for part := range bytes.SplitSeq(out, []byte{0}) {
		field := dropLSOFSetFraming(part)
		if len(field) == 0 {
			continue
		}
		id := field[0]
		value := string(field[1:])
		switch id {
		case 'p':
			flushObservation()
			lastWasCwd = false
			current = &lsofProcessObservation{index: len(observations)}
			newPID, perr := strconv.Atoi(value)
			if perr != nil {
				// A block whose PID cannot be parsed must not inherit the
				// previous block's PID: its descriptors are emitted against
				// an unknown (0) PID and the failure is surfaced.
				excerpt, excerptTruncated := truncateRunes(value, processMaxRawEvidenceBytes)
				unparseablePIDData := map[string]any{"raw": excerpt}
				if excerptTruncated {
					unparseablePIDData["raw_truncated"] = true
				}
				errs = append(errs, processParseError{class: "lsof_unparseable_pid",
					message: "lsof p field is not an integer PID", data: unparseablePIDData})
				continue
			}
			current.pid = newPID
			current.pidOK = true
		case 'c':
			ensureObservation().identity.command = value
		case 'L':
			ensureObservation().identity.login = value
		case 'u':
			ensureObservation().identity.uid = value
		case 'f':
			flushFD()
			ensureObservation()
			if value == processCWDPseudoFD {
				// cwd is consumed as working-directory metadata; the
				// following n field attaches to it, not a numeric FD.
				lastWasCwd = true
				currentFD = nil
				continue
			}
			lastWasCwd = false
			if n, perr := strconv.Atoi(value); perr == nil {
				stats.fileDescriptorsListed++
				currentFD = &lsofFD{fd: n, sourceIndex: nextFDIndex}
				nextFDIndex++
			} else {
				// Non-cwd pseudo-FD (txt, etc.): excluded.
				stats.pseudoFDsExcluded++
				currentFD = nil
			}
		case 'n':
			if lastWasCwd {
				ensureObservation().cwd = value
			} else if currentFD != nil {
				currentFD.name = value
			}
		default:
			if currentFD != nil {
				applyFDField(currentFD, id, value)
			}
		}
	}
	flushObservation()
	return observations, errs
}

// dropLSOFSetFraming removes only the record-set separator that lsof writes
// after a NUL field terminator. It deliberately does not trim the other end:
// bytes between the field tag and its terminating NUL are source evidence, so
// a filename ending in CR or LF must survive unchanged.
func dropLSOFSetFraming(field []byte) []byte {
	if bytes.HasPrefix(field, []byte("\r\n")) {
		return field[2:]
	}
	if len(field) > 0 && (field[0] == '\r' || field[0] == '\n') {
		return field[1:]
	}
	return field
}

// applyFDField stores one descriptor-level lsof field on the current FD
// block. Unknown field ids are ignored by design: lsof may add fields across
// versions and the requested -F set is fixed, so an unknown id carries no
// evidence this module requested.
func applyFDField(fd *lsofFD, id byte, value string) {
	switch id {
	case 'a':
		fd.access = value
	case 't':
		fd.fileType = value
	case 'P':
		fd.protocol = value
	case 's':
		fd.size = value
	case 'o':
		fd.offset = value
	case 'i':
		fd.inode = value
	case 'd':
		fd.device = value
	}
}

// processCore is one parsed ps structured line. The per-field OK flags
// follow the startTimeOK precedent: a failed integer conversion omits the
// numeric field rather than emitting a zero that never existed.
type processCore struct {
	pid                int
	ppid               int
	ppidOK             bool
	realUID            int
	realUIDOK          bool
	effectiveUID       int
	effectiveUIDOK     bool
	savedUID           int
	savedUIDOK         bool
	realGID            int
	realGIDOK          bool
	effectiveGID       int
	effectiveGIDOK     bool
	savedGID           int
	savedGIDOK         bool
	realUsername       string
	effectiveUsername  string
	statusRaw          string
	lstartRaw          string
	etime              string
	comm               string
	startTime          time.Time
	startTimeOK        bool
	startTimeAmbiguous bool
	// unparsedFields holds the raw token of each numeric identity field
	// that is not an integer, by field name.
	unparsedFields map[string]string
}

// putPSNumericIdentity writes the parsed ps numeric identity fields: a
// failed conversion omits the field (never a zero that never existed) and
// writes the raw token to <field>_raw.
func putPSNumericIdentity(data map[string]any, core processCore) {
	if core.ppidOK {
		data["parent_process_id"] = core.ppid
	}
	if core.realUIDOK {
		data["real_uid"] = core.realUID
	}
	if core.effectiveUIDOK {
		data["effective_uid"] = core.effectiveUID
	}
	if core.savedUIDOK {
		data["saved_uid"] = core.savedUID
	}
	if core.realGIDOK {
		data["real_gid"] = core.realGID
	}
	if core.effectiveGIDOK {
		data["effective_gid"] = core.effectiveGID
	}
	if core.savedGIDOK {
		data["saved_gid"] = core.savedGID
	}
	for field, raw := range core.unparsedFields {
		data[field+"_raw"] = raw
	}
}

// newProcessRecord builds a full process record from a parsed structured
// line joined with args. Numeric identity fields are emitted only
// when their conversion succeeded; a failed conversion is surfaced by the
// ps_unparseable_field diagnostic instead of a zero value.
func newProcessRecord(
	state *processRunState,
	core processCore,
	command string,
	commandMatched bool,
	commandAssociation descriptorAssociation,
) types.Record {
	data := map[string]any{
		"record_kind":        processKindProcess,
		"process_id":         core.pid,
		"real_username":      core.realUsername,
		"effective_username": core.effectiveUsername,
		"process_status_raw": core.statusRaw,
		"elapsed_time":       core.etime,
	}
	if commandMatched {
		data["command"] = command
	}
	data["command_association_state"] = commandAssociation.state
	data["command_association_reason"] = commandAssociation.reason
	putPSNumericIdentity(data, core)
	if core.comm != "" {
		// ps comm is source-reported command identity. It may be a path, a
		// basename, or another kernel-supplied label; it is not a verified
		// executable path.
		data["ps_comm"] = core.comm
	}
	var eventTime time.Time
	var eventDesc string
	if core.startTimeOK {
		eventTime = core.startTime.UTC()
		data["process_start_time"] = eventTime.Format(time.RFC3339Nano)
		eventDesc = processEventTimeProcess
		if core.startTimeAmbiguous {
			data["process_start_time_raw"] = core.lstartRaw
			data["process_start_time_ambiguous"] = true
			eventDesc = "kernel process start time (ambiguous local wall time; one possible instant emitted)"
		}
	} else {
		eventTime = state.snapshotStart
		eventDesc = "kernel process start time (unparseable lstart; using snapshot start time)"
		if core.lstartRaw != "" {
			data["process_start_time_raw"] = core.lstartRaw
		}
	}
	return types.Record{
		Module:        processModuleName,
		Category:      processCategory,
		CollectionID:  state.collectionID,
		Hostname:      state.hostname,
		Username:      core.realUsername,
		Collected:     state.snapshotStart,
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// putLSOFObservation attaches source-block evidence to its owning record.
// Callers only attach this to a ps process after corroboration succeeds;
// mismatch and unverified observations live on descriptor_owner records.
func putLSOFObservation(state *processRunState, data map[string]any, observation lsofProcessObservation) {
	data["association_state"] = observation.association.state
	data["association_reason"] = observation.association.reason
	data["lsof_observation_index"] = observation.index
	data["file_descriptors_observed_at"] = state.snapshotStart.Format(time.RFC3339Nano)
	if observation.identity.command != "" {
		data["lsof_command"] = observation.identity.command
	}
	if observation.identity.login != "" {
		data["lsof_login"] = observation.identity.login
	}
	if observation.identity.uid != "" {
		data["lsof_uid"] = observation.identity.uid
	}
	if observation.cwd != "" {
		data["working_directory"] = observation.cwd
	}
	if observation.association.state == processAssociationMismatch {
		data["uid_mismatch"] = true
	}
}

// newDescriptorOwner preserves one lsof source block that cannot be
// safely associated with a ps process. It deliberately contains no ps
// context: PID, when parseable, and lsof's own identity are the only claims.
func newDescriptorOwner(state *processRunState, observation lsofProcessObservation) types.Record {
	data := map[string]any{"record_kind": descriptorOwnerKind}
	if observation.pidOK {
		data["process_id"] = observation.pid
	}
	putLSOFObservation(state, data, observation)
	return types.Record{
		Module:        processModuleName,
		Category:      processCategory,
		CollectionID:  state.collectionID,
		Hostname:      state.hostname,
		Username:      observation.identity.login,
		Collected:     state.snapshotStart,
		EventTime:     state.snapshotStart,
		EventTimeDesc: processEventTimeFD,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// newDescriptorData builds the lossless descriptor object embedded in an
// owner or process record (or, on overflow, in a linked chunk record).
func newDescriptorData(fd lsofFD) map[string]any {
	data := map[string]any{
		"fd":        fd.fd,
		"file_type": fd.fileType,
		"name":      fd.name,
	}
	if fd.access != "" {
		data["access"] = fd.access
	}
	if fd.protocol != "" {
		data["protocol"] = fd.protocol
	}
	if fd.size != "" {
		data["size"] = fd.size
	}
	if fd.offset != "" {
		data["offset"] = fd.offset
	}
	if fd.inode != "" {
		data["inode"] = fd.inode
	}
	if fd.device != "" {
		data["device"] = fd.device
	}
	return data
}

type descriptorChunkRange struct {
	start int
	end   int
}

// emitDescriptorSet emits an owner and all of its descriptors as one record
// whenever possible. On overflow it plans deterministic contiguous chunks,
// validates the parent and every chunk before emitting the parent, then emits
// them in order. This preflight prevents representability failures from
// leaving a partial descriptor set.
func emitDescriptorSet(
	ctx context.Context,
	state *processRunState,
	parent types.Record,
	observation lsofProcessObservation,
	emit func(types.Record) error,
) (bool, error) {
	descriptors := make([]map[string]any, len(observation.descriptors))
	for i, fd := range observation.descriptors {
		descriptors[i] = newDescriptorData(fd)
	}

	inline := cloneProcessRecord(parent)
	inline.Data["file_descriptor_storage"] = descriptorStorageInline
	inline.Data["file_descriptor_count"] = len(descriptors)
	inline.Data["file_descriptors"] = descriptors
	inlineSize, err := encodedRecordSize(inline)
	if err != nil {
		return false, emitUnrepresentableRecord(state, inline, 0, err, nil, emit)
	}
	if inlineSize <= processMaxRecordEncodedBytes {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if err := emit(inline); err != nil {
			return false, err
		}
		state.stats.fileDescriptorsInline += len(descriptors)
		state.stats.fileDescriptorsEmitted += len(descriptors)
		return true, nil
	}
	if len(descriptors) == 0 {
		return false, emitUnrepresentableRecord(state, inline, inlineSize, nil, nil, emit)
	}

	descriptorSetID := fmt.Sprintf("lsof:%d", observation.index)
	ranges, err := planDescriptorChunks(state, parent, observation, descriptorSetID, descriptors)
	if err != nil {
		var unrepresentable *descriptorUnrepresentableError
		if errors.As(err, &unrepresentable) {
			return false, emitUnrepresentableRecord(state, unrepresentable.record, unrepresentable.encodedBytes,
				unrepresentable.cause, unrepresentable.extra, emit)
		}
		return false, fmt.Errorf("process: plan descriptor chunks: %w", err)
	}
	chunkedParent := cloneProcessRecord(parent)
	chunkedParent.Data["file_descriptor_storage"] = descriptorStorageChunked
	chunkedParent.Data["file_descriptor_count"] = len(descriptors)
	chunkedParent.Data["descriptor_set_id"] = descriptorSetID
	chunkedParent.Data["descriptor_chunk_count"] = len(ranges)

	chunks := make([]types.Record, 0, len(ranges))
	for i, chunkRange := range ranges {
		chunk := newDescriptorChunk(state, chunkedParent, observation, descriptorSetID,
			i, len(ranges), chunkRange.start, descriptors[chunkRange.start:chunkRange.end])
		chunks = append(chunks, chunk)
	}

	// Recheck the finalized records with the exact chunk count before any
	// member of the set reaches the callback.
	if size, sizeErr := encodedRecordSize(chunkedParent); sizeErr != nil || size > processMaxRecordEncodedBytes {
		return false, emitUnrepresentableRecord(state, chunkedParent, size, sizeErr, nil, emit)
	}
	for i, chunk := range chunks {
		size, sizeErr := encodedRecordSize(chunk)
		if sizeErr != nil || size > processMaxRecordEncodedBytes {
			extra := map[string]any{
				"descriptor_set_id":      descriptorSetID,
				"descriptor_chunk_index": i,
			}
			return false, emitUnrepresentableRecord(state, chunk, size, sizeErr, extra, emit)
		}
	}

	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := emit(chunkedParent); err != nil {
		return false, err
	}
	for i, chunk := range chunks {
		if err := ctx.Err(); err != nil {
			return true, err
		}
		if err := emit(chunk); err != nil {
			return true, err
		}
		count := ranges[i].end - ranges[i].start
		state.stats.fileDescriptorsChunked += count
		state.stats.fileDescriptorsEmitted += count
		state.stats.descriptorChunksEmitted++
	}
	state.stats.descriptorSetsChunked++
	return true, nil
}

// planDescriptorChunks encodes each descriptor once, then greedily packs the
// largest contiguous range using an exact empty-chunk baseline plus JSON array
// payload and integer-width deltas. This keeps planning linear in descriptor
// bytes. It starts with a one-digit chunk-count hint and replans only when the
// result crosses a decimal-width boundary.
func planDescriptorChunks(
	state *processRunState,
	parent types.Record,
	observation lsofProcessObservation,
	descriptorSetID string,
	descriptors []map[string]any,
) ([]descriptorChunkRange, error) {
	descriptorSizes := make([]int, len(descriptors))
	for i, descriptor := range descriptors {
		size, err := jsonValueSize(descriptor)
		if err != nil {
			candidate := newDescriptorChunk(state, parent, observation, descriptorSetID,
				0, len(descriptors), i, descriptors[i:i+1])
			fd, _ := descriptor["fd"].(int)
			return nil, &descriptorUnrepresentableError{
				record: candidate,
				cause:  err,
				extra: map[string]any{
					"descriptor_set_id": descriptorSetID,
					"descriptor_index":  i,
					"fd":                fd,
				},
			}
		}
		descriptorSizes[i] = size
	}
	chunkCountHint := 1
	for {
		ranges, err := packDescriptorChunks(state, parent, observation, descriptorSetID,
			descriptors, descriptorSizes, chunkCountHint)
		if err != nil {
			return nil, err
		}
		// Only decimal width affects encoded size. Replan when the result
		// crosses a digit boundary; otherwise the exact finalized count has
		// the same size as the hint used for packing.
		if len(strconv.Itoa(len(ranges))) <= len(strconv.Itoa(chunkCountHint)) {
			return ranges, nil
		}
		chunkCountHint = len(ranges)
	}
}

func packDescriptorChunks(
	state *processRunState,
	parent types.Record,
	observation lsofProcessObservation,
	descriptorSetID string,
	descriptors []map[string]any,
	descriptorSizes []int,
	chunkCountHint int,
) ([]descriptorChunkRange, error) {
	ranges := make([]descriptorChunkRange, 0)
	for start := 0; start < len(descriptors); {
		emptyChunk := newDescriptorChunk(state, parent, observation, descriptorSetID,
			len(ranges), chunkCountHint, start, descriptors[start:start])
		baseSize, err := encodedRecordSize(emptyChunk)
		if err != nil {
			return nil, &descriptorUnrepresentableError{
				record: emptyChunk,
				cause:  err,
				extra: map[string]any{
					"descriptor_set_id": descriptorSetID,
					"descriptor_index":  start,
				},
			}
		}

		end := start
		payloadSize := 0
		for end < len(descriptors) {
			count := end - start + 1
			nextPayloadSize := payloadSize + descriptorSizes[end]
			if count > 1 {
				nextPayloadSize++ // comma between adjacent array elements
			}
			countWidthDelta := len(strconv.Itoa(count)) - 1 // baseline contains 0
			if baseSize+nextPayloadSize+countWidthDelta > processMaxRecordEncodedBytes {
				break
			}
			payloadSize = nextPayloadSize
			end++
		}
		if end == start {
			fd, _ := descriptors[start]["fd"].(int)
			candidate := newDescriptorChunk(state, parent, observation, descriptorSetID,
				len(ranges), chunkCountHint, start, descriptors[start:start+1])
			size, sizeErr := encodedRecordSize(candidate)
			return nil, &descriptorUnrepresentableError{
				record:       candidate,
				encodedBytes: size,
				cause:        sizeErr,
				extra: map[string]any{
					"descriptor_set_id": descriptorSetID,
					"descriptor_index":  start,
					"fd":                fd,
				},
			}
		}
		ranges = append(ranges, descriptorChunkRange{start: start, end: end})
		start = end
	}
	return ranges, nil
}

// jsonValueSize returns the compact encoded size of one JSON value using the
// same HTML-escaping policy as Record.JSONLine.
func jsonValueSize(value any) (int, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return 0, err
	}
	return len(bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})), nil
}

type descriptorUnrepresentableError struct {
	record       types.Record
	encodedBytes int
	cause        error
	extra        map[string]any
}

func (e *descriptorUnrepresentableError) Error() string {
	if e.cause != nil {
		return fmt.Sprintf("descriptor record cannot be encoded: %v", e.cause)
	}
	return fmt.Sprintf("descriptor record is %d bytes, exceeding the %d-byte limit", e.encodedBytes, processMaxRecordEncodedBytes)
}

// newDescriptorChunk builds a link-only overflow record. Process
// and lsof identity remain single-sourced on the parent instead of being
// repeated on every chunk.
func newDescriptorChunk(
	state *processRunState,
	parent types.Record,
	observation lsofProcessObservation,
	descriptorSetID string,
	chunkIndex, chunkCount, startIndex int,
	descriptors []map[string]any,
) types.Record {
	data := map[string]any{
		"record_kind":                 descriptorChunkKind,
		"descriptor_set_id":           descriptorSetID,
		"owner_record_kind":           parent.Data["record_kind"],
		"lsof_observation_index":      observation.index,
		"descriptor_chunk_index":      chunkIndex,
		"descriptor_chunk_count":      chunkCount,
		"descriptor_start_index":      startIndex,
		"chunk_file_descriptor_count": len(descriptors),
		"file_descriptors":            descriptors,
	}
	if observation.pidOK {
		data["process_id"] = observation.pid
	}
	return types.Record{
		Module:        processModuleName,
		Category:      processCategory,
		CollectionID:  state.collectionID,
		Hostname:      state.hostname,
		Username:      parent.Username,
		Collected:     state.snapshotStart,
		EventTime:     state.snapshotStart,
		EventTimeDesc: processEventTimeFD,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// newProcessDiagnosticRecord builds a parser_diagnostic record. The
// optional extra data maps are merged in for diagnostics that carry bounded
// raw evidence; the message itself stays sanitized.
func newProcessDiagnosticRecord(state *processRunState, source, class, message string, pid int, extra ...map[string]any) types.Record {
	data := map[string]any{
		"record_kind": processKindDiagnostic,
		"source":      source,
		"class":       class,
		"message":     message,
	}
	if pid != 0 {
		data["process_id"] = pid
	}
	for _, m := range extra {
		maps.Copy(data, m)
	}
	return types.Record{
		Module:        processModuleName,
		Category:      processCategory,
		CollectionID:  state.collectionID,
		Hostname:      state.hostname,
		Collected:     state.snapshotStart,
		EventTime:     state.snapshotStart,
		EventTimeDesc: processEventTimeError,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// addProcessStatus writes the counters of the run to the status. Each lsof
// stderr line becomes an issue of kind stderr: the line is kept, so it does
// not set partial. The full stderr of lsof and of the two ps runs is also
// kept, with no cap, as lsof_stderr, ps_stderr and ps_args_stderr (R13). collect records the failed ps and lsof sources. A record
// that cannot be emitted puts the run error under source_errors["output"].
func addProcessStatus(ctx context.Context, st *collection.Status, state *processRunState, collectErr error) {
	stats := state.stats
	eligibleDescriptors := stats.fileDescriptorsListed - stats.socketFDsExcluded
	for _, counter := range []struct {
		name string
		n    int
	}{
		{"processes_listed_count", stats.processesListed},
		{"processes_emitted", stats.processesEmitted},
		{"processes_not_in_ps_snapshot_count", stats.processesNotInPSSnapshot},
		{"processes_ps_snapshot_truncated_count", stats.processesPSSnapshotTruncated},
		{"ps_args_rows_matched_count", stats.psArgsRowsMatched},
		{"ps_args_rows_mismatched_count", stats.psArgsRowsMismatched},
		{"ps_args_rows_unverified_count", stats.psArgsRowsUnverified},
		{"file_descriptors_listed_count", stats.fileDescriptorsListed},
		{"file_descriptors_eligible_count", eligibleDescriptors},
		{"file_descriptors_emitted", stats.fileDescriptorsEmitted},
		{"file_descriptors_unemitted_count", eligibleDescriptors - stats.fileDescriptorsEmitted},
		{"file_descriptors_matched_count", stats.fileDescriptorsMatched},
		{"file_descriptors_mismatched_count", stats.fileDescriptorsMismatched},
		{"file_descriptors_unverified_count", stats.fileDescriptorsUnverified},
		{"file_descriptors_inline_count", stats.fileDescriptorsInline},
		{"file_descriptors_chunked_count", stats.fileDescriptorsChunked},
		{"descriptor_chunks_emitted", stats.descriptorChunksEmitted},
		{"descriptor_sets_chunked_count", stats.descriptorSetsChunked},
		{"descriptor_owner_observations_emitted", stats.descriptorOwnersEmitted},
		{"socket_fds_excluded", stats.socketFDsExcluded},
		{"pseudo_fds_excluded", stats.pseudoFDsExcluded},
		{"working_directories_resolved_count", stats.workingDirectoriesResolved},
		{"orphaned_cwd_count", stats.orphanedCWD},
		{"parse_errors", stats.parseErrors},
		{"parse_unparsed_count", stats.parseUnparsed},
		{"emission_errors", stats.emissionErrors},
	} {
		st.Add(counter.name, counter.n)
	}
	st.Set("concurrent_invocation", stats.concurrentInvocation)
	if stats.psSnapshotTruncated {
		st.Set("ps_snapshot_truncated", true)
	}
	for _, stderr := range []struct{ key, text string }{
		{"lsof_stderr", stats.lsofStderr},
		{"ps_stderr", stats.psStderr},
		{"ps_args_stderr", stats.psArgsStderr},
	} {
		if stderr.text != "" {
			st.Set(stderr.key, stderr.text)
		}
	}
	for _, line := range strings.Split(stats.lsofStderr, "\n") {
		if line = strings.TrimRight(line, "\r"); strings.TrimSpace(line) != "" {
			st.Issue(collection.Issue{Kind: "stderr", Path: processLSOFPath, Error: line})
		}
	}
	var sinkErr *collection.SinkError
	if stats.emissionErrors > 0 && collectErr != nil && ctx.Err() == nil && !errors.As(collectErr, &sinkErr) {
		st.SourceError(processSourceOutput, collectErr.Error())
		state.fatalSourceText = ""
	}
}

func cloneProcessRecord(record types.Record) types.Record {
	record.Data = maps.Clone(record.Data)
	return record
}

func encodedRecordSize(record types.Record) (int, error) {
	encoded, err := record.JSONLine()
	return len(encoded), err
}

func validateRecordSize(record types.Record) error {
	size, err := encodedRecordSize(record)
	if err != nil {
		return fmt.Errorf("process: encode %v record: %w", record.Data["record_kind"], err)
	}
	if size > processMaxRecordEncodedBytes {
		return fmt.Errorf("process: %v record is %d bytes, exceeding the %d-byte limit",
			record.Data["record_kind"], size, processMaxRecordEncodedBytes)
	}
	return nil
}

// emitStandaloneRecord applies the same fail-closed record-size contract to
// records that do not own descriptor sets.
func emitStandaloneRecord(state *processRunState, record types.Record, emit func(types.Record) error) error {
	size, err := encodedRecordSize(record)
	if err != nil || size > processMaxRecordEncodedBytes {
		return emitUnrepresentableRecord(state, record, size, err, nil, emit)
	}
	return emit(record)
}

// emitUnrepresentableRecord emits one bounded diagnostic, then returns a hard
// error. It never substitutes the diagnostic for the missing evidence and
// continues: callers terminate the run so data loss cannot look complete.
func emitUnrepresentableRecord(
	state *processRunState,
	record types.Record,
	encodedBytes int,
	cause error,
	extra map[string]any,
	emit func(types.Record) error,
) error {
	state.stats.emissionErrors++
	data := victimData(record)
	data["limit_bytes"] = processMaxRecordEncodedBytes
	if encodedBytes > 0 {
		data["encoded_bytes"] = encodedBytes
	}
	maps.Copy(data, extra)
	message := "record exceeded the encoded size limit; collection stopped before emitting the incomplete record set"
	problem := fmt.Errorf("process: %v record cannot be emitted losslessly", record.Data["record_kind"])
	if cause != nil {
		message = "record could not be JSON-encoded; collection stopped before emitting the incomplete record set"
		problem = errors.Join(problem, cause)
	}
	diag := newProcessDiagnosticRecord(state, processSourceOutput, "record_unrepresentable",
		message, victimPID(record), data)
	diag.Data["record_kind"] = processKindUnrepresentable
	diag.Data["evidence_partial"] = true
	emitErr := emit(diag)
	if emitErr != nil {
		return errors.Join(problem, emitErr)
	}
	return problem
}

// victimPID returns the process an unrepresentable record was about, or 0
// when the record carries no PID.
func victimPID(record types.Record) int {
	pid, _ := record.Data["process_id"].(int)
	return pid
}

// victimData carries bounded victim identity on a hard size failure.
func victimData(record types.Record) map[string]any {
	data := map[string]any{"failed_record_kind": record.Data["record_kind"]}
	if fd, ok := record.Data["fd"].(int); ok {
		data["fd"] = fd
	}
	if observationIndex, ok := record.Data["lsof_observation_index"].(int); ok {
		data["lsof_observation_index"] = observationIndex
	}
	if descriptorSetID, ok := record.Data["descriptor_set_id"].(string); ok {
		data["descriptor_set_id"] = descriptorSetID
	}
	if cmd, ok := record.Data["command"].(string); ok && cmd != "" {
		excerpt, truncated := truncateRunes(cmd, processMaxRawEvidenceBytes)
		data["command_excerpt"] = excerpt
		if truncated {
			data["command_excerpt_truncated"] = true
		}
	}
	return data
}

// newMinimalProcessRecord builds an args-only process record that could not be
// joined to structured ps output. It carries no identity it cannot prove: no
// kernel start time, no envelope username, only the PID and command line.
func newMinimalProcessRecord(state *processRunState, pid int, evidence minimalProcessEvidence) types.Record {
	data := map[string]any{
		"record_kind":        processKindProcess,
		"process_id":         pid,
		"command":            evidence.command,
		"association_state":  evidence.association.state,
		"association_reason": evidence.association.reason,
	}
	if evidence.effectiveUIDOK {
		data["ps_args_effective_uid"] = evidence.effectiveUID
	} else if evidence.effectiveUIDRaw != "" {
		data["ps_args_effective_uid_raw"] = evidence.effectiveUIDRaw
	}
	if evidence.lstartRaw != "" {
		data["ps_args_start_time_raw"] = evidence.lstartRaw
	}
	return types.Record{
		Module:        processModuleName,
		Category:      processCategory,
		CollectionID:  state.collectionID,
		Hostname:      state.hostname,
		Collected:     state.snapshotStart,
		EventTime:     state.snapshotStart,
		EventTimeDesc: processEventTimeMinimal,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// dropUnterminatedTail removes the trailing segment of a failed tool's
// output that the tool never terminated: a killed process can stop
// mid-line, and a partial line is not whole evidence. Some tools write
// framing bytes after their final delimiter; trailingFraming declares those
// bytes so complete output is not mistaken for a partial tail. It reports
// whether a tail was dropped.
func dropUnterminatedTail(out []byte, sep byte, trailingFraming string) ([]byte, bool) {
	if len(out) == 0 {
		return out, false
	}

	terminatedEnd := len(out)
	for terminatedEnd > 0 && strings.ContainsRune(trailingFraming, rune(out[terminatedEnd-1])) {
		terminatedEnd--
	}
	if terminatedEnd > 0 && out[terminatedEnd-1] == sep {
		return out, false
	}

	idx := bytes.LastIndexByte(out[:terminatedEnd], sep)
	if idx < 0 {
		return nil, true
	}
	return out[:idx+1], true
}

// truncateRunes caps s at max bytes without splitting a UTF-8 rune, so
// truncation never manufactures invalid bytes that encoding/json would
// silently rewrite to U+FFFD — corrupted evidence. It reports whether
// truncation occurred.
func truncateRunes(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end], true
}

// sanitizeErr returns a host-evidence-safe description of a tool error: the
// error class only (exit status, timeout, not-found). The tool's stderr,
// which may carry private paths or argv, never appears here because
// runProcessCommand captures it into a separate buffer instead of letting
// exec.Cmd fold it into the returned error. Keep that setup intact if
// runProcessCommand changes, or stderr would silently leak into evidence.
func sanitizeErr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// logToolFailure logs every invocation error at Debug, adding bounded stderr
// when available. This logging path does not add stderr to evidence records;
// addProcessStatus keeps the full lsof and ps stderr in the status record.
func logToolFailure(tool string, err error, stderr string) {
	event := log.Debug().Str("tool", tool).Err(err)
	// Rune-aware so a debug line never ends in a mangled character (the same
	// standard truncateRunes applies to the evidence path).
	if stderr != "" {
		if t, truncated := truncateRunes(stderr, processMaxRawEvidenceBytes); truncated {
			stderr = t + "..."
		} else {
			stderr = t
		}
		event = event.Str("stderr", stderr)
	}
	event.Msg("process: tool invocation failed")
}
