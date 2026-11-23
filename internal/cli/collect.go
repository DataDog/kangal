// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/orchestration"
	"github.com/DataDog/kangal/internal/output"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
	"github.com/DataDog/kangal/internal/upload"

	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

const defaultModuleConcurrency = 8

func init() {
	// Flags relevant only to 'collect'. Flags are listed in help in the
	// order they are defined here, inside their help group.
	flags := collectCmd.Flags()
	flags.SortFlags = false
	flags.StringP("modules", "m", "", "modules or groups to run, comma-separated (see kangal list)")
	flags.Int("concurrency", defaultModuleConcurrency, "maximum modules that run at the same time; 0 means no limit")
	flags.String("collection-id", "", "ID for this run (default: a new UUID)")
	flags.StringP("out", "o", "", "write all records to this one file (gzip JSONL unless --no-compression)")
	flags.Bool("no-compression", false, "write plain JSONL, not gzip")
	flags.Bool("no-archive", false, "keep the output directory; do not make a .tar")
	flags.String("split-size", "", "split the .tar into parts of this size, e.g. 500M or 2G (binary units)")
	flags.StringP("tcp", "t", "", "send records to this port on localhost; a receiver must listen")
	flags.BoolP("progress", "p", false, "show live progress on stderr, with the Kangal logo when the terminal can draw images (terminal only)")
	flags.Bool("s3-upload", false, "upload the output file to the presigned S3 PUT URL in KANGAL_S3_PUT_URL (⚠️ use sudo -E)")
	flags.Bool("keep-local", false, "keep the local file after the upload")
	setHelpGroup(collectCmd, "Collection", "modules", "concurrency", "collection-id")
	setHelpGroup(collectCmd, "Output", "out", "no-compression", "no-archive", "split-size", "tcp", "progress")
	setHelpGroup(collectCmd, "Upload", "s3-upload", "keep-local")
	collectCmd.SetUsageFunc(collectUsage)
}

var collectCmd = &cobra.Command{
	Use:   "collect -m <modules> [flags]",
	Short: "Run modules and write their records to files, TCP or S3",
	Long: `Run modules and write their records. By default, Kangal writes one file,
<timestamp>-<host>-kangal.tar, in the current directory.`,
	Example: `  # Run the triage group
  kangal collect -m triage

  # Run the browser/chrome category with its short name, and keep the
  # output directory; do not make a .tar
  kangal collect -m chrome --no-archive

  # Send records as plain JSONL to a receiver on localhost port 9000
  kangal collect -m triage --tcp 9000

  # Upload the .tar to S3. Kangal deletes the local file only after S3
  # confirms the upload.
  export KANGAL_S3_PUT_URL="$PUT_URL"
  sudo -E kangal collect -m all --s3-upload

  # Upload one gzip JSONL file for a log pipeline
  export KANGAL_S3_PUT_URL="$PUT_URL"
  sudo -E kangal collect -m all --out records.json.gz --s3-upload`,
	RunE: func(cmd *cobra.Command, args []string) (err error) {
		ctx := cmd.Context()
		opts := FromContext(ctx)
		if err := validateModuleConcurrency(opts.Concurrency); err != nil {
			return err
		}
		if err := validateArchiveOptions(opts); err != nil {
			return err
		}
		if err := validateModuleNames(opts.Modules); err != nil {
			return err
		}
		uploader, err := newUploader(opts, time.Now())
		if err != nil {
			return err
		}

		collectionID := resolveCollectionID(opts.CollectionID)

		// Add collection_id to logger for all subsequent logs
		log.Logger = log.Logger.With().Str("collection_id", collectionID).Logger()

		// Resolve modules. After the pre-run checks above, do not return early:
		// the "no modules" and "no valid modules" cases still emit manifests.
		var preflightErr error
		var unknownModules []string
		var mods []registry.Module
		var requestedModules []string

		if len(opts.Modules) == 0 {
			preflightErr = fmt.Errorf("no modules specified; use --modules/-m with module names or groups (e.g., -m triage)")
		} else {
			resolvedNames := registry.ResolveModules(opts.Modules)
			// requestedModules reflects the expanded list (groups expanded, unknowns
			// included) so the manifest records what was actually requested, not
			// the raw --modules flag value.
			requestedModules = resolvedNames
			mods = make([]registry.Module, 0, len(resolvedNames))
			for _, name := range resolvedNames {
				m, ok := registry.Get(name)
				if !ok {
					// validateModuleNames rejects unknown names that the user
					// typed. A name here comes from a group definition, and
					// ResolveModules already logged it.
					unknownModules = append(unknownModules, name)
					continue
				}
				mods = append(mods, m)
			}
			if len(mods) == 0 {
				preflightErr = fmt.Errorf("no valid modules to run")
			}
		}

		// Build resolved module names list
		resolvedModuleNames := make([]string, 0, len(mods))
		for _, m := range mods {
			resolvedModuleNames = append(resolvedModuleNames, m.Name())
		}

		// Build started-record errors from unknown modules
		var startedErrors []string
		for _, name := range unknownModules {
			startedErrors = append(startedErrors, fmt.Sprintf("%s: unknown_module", name))
		}
		stats := orchestration.NewStats(unknownModules)
		executionPlan, err := orchestration.Build(mods, opts.Concurrency, stats)
		if err != nil {
			return fmt.Errorf("plan collection: %w", err)
		}
		snapshot := newCollectionSnapshot(collectionID)

		// Create the writer even if preflightErr is set, so manifests can be emitted.
		w, err := output.NewWriter(output.Config{
			OutPath:       opts.OutPath,
			TCPAddr:       opts.TCPAddr,
			NoCompression: opts.NoCompression,
			NoArchive:     opts.NoArchive,
			SplitSize:     opts.SplitSize,
			Hostname:      snapshot.Hostname(),
			StartedAt:     snapshot.StartedAt(),
			Uploader:      uploader,
			KeepLocal:     opts.KeepLocal,
		})
		if err != nil {
			return err
		}
		// A TCP receiver must listen before the run starts. Without one, each
		// record would retry the connection.
		if c, ok := w.(output.Connector); ok {
			if err := c.Connect(ctx); err != nil {
				return fmt.Errorf("tcp connect failed: %w", err)
			}
		}

		// The debug log writes the lines that it queued since startup, and
		// the later lines until Close, to the output.
		debug := activeDebugLog
		activeDebugLog = nil // one collect run uses it
		// The display replaces the global logger, so it starts before the
		// debug log goroutine can log. It finishes after the output closes,
		// so its summary can give the upload result.
		display := startProgress(opts, executionPlan, snapshot, collectionID, w, debug)
		defer display.finish(w)
		if debug != nil {
			debug.Start(context.WithoutCancel(ctx), w, collectionID)
		}
		defer func() {
			err = closeOutputWriter(err, w, debug)
		}()

		// Write the started manifest synchronously before any module runs.
		startedRec := collection.NewStartedManifest(collectionID, requestedModules, resolvedModuleNames, startedErrors)
		// Write the started manifest and flush it for process-interruption
		// recovery. A successful Write may still leave the record buffered
		// (e.g. in a bufio.Writer), so the flush error is joined with the write
		// error: a lost started manifest must affect status classification and
		// the returned command error.
		startedWriteErr := writeStartedManifest(ctx, w, startedRec)
		if startedWriteErr != nil {
			log.Error().Err(startedWriteErr).Msg("failed to write or flush started manifest")
		}

		// Writer goroutine for module records. Counts reflect records that
		// were actually written, not merely emitted — a failed write does not
		// increment the count, so the manifest's total_records is a
		// delivered-records figure rather than an attempted-records figure.
		recordsCh := make(chan types.Record, 1024)
		done := make(chan struct{})
		var writeErr error
		var totalRecords int
		var moduleRecordCounts map[string]int
		go func() {
			defer close(done)
			totalRecords, moduleRecordCounts, writeErr = drainRecords(ctx, recordsCh, w, collectionID, display.onRecord)
		}()

		// Run modules only if preflight succeeded. Outcomes are recorded into
		// stats by orchestration.Plan.Execute (handleModuleResult), which is
		// the single source of truth for per-module success/failure.
		var collectErr error
		if preflightErr == nil {
			collectErr = executeCollectionPlan(ctx, executionPlan, snapshot, recordsCh)
		}
		close(recordsCh)
		<-done

		// Flush any buffered module-record writes (e.g. jsonWriter's
		// bufio.Writer) now, so a delayed flush failure is reflected in
		// outputErr and the final manifest instead of surfacing only
		// later, in the deferred Close() after the final manifest already
		// reports "completed".
		var flushErr error
		if flusher, ok := w.(interface{ Flush() error }); ok {
			flushErr = flusher.Flush()
			if flushErr != nil {
				log.Error().Err(flushErr).Msg("failed to flush module records")
			}
		}

		// Aggregate output-delivery errors: a lost started manifest is the
		// same class of failure as a lost module record — neither reaches the
		// consumer — so both feed status classification and the returned
		// error. The final-manifest write error is joined after its write
		// below; it cannot appear in the final manifest itself.
		outputErr := errors.Join(startedWriteErr, writeErr, flushErr)

		// Classify final status and build the final manifest.
		finalStatus := classifyFinalStatus(ctx, preflightErr, collectErr, outputErr, stats)

		// Aggregate all lifecycle errors into module-prefixed strings.
		allErrors := startedErrors
		allErrors = append(allErrors, collection.FlattenErrors(preflightErr)...)
		allErrors = append(allErrors, collection.FlattenErrors(collectErr)...)
		allErrors = append(allErrors, collection.FlattenErrors(writeErr)...)
		allErrors = append(allErrors, collection.FlattenErrors(startedWriteErr)...)
		allErrors = append(allErrors, collection.FlattenErrors(flushErr)...)

		// Write the final manifest with a detached bounded context so it is
		// persisted even when the command context is cancelled. WithoutCancel
		// detaches cancellation from the parent while retaining its values
		// (collection_id, tracing, etc.) for the final write.
		finalCtx, finalCancel := context.WithTimeout(context.WithoutCancel(ctx), collection.FinalManifestTimeout)
		defer finalCancel()

		finalRec := collection.NewFinalManifest(
			collectionID, finalStatus,
			requestedModules, resolvedModuleNames,
			allErrors,
			totalRecords,
			stats.Completed(), stats.Failed(), stats.Unresolved(),
			moduleRecordCounts,
		)
		if err := w.Write(finalCtx, finalRec); err != nil {
			log.Error().Err(err).Msg("failed to write final manifest")
			outputErr = errors.Join(outputErr, err)
		}

		return errors.Join(outputErr, collectErr, preflightErr)
	},
}

func resolveCollectionID(customID string) string {
	if customID != "" {
		return customID
	}
	return uuid.New().String()
}

func newCollectionSnapshot(collectionID string) collection.Snapshot {
	startedAt := time.Now().UTC()
	hostname, err := os.Hostname()
	if err != nil {
		log.Debug().Err(err).Msg("collection: hostname lookup failed; snapshot hostname will be empty")
		hostname = ""
	}

	return collection.NewSnapshot(collectionID, startedAt, hostname)
}

// writeStartedManifest writes the started manifest and flushes Kangal's
// userspace buffers for process-interruption recovery. A successful Write may
// still leave the record buffered (e.g. in a bufio.Writer), so Flush is what
// pushes it toward the file or stdout; its error is joined with the write error
// and returned so a lost started manifest affects status classification and the
// command result. Writers that do not implement Flush (e.g. the TCP writer)
// skip the flush step.
func writeStartedManifest(ctx context.Context, w output.Writer, rec types.Record) error {
	var errs error
	if err := w.Write(ctx, rec); err != nil {
		errs = errors.Join(errs, err)
	}
	if flusher, ok := w.(interface{ Flush() error }); ok {
		if err := flusher.Flush(); err != nil {
			errs = errors.Join(errs, err)
		}
	}
	return errs
}

// classifyFinalStatus determines the final collection status from lifecycle
// signals. It is the single layer that sees all four — preflight, collect,
// output delivery, and per-module outcomes (stats) — so it owns the verdict.
// Precedence is evaluated top-down; the first matching condition wins.
// Cancellation/interruption takes priority over everything; preflight failure
// (no modules / no valid modules) beats output errors; then all-failed
// (or orchestration failure before any module completed) beats partial;
// then any failed module, unresolved module, output-delivery error, or
// non-cancellation collectErr yields completed_partially. Only a clean run
// yields completed.
func classifyFinalStatus(ctx context.Context, preflightErr, collectErr, outputErr error, stats *orchestration.Stats) string {
	if isInterrupted(ctx.Err()) || isInterrupted(collectErr) {
		return collection.StatusInterrupted
	}
	if preflightErr != nil {
		return collection.StatusFailed
	}

	completed := stats.Completed()
	failed := stats.Failed()
	unresolved := stats.Unresolved()

	// Orchestration failed before any module completed, or every module
	// failed: the collection did not deliver usable output.
	if len(completed) == 0 && (len(failed) > 0 || collectErr != nil) {
		return collection.StatusFailed
	}
	// Some modules completed but collection infrastructure failed, a module
	// failed, a name was unresolved, or a record was lost: partial.
	if collectErr != nil || outputErr != nil || len(failed) > 0 || len(unresolved) > 0 {
		return collection.StatusCompletedPartially
	}
	return collection.StatusCompleted
}

// isInterrupted reports whether err represents a cancellation or timeout.
func isInterrupted(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// closeOutputWriter closes debug, then w, so the output contains the debug
// log lines from before the close. Lines that Kangal logs while w closes come
// after the debug log closes. The lines below, about the output location and
// the upload result, also come after it. Only stderr shows these lines: Debug
// lines with -v, and Error lines always. With --progress, these lines go only
// to the display with -v, and to no place without -v. The final frame does
// not show them; the summary gives the upload result. A run without -v
// prints nothing on success.
func closeOutputWriter(commandErr error, w output.Writer, debug *debugLog) error {
	var debugErr error
	if debug != nil {
		debugErr = debug.Close()
	}
	closeErr := errors.Join(debugErr, w.Close())
	if closeErr != nil && errors.Is(commandErr, context.Canceled) {
		log.Error().Err(closeErr).Msg("failed to finalize output after cancellation")
	}
	if reporter, ok := w.(output.OutcomeReporter); ok {
		for _, outcome := range reporter.Outcomes() {
			log.Debug().Msg(formatOutcome(outcome))
		}
	}
	return errors.Join(commandErr, closeErr)
}

// formatOutcome gives the result line for one output file or directory.
func formatOutcome(o output.Outcome) string {
	switch {
	case o.Upload == nil:
		return "output: " + o.Path
	case !o.Upload.Verified:
		reason := "S3 returned no CRC-64/NVME checksum"
		if o.Upload.RemoteChecksum != "" {
			// %q: the value is an S3 response header, so it can hold any bytes.
			reason = fmt.Sprintf("S3 returned CRC-64/NVME %q, Kangal computed %s", o.Upload.RemoteChecksum, o.Upload.LocalChecksum)
		}
		return fmt.Sprintf("upload not verified; local file kept: %s (sha1 %s; %s)", o.Path, o.Upload.SHA1, reason)
	case o.Deleted:
		return fmt.Sprintf("uploaded: %s (sha1 %s, verified; local file deleted)", o.Path, o.Upload.SHA1)
	case o.DeleteError != "":
		return fmt.Sprintf("uploaded: %s (sha1 %s, verified; local file not deleted: %s)", o.Path, o.Upload.SHA1, o.DeleteError)
	default:
		return fmt.Sprintf("uploaded: %s (sha1 %s, verified; local file kept)", o.Path, o.Upload.SHA1)
	}
}

// resolveName gives the full name of a -m name or of a kangal list name.
// Tests replace it.
var resolveName = registry.ResolveName

// validateModuleNames returns an error when a name in -m is empty, is a short
// name of two or more groups, or is not a module, a group or a short name.
// The error names each unknown name and each ambiguous name once.
func validateModuleNames(names []string) error {
	var unknown []string
	var ambiguous []error
	seen := make(map[string]bool)
	for _, name := range names {
		if name == "" {
			return errors.New("empty name in -m; give a module or group name, or remove the extra comma")
		}
		_, err := resolveName(name)
		if err == nil {
			continue
		}
		var ambiguousErr *registry.AmbiguousNameError
		isAmbiguous := errors.As(err, &ambiguousErr)
		if !isAmbiguous && !errors.Is(err, registry.ErrUnknownName) {
			return err
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		if isAmbiguous {
			ambiguous = append(ambiguous, err)
		} else {
			unknown = append(unknown, strconv.Quote(name))
		}
	}
	var errs []error
	if len(unknown) > 0 {
		errs = append(errs, fmt.Errorf("unknown module or group: %s; run kangal list to see the module and group names", strings.Join(unknown, ", ")))
	}
	return errors.Join(append(errs, ambiguous...)...)
}

func validateModuleConcurrency(concurrency int) error {
	if concurrency < 0 {
		return fmt.Errorf("--concurrency must be greater than or equal to 0")
	}
	return nil
}

// validateArchiveOptions rejects --split-size where no archive is made: the
// archive exists only for the timestamped multi-file directory.
func validateArchiveOptions(opts Opts) error {
	if opts.SplitSize == 0 {
		return nil
	}
	if opts.TCPAddr != "" || opts.OutPath != "" {
		return errors.New("--split-size applies only to the default directory output; remove --out and --tcp")
	}
	if opts.NoArchive {
		return errors.New("--split-size cannot be used with --no-archive")
	}
	return nil
}

// newUploader checks the upload options before the collection starts, so a
// wrong or expired URL fails at once instead of after the collection. It
// returns nil when no upload is requested.
func newUploader(opts Opts, now time.Time) (output.Uploader, error) {
	if !opts.S3Upload {
		if opts.KeepLocal {
			return nil, errors.New("--keep-local needs --s3-upload")
		}
		if opts.S3PutURL != "" {
			return nil, errors.New("KANGAL_S3_PUT_URL is set, but --s3-upload is not given; add --s3-upload to upload, or unset KANGAL_S3_PUT_URL")
		}
		return nil, nil
	}
	switch {
	case opts.S3PutURL == "":
		if os.Getenv("SUDO_USER") != "" {
			return nil, errors.New("--s3-upload needs the presigned PUT URL in KANGAL_S3_PUT_URL; sudo removes environment variables, so export the variable and run sudo -E")
		}
		return nil, errors.New("--s3-upload needs the presigned PUT URL in KANGAL_S3_PUT_URL")
	case opts.TCPAddr != "":
		return nil, errors.New("--s3-upload uploads a file; it cannot be used with --tcp")
	case opts.OutPath == "" && opts.NoArchive:
		return nil, errors.New("--s3-upload uploads the .tar file or the --out file; it cannot be used with --no-archive")
	case opts.SplitSize > 0:
		return nil, errors.New("--s3-upload uploads one file; it cannot be used with --split-size")
	}
	uploader, err := upload.NewS3Put(opts.S3PutURL, now)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s3PutURLEnv, err)
	}
	return uploader, nil
}

// drainRecords reads records from recordsCh, writes them to w, and returns
// delivery counts. Counts reflect records that were successfully written,
// not merely emitted — a failed write does not increment the count, so the
// manifest's total_records is a delivered-records figure. No write error is
// silently dropped.
// A full disk fails every record, so the error log gets the first failure of
// each module and error text in full, and at the end one line with the count
// of the later failures. Each later failure also goes to the debug level.
// writeErr has one entry for each module and error text: the first error,
// with "(and N more records of <module>)" when the same failure occurred
// again. Thus the error text and the manifest errors list grow with the
// number of different failures, not with the number of failed records.
// onWritten, when not nil, gets each record that the writer accepted.
func drainRecords(ctx context.Context, recordsCh <-chan types.Record, w output.Writer, collectionID string, onWritten func(types.Record)) (totalRecords int, moduleRecordCounts map[string]int, writeErr error) {
	moduleRecordCounts = make(map[string]int)
	// After a TCP receiver stops reading, every later write fails at once.
	// The drain then stops writing and reports one error with a count.
	var stalled error
	notWritten := 0
	type failureKey struct{ module, err string }
	var failureOrder []failureKey
	moreFailures := make(map[failureKey]int)
	firstErr := make(map[failureKey]error)
	profileRegion(ctx, "writer", "", func(profileCtx context.Context) {
		for r := range recordsCh {
			if stalled != nil {
				notWritten++
				continue
			}
			r.CollectionID = collectionID
			if err := w.Write(profileCtx, r); err != nil {
				key := failureKey{module: r.Module, err: err.Error()}
				if n, seen := moreFailures[key]; seen {
					moreFailures[key] = n + 1
					log.Debug().Err(err).Str("module", r.Module).Msg("write failed")
				} else {
					moreFailures[key] = 0
					failureOrder = append(failureOrder, key)
					log.Error().Err(err).Str("module", r.Module).Msg("write failed")
				}
				if errors.Is(err, output.ErrReceiverStalled) {
					stalled = err
					notWritten++
					continue
				}
				if _, seen := firstErr[key]; !seen {
					firstErr[key] = err
				}
				continue
			}
			if onWritten != nil {
				onWritten(r)
			}
			moduleRecordCounts[r.Module]++
			totalRecords++
		}
	})
	errs := make([]error, 0, len(failureOrder)+1)
	for _, key := range failureOrder {
		n := moreFailures[key]
		if n > 0 {
			log.Error().Str("module", key.module).Int("count", n).
				Msgf("write failed for %d more records of %s: %s", n, key.module, key.err)
		}
		first, ok := firstErr[key]
		if !ok {
			// A receiver stall. It goes into writeErr below, with the
			// number of records that Kangal did not write.
			continue
		}
		if n > 0 {
			first = fmt.Errorf("%w (and %d more records of %s)", first, n, key.module)
		}
		errs = append(errs, first)
	}
	if stalled != nil {
		errs = append(errs, fmt.Errorf("%d records not written: %w", notWritten, stalled))
	}
	return totalRecords, moduleRecordCounts, errors.Join(errs...)
}

// executeCollectionPlan runs the planned modules against the collection
// snapshot. The runner wrapper records per-module outcomes into stats so the
// final manifest can classify the run; stats may be nil when the caller does
// not need outcome tracking.
func executeCollectionPlan(
	ctx context.Context,
	plan *orchestration.Plan,
	snapshot collection.Snapshot,
	recordsCh chan<- types.Record,
) error {
	emit := func(record types.Record) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		select {
		case recordsCh <- record:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	runner := func(
		moduleCtx context.Context,
		module registry.Module,
		stream func(context.Context) error,
	) (streamErr error) {
		profileRegion(moduleCtx, "collector", module.Name(), func(profileCtx context.Context) {
			streamErr = stream(profileCtx)
		})
		return streamErr
	}
	return plan.Execute(ctx, snapshot, emit, runner)
}
