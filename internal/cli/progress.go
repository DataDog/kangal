// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/orchestration"
	"github.com/DataDog/kangal/internal/output"
	"github.com/DataDog/kangal/internal/progress"
	"github.com/DataDog/kangal/internal/types"
)

// kittyQueryTimeout bounds the wait for the terminal's answer to the Kitty
// graphics query.
const kittyQueryTimeout = 150 * time.Millisecond

// Test hooks: the terminal check, the terminal description, the terminal
// size, and the writers for the display and the console after it.
var (
	stderrIsTerminal = func() bool { return progress.IsTerminal(os.Stderr) }
	detectTerminal   = func() progress.Terminal {
		return progress.Detect(os.Stderr, os.Getenv, func() bool { return progress.QueryKitty(kittyQueryTimeout) })
	}
	terminalSize           = func() (int, int) { return progress.Size(os.Stderr) }
	progressOut  io.Writer = os.Stderr
	consoleOut   io.Writer = os.Stderr
)

// progressRun is the --progress display of one collect run. A nil
// progressRun means no display: its methods then do nothing.
type progressRun struct {
	display      *progress.Display
	opts         Opts
	collectionID string
}

// startProgress starts the display when --progress is set and stderr is a
// terminal. Otherwise it returns nil, and collect prints as without
// --progress. While the display runs, log lines do not print on stderr: with
// -v the last ones show in the display, and the debug log keeps them. Call
// it before debug.Start: it replaces the global logger, and no other
// goroutine may log at that time.
func startProgress(opts Opts, plan *orchestration.Plan, snapshot collection.Snapshot, collectionID string, w output.Writer, debug *debugLog) *progressRun {
	if !opts.Progress || !stderrIsTerminal() {
		return nil
	}
	term := detectTerminal()
	header := progress.Header{
		Version:      types.Version,
		Host:         snapshot.Hostname(),
		CollectionID: collectionID,
		Modules:      describeModules(plan.ModuleNames(), opts.Modules),
		Output:       describeOutput(opts, w),
	}
	d := progress.New(progressOut, term, header, plan.SourceNames(), plan.ModuleNames(), opts.Verbose)
	d.WatchSize(terminalSize)
	plan.SetObserver(d)
	var console io.Writer = io.Discard
	if opts.Verbose {
		console = d
	}
	installLogger(console, opts.Verbose, debug)
	log.Logger = log.Logger.With().Str("collection_id", collectionID).Logger()
	d.Start()
	return &progressRun{display: d, opts: opts, collectionID: collectionID}
}

// onRecord counts one delivered record, and marks its module as partial
// when the record is a collection_status record with partial: true.
func (p *progressRun) onRecord(r types.Record) {
	if p == nil {
		return
	}
	p.display.RecordWritten(r.Module)
	if r.Data["record_kind"] == "collection_status" && r.Data["partial"] == true {
		p.display.ModulePartial(r.Module)
	}
}

// finish writes the final list and the summary after the output closed,
// then gives stderr back to the logger, so a command error prints below the
// summary.
func (p *progressRun) finish(w output.Writer) {
	if p == nil {
		return
	}
	summary := progress.Summary{DebugLog: describeDebugLog(p.opts)}
	if reporter, ok := w.(output.OutcomeReporter); ok {
		for _, outcome := range reporter.Outcomes() {
			summary.Results = append(summary.Results, formatOutcome(outcome))
		}
	}
	p.display.Finish(summary)
	installLogger(consoleOut, p.opts.Verbose, nil)
	log.Logger = log.Logger.With().Str("collection_id", p.collectionID).Logger()
}

// describeModules gives "<count> (<names as typed>)" for the header.
func describeModules(planned []string, requested []string) string {
	const maxLen = 40
	typed := []rune(strings.Join(requested, ","))
	if len(typed) > maxLen {
		typed = append(typed[:maxLen-1], '…')
	}
	return fmt.Sprintf("%d (%s)", len(planned), string(typed))
}

// describeOutput names where the records go, for the header.
func describeOutput(opts Opts, w output.Writer) string {
	var out string
	switch {
	case opts.TCPAddr != "":
		out = "TCP " + opts.TCPAddr
	case opts.OutPath != "":
		out = opts.OutPath
	default:
		out = "timestamped directory"
		if p, ok := w.(interface{ Path() string }); ok {
			out = filepath.Base(p.Path())
		}
		if !opts.NoArchive {
			out += ".tar"
		}
	}
	if opts.S3Upload {
		out += ", then S3 upload"
	}
	return out
}

// describeDebugLog says where the debug log is, for the summary.
func describeDebugLog(opts Opts) string {
	switch {
	case opts.TCPAddr != "":
		return "kangal_debug records over TCP"
	case opts.OutPath != "":
		return "kangal_debug records in " + opts.OutPath
	}
	name := "collection_meta/kangal-debug.json.gz"
	if opts.NoCompression {
		name = "collection_meta/kangal-debug.json"
	}
	if opts.NoArchive {
		return name + " in the output directory"
	}
	return name + " in the .tar"
}
