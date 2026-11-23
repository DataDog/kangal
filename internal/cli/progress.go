// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/orchestration"
	"github.com/DataDog/kangal/internal/output"
	"github.com/DataDog/kangal/internal/progress"
	"github.com/DataDog/kangal/internal/types"
)

// Test hooks: the terminal check, the terminal description, the terminal
// size, and the writers for the display and the console after it.
var (
	stderrIsTerminal = func() bool { return progress.IsTerminal(os.Stderr) }
	detectTerminal   = func() progress.Terminal {
		return progress.Detect(os.Stderr, os.Getenv, progress.QueryImage)
	}
	terminalSize           = func() (int, int) { return progress.Size(os.Stderr) }
	progressOut  io.Writer = os.Stderr
	consoleOut   io.Writer = os.Stderr
	// isRoot tells the display whether the run has root rights.
	isRoot = func() bool { return os.Geteuid() == 0 }
)

// progressRun is the --progress display of one collect run. A nil
// progressRun means no display: its methods then do nothing.
type progressRun struct {
	display      *progress.Display
	opts         Opts
	collectionID string
	held         *heldLines
}

// heldLines keeps the console text of the error log lines that arrive
// while the display runs. finish prints them below the summary, so they are
// not lost and do not go into the frame. Log calls can come from any
// goroutine.
type heldLines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (h *heldLines) Write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.buf.Write(p)
}

// take returns the kept text and empties the buffer.
func (h *heldLines) take() []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := bytes.Clone(h.buf.Bytes())
	h.buf.Reset()
	return out
}

// writer returns a log writer that formats the lines at error level and
// above as the console does after the display, and keeps them in h.
func (h *heldLines) writer() io.Writer {
	return &zerolog.FilteredLevelWriter{
		Writer: zerolog.LevelWriterAdapter{Writer: zerolog.ConsoleWriter{Out: h, TimeFormat: time.RFC3339}},
		Level:  zerolog.ErrorLevel,
	}
}

// startProgress starts the display when --progress is set and stderr is a
// terminal. Otherwise it returns nil, and collect prints as without
// --progress. While the display runs, log lines do not print on stderr. With
// -v, the last lines show in the display. The lines at error level and above
// are also kept, and finish prints them below the summary. The debug log
// keeps the lines from before the output closes.
// Call it before debug.Start: it replaces the global logger, and no other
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
		Group:        describeGroup(opts.Modules),
		Output:       describeOutput(opts, w),
		Root:         isRoot(),
	}
	d := progress.New(progressOut, term, header, plan.SourceNames(), plan.ModuleNames(), opts.Verbose)
	d.WatchSize(terminalSize)
	d.SetConsumers(plan.SourceNames(), plan.SourceConsumers())
	plan.SetObserver(d)
	var console io.Writer = io.Discard
	if opts.Verbose {
		console = d
	}
	held := &heldLines{}
	installLogger(console, opts.Verbose, debug, held.writer())
	log.Logger = log.Logger.With().Str("collection_id", collectionID).Logger()
	d.Start()
	return &progressRun{display: d, opts: opts, collectionID: collectionID, held: held}
}

// onRecord counts one delivered record. When the record is a
// collection_status record with partial: true, it marks its module as
// partial and gives the display the reasons from the standard fields.
func (p *progressRun) onRecord(r types.Record) {
	if p == nil {
		return
	}
	p.display.RecordWritten(r.Module)
	if r.Data["record_kind"] == collection.StatusRecordKind && r.Data["partial"] == true {
		p.display.ModulePartial(r.Module, collection.PartialReasons(r.Data))
	}
}

// finish writes the final list and the summary after the output closed.
// Then it gives stderr back to the logger, so a command error prints below
// the summary.
func (p *progressRun) finish(w output.Writer) {
	if p == nil {
		return
	}
	// The header gives the output path, so the summary gives only upload
	// results: the SHA-1 and whether S3 confirmed the bytes.
	var summary progress.Summary
	if reporter, ok := w.(output.OutcomeReporter); ok {
		for _, outcome := range reporter.Outcomes() {
			if outcome.Upload != nil {
				summary.Results = append(summary.Results, formatOutcome(outcome))
			}
		}
	}
	p.display.Finish(summary)
	installLogger(consoleOut, p.opts.Verbose, nil)
	log.Logger = log.Logger.With().Str("collection_id", p.collectionID).Logger()
	// The error lines from the display time print below the summary, under
	// one heading. Without a kept line, there is no heading.
	if kept := p.held.take(); len(kept) > 0 {
		text := append([]byte(keptErrorsHeading+"\n"), kept...)
		if _, err := consoleOut.Write(text); err != nil {
			log.Debug().Err(err).Msg("progress: cannot print the kept error log lines")
		}
	}
}

// keptErrorsHeading is the line that finish prints above the error log
// lines that it kept while the display ran.
const keptErrorsHeading = "Errors during collection:"

// describeGroup gives a single -m value, such as "triage", for the bar, cut
// to 20 runes. A list of names gives "": the bar's count then says enough.
func describeGroup(requested []string) string {
	const maxLen = 20
	if len(requested) != 1 {
		return ""
	}
	typed := []rune(requested[0])
	if len(typed) > maxLen {
		typed = append(typed[:maxLen-1], '…')
	}
	return string(typed)
}

// fullPath returns the absolute form of path, so the header tells the
// analyst where the output is. It keeps path when the current directory is
// not known.
func fullPath(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

// describeOutput names where the records go, for the header, with the full
// path.
func describeOutput(opts Opts, w output.Writer) string {
	var out string
	switch {
	case opts.TCPAddr != "":
		out = "TCP " + opts.TCPAddr
	case opts.OutPath != "":
		out = fullPath(opts.OutPath)
	default:
		out = "timestamped directory"
		if p, ok := w.(interface{ Path() string }); ok {
			out = fullPath(p.Path())
		}
		switch {
		case opts.NoArchive:
		case opts.SplitSize > 0:
			out += ".tar.001, .002, …" // the parts; their number is known only at the end
		default:
			out += ".tar"
		}
	}
	if opts.S3Upload {
		out += ", then S3 upload"
	}
	return out
}
