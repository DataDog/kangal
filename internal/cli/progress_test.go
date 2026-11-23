// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/orchestration"
	"github.com/DataDog/kangal/internal/output"
	"github.com/DataDog/kangal/internal/progress"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

// Without a terminal on stderr, --progress shows nothing and collect runs as
// without it.
func TestStartProgressNeedsATerminal(t *testing.T) {
	original := stderrIsTerminal
	stderrIsTerminal = func() bool { return false }
	t.Cleanup(func() { stderrIsTerminal = original })
	if p := startProgress(Opts{Progress: true}, nil, collection.Snapshot{}, "", nil, nil); p != nil {
		t.Fatal("startProgress started a display without a terminal")
	}
	var p *progressRun
	p.onRecord(types.Record{Module: "x"}) // a nil display does nothing
	p.finish(nil)
}

// useProgressHooks makes startProgress see a terminal and write the display
// and the console to buffers, as the root command does with stderr.
func useProgressHooks(t *testing.T) (display, console *bytes.Buffer) {
	t.Helper()
	isolateLogging(t)
	isTerminal, detect, size, out, cons := stderrIsTerminal, detectTerminal, terminalSize, progressOut, consoleOut
	t.Cleanup(func() {
		stderrIsTerminal, detectTerminal, terminalSize, progressOut, consoleOut = isTerminal, detect, size, out, cons
	})
	display, console = &bytes.Buffer{}, &bytes.Buffer{}
	stderrIsTerminal = func() bool { return true }
	detectTerminal = func() progress.Terminal {
		return progress.Terminal{Width: 100, Height: 40, WidthKnown: true, NoColor: true}
	}
	terminalSize = func() (int, int) { return 100, 40 }
	progressOut, consoleOut = display, console
	installLogger(console, false, nil) // the console logger before the display, as the root command does
	return display, console
}

func startTestProgress(t *testing.T, module string) *progressRun {
	t.Helper()
	plan, err := orchestration.Build([]registry.Module{collectTestModule{name: module}}, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := startProgress(Opts{Progress: true, Modules: []string{module}}, plan, collection.NewSnapshot("id", time.Unix(0, 0), "host1"), "id", nil, nil)
	if p == nil {
		t.Fatal("startProgress returned nil with a terminal")
	}
	t.Cleanup(func() { p.finish(nil) }) // finish is idempotent
	return p
}

// With -v, the debug log keeps every line with the collection ID, and the
// display shows the last lines.
func TestStartProgressKeepsDebugLogAndShowsVerboseLines(t *testing.T) {
	display, console := useProgressHooks(t)
	plan, err := orchestration.Build([]registry.Module{collectTestModule{name: "test_progress_verbose"}}, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	screen := &lockedBuffer{}
	progressOut = screen // the redraw loop writes while the test reads
	debug := newDebugLog()
	p := startProgress(Opts{Progress: true, Verbose: true, Modules: []string{"test_progress_verbose"}}, plan,
		collection.NewSnapshot("cid-7", time.Unix(0, 0), "host1"), "cid-7", nil, debug)
	if p == nil {
		t.Fatal("startProgress returned nil with a terminal")
	}
	log.Debug().Msg("test_progress_verbose: a live line")
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(screen.String(), "a live line") && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	p.finish(nil)

	debug.mu.Lock()
	queued := string(bytes.Join(debug.queue, nil))
	debug.mu.Unlock()
	if !strings.Contains(queued, "a live line") || !strings.Contains(queued, `"collection_id":"cid-7"`) {
		t.Errorf("debug log = %q, want the line with collection_id cid-7", queued)
	}
	if !strings.Contains(screen.String(), "a live line") {
		t.Errorf("display has no -v line: %q", screen.String())
	}
	if display.Len() != 0 {
		t.Errorf("the default display buffer got output: %q", display.String())
	}
	if strings.Contains(console.String(), "a live line") {
		t.Errorf("console got the live line while the display ran: %q", console.String())
	}
}

// While the display runs, log lines do not print on the console. Error
// lines are kept, and finish prints them below the summary, once. After
// finish, the console gets log lines again, so a command error prints below
// the summary.
func TestStartProgressSwapsAndRestoresLogger(t *testing.T) {
	display, console := useProgressHooks(t)
	p := startTestProgress(t, "test_progress_swap")
	log.Error().Msg("live error")
	log.Info().Msg("live info")
	if strings.Contains(console.String(), "live error") {
		t.Errorf("console got a live log line while the display ran: %q", console.String())
	}
	if strings.Contains(display.String(), "live error") {
		t.Errorf("the display frame got the live error line: %q", display.String())
	}
	p.finish(nil)
	p.finish(nil) // finish is idempotent: the kept lines print once
	log.Error().Msg("after the display")

	out := console.String()
	if strings.Count(out, "live error") != 1 {
		t.Errorf("console = %q, want the live error line once after finish", out)
	}
	if strings.Contains(out, "live info") {
		t.Errorf("console = %q, want only error lines kept from the display", out)
	}
	if !strings.Contains(out, "after the display") || strings.Index(out, "live error") > strings.Index(out, "after the display") {
		t.Errorf("console = %q, want the kept error line, then the lines after finish", out)
	}
	if strings.Count(out, wantKeptErrorsHeading) != 1 || !strings.HasPrefix(out, wantKeptErrorsHeading+"\n") {
		t.Errorf("console = %q, want one %q heading above the kept error lines", out, wantKeptErrorsHeading)
	}
	if !strings.Contains(display.String(), "host       host1") {
		t.Errorf("display has no header:\n%s", display.String())
	}
}

// wantKeptErrorsHeading is the line above the kept error lines.
const wantKeptErrorsHeading = "Errors during collection:"

// Without a kept error line, finish prints no heading.
func TestProgressFinishWithoutKeptErrorsPrintsNoHeading(t *testing.T) {
	_, console := useProgressHooks(t)
	p := startTestProgress(t, "test_progress_no_errors")
	log.Warn().Msg("live warning")
	p.finish(nil)
	if out := console.String(); strings.Contains(out, wantKeptErrorsHeading) || strings.Contains(out, "live warning") {
		t.Errorf("console = %q, want no heading and no kept line without an error line", out)
	}
}

// A collection_status record with partial: true marks its module as partial.
func TestProgressMarksPartialModule(t *testing.T) {
	display, _ := useProgressHooks(t)
	const module = "test_progress_partial"
	p := startTestProgress(t, module)
	p.display.ModuleStarted(module) // the scheduler reports start and done
	p.onRecord(types.Record{Module: module, Data: map[string]any{"record_kind": "collection_status", "partial": true}})
	p.display.ModuleDone(module)
	p.finish(nil)
	for _, want := range []string{"! test_progress_partial", "! 1 partial"} {
		if !strings.Contains(display.String(), want) {
			t.Errorf("display has no %q:\n%s", want, display.String())
		}
	}
}

// A standard collection_status record gives the reasons in the summary: the
// cause, the paths and the fix. As root, the summary does not tell the
// analyst to use sudo.
func TestProgressShowsPartialReasonsFromAStatusRecord(t *testing.T) {
	for _, root := range []bool{false, true} {
		t.Run(map[bool]string{false: "not root", true: "root"}[root], func(t *testing.T) {
			display, _ := useProgressHooks(t)
			original := isRoot
			isRoot = func() bool { return root }
			t.Cleanup(func() { isRoot = original })
			const module = "test_progress_reasons"
			p := startTestProgress(t, module)
			p.display.ModuleStarted(module)

			var status types.Record
			st := collection.NewStatus(collection.StatusEnvelope{Module: module, Category: "test", Hostname: "host1", CollectionID: "id"},
				func(r types.Record) error { status = r; return nil })
			st.Issue(collection.Issue{Kind: "read", Path: "/Users/a/Library/Mail/V10", Error: "open /Users/a/Library/Mail/V10: operation not permitted"})
			st.Issue(collection.Issue{Kind: "read", Path: "/private/var/at/tabs/root", Error: "open /private/var/at/tabs/root: permission denied"})
			st.Add("read_errors", 2)
			if err := st.Finish(context.Background(), nil); err != nil {
				t.Fatal(err)
			}
			p.onRecord(status)
			p.display.ModuleDone(module)
			p.finish(nil)

			text := display.String()
			for _, want := range []string{
				"! test_progress_reasons: partial\n",
				"macOS privacy (Full Disk Access): 1 path",
				"/Users/a/Library/Mail/V10",
				"fix: give Full Disk Access to the app that starts Kangal (the terminal app, or the EDR agent), then run Kangal again",
				"/private/var/at/tabs/root",
				"other: read_errors 2",
			} {
				if !strings.Contains(text, want) {
					t.Errorf("display has no %q:\n%s", want, text)
				}
			}
			rootLine, sudo := "needs root: 1 path", true
			if root {
				rootLine, sudo = "permission denied as root: 1 path", false
			}
			if !strings.Contains(text, rootLine) {
				t.Errorf("display has no %q:\n%s", rootLine, text)
			}
			if got := strings.Contains(text, "fix: run Kangal with sudo"); got != sudo {
				t.Errorf("sudo hint shown = %v, want %v:\n%s", got, sudo, text)
			}
		})
	}
}

func TestDescribeOutput(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	run := pathWriter{path: "20261120-120626-host-kangal"} // relative, as the writer reserves it
	full := filepath.Join(cwd, run.path)
	tests := []struct {
		opts Opts
		w    output.Writer
		want string
	}{
		{opts: Opts{TCPAddr: "127.0.0.1:9000"}, want: "TCP 127.0.0.1:9000"},
		{opts: Opts{OutPath: "r.json.gz", S3Upload: true}, want: filepath.Join(cwd, "r.json.gz") + ", then S3 upload"},
		{opts: Opts{OutPath: "/var/tmp/r.json.gz"}, want: "/var/tmp/r.json.gz"},
		{opts: Opts{}, w: run, want: full + ".tar"},
		{opts: Opts{NoArchive: true}, w: run, want: full},
		{opts: Opts{SplitSize: 1 << 30}, w: run, want: full + ".tar.001, .002, …"},
		{opts: Opts{}, want: "timestamped directory.tar"}, // no writer path
	}
	for _, test := range tests {
		if got := describeOutput(test.opts, test.w); got != test.want {
			t.Errorf("describeOutput(%+v) = %q, want %q", test.opts, got, test.want)
		}
	}
}

// pathWriter is an output writer that reports its run folder.
type pathWriter struct {
	output.Writer
	path string
}

func (w pathWriter) Path() string { return w.path }

func TestDescribeGroupCutsLongNames(t *testing.T) {
	got := describeGroup([]string{strings.Repeat("é", 40)})
	want := strings.Repeat("é", 19) + "…"
	if got != want || !utf8.ValidString(got) {
		t.Errorf("describeGroup(40 é) = %q, want %q", got, want)
	}
	if got := describeGroup([]string{"triage"}); got != "triage" {
		t.Errorf("describeGroup(triage) = %q", got)
	}
	if got := describeGroup([]string{"triage", "cron_jobs"}); got != "" {
		t.Errorf("describeGroup(two names) = %q, want empty", got)
	}
}

// The display's console lines have no time and no repeated fields.
func TestNewLoggerCompactConsoleForDisplay(t *testing.T) {
	isolateLogging(t)
	console := &compactBuffer{}
	logger := newLogger(console, true, nil)
	logger.Debug().Str("collection_id", "c").Str("path", "/etc").Msg("cron_jobs: read")
	line := console.String()
	if strings.Contains(line, "collection_id") || strings.Contains(line, "tool_version") || strings.Contains(line, "\x1b[") {
		t.Errorf("compact console line = %q", line)
	}
	if !strings.Contains(line, "DBG cron_jobs: read path=/etc") {
		t.Errorf("compact console line = %q, want the level, message and path", line)
	}
}

type compactBuffer struct{ bytes.Buffer }

func (*compactBuffer) CompactLog() bool { return true }

// lockedBuffer is a bytes.Buffer that one goroutine can write while another
// reads.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
