// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/orchestration"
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
	detectTerminal = func() progress.Terminal { return progress.Terminal{Width: 100, Height: 40, NoColor: true} }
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
	return p
}

// While the display runs, log lines do not print on the console; after
// finish, the console gets them again, so a command error prints below the
// summary.
func TestStartProgressSwapsAndRestoresLogger(t *testing.T) {
	display, console := useProgressHooks(t)
	p := startTestProgress(t, "test_progress_swap")
	log.Error().Msg("live error")
	p.finish(nil)
	log.Error().Msg("after the display")

	if strings.Contains(console.String(), "live error") {
		t.Errorf("console got a live log line while the display ran: %q", console.String())
	}
	if !strings.Contains(console.String(), "after the display") {
		t.Errorf("console did not get log lines after finish: %q", console.String())
	}
	if !strings.Contains(display.String(), "host       host1") {
		t.Errorf("display has no header:\n%s", display.String())
	}
}

// A collection_status record with partial: true marks its module as partial.
func TestProgressMarksPartialModule(t *testing.T) {
	display, _ := useProgressHooks(t)
	const module = "test_progress_partial"
	p := startTestProgress(t, module)
	p.onRecord(types.Record{Module: module, Data: map[string]any{"record_kind": "collection_status", "partial": true}})
	p.finish(nil)
	for _, want := range []string{"! test_progress_partial", "! 1 partial"} {
		if !strings.Contains(display.String(), want) {
			t.Errorf("display has no %q:\n%s", want, display.String())
		}
	}
}

func TestDescribeOutputAndDebugLog(t *testing.T) {
	tests := []struct {
		opts       Opts
		wantOutput string
		wantDebug  string
	}{
		{opts: Opts{TCPAddr: "127.0.0.1:9000"}, wantOutput: "TCP 127.0.0.1:9000", wantDebug: "kangal_debug records over TCP"},
		{opts: Opts{OutPath: "r.json.gz", S3Upload: true}, wantOutput: "r.json.gz, then S3 upload", wantDebug: "kangal_debug records in r.json.gz"},
		{opts: Opts{}, wantOutput: "timestamped directory.tar", wantDebug: "collection_meta/kangal-debug.json.gz in the .tar"},
		{opts: Opts{NoArchive: true, NoCompression: true}, wantOutput: "timestamped directory", wantDebug: "collection_meta/kangal-debug.json in the output directory"},
	}
	for _, test := range tests {
		if got := describeOutput(test.opts, nil); got != test.wantOutput {
			t.Errorf("describeOutput(%+v) = %q, want %q", test.opts, got, test.wantOutput)
		}
		if got := describeDebugLog(test.opts); got != test.wantDebug {
			t.Errorf("describeDebugLog(%+v) = %q, want %q", test.opts, got, test.wantDebug)
		}
	}
}

func TestDescribeModulesCutsLongNames(t *testing.T) {
	got := describeModules(make([]string, 90), []string{strings.Repeat("é", 60)})
	want := "90 (" + strings.Repeat("é", 39) + "…)"
	if got != want || !utf8.ValidString(got) {
		t.Errorf("describeModules(90 modules, 60 é) = %q, want %q", got, want)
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
