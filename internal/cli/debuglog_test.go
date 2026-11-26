// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

// recordingWriter is an output.Writer that keeps the records it gets.
type recordingWriter struct {
	mu       sync.Mutex
	records  []types.Record
	writeErr error
	onWrite  func() // runs during each Write, for example to log
}

func (w *recordingWriter) Write(_ context.Context, r types.Record) error {
	if w.onWrite != nil {
		w.onWrite()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.records = append(w.records, r)
	return w.writeErr
}

func (w *recordingWriter) Close() error { return nil }

func (w *recordingWriter) messages() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var got []string
	for _, r := range w.records {
		got = append(got, r.LogMessage)
	}
	return got
}

// Lines logged before Start wait in the queue, and Close writes every line,
// in order, as a kangal_debug record.
func TestDebugLogWritesQueuedAndLaterLines(t *testing.T) {
	debug := newDebugLog()
	logger := zerolog.New(debug).With().Timestamp().Logger()
	logger.Debug().Str("path", "/etc/hosts").Msg("before start")

	w := &recordingWriter{}
	debug.Start(t.Context(), w, "case-1")
	logger.Debug().Msg("after start")
	if err := debug.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if got, want := w.messages(), []string{"before start", "after start"}; !slices.Equal(got, want) {
		t.Fatalf("messages = %q, want %q", got, want)
	}
	rec := w.records[0]
	if rec.Module != collection.DebugLogModule || rec.Category != collection.ManifestCategory {
		t.Errorf("module/category = %s/%s, want %s/%s", rec.Module, rec.Category, collection.DebugLogModule, collection.ManifestCategory)
	}
	if rec.CollectionID != "case-1" {
		t.Errorf("CollectionID = %q, want case-1", rec.CollectionID)
	}
	if rec.LogLevel != "debug" || rec.Data["path"] != "/etc/hosts" {
		t.Errorf("level = %q, Data = %v; want level debug and the path field", rec.LogLevel, rec.Data)
	}
	if rec.EventTimeDesc != debugLogEventTimeDesc || rec.EventTime.IsZero() {
		t.Errorf("event time = %v (%q), want the log time", rec.EventTime, rec.EventTimeDesc)
	}
}

// The writer logs while it writes. Those lines go back to the queue and are
// written too; the log does not deadlock.
func TestDebugLogWritesLinesThatTheWriterLogs(t *testing.T) {
	debug := newDebugLog()
	logger := zerolog.New(debug)
	var once sync.Once
	w := &recordingWriter{onWrite: func() {
		once.Do(func() { logger.Debug().Msg("from the writer") })
	}}
	debug.Start(t.Context(), w, "")
	logger.Debug().Msg("first")

	done := make(chan error, 1)
	go func() { done <- debug.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close() error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close() did not return; the log deadlocked")
	}
	if got, want := w.messages(), []string{"first", "from the writer"}; !slices.Equal(got, want) {
		t.Errorf("messages = %q, want %q", got, want)
	}
}

// After the first write error, the log stops writing and Close reports the
// error. A failing writer that logs on each attempt cannot keep it running.
func TestDebugLogStopsAfterWriteError(t *testing.T) {
	debug := newDebugLog()
	logger := zerolog.New(debug)
	writeErr := errors.New("disk full")
	w := &recordingWriter{writeErr: writeErr}
	w.onWrite = func() { logger.Debug().Msg("writer retry") }
	debug.Start(t.Context(), w, "")
	logger.Debug().Msg("first")

	err := debug.Close()
	if !errors.Is(err, writeErr) {
		t.Fatalf("Close() error = %v, want %v", err, writeErr)
	}
	if got := len(w.records); got != 1 {
		t.Errorf("write attempts = %d, want 1", got)
	}
	// The failed line and the writer's retry line are not written.
	if debug.dropped != 2 || !strings.Contains(err.Error(), "debug log lines not written: at least 2") {
		t.Errorf("dropped = %d, Close() error = %v; want 2 lines not written", debug.dropped, err)
	}
}

func TestDebugLogIgnoresLinesAfterClose(t *testing.T) {
	debug := newDebugLog()
	w := &recordingWriter{}
	debug.Start(t.Context(), w, "")
	if err := debug.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	late := []byte(`{"message":"late"}`)
	if n, err := debug.Write(late); err != nil || n != len(late) {
		t.Errorf("Write() after Close = %d, %v; want the full length and no error", n, err)
	}
	if len(w.records) != 0 {
		t.Errorf("records = %v, want none", w.records)
	}
}

func TestDebugLogRecordKeepsLineThatIsNotJSON(t *testing.T) {
	rec := debugLogRecord([]byte("not json\n"), "")
	if rec.Data["raw"] != "not json" || rec.Data["parse_error"] == nil {
		t.Errorf("Data = %v, want the raw text and the parse error", rec.Data)
	}
}

func TestNewLoggerSendsDebugToSinkAndToConsoleOnlyWithVerbose(t *testing.T) {
	isolateLogging(t)
	zerolog.SetGlobalLevel(zerolog.DebugLevel)
	for _, verbose := range []bool{false, true} {
		var console, sink bytes.Buffer
		logger := newLogger(&console, verbose, &sink)
		logger.Debug().Msg("debug line")
		logger.Error().Msg("error line")

		if !strings.Contains(sink.String(), `"message":"debug line"`) || !strings.Contains(sink.String(), `"message":"error line"`) {
			t.Errorf("verbose=%v: sink = %s, want both lines as JSON", verbose, sink.String())
		}
		if got := strings.Contains(console.String(), "debug line"); got != verbose {
			t.Errorf("verbose=%v: console has the debug line = %v, want %v", verbose, got, verbose)
		}
		if !strings.Contains(console.String(), "error line") {
			t.Errorf("verbose=%v: console = %q, want the error line", verbose, console.String())
		}
	}
}

// isolateLogging restores the logging state that the root command changes
// (logger, level, time format and the collect debug log) after the test.
func isolateLogging(t *testing.T) {
	t.Helper()
	logger, level, timeFormat, debug := log.Logger, zerolog.GlobalLevel(), zerolog.TimeFieldFormat, activeDebugLog
	t.Cleanup(func() {
		log.Logger = logger
		zerolog.SetGlobalLevel(level)
		zerolog.TimeFieldFormat = timeFormat
		activeDebugLog = debug
	})
}

// useDebugLog installs a debug log and its logger for one test, as the root
// command does for collect.
func useDebugLog(t *testing.T, verbose bool, console io.Writer) {
	t.Helper()
	isolateLogging(t)
	activeDebugLog = newDebugLog()
	installLogger(console, verbose, activeDebugLog)
}

func registerDebugLogTestModule(t *testing.T, name string) {
	t.Helper()
	registry.Register(collectTestModule{
		name: name,
		stream: func(_ context.Context, _ *collection.Run, emit func(types.Record) error) error {
			log.Debug().Str("module", name).Msg(name + ": debug line from the module")
			return emit(types.Record{Module: name, Category: "test", Tool: "kangal", Data: map[string]any{}})
		},
	})
}

// Without -v, a collect run prints nothing, and the default output keeps the
// module's Debug line in collection_meta/kangal-debug.json.
func TestCollectWritesDebugLogFileInRunDirectory(t *testing.T) {
	const moduleName = "test_debug_log_dir"
	registerDebugLogTestModule(t, moduleName)
	var console bytes.Buffer
	useDebugLog(t, false, &console)
	t.Chdir(t.TempDir())

	cmd := *collectCmd
	cmd.SetContext(context.WithValue(t.Context(), keyOpts, Opts{
		Modules:       []string{moduleName},
		CollectionID:  "case-debug",
		NoCompression: true,
		NoArchive:     true,
	}))
	if err := cmd.RunE(&cmd, nil); err != nil {
		t.Fatalf("collect RunE error = %v", err)
	}
	if console.Len() != 0 {
		t.Errorf("console = %q, want nothing without -v", console.String())
	}
	paths, err := filepath.Glob("*/collection_meta/kangal-debug.json")
	if err != nil || len(paths) != 1 {
		t.Fatalf("debug log files = %v (error %v), want one", paths, err)
	}
	data, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, r := range decodeJSONL(t, data) {
		if r.Module != collection.DebugLogModule || r.CollectionID != "case-debug" {
			t.Errorf("debug record module/collection ID = %s/%s", r.Module, r.CollectionID)
		}
		found = found || r.LogMessage == moduleName+": debug line from the module"
	}
	if !found {
		t.Errorf("debug log = %s, want the module's Debug line", data)
	}
}

// With --out, the debug records go into the same file, after the module and
// manifest records that the run wrote before them. -v also prints the line.
func TestCollectWritesDebugLogIntoOutFile(t *testing.T) {
	const moduleName = "test_debug_log_out"
	registerDebugLogTestModule(t, moduleName)
	var console bytes.Buffer
	useDebugLog(t, true, &console)

	outPath := filepath.Join(t.TempDir(), "out.json")
	cmd := *collectCmd
	cmd.SetContext(context.WithValue(t.Context(), keyOpts, Opts{
		OutPath:       outPath,
		Modules:       []string{moduleName},
		NoCompression: true,
	}))
	if err := cmd.RunE(&cmd, nil); err != nil {
		t.Fatalf("collect RunE error = %v", err)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	var found bool
	for _, r := range decodeJSONL(t, data) {
		kinds[r.Module]++
		found = found || (r.Module == collection.DebugLogModule && r.LogMessage == moduleName+": debug line from the module")
	}
	if kinds[moduleName] != 1 || kinds[collection.ManifestModule] != 2 || !found {
		t.Errorf("records by module = %v, debug line found = %v; want 1 module record, 2 manifests and the debug line", kinds, found)
	}
	if !strings.Contains(console.String(), "debug line from the module") {
		t.Errorf("console = %q, want the debug line with -v", console.String())
	}
}

func TestDebugLogStartTwiceWritesEachLineOnce(t *testing.T) {
	debug := newDebugLog()
	w := &recordingWriter{}
	debug.Start(t.Context(), w, "")
	debug.Start(t.Context(), w, "")
	logger := zerolog.New(debug)
	logger.Debug().Msg("once")
	if err := debug.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if got := w.messages(); !slices.Equal(got, []string{"once"}) {
		t.Errorf("messages = %q, want the line once", got)
	}
	// Start after Close does nothing, and later lines are not written.
	closed := newDebugLog()
	if err := closed.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	other := &recordingWriter{}
	closed.Start(t.Context(), other, "")
	logger = zerolog.New(closed)
	logger.Debug().Msg("late")
	if len(other.records) != 0 {
		t.Errorf("records after Close then Start = %v, want none", other.records)
	}
}

// The root setup sets the level and time format that the debug log needs,
// and gives collect a debug log.
func TestRootSetupSetsDebugLevelAndTimeFormat(t *testing.T) {
	isolateLogging(t)
	t.Setenv(s3PutURLEnv, "")
	zerolog.SetGlobalLevel(zerolog.InfoLevel) // as main's init logger
	zerolog.TimeFieldFormat = time.RFC3339
	cmd := &cobra.Command{Use: collectCmd.Name()}
	cmd.SetContext(t.Context())
	if err := rootCmd.PersistentPreRunE(cmd, nil); err != nil {
		t.Fatalf("PersistentPreRunE() error = %v", err)
	}
	if got := zerolog.GlobalLevel(); got != zerolog.DebugLevel {
		t.Errorf("global level = %v, want debug", got)
	}
	if zerolog.TimeFieldFormat != time.RFC3339Nano {
		t.Errorf("TimeFieldFormat = %q, want RFC 3339 with nanoseconds", zerolog.TimeFieldFormat)
	}
	if activeDebugLog == nil {
		t.Error("activeDebugLog is nil for collect")
	}
}

// closeWatchingWriter fails a Write after Close, so a test can see a debug
// record that arrives after the output closed.
type closeWatchingWriter struct {
	recordingWriter
	closed  bool
	failErr error
	// debug, when set, lets Close check that the debug log stopped first.
	debug             *debugLog
	closedBeforeDebug bool
}

func (w *closeWatchingWriter) Write(ctx context.Context, r types.Record) error {
	w.mu.Lock()
	closed := w.closed
	w.mu.Unlock()
	if closed {
		return errors.New("write after Close")
	}
	if err := w.recordingWriter.Write(ctx, r); err != nil {
		return err
	}
	return w.failErr
}

func (w *closeWatchingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	if w.debug != nil {
		select {
		case <-w.debug.done:
		default:
			w.closedBeforeDebug = true
		}
	}
	return nil
}

// closeOutputWriter closes the debug log before the writer, so every queued
// line reaches the output, and it returns a debug log write error.
func TestCloseOutputWriterClosesDebugLogFirst(t *testing.T) {
	t.Run("lines reach the output before it closes", func(t *testing.T) {
		debug := newDebugLog()
		w := &closeWatchingWriter{debug: debug}
		debug.Start(t.Context(), w, "")
		logger := zerolog.New(debug)
		logger.Debug().Msg("last line")
		if err := closeOutputWriter(nil, w, debug); err != nil {
			t.Fatalf("closeOutputWriter() error = %v", err)
		}
		if w.closedBeforeDebug {
			t.Error("the writer closed before the debug log stopped")
		}
		if got := w.messages(); !slices.Equal(got, []string{"last line"}) {
			t.Errorf("messages = %q, want the last line", got)
		}
	})
	t.Run("debug log write error is returned", func(t *testing.T) {
		debug := newDebugLog()
		writeErr := errors.New("disk full")
		w := &closeWatchingWriter{failErr: writeErr}
		debug.Start(t.Context(), w, "")
		logger := zerolog.New(debug)
		logger.Debug().Msg("first")
		logger.Debug().Msg("second")
		err := closeOutputWriter(nil, w, debug)
		if !errors.Is(err, writeErr) {
			t.Fatalf("closeOutputWriter() error = %v, want %v", err, writeErr)
		}
	})
}

// The level and message of the line go to the top level of the record, so
// that log tools such as Datadog show the debug level and the message. They
// move: data keeps every other field of the line, and not these two.
func TestDebugLogRecordMovesLevelAndMessageToTopLevel(t *testing.T) {
	var line bytes.Buffer
	logger := zerolog.New(&line).With().Timestamp().Logger()
	logger.Debug().Str("path", "/etc/hosts").Msg("cron_jobs: resolved sources")
	rec := debugLogRecord(line.Bytes(), "case-1")
	encoded, err := rec.JSONLine()
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatal(err)
	}
	if got["level"] != "debug" || got["message"] != "cron_jobs: resolved sources" {
		t.Errorf("top-level level/message = %v/%v, want debug and the log message", got["level"], got["message"])
	}
	data, _ := got["data"].(map[string]any)
	for _, key := range []string{"level", "message"} {
		if v, ok := data[key]; ok {
			t.Errorf("data.%s = %v, want no field (it moved to the top level)", key, v)
		}
	}
	if data["path"] != "/etc/hosts" || data["log_source"] != "cron_jobs" || data["time"] == nil {
		t.Errorf("data = %v, want the other fields of the line and log_source", data)
	}
}

// A level or message that is empty or not a string stays in data, because
// the top-level fields omit an empty value. A line that is not JSON has
// neither top-level field.
func TestDebugLogRecordKeepsOtherLevelAndMessageValuesInData(t *testing.T) {
	tests := []struct {
		line    string
		keep    []string // keys that stay in data
		wantTop [2]string
	}{
		{line: `{"level":"debug"}`, wantTop: [2]string{"debug", ""}},
		{line: `{"level":"","message":""}`, keep: []string{"level", "message"}},
		{line: `{"level":1,"message":{"a":1}}`, keep: []string{"level", "message"}},
		{line: `not json`, keep: []string{"raw", "parse_error"}},
	}
	for _, test := range tests {
		t.Run(test.line, func(t *testing.T) {
			rec := debugLogRecord([]byte(test.line), "")
			if got := [2]string{rec.LogLevel, rec.LogMessage}; got != test.wantTop {
				t.Errorf("top-level level/message = %q, want %q", got, test.wantTop)
			}
			for _, key := range test.keep {
				if _, ok := rec.Data[key]; !ok {
					t.Errorf("data = %v, want the %s field", rec.Data, key)
				}
			}
		})
	}
}

func TestDebugLogRecordEventTime(t *testing.T) {
	logTime := time.Date(2026, 11, 19, 10, 0, 3, 123456789, time.UTC)
	tests := []struct {
		name        string
		line        string
		wantDesc    string
		wantLogTime bool // event_time is logTime, not the collection time
	}{
		{name: "log time", line: `{"time":"` + logTime.Format(time.RFC3339Nano) + `"}`, wantDesc: debugLogEventTimeDesc, wantLogTime: true},
		{name: "no time field", line: `{"message":"no time"}`, wantDesc: debugLogNoTimeDesc},
		{name: "time that does not parse", line: `{"time":"bogus"}`, wantDesc: debugLogNoTimeDesc},
		{name: "not JSON", line: `not json`, wantDesc: debugLogNoTimeDesc},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rec := debugLogRecord([]byte(test.line), "")
			if rec.EventTimeDesc != test.wantDesc {
				t.Errorf("debugLogRecord(%s) EventTimeDesc = %q, want %q", test.line, rec.EventTimeDesc, test.wantDesc)
			}
			want := rec.Collected
			if test.wantLogTime {
				want = logTime
			}
			if !rec.EventTime.Equal(want) {
				t.Errorf("debugLogRecord(%s) EventTime = %v, want %v", test.line, rec.EventTime, want)
			}
			if rec.Module != collection.DebugLogModule || rec.Category != collection.ManifestCategory {
				t.Errorf("module/category = %s/%s, want %s/%s", rec.Module, rec.Category, collection.DebugLogModule, collection.ManifestCategory)
			}
		})
	}
}

// Commands other than collect have no debug log. Their logger must work: a
// typed nil *debugLog in the writer list made every log line panic.
func TestRootLoggerWithoutDebugLogDoesNotPanic(t *testing.T) {
	for _, name := range []string{"show", "list", "version"} {
		t.Run(name, func(t *testing.T) {
			isolateLogging(t)
			t.Setenv(s3PutURLEnv, "")
			cmd := &cobra.Command{Use: name}
			cmd.SetContext(t.Context())
			if err := rootCmd.PersistentPreRunE(cmd, nil); err != nil {
				t.Fatalf("PersistentPreRunE() error = %v", err)
			}
			if activeDebugLog != nil {
				t.Errorf("activeDebugLog is set for %s, want nil", name)
			}
			// Without -v the console drops this Debug line. The old
			// typed-nil sink made it panic.
			log.Debug().Msg("debug line")
		})
	}
}

// log_source names the module, or the package of a shared helper, from the
// "<name>: " prefix of the message (ACQ-9), so the debug log can be filtered
// by module.
func TestDebugLogRecordLogSource(t *testing.T) {
	tests := []struct {
		message string
		want    string // empty: no log_source field
	}{
		{message: "cron_jobs: resolved sources", want: "cron_jobs"},
		{message: "chrome: symlinked profile directory entry skipped", want: "chrome"},
		{message: "kernel_extensions: collected kext", want: "kernel_extensions"},
		{message: "starting planned collection"},
		{message: "Upload failed: S3 returned 503"},
		{message: "tcp dial attempt"},
		{message: "cron_jobs:no space"},
	}
	for _, test := range tests {
		t.Run(test.message, func(t *testing.T) {
			line, _ := json.Marshal(map[string]any{"message": test.message})
			rec := debugLogRecord(line, "")
			got, ok := rec.Data["log_source"].(string)
			if test.want == "" {
				if ok {
					t.Errorf("log_source = %q, want no field", got)
				}
				return
			}
			if got != test.want {
				t.Errorf("log_source = %q, want %q", got, test.want)
			}
		})
	}
}
