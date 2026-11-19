// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"bytes"
	"context"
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
		msg, _ := r.Data["message"].(string)
		got = append(got, msg)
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
	if rec.Data["level"] != "debug" || rec.Data["path"] != "/etc/hosts" {
		t.Errorf("Data = %v, want level debug and the path field", rec.Data)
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
}

func TestDebugLogIgnoresLinesAfterClose(t *testing.T) {
	debug := newDebugLog()
	w := &recordingWriter{}
	debug.Start(t.Context(), w, "")
	if err := debug.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if n, err := debug.Write([]byte(`{"message":"late"}`)); err != nil || n == 0 {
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

// useDebugLog installs a debug log and its logger for one test, as the root
// command does for collect.
func useDebugLog(t *testing.T, verbose bool, console io.Writer) {
	t.Helper()
	originalLogger, originalLevel, originalDebug := log.Logger, zerolog.GlobalLevel(), activeDebugLog
	t.Cleanup(func() {
		log.Logger = originalLogger
		zerolog.SetGlobalLevel(originalLevel)
		activeDebugLog = originalDebug
	})
	activeDebugLog = newDebugLog()
	log.Logger = newLogger(console, verbose, activeDebugLog)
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
		found = found || r.Data["message"] == moduleName+": debug line from the module"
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
		found = found || (r.Module == collection.DebugLogModule && r.Data["message"] == moduleName+": debug line from the module")
	}
	if kinds[moduleName] != 1 || kinds[collection.ManifestModule] != 2 || !found {
		t.Errorf("records by module = %v, debug line found = %v; want 1 module record, 2 manifests and the debug line", kinds, found)
	}
	if !strings.Contains(console.String(), "debug line from the module") {
		t.Errorf("console = %q, want the debug line with -v", console.String())
	}
}

func TestDebugLogStartTwiceDoesNothing(t *testing.T) {
	debug := newDebugLog()
	w := &recordingWriter{}
	debug.Start(t.Context(), w, "")
	debug.Start(t.Context(), w, "")
	if err := debug.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

// closeWatchingWriter fails a Write after Close, so a test can see a debug
// record that arrives after the output closed.
type closeWatchingWriter struct {
	recordingWriter
	closed   bool
	writeErr error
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
	return w.writeErr
}

func (w *closeWatchingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	return nil
}

// closeOutputWriter closes the debug log before the writer, so every queued
// line reaches the output, and it returns a debug log write error.
func TestCloseOutputWriterClosesDebugLogFirst(t *testing.T) {
	t.Run("lines reach the output before it closes", func(t *testing.T) {
		debug := newDebugLog()
		w := &closeWatchingWriter{}
		debug.Start(t.Context(), w, "")
		logger := zerolog.New(debug)
		logger.Debug().Msg("last line")
		if err := closeOutputWriter(nil, w, debug); err != nil {
			t.Fatalf("closeOutputWriter() error = %v", err)
		}
		if got := w.messages(); !slices.Equal(got, []string{"last line"}) {
			t.Errorf("messages = %q, want the last line", got)
		}
	})
	t.Run("debug log write error is returned", func(t *testing.T) {
		debug := newDebugLog()
		writeErr := errors.New("disk full")
		w := &closeWatchingWriter{writeErr: writeErr}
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

func TestDebugLogRecordWithoutTimeUsesCollectionTime(t *testing.T) {
	rec := debugLogRecord([]byte(`{"level":"debug","message":"no time"}`), "")
	if rec.EventTimeDesc != debugLogNoTimeDesc || !rec.EventTime.Equal(rec.Collected) {
		t.Errorf("event time = %v (%q), want the collection time and %q", rec.EventTime, rec.EventTimeDesc, debugLogNoTimeDesc)
	}
}
