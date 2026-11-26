// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/output"
	"github.com/DataDog/kangal/internal/types"
)

// debugLogEventTimeDesc labels the event time of a debug log record. A line
// without a time field that Kangal can parse gets the collection time and
// debugLogNoTimeDesc.
const (
	debugLogEventTimeDesc = "log_time"
	debugLogNoTimeDesc    = "collection_time (log line has no parseable time field)"
)

// debugLog writes each zerolog JSON line that it gets to the output as a
// kangal_debug record, at every level, with or without -v. It stops writing
// after Close or after the first write error.
//
// Write only adds the line to a queue. One goroutine (Start) writes the
// queue to the output writer. The output writer logs while it writes, and
// some writers hold a lock at that time, so a direct write could deadlock.
// The queue has no size limit, so a slow writer does not cause lost lines.
// Lines that arrive before Start wait in the queue.
//
// Close ends because an output writer logs on a successful Write only when it
// connects (TCP). A writer that logged on each Write could keep the queue from
// becoming empty.
type debugLog struct {
	mu      sync.Mutex
	cond    *sync.Cond
	queue   [][]byte
	closed  bool // Close was called; the goroutine writes what is left, then stops
	stopped bool // nothing writes the queue any more
	started bool
	err     error // first write error; the log stops writing after it
	dropped int   // lines not written: the failed line and the lines after it
	done    chan struct{}
}

func newDebugLog() *debugLog {
	d := &debugLog{done: make(chan struct{})}
	d.cond = sync.NewCond(&d.mu)
	return d
}

// Write adds one log line to the queue. After Close, the goroutine still
// writes the lines that the writer logs while it writes the last lines. After
// the log stops, Write ignores the line; stderr shows it at the console level.
func (d *debugLog) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.stopped {
		d.queue = append(d.queue, bytes.Clone(p))
		d.cond.Signal()
	}
	return len(p), nil
}

// Start writes the queued lines, and the later lines until Close, to w as
// records with collectionID. A second call, or a call after Close, does nothing.
func (d *debugLog) Start(ctx context.Context, w output.Writer, collectionID string) {
	d.mu.Lock()
	if d.started || d.closed {
		d.mu.Unlock()
		return
	}
	d.started = true
	d.mu.Unlock()
	go func() {
		defer close(d.done)
		for {
			d.mu.Lock()
			for len(d.queue) == 0 && !d.closed {
				d.cond.Wait()
			}
			lines := d.queue
			d.queue = nil
			stop := d.closed && len(lines) == 0
			d.stopped = stop
			failed := d.err != nil
			if failed {
				d.dropped += len(lines)
			}
			d.mu.Unlock()
			if stop {
				return
			}
			if failed {
				continue
			}
			for i, line := range lines {
				// Do not log here: the line would come back to this queue.
				if err := w.Write(ctx, debugLogRecord(line, collectionID)); err != nil {
					d.mu.Lock()
					d.err = fmt.Errorf("write debug log: %w", err)
					d.dropped += len(lines) - i
					d.mu.Unlock()
					break
				}
			}
		}
	}()
}

// Close waits while the goroutine writes the lines that are still in the
// queue, then stops it. Without Start, Close drops the queue. It returns the
// first write error, with the minimum number of lines that the log got and
// did not write. After a write error, the log stops writing. Without this stop, a
// failing writer that logs on each attempt could keep the queue from
// becoming empty.
func (d *debugLog) Close() error {
	d.mu.Lock()
	d.closed = true
	started := d.started
	if !started {
		d.stopped = true
	}
	d.cond.Signal()
	d.mu.Unlock()
	if started {
		<-d.done
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err != nil {
		// At least: lines from earlier writes that were still buffered can
		// also be lost when the failing write flushes the buffer.
		return fmt.Errorf("%w (debug log lines not written: at least %d)", d.err, d.dropped)
	}
	return nil
}

// logSourcePattern matches the "<name>: " prefix that ACQ-9 asks for: a module
// name, or the package name of a helper that several modules share.
var logSourcePattern = regexp.MustCompile(`^([a-z][a-z0-9_]*): `)

// debugLogRecord makes a kangal_debug record from one zerolog JSON line. A
// level or message that is a non-empty string moves to the top-level level or
// message of the record, so that log tools such as Datadog find it. data holds
// every other field of the line. When the message starts with "<name>: ",
// data.log_source holds the name, so the debug log can be filtered by module.
// For a line that is not valid JSON, data.raw keeps the text and
// data.parse_error keeps the error.
func debugLogRecord(line []byte, collectionID string) types.Record {
	line = bytes.TrimRight(line, "\n")
	data := map[string]any{}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&data); err != nil {
		data = map[string]any{"raw": string(line), "parse_error": err.Error()}
	}
	if msg, ok := data[zerolog.MessageFieldName].(string); ok {
		if m := logSourcePattern.FindStringSubmatch(msg); m != nil {
			data["log_source"] = m[1]
		}
	}
	rec := types.NewRecord(collection.DebugLogModule, data)
	// Move only non-empty strings: the top-level fields omit an empty value,
	// so a value that is empty or not a string stays in data.
	if level, ok := data[zerolog.LevelFieldName].(string); ok && level != "" {
		rec.LogLevel = level
		delete(data, zerolog.LevelFieldName)
	}
	if msg, ok := data[zerolog.MessageFieldName].(string); ok && msg != "" {
		rec.LogMessage = msg
		delete(data, zerolog.MessageFieldName)
	}
	rec.Category = collection.ManifestCategory
	rec.CollectionID = collectionID
	rec.EventTime = rec.Collected
	rec.EventTimeDesc = debugLogNoTimeDesc
	if s, ok := data[zerolog.TimestampFieldName].(string); ok {
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			rec.EventTime = t.UTC()
			rec.EventTimeDesc = debugLogEventTimeDesc
		}
	}
	return rec
}
