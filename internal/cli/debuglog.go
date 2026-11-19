// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/output"
	"github.com/DataDog/kangal/internal/types"
)

// debugLogEventTimeDesc labels the event time of a debug log record.
const debugLogEventTimeDesc = "log_time"

// debugLog receives every zerolog JSON line and writes it to the output as a
// kangal_debug record, so the output keeps all Debug lines with or without
// -v.
//
// Write only adds the line to a queue. One goroutine (Start) writes the
// queue to the output writer. The output writer logs while it writes, and
// some writers hold a lock at that time, so a direct write could deadlock.
// The queue has no size limit, so Kangal never drops a line. Lines that
// arrive before Start wait in the queue.
type debugLog struct {
	mu      sync.Mutex
	cond    *sync.Cond
	queue   [][]byte
	closed  bool // Close was called; the goroutine writes what is left, then stops
	stopped bool // nothing writes the queue any more
	started bool
	err     error // first write error; the log stops writing after it
	done    chan struct{}
}

func newDebugLog() *debugLog {
	d := &debugLog{done: make(chan struct{})}
	d.cond = sync.NewCond(&d.mu)
	return d
}

// Write adds one log line to the queue. Lines that the writer logs during the
// last writes after Close are still written. After the log stops, Write
// ignores the line: the output is closed, and the -v console still shows it.
func (d *debugLog) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.stopped {
		d.queue = append(d.queue, bytes.Clone(p))
		d.cond.Signal()
	}
	return len(p), nil
}

// Start writes the queued lines, and every later line, to w as records with
// collectionID. A second call, or a call after Close, does nothing.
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
			d.mu.Unlock()
			if stop {
				return
			}
			for _, line := range lines {
				if d.failed() {
					break
				}
				// Do not log here: the line would come back to this queue.
				if err := w.Write(ctx, debugLogRecord(line, collectionID)); err != nil {
					d.mu.Lock()
					d.err = fmt.Errorf("write debug log: %w", err)
					d.mu.Unlock()
				}
			}
		}
	}()
}

func (d *debugLog) failed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.err != nil
}

// Close writes the lines that are still in the queue, then stops. It returns
// the first write error. After a write error, the log stops writing, because
// a writer that fails can log on each attempt, and the queue would then never
// become empty.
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
	return d.err
}

// debugLogRecord makes a kangal_debug record from one zerolog JSON line. data
// holds every field of the line. A line that is not valid JSON is kept as
// text in data.raw, with the parse error.
func debugLogRecord(line []byte, collectionID string) types.Record {
	line = bytes.TrimRight(line, "\n")
	data := map[string]any{}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&data); err != nil {
		data = map[string]any{"raw": string(line), "parse_error": err.Error()}
	}
	rec := types.NewRecord(collection.DebugLogModule, data)
	rec.Category = collection.ManifestCategory
	rec.CollectionID = collectionID
	rec.EventTime = rec.Collected
	if s, ok := data["time"].(string); ok {
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			rec.EventTime = t.UTC()
		}
	}
	rec.EventTimeDesc = debugLogEventTimeDesc
	return rec
}
