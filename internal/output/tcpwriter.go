// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/DataDog/kangal/internal/types"
	"github.com/rs/zerolog/log"
)

// ErrReceiverStalled marks a write that failed because the TCP receiver
// stopped reading. The writer stays failed after it, so callers can stop
// writing instead of failing once for each record.
var ErrReceiverStalled = errors.New("tcp receiver stopped reading")

// tcpWriteTimeout is the longest time that one write can wait for the
// receiver to read. A receiver that still reads resets it with each write.
const tcpWriteTimeout = 30 * time.Second

// tcpFlushDelay is the longest time that a written record waits in the
// buffer, so a live viewer sees a run that writes few records without a
// large delay.
const tcpFlushDelay = 200 * time.Millisecond

type tcpWriter struct {
	addr         string
	backoff      time.Duration // first wait between dial attempts; it doubles
	writeTimeout time.Duration // 0 means tcpWriteTimeout
	conn         net.Conn
	w            *bufio.Writer
	stalled      error       // set after a write timeout; later writes return it at once
	flushTimer   *time.Timer // set while buffered records wait for the timer flush
	flushErr     error       // failures of the timer flush; Flush and Close return them
	mu           sync.Mutex  // protects conn, w, stalled, flushTimer and flushErr: several goroutines write records, manifests and debug log records
}

// TODO: Add TLS support in options when needed.
func newTCPWriter(addr string) (*tcpWriter, error) {
	return &tcpWriter{addr: addr, backoff: 500 * time.Millisecond, writeTimeout: tcpWriteTimeout}, nil
}

var _ Connector = (*tcpWriter)(nil)

// Connect connects before the first record, so collect can stop at once when
// no receiver listens.
func (t *tcpWriter) Connect(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ensureConn(ctx)
}

// ensureConn connects when there is no connection. The caller holds t.mu, so
// other writers wait while it dials and backs off. Its log lines go to stderr
// and to the debug log queue, and neither takes this lock.
func (t *tcpWriter) ensureConn(ctx context.Context) error {
	if t.conn != nil {
		return nil
	}
	var lastErr error
	backoff := t.backoff
	for i := 0; i < 5; i++ {
		d := &net.Dialer{}
		log.Debug().Str("addr", t.addr).Int("attempt", i+1).Msg("tcp dial attempt")
		conn, err := d.DialContext(ctx, "tcp", t.addr)
		if err == nil {
			t.conn = conn
			t.w = bufio.NewWriterSize(conn, jsonBufferSize)
			log.Debug().Str("remote", conn.RemoteAddr().String()).Msg("tcp connected")
			return nil
		}
		lastErr = err
		log.Debug().Str("addr", t.addr).Int("attempt", i+1).Err(err).Dur("backoff", backoff).Msg("tcp dial failed; retrying")
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
			backoff *= 2
		}
	}
	return lastErr
}

func (t *tcpWriter) timeout() time.Duration {
	if t.writeTimeout > 0 {
		return t.writeTimeout
	}
	return tcpWriteTimeout
}

// Write sends r. The record waits in the buffer until the buffer is full, the
// flush timer fires, or Flush or Close runs. A receiver that does not read for
// writeTimeout makes the write or a later flush fail. The writer then stays
// failed and does not reconnect: the receiver still accepts connections, so
// each record would wait again.
func (t *tcpWriter) Write(ctx context.Context, r types.Record) error {
	t.mu.Lock()
	if t.stalled != nil {
		err := t.stalled
		t.mu.Unlock()
		return err
	}
	if err := t.ensureConn(ctx); err != nil {
		t.mu.Unlock()
		log.Debug().Str("addr", t.addr).Err(err).Msg("tcp ensureConn failed")
		return err
	}
	writeErr := writeRecordLines(ctx, r, func(line []byte) error {
		if err := t.conn.SetWriteDeadline(time.Now().Add(t.timeout())); err != nil {
			return err
		}
		if _, err := t.w.Write(line); err != nil {
			return err
		}
		return t.w.WriteByte('\n')
	})
	if writeErr != nil {
		writeErr = t.failUnlocked(writeErr)
	} else if t.flushTimer == nil && t.w.Buffered() > 0 {
		t.flushTimer = time.AfterFunc(tcpFlushDelay, t.timerFlush)
	}
	t.mu.Unlock()
	// Log after the unlock, as Close does: the lock guards only the connection.
	if writeErr != nil {
		log.Debug().Str("addr", t.addr).Err(writeErr).Msg("tcp write failed; closing connection")
	}
	return writeErr
}

// failUnlocked closes the connection after a failed write or flush and
// returns err. A write timeout also marks the writer as stalled. The caller
// holds t.mu.
func (t *tcpWriter) failUnlocked(err error) error {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		err = fmt.Errorf("%w: %s did not read for %s: %w", ErrReceiverStalled, t.addr, t.timeout(), err)
		t.stalled = err
	}
	_ = t.closeUnlocked()
	return err
}

// flushUnlocked sends the buffered records. The caller holds t.mu.
func (t *tcpWriter) flushUnlocked() error {
	if t.conn == nil {
		return nil
	}
	if err := t.conn.SetWriteDeadline(time.Now().Add(t.timeout())); err != nil {
		return t.failUnlocked(err)
	}
	if err := t.w.Flush(); err != nil {
		return t.failUnlocked(err)
	}
	return nil
}

// timerFlush sends the records that wait in the buffer. Flush and Close
// return its error, because the Write that started the timer has returned.
func (t *tcpWriter) timerFlush() {
	t.mu.Lock()
	t.flushTimer = nil
	err := t.flushUnlocked()
	t.flushErr = errors.Join(t.flushErr, err)
	t.mu.Unlock()
	// Do not log here: collect does not wait for this goroutine, so a log
	// call can race with the logger swap at the end of the run. Flush and
	// Close return the error.
}

// Flush sends the buffered records and returns the errors of earlier timer
// flushes, so collect reports a lost record before the final manifest.
func (t *tcpWriter) Flush() error {
	t.mu.Lock()
	err := errors.Join(t.flushErr, t.flushUnlocked())
	t.flushErr = nil
	t.mu.Unlock()
	if err != nil {
		log.Debug().Str("addr", t.addr).Err(err).Msg("tcp flush failed")
	}
	return err
}

// closeUnlocked closes the connection without acquiring the mutex (caller must hold it).
// The flush keeps the write deadline, so a stalled receiver cannot block it.
func (t *tcpWriter) closeUnlocked() error {
	if t.conn != nil {
		_ = t.conn.SetWriteDeadline(time.Now().Add(t.timeout()))
		_ = t.w.Flush()
		err := t.conn.Close()
		t.conn = nil
		t.w = nil
		return err
	}
	return nil
}

// Close stops the flush timer, sends the buffered records and closes the
// connection. A timer that fired before the stop finds no connection.
func (t *tcpWriter) Close() error {
	t.mu.Lock()
	if t.flushTimer != nil {
		t.flushTimer.Stop()
		t.flushTimer = nil
	}
	var remote string
	if t.conn != nil {
		remote = t.conn.RemoteAddr().String()
	}
	err := errors.Join(t.flushErr, t.flushUnlocked(), t.closeUnlocked())
	t.flushErr = nil
	t.mu.Unlock()

	// Log after the unlock: the lock guards only the connection.
	if remote != "" {
		if err == nil {
			log.Debug().Str("remote", remote).Msg("tcp connection closed")
		} else {
			log.Debug().Str("remote", remote).Err(err).Msg("tcp close error")
		}
	}
	return err
}
