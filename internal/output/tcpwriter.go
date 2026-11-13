// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"sync"
	"time"

	"github.com/DataDog/kangal/internal/types"
	"github.com/rs/zerolog/log"
)

type tcpWriter struct {
	addr string
	conn net.Conn
	w    *bufio.Writer
	mu   sync.Mutex // protects conn and w for concurrent log writes
}

// logEntry is a simple JSON log structure for TCP debug logs.
type logEntry struct {
	Timestamp string `json:"timestamp"`
	Message   string `json:"message"`
}

// TODO: Add TLS support in options when needed.
func newTCPWriter(addr string) (*tcpWriter, error) {
	return &tcpWriter{addr: addr}, nil
}

// Connect establishes the TCP connection early.
// This allows log messages to be sent before the first record is written.
func (t *tcpWriter) Connect(ctx context.Context) error {
	return t.ensureConn(ctx)
}

func (t *tcpWriter) ensureConn(ctx context.Context) error {
	if t.conn != nil {
		return nil
	}
	var lastErr error
	backoff := 500 * time.Millisecond
	for i := 0; i < 5; i++ {
		d := &net.Dialer{}
		log.Debug().Str("addr", t.addr).Int("attempt", i+1).Msg("tcp dial attempt")
		conn, err := d.DialContext(ctx, "tcp", t.addr)
		if err == nil {
			t.conn = conn
			t.w = bufio.NewWriter(conn)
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

func (t *tcpWriter) Write(ctx context.Context, r types.Record) error {
	if err := t.ensureConn(ctx); err != nil {
		log.Debug().Str("addr", t.addr).Err(err).Msg("tcp ensureConn failed")
		return err
	}
	t.mu.Lock()
	writeErr := writeRecordLines(ctx, r, func(line []byte) error {
		if _, err := t.w.Write(line); err != nil {
			return err
		}
		if err := t.w.WriteByte('\n'); err != nil {
			return err
		}
		return t.w.Flush()
	})
	if writeErr != nil {
		_ = t.closeUnlocked()
	}
	t.mu.Unlock()
	// Log outside the mutex to avoid deadlock with tcpLogWriter (same pattern as Close).
	if writeErr != nil {
		log.Debug().Str("addr", t.addr).Err(writeErr).Msg("tcp write failed; closing connection")
	}
	return writeErr
}

// closeUnlocked closes the connection without acquiring the mutex (caller must hold it).
func (t *tcpWriter) closeUnlocked() error {
	if t.conn != nil {
		_ = t.w.Flush()
		err := t.conn.Close()
		t.conn = nil
		t.w = nil
		return err
	}
	return nil
}

func (t *tcpWriter) Close() error {
	t.mu.Lock()
	var remote string
	var err error
	if t.conn != nil {
		_ = t.w.Flush()
		remote = t.conn.RemoteAddr().String()
		err = t.conn.Close()
		t.conn = nil
		t.w = nil
	}
	t.mu.Unlock()

	// Log outside the mutex to avoid deadlock with tcpLogWriter
	if remote != "" {
		if err == nil {
			log.Debug().Str("remote", remote).Msg("tcp connection closed")
		} else {
			log.Debug().Str("remote", remote).Err(err).Msg("tcp close error")
		}
	}
	return err
}

// tcpLogWriter wraps tcpWriter to implement io.Writer for zerolog.
// It buffers logs until the TCP connection is established, then flushes them.
type tcpLogWriter struct {
	tw     *tcpWriter
	mu     sync.Mutex
	buffer [][]byte // buffered log entries before connection
}

// Write implements io.Writer for zerolog integration.
// It sends each log line as a JSON object with timestamp and message fields.
// If the connection is not yet established, logs are buffered.
func (l *tcpLogWriter) Write(p []byte) (n int, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	entry := logEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Message:   string(p),
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return 0, err
	}
	data = append(data, '\n')

	l.tw.mu.Lock()
	connected := l.tw.conn != nil
	if connected {
		_, err = l.tw.w.Write(data)
		if err == nil {
			_ = l.tw.w.Flush()
		}
	}
	l.tw.mu.Unlock()

	if !connected {
		// Buffer the log entry for later
		l.buffer = append(l.buffer, data)
	}

	return len(p), err
}

// Flush sends all buffered log entries to the TCP connection.
// Call this after the connection is established.
func (l *tcpLogWriter) Flush() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.tw.mu.Lock()
	defer l.tw.mu.Unlock()

	if l.tw.conn == nil {
		return nil
	}

	for _, data := range l.buffer {
		if _, err := l.tw.w.Write(data); err != nil {
			return err
		}
	}
	l.buffer = nil
	return l.tw.w.Flush()
}

// LogWriter returns an io.Writer that sends log messages as JSON over TCP.
// It implements the LogWriterProvider interface.
func (t *tcpWriter) LogWriter() io.Writer {
	return &tcpLogWriter{tw: t}
}
