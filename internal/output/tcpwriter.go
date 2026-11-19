// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"bufio"
	"context"
	"net"
	"sync"
	"time"

	"github.com/DataDog/kangal/internal/types"
	"github.com/rs/zerolog/log"
)

type tcpWriter struct {
	addr    string
	backoff time.Duration // first wait between dial attempts; it doubles
	conn    net.Conn
	w       *bufio.Writer
	mu      sync.Mutex // protects conn and w: several goroutines write records, manifests and debug log records
}

// TODO: Add TLS support in options when needed.
func newTCPWriter(addr string) (*tcpWriter, error) {
	return &tcpWriter{addr: addr, backoff: 500 * time.Millisecond}, nil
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
	t.mu.Lock()
	if err := t.ensureConn(ctx); err != nil {
		t.mu.Unlock()
		log.Debug().Str("addr", t.addr).Err(err).Msg("tcp ensureConn failed")
		return err
	}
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
	// Log after the unlock, as Close does: the lock guards only the connection.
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
