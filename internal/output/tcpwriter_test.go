// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/types"
)

func TestTCPWriterPreservesNestedDescriptorArrays(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	writer := &tcpWriter{conn: client, w: bufio.NewWriterSize(client, jsonBufferSize)}
	record := types.Record{
		Module: "process",
		Data: map[string]any{
			"record_kind": "process",
			"file_descriptors": []map[string]any{
				{"fd": 9, "file_type": "REG", "name": `/tmp/a"b\\c`},
			},
		},
	}

	lineCh := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(server).ReadBytes('\n')
		if err != nil {
			errCh <- err
			return
		}
		lineCh <- line
	}()
	if err := writer.Write(t.Context(), record); err != nil {
		t.Fatalf("Write() error = %v", err)
	}

	var line []byte
	select {
	case err := <-errCh:
		t.Fatalf("read TCP record: %v", err)
	case line = <-lineCh:
	case <-time.After(5 * time.Second):
		t.Fatal("the record did not reach the receiver")
	}
	var got types.Record
	if err := json.Unmarshal(bytes.TrimSpace(line), &got); err != nil {
		t.Fatalf("decode TCP record: %v", err)
	}
	descriptors, ok := got.Data["file_descriptors"].([]any)
	if !ok || len(descriptors) != 1 {
		t.Fatalf("nested file_descriptors = %#v, want one descriptor", got.Data["file_descriptors"])
	}
	descriptor, ok := descriptors[0].(map[string]any)
	if !ok || descriptor["fd"] != float64(9) || descriptor["name"] != `/tmp/a"b\\c` {
		t.Errorf("nested descriptor = %#v, want lossless TCP round trip", descriptors[0])
	}
}

// Records and debug log records reach the TCP writer from two goroutines.
// The writer connects once and sends whole lines; go test -race checks the
// connection state.
func TestTCPWriterConcurrentWritesConnectOnce(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan int, 4)
	lines := make(chan int, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case accepted <- 1:
			default: // more connections than expected; the test fails on the count
			}
			go func() {
				defer conn.Close()
				count := 0
				scanner := bufio.NewScanner(conn)
				for scanner.Scan() {
					var r types.Record
					if json.Unmarshal(scanner.Bytes(), &r) == nil {
						count++
					}
				}
				lines <- count
			}()
		}
	}()

	writer, err := newTCPWriter(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	const perWriter = 50
	var wg sync.WaitGroup
	for _, module := range []string{"records", "kangal_debug"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perWriter {
				if err := writer.Write(t.Context(), types.Record{Module: module, Data: map[string]any{}}); err != nil {
					t.Errorf("Write(%s) error = %v", module, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	select {
	case got := <-lines:
		if got != 2*perWriter {
			t.Errorf("whole records received = %d, want %d", got, 2*perWriter)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the listener did not finish reading")
	}
	if got := len(accepted); got != 1 {
		t.Errorf("connections = %d, want 1", got)
	}
}

// With no receiver, Connect fails after its attempts, so collect can stop
// before it runs modules.
func TestTCPWriterConnectFailsWithoutReceiver(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	writer, err := newTCPWriter(addr)
	if err != nil {
		t.Fatal(err)
	}
	writer.backoff = time.Millisecond
	if err := writer.Connect(t.Context()); err == nil {
		t.Fatal("Connect() error = nil, want a connection error")
	}
}

// A receiver that accepts but stops reading makes a write fail after the
// write timeout. Later writes fail at once with the same error and do not
// reconnect, so the run ends instead of hanging.
func TestTCPWriterFailsWhenReceiverStopsReading(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var accepted atomic.Int32
	var heldMu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			heldMu.Lock()
			held = append(held, conn) // keep it open and never read
			heldMu.Unlock()
		}
	}()
	t.Cleanup(func() {
		heldMu.Lock()
		defer heldMu.Unlock()
		for _, conn := range held {
			_ = conn.Close()
		}
	})

	writer, err := newTCPWriter(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	writer.writeTimeout = 100 * time.Millisecond
	record := types.Record{Module: "test", Data: map[string]any{"blob": strings.Repeat("x", 64<<10)}}

	var writeErr error
	for range 1000 { // the socket buffers fill after a few MiB at most
		if writeErr = writer.Write(t.Context(), record); writeErr != nil {
			break
		}
	}
	if !errors.Is(writeErr, os.ErrDeadlineExceeded) || !strings.Contains(writeErr.Error(), "did not read") {
		t.Fatalf("Write() error = %v, want a stalled-receiver timeout", writeErr)
	}

	start := time.Now()
	if err := writer.Write(t.Context(), record); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("Write() after the timeout = %v, want the same error", err)
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Errorf("Write() after the timeout took %v, want an immediate error", elapsed)
	}
	if err := writer.Close(); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("Close() error = %v", err)
	}
	if got := accepted.Load(); got != 1 {
		t.Errorf("connections = %d, want 1 (no reconnect after the timeout)", got)
	}
}

// A record that waits in the buffer reaches the receiver from the flush
// timer, so a live viewer sees an idle run without a Flush or Close.
func TestTCPWriterFlushTimerSendsIdleRecord(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	writer := &tcpWriter{conn: client, w: bufio.NewWriterSize(client, jsonBufferSize)}
	t.Cleanup(func() { _ = writer.Close() })

	lineCh := make(chan []byte, 1)
	go func() {
		line, err := bufio.NewReader(server).ReadBytes('\n')
		if err == nil {
			lineCh <- line
		}
	}()
	if err := writer.Write(t.Context(), types.Record{Module: "idle"}); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	select {
	case line := <-lineCh:
		if !bytes.Contains(line, []byte(`"module":"idle"`)) {
			t.Errorf("line = %s, want the idle record", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the flush timer did not send the buffered record")
	}
}

// A buffered record that the receiver does not get makes Flush and Close
// fail, so collect reports the loss. A failed timer flush reaches the next
// Flush.
func TestTCPWriterReportsFailedBufferedWrite(t *testing.T) {
	for _, tc := range []struct {
		name   string
		finish func(*testing.T, *tcpWriter) error
	}{
		{"flush", func(_ *testing.T, w *tcpWriter) error { return w.Flush() }},
		{"close", func(_ *testing.T, w *tcpWriter) error { return w.Close() }},
		{"timer then flush", func(t *testing.T, w *tcpWriter) error {
			waitForTimerFlush(t, w)
			return w.Flush()
		}},
		{"timer then close", func(t *testing.T, w *tcpWriter) error {
			waitForTimerFlush(t, w)
			return w.Close()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			t.Cleanup(func() { _ = client.Close() })
			writer := &tcpWriter{conn: client, w: bufio.NewWriterSize(client, jsonBufferSize)}
			if err := writer.Write(t.Context(), types.Record{Module: "lost"}); err != nil {
				t.Fatalf("Write() error = %v, want a buffered write", err)
			}
			_ = server.Close() // the receiver goes away before the record is sent
			if err := tc.finish(t, writer); !errors.Is(err, io.ErrClosedPipe) {
				t.Errorf("error = %v, want %v", err, io.ErrClosedPipe)
			}
		})
	}
}

// waitForTimerFlush waits until the failed timer flush closed the connection,
// so the error that follows comes from flushErr.
func waitForTimerFlush(t *testing.T, w *tcpWriter) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		w.mu.Lock()
		closed := w.conn == nil
		w.mu.Unlock()
		if closed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the flush timer did not run")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
