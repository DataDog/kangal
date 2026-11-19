// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net"
	"sync"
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
	writer := &tcpWriter{conn: client, w: bufio.NewWriter(client)}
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
