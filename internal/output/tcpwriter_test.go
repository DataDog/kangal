// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net"
	"testing"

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
