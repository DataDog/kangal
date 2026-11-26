// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/DataDog/kangal/internal/types"
)

func TestJSONWriterLargeRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.json")
	w, err := newJSONWriter(path, false)
	if err != nil {
		t.Fatal(err)
	}
	record := types.Record{Module: "launchd", Data: map[string]any{"plist": strings.Repeat("a", 2<<20)}}
	if err := w.Write(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(bytes.NewReader(data))
	for {
		line, _ := reader.ReadBytes('\n')
		if len(line) == 0 {
			break
		}
		if len(line) > 920<<10 {
			t.Fatalf("JSON event is %d bytes, above 920 KiB", len(line))
		}
		if !json.Valid(line) {
			t.Fatal("invalid JSON event")
		}
	}
}

// A record over 920 KiB, as tcc_grants and sudo_history emit it whole, goes
// through the JSON writer as one evidence_manifest and evidence_chunk
// records; the chunks rejoin to the original JSON with a matching SHA-1.
func TestJSONWriterLargeRecordChunks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.json")
	w, err := newJSONWriter(path, false)
	if err != nil {
		t.Fatal(err)
	}
	cells := map[string]any{}
	for i := range 300 {
		cells[fmt.Sprintf("c%03d", i)] = strings.Repeat("A", 4000)
	}
	record := types.Record{Module: "tcc_grants", Data: map[string]any{"evidence_kind": "tcc_grant", "columns": cells}}
	if err := w.Write(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var lines [][]byte
	for line := range bytes.Lines(data) {
		lines = append(lines, line)
	}
	if len(lines) < 3 {
		t.Fatalf("written lines = %d, want a manifest and at least two chunks", len(lines))
	}
	var manifest types.Record
	if err := json.Unmarshal(lines[0], &manifest); err != nil || manifest.Data["record_kind"] != "evidence_manifest" {
		t.Fatalf("first line = %q (err %v), want an evidence_manifest", manifest.Data["record_kind"], err)
	}
	assertRecordRoundTrip(t, record, lines)
}

func assertRecordRoundTrip(t *testing.T, original types.Record, lines [][]byte) {
	t.Helper()
	want, err := original.JSONLine()
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) == 1 {
		if !bytes.Equal(bytes.TrimSuffix(lines[0], []byte("\n")), want) {
			t.Fatal("small record changed")
		}
		return
	}
	var joined []byte
	id := ""
	digest := sha1.Sum(want)
	for i, line := range lines {
		if len(line) > maxEventBytes {
			t.Fatalf("event %d has %d bytes", i, len(line))
		}
		var got types.Record
		if err := json.Unmarshal(line, &got); err != nil {
			t.Fatal(err)
		}
		data := got.Data
		if i == 0 {
			id, _ = data["evidence_id"].(string)
		}
		if id == "" || data["evidence_id"] != id || data["evidence_chunked"] != true {
			t.Fatal("invalid chunk identity")
		}
		if data["record_sha1"] != hex.EncodeToString(digest[:]) || data["record_original_length"] != float64(len(want)) || data["record_chunk_count"] != float64(len(lines)-1) {
			t.Fatal("invalid integrity fields")
		}
		if i == 0 {
			if data["record_kind"] != "evidence_manifest" {
				t.Fatal("missing manifest")
			}
			continue
		}
		if data["record_kind"] != "evidence_chunk" || data["record_chunk_index"] != float64(i-1) {
			t.Fatal("invalid chunk order")
		}
		raw, err := base64.StdEncoding.DecodeString(data["record_base64"].(string))
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) > eventChunkBytes {
			t.Fatal("chunk above byte limit")
		}
		joined = append(joined, raw...)
	}
	if !bytes.Equal(joined, want) {
		t.Fatal("record bytes changed")
	}
}

func TestRecordChunkBoundaries(t *testing.T) {
	for _, delta := range []int{-1, 0, 1} {
		t.Run(fmt.Sprint(delta), func(t *testing.T) {
			record := types.Record{Module: "test", Data: map[string]any{"value": ""}}
			base, err := record.JSONLine()
			if err != nil {
				t.Fatal(err)
			}
			record.Data["value"] = strings.Repeat("x", maxEventBytes-len(base)-1+delta)
			var lines [][]byte
			err = writeRecordLines(t.Context(), record, func(line []byte) error { lines = append(lines, append(bytes.Clone(line), '\n')); return nil })
			if err != nil {
				t.Fatal(err)
			}
			if (len(lines) == 1) != (delta <= 0) {
				t.Fatalf("boundary delta %d: %d lines", delta, len(lines))
			}
			assertRecordRoundTrip(t, record, lines)
		})
	}
}

func TestRecordChunksKeepEncodedValues(t *testing.T) {
	record := types.Record{Module: "test", SourcePath: strings.Repeat("世", 100000), Data: map[string]any{
		"escaped": strings.Repeat("\x00\"\\世", 150000), "binary": bytes.Repeat([]byte{0, 255, 254}, 300000),
	}}
	var lines [][]byte
	if err := writeRecordLines(t.Context(), record, func(line []byte) error { lines = append(lines, append(bytes.Clone(line), '\n')); return nil }); err != nil {
		t.Fatal(err)
	}
	assertRecordRoundTrip(t, record, lines)
	var manifest types.Record
	if err := json.Unmarshal(lines[0], &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Data["header_truncated"] != true || !strings.HasPrefix(record.SourcePath, manifest.SourcePath) {
		t.Fatal("missing header preview marker")
	}
}

// A debug log record with a message above the event limit becomes chunks.
// The chunk header keeps the level and a preview of the message, and the
// chunks keep the full message.
func TestRecordChunksKeepLongLogMessage(t *testing.T) {
	record := types.Record{Module: "kangal_debug", LogLevel: "debug", LogMessage: strings.Repeat("世", 1<<20), Data: map[string]any{"path": "/etc/hosts"}}
	var lines [][]byte
	if err := writeRecordLines(t.Context(), record, func(line []byte) error { lines = append(lines, append(bytes.Clone(line), '\n')); return nil }); err != nil {
		t.Fatal(err)
	}
	assertRecordRoundTrip(t, record, lines)
	for i, line := range lines {
		var header types.Record
		if err := json.Unmarshal(line, &header); err != nil {
			t.Fatal(err)
		}
		if header.LogLevel != "debug" || len(header.LogMessage) > maxHeaderBytes || len(header.LogMessage) <= maxHeaderBytes-utf8.UTFMax || !strings.HasPrefix(record.LogMessage, header.LogMessage) || header.Data["header_truncated"] != true {
			t.Fatalf("event %d: level %q, message preview %d bytes, header_truncated %v; want debug, a prefix of %d to %d bytes and true",
				i, header.LogLevel, len(header.LogMessage), header.Data["header_truncated"], maxHeaderBytes-utf8.UTFMax+1, maxHeaderBytes)
		}
	}
}

func TestRecordChunksStopOnFailure(t *testing.T) {
	record := types.Record{Data: map[string]any{"value": strings.Repeat("x", 2<<20)}}
	sentinel := errors.New("sink stopped")
	calls := 0
	err := writeRecordLines(t.Context(), record, func([]byte) error {
		calls++
		if calls == 2 {
			return sentinel
		}
		return nil
	})
	if !errors.Is(err, sentinel) || calls != 2 {
		t.Fatalf("sink failure: calls=%d err=%v", calls, err)
	}
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	calls = 0
	err = writeRecordLines(ctx, record, func([]byte) error { calls++; cancel(sentinel); return nil })
	if !errors.Is(err, sentinel) || calls != 1 {
		t.Fatalf("cancel: calls=%d err=%v", calls, err)
	}
	calls = 0
	record.Data["bad"] = make(chan int)
	err = writeRecordLines(t.Context(), record, func([]byte) error { calls++; return nil })
	if err == nil || calls != 0 {
		t.Fatal("encoding failure wrote an event")
	}
}

func TestRecordChunksAllDestinations(t *testing.T) {
	record := types.Record{Module: "launchd", Category: "system", Data: map[string]any{"plist": strings.Repeat("x", 2<<20)}}
	for _, destination := range []string{"plain", "gzip", "multi", "tcp"} {
		t.Run(destination, func(t *testing.T) {
			dir := t.TempDir()
			var content []byte
			if destination == "tcp" {
				client, server := net.Pipe()
				t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
				w := &tcpWriter{conn: client, w: bufio.NewWriter(client)}
				type readResult struct {
					data []byte
					err  error
				}
				done := make(chan readResult, 1)
				go func() { data, readErr := io.ReadAll(server); done <- readResult{data: data, err: readErr} }()
				if err := w.Write(t.Context(), record); err != nil {
					t.Fatal(err)
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				result := <-done
				if result.err != nil {
					t.Fatal(result.err)
				}
				content = result.data
			} else {
				path := filepath.Join(dir, "records.json")
				var w Writer
				var err error
				if destination == "multi" {
					t.Chdir(dir)
					mw, e := newMultiWriter("test-host", time.Time{}, false, false, 0)
					if e != nil {
						t.Fatal(e)
					}
					w = mw
					path = filepath.Join(mw.baseDir, "system", "launchd.json")
				} else {
					w, err = newJSONWriter(path, destination == "gzip")
					if err != nil {
						t.Fatal(err)
					}
				}
				if err := w.Write(t.Context(), record); err != nil {
					t.Fatal(err)
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				content, err = os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if destination == "gzip" {
					gz, err := gzip.NewReader(bytes.NewReader(content))
					if err != nil {
						t.Fatal(err)
					}
					content, err = io.ReadAll(gz)
					if err != nil {
						t.Fatal(err)
					}
					if err := gz.Close(); err != nil {
						t.Fatal(err)
					}
				}
			}
			lines := bytes.SplitAfter(content, []byte("\n"))
			lines = lines[:len(lines)-1]
			assertRecordRoundTrip(t, record, lines)
		})
	}
}
