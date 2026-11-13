// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/kangal/internal/types"
)

const (
	gzipID1 = 0x1f
	gzipID2 = 0x8b
)

func TestJSONWriterBuffersRecordsUntilClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.json")
	writer, err := newJSONWriter(path, false)
	if err != nil {
		t.Fatalf("newJSONWriter() error = %v", err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = writer.Close()
		}
	})

	records := []types.Record{
		{Module: "first", Data: map[string]any{"html": "<tag>&"}},
		{Module: "second", Data: map[string]any{
			"value": float64(42),
			"file_descriptors": []map[string]any{
				{"fd": 3, "file_type": "REG", "name": `/tmp/a"b\\c`},
			},
		}},
	}
	var expected bytes.Buffer
	for _, record := range records {
		line, err := record.JSONLine()
		if err != nil {
			t.Fatalf("JSONLine() error = %v", err)
		}
		expected.Write(line)
		expected.WriteByte('\n')
		if err := writer.Write(t.Context(), record); err != nil {
			t.Fatalf("Write() error = %v", err)
		}
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat buffered output: %v", err)
	}
	if info.Size() != 0 {
		t.Fatalf("output size before Close() = %d, want 0", info.Size())
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	closed = true

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		t.Fatal("output does not end with a newline")
	}
	if bytes.Contains(data, []byte(`\u003c`)) || bytes.Contains(data, []byte(`\u0026`)) {
		t.Fatalf("output unexpectedly HTML-escaped: %s", data)
	}
	if !bytes.Equal(data, expected.Bytes()) {
		t.Fatalf("buffered output changed NDJSON encoding:\ngot:  %s\nwant: %s", data, expected.Bytes())
	}

	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	if len(lines) != len(records) {
		t.Fatalf("output contains %d records, want %d", len(lines), len(records))
	}
	for i, line := range lines {
		var got types.Record
		if err := json.Unmarshal(line, &got); err != nil {
			t.Fatalf("decode record %d: %v", i, err)
		}
		if got.Module != records[i].Module {
			t.Errorf("record %d module = %q, want %q", i, got.Module, records[i].Module)
		}
		if i == 1 {
			descriptors, ok := got.Data["file_descriptors"].([]any)
			if !ok || len(descriptors) != 1 {
				t.Fatalf("nested file_descriptors = %#v, want one descriptor", got.Data["file_descriptors"])
			}
			descriptor, ok := descriptors[0].(map[string]any)
			if !ok || descriptor["name"] != `/tmp/a"b\\c` {
				t.Errorf("nested descriptor = %#v, want lossless escaped name", descriptors[0])
			}
		}
	}
}

func TestJSONWriterCreatesPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.json.gz")
	writer, err := newJSONWriter(path, true)
	if err != nil {
		t.Fatalf("newJSONWriter() error = %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat output file: %v", err)
	}
	if got := info.Mode().Perm(); got&0077 != 0 {
		t.Errorf("output file mode = %04o, want no group or other permissions", got)
	}
	if data := readGzipFile(t, path); len(data) != 0 {
		t.Errorf("empty compressed output decoded to %d bytes, want 0", len(data))
	}
}

func TestJSONWriterFlushesRecordsLargerThanBuffer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large-record.json")
	writer, err := newJSONWriter(path, false)
	if err != nil {
		t.Fatalf("newJSONWriter() error = %v", err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = writer.Close()
		}
	})

	record := types.Record{
		Module: "large",
		Data:   map[string]any{"payload": bytes.Repeat([]byte("x"), jsonBufferSize)},
	}
	if err := writer.Write(t.Context(), record); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat buffered output: %v", err)
	}
	if info.Size() == 0 {
		t.Fatal("record larger than the buffer was not written before Close()")
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	closed = true

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	var got types.Record
	if err := json.Unmarshal(bytes.TrimSpace(data), &got); err != nil {
		t.Fatalf("decode large record: %v", err)
	}
}

func TestJSONWriterGzipRoundTripAcrossFlushes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records-with-unchanged-extension.json")
	writer, err := newJSONWriter(path, true)
	if err != nil {
		t.Fatalf("newJSONWriter() error = %v", err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = writer.Close()
		}
	})

	records := []types.Record{
		{Module: "first", Data: map[string]any{"html": "<tag>&"}},
		{Module: "second", Data: map[string]any{"value": float64(42)}},
		{Module: "third", Data: map[string]any{"nested": map[string]any{"kept": true}}},
	}
	if err := writer.Write(t.Context(), records[0]); err != nil {
		t.Fatalf("write first record: %v", err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatalf("flush first gzip member: %v", err)
	}

	flushed := readGzipFile(t, path)
	flushedRecords := decodeJSONRecords(t, flushed)
	if len(flushedRecords) != 1 {
		t.Fatalf("records after Flush() = %d, want 1", len(flushedRecords))
	}
	if got, want := flushedRecords[0].Module, records[0].Module; got != want {
		t.Errorf("first module after Flush() = %q, want %q", got, want)
	}

	for _, record := range records[1:] {
		if err := writer.Write(t.Context(), record); err != nil {
			t.Fatalf("write %s record: %v", record.Module, err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	closed = true

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read compressed output: %v", err)
	}
	if len(raw) < 2 || raw[0] != gzipID1 || raw[1] != gzipID2 {
		t.Fatalf("output does not start with gzip magic: %x", raw)
	}

	data := readGzipFile(t, path)
	got := decodeJSONRecords(t, data)
	if len(got) != len(records) {
		t.Fatalf("decoded records = %d, want %d", len(got), len(records))
	}
	for i := range records {
		if got[i].Module != records[i].Module {
			t.Errorf("record %d module = %q, want %q", i, got[i].Module, records[i].Module)
		}
	}
	if bytes.Contains(data, []byte(`\u003c`)) || bytes.Contains(data, []byte(`\u0026`)) {
		t.Fatalf("compressed JSON unexpectedly HTML-escaped: %s", data)
	}
}

func TestJSONWriterCompletedMemberSurvivesTruncatedLaterMember(t *testing.T) {
	path := filepath.Join(t.TempDir(), "interrupted.json.gz")
	writer, err := newJSONWriter(path, true)
	if err != nil {
		t.Fatalf("newJSONWriter() error = %v", err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = writer.Close()
		}
	})

	if err := writer.Write(t.Context(), types.Record{Module: "started"}); err != nil {
		t.Fatalf("write completed member: %v", err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatalf("flush completed member: %v", err)
	}
	if err := writer.Write(t.Context(), types.Record{
		Module: "large",
		Data:   map[string]any{"payload": bytes.Repeat([]byte("x"), 2*jsonBufferSize)},
	}); err != nil {
		t.Fatalf("write later member: %v", err)
	}

	snapshot, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read interrupted snapshot: %v", err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(snapshot))
	if err != nil {
		t.Fatalf("create reader for interrupted snapshot: %v", err)
	}
	recovered, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if interruptedErr := errors.Join(readErr, closeErr); !errors.Is(interruptedErr, io.ErrUnexpectedEOF) {
		t.Errorf("interrupted gzip error = %v, want %v", interruptedErr, io.ErrUnexpectedEOF)
	}
	if !bytes.Contains(recovered, []byte(`"module":"started"`)) {
		t.Fatalf("completed member was not recovered: %s", recovered)
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	closed = true
}

func TestJSONWriterCloseReportsFlushAndCloseErrors(t *testing.T) {
	flushErr := errors.New("flush failed")
	closeErr := errors.New("close failed")
	out := &failingWriteCloser{
		writeErr: flushErr,
		closeErr: closeErr,
	}
	w := bufio.NewWriterSize(out, jsonBufferSize)
	enc := json.NewEncoder(w)
	writer := &jsonWriter{w: w, enc: enc, out: out}

	if err := writer.Write(t.Context(), types.Record{Module: "test"}); err != nil {
		t.Fatalf("Write() error = %v, want buffered write to succeed", err)
	}
	err := writer.Close()
	if !errors.Is(err, flushErr) {
		t.Errorf("Close() error = %v, want flush error", err)
	}
	if !errors.Is(err, closeErr) {
		t.Errorf("Close() error = %v, want close error", err)
	}
}

func TestJSONWriterCloseReportsCompressionAndOutputErrors(t *testing.T) {
	writeErr := errors.New("compressed write failed")
	closeErr := errors.New("close failed")
	out := &failingWriteCloser{
		writeErr: writeErr,
		closeErr: closeErr,
	}
	compressor, err := gzip.NewWriterLevel(out, jsonCompressionLevel)
	if err != nil {
		t.Fatalf("create gzip writer: %v", err)
	}
	w := bufio.NewWriterSize(compressor, jsonBufferSize)
	enc := json.NewEncoder(w)
	writer := &jsonWriter{
		w:          w,
		enc:        enc,
		compressor: compressor,
		out:        out,
	}

	if err := writer.Write(t.Context(), types.Record{Module: "test"}); err != nil {
		t.Fatalf("Write() error = %v, want buffered write to succeed", err)
	}
	err = writer.Close()
	if !errors.Is(err, writeErr) {
		t.Errorf("Close() error = %v, want compression output error", err)
	}
	if !errors.Is(err, closeErr) {
		t.Errorf("Close() error = %v, want close error", err)
	}
}

func TestJSONWriterFailedCompressionCloseDoesNotWriteAgain(t *testing.T) {
	writeErr := errors.New("compressed write failed")
	closeErr := errors.New("output close failed")
	output := &limitedWriteCloser{
		remaining: 10, // Accept the gzip header, then fail compressed data.
		writeErr:  writeErr,
		closeErr:  closeErr,
	}
	compressor, err := gzip.NewWriterLevel(output, jsonCompressionLevel)
	if err != nil {
		t.Fatalf("create gzip writer: %v", err)
	}
	buffer := bufio.NewWriterSize(compressor, jsonBufferSize)
	encoder := json.NewEncoder(buffer)
	writer := &jsonWriter{
		w:          buffer,
		enc:        encoder,
		compressor: compressor,
		out:        output,
	}

	if err := writer.Write(t.Context(), types.Record{Module: "test"}); err != nil {
		t.Fatalf("Write() error = %v, want buffered write to succeed", err)
	}
	if err := writer.Flush(); !errors.Is(err, writeErr) {
		t.Fatalf("Flush() error = %v, want %v", err, writeErr)
	}
	sizeAfterFlush := output.data.Len()
	if got := buffer.Buffered(); got != 0 {
		t.Fatalf("buffer after failed compression close = %d bytes, want 0", got)
	}
	for range 2 {
		if err := writer.Write(t.Context(), types.Record{Module: "lost"}); !errors.Is(err, writeErr) {
			t.Errorf("Write() after failed Flush() = %v, want %v", err, writeErr)
		}
		if got := buffer.Buffered(); got != 0 {
			t.Errorf("rejected Write() buffered %d bytes, want 0", got)
		}
		if err := writer.Flush(); !errors.Is(err, writeErr) {
			t.Errorf("repeated Flush() = %v, want %v", err, writeErr)
		}
	}

	err = writer.Close()
	if !errors.Is(err, writeErr) {
		t.Errorf("Close() error = %v, want %v", err, writeErr)
	}
	if !errors.Is(err, closeErr) {
		t.Errorf("Close() error = %v, want %v", err, closeErr)
	}
	if got := output.data.Len(); got != sizeAfterFlush {
		t.Errorf("Close() wrote %d bytes after failed Flush(), want no additional bytes", got-sizeAfterFlush)
	}
}

type failingWriteCloser struct {
	closeCalls int
	writeErr   error
	closeErr   error
}

func (f *failingWriteCloser) Write([]byte) (int, error) {
	return 0, f.writeErr
}

func (f *failingWriteCloser) Close() error {
	f.closeCalls++
	return f.closeErr
}

type limitedWriteCloser struct {
	data      bytes.Buffer
	remaining int
	writeErr  error
	closeErr  error
}

func (w *limitedWriteCloser) Write(p []byte) (int, error) {
	if w.remaining == 0 {
		return 0, w.writeErr
	}
	n := min(len(p), w.remaining)
	_, _ = w.data.Write(p[:n])
	w.remaining -= n
	if n != len(p) {
		return n, w.writeErr
	}
	return n, nil
}

func (w *limitedWriteCloser) Close() error {
	return w.closeErr
}

func readGzipFile(t *testing.T, path string) []byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open gzip file: %v", err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Errorf("close gzip file: %v", err)
		}
	}()
	reader, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("create gzip reader: %v", err)
	}
	data, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		t.Fatalf("read gzip file: %v", err)
	}
	return data
}

func decodeJSONRecords(t *testing.T, data []byte) []types.Record {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(data))
	var records []types.Record
	for {
		var record types.Record
		err := decoder.Decode(&record)
		if errors.Is(err, io.EOF) {
			return records
		}
		if err != nil {
			t.Fatalf("decode JSON record: %v", err)
		}
		records = append(records, record)
	}
}

type countWriter struct {
	written int64
}

func (w *countWriter) Write(p []byte) (int, error) {
	w.written += int64(len(p))
	return len(p), nil
}

func BenchmarkJSONWriterCompressionLevels(b *testing.B) {
	records := make([]types.Record, 128)
	for i := range records {
		records[i] = types.Record{
			Module:        "filesystem_timeline",
			Category:      "filesystem",
			CollectionID:  "benchmark-collection",
			Hostname:      "benchmark-host",
			Username:      "benchmark-user",
			EventTimeDesc: "artifact file modification time",
			SourcePath:    fmt.Sprintf("/Users/benchmark/Library/Application Support/example/%04d/artifact.json", i),
			Tool:          "kangal",
			ToolVersion:   "benchmark",
			Data: map[string]any{
				"record_kind": "filesystem_entry",
				"path":        fmt.Sprintf("/Users/benchmark/project/%04d/repeated/path/component", i),
				"mode":        "-rw-r--r--",
				"size":        i * 4096,
				"flags":       []string{"archived", "indexed", "local"},
				"metadata": map[string]any{
					"owner": "benchmark-user",
					"group": "staff",
					"hash":  fmt.Sprintf("%064x", i),
				},
			},
		}
	}

	var plain bytes.Buffer
	plainEncoder := json.NewEncoder(&plain)
	plainEncoder.SetEscapeHTML(false)
	for _, record := range records {
		if err := plainEncoder.Encode(record); err != nil {
			b.Fatalf("encode benchmark input: %v", err)
		}
	}
	inputBytes := plain.Len()

	for _, level := range []int{gzip.BestSpeed, 3, 6} {
		b.Run(fmt.Sprintf("level_%d", level), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(inputBytes))
			var compressedBytes int64
			b.ResetTimer()
			// Include writer construction because each module output creates
			// and retains its own compression pipeline in production.
			for range b.N {
				counter := &countWriter{}
				compressor, err := gzip.NewWriterLevel(counter, level)
				if err != nil {
					b.Fatal(err)
				}
				buffer := bufio.NewWriterSize(compressor, jsonBufferSize)
				encoder := json.NewEncoder(buffer)
				encoder.SetEscapeHTML(false)
				for _, record := range records {
					if err := encoder.Encode(record); err != nil {
						b.Fatal(err)
					}
				}
				if err := errors.Join(buffer.Flush(), compressor.Close()); err != nil {
					b.Fatal(err)
				}
				compressedBytes += counter.written
			}
			b.StopTimer()
			b.ReportMetric(float64(compressedBytes)/float64(b.N), "compressed-B/op")
			b.ReportMetric(float64(compressedBytes)/float64(b.N*inputBytes), "compressed/input")
		})
	}
}
