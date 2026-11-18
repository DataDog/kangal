// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/types"
)

func TestMultiWriterCloseReportsEveryModuleFailure(t *testing.T) {
	firstErr := errors.New("first close failed")
	secondErr := errors.New("second close failed")
	first := &failingWriteCloser{closeErr: firstErr}
	second := &failingWriteCloser{closeErr: secondErr}
	writer := &multiWriter{
		writers: map[string]moduleOutput{
			"module_b": {writer: &jsonWriter{w: bufio.NewWriter(second), out: second}, path: "browser/module-b.json"},
			"module_a": {writer: &jsonWriter{w: bufio.NewWriter(first), out: first}, path: "system/module-a.json"},
		},
	}

	err := writer.Close()
	if !errors.Is(err, firstErr) {
		t.Errorf("Close() error = %v, want %v", err, firstErr)
	}
	if !errors.Is(err, secondErr) {
		t.Errorf("Close() error = %v, want %v", err, secondErr)
	}
	if first.closeCalls != 1 || second.closeCalls != 1 {
		t.Errorf("Close() calls = (%d, %d), want (1, 1)", first.closeCalls, second.closeCalls)
	}
	message := err.Error()
	if !strings.Contains(message, "module_a at system/module-a.json") {
		t.Errorf("Close() error does not identify module_a output: %v", err)
	}
	if !strings.Contains(message, "module_b at browser/module-b.json") {
		t.Errorf("Close() error does not identify module_b output: %v", err)
	}
	if strings.Index(message, "module_a") > strings.Index(message, "module_b") {
		t.Errorf("Close() error order is not deterministic: %v", err)
	}
}

func TestMultiWriterWriteAndFlushErrorsIdentifyModule(t *testing.T) {
	writeErr := errors.New("write failed")
	writer := &multiWriter{
		writers: map[string]moduleOutput{
			"module_a": {writer: &jsonWriter{compressionErr: writeErr}, path: "system/module-a.json.gz"},
		},
	}

	err := writer.Write(t.Context(), types.Record{Module: "module_a"})
	if !errors.Is(err, writeErr) {
		t.Fatalf("Write() error = %v, want %v", err, writeErr)
	}
	if !strings.Contains(err.Error(), "module_a") {
		t.Errorf("Write() error does not identify module_a: %v", err)
	}
	if err := writer.Flush(); !errors.Is(err, writeErr) || !strings.Contains(err.Error(), "module_a") {
		t.Errorf("Flush() error = %v, want module_a and %v", err, writeErr)
	}
}

func TestMultiWriterCreatesPrivateDirectories(t *testing.T) {
	t.Chdir(t.TempDir())
	writer, err := newMultiWriter("test-host", time.Time{}, true, false, 0)
	if err != nil {
		t.Fatalf("newMultiWriter() error = %v", err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = writer.Close()
		}
	})

	if err := writer.Write(t.Context(), types.Record{
		Module:   "test_module",
		Category: "test",
	}); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	closed = true

	for _, path := range []string{writer.baseDir, filepath.Join(writer.baseDir, "test")} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := info.Mode().Perm(); got&0077 != 0 {
			t.Errorf("%s mode = %04o, want no group or other permissions", path, got)
		}
	}
}

func TestMultiWriterFileNamesAndContent(t *testing.T) {
	tests := []struct {
		name       string
		module     string
		compressed bool
		filename   string
	}{
		{
			name:     "plain",
			module:   "chrome_history",
			filename: "chrome-history.json",
		},
		{
			name:       "compressed",
			module:     "safari_history",
			compressed: true,
			filename:   "safari-history.json.gz",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			writer := &multiWriter{
				baseDir:  t.TempDir(),
				compress: test.compressed,
				writers:  make(map[string]moduleOutput),
			}
			closed := false
			t.Cleanup(func() {
				if !closed {
					if err := writer.Close(); err != nil {
						t.Errorf("close multi-writer: %v", err)
					}
				}
			})

			record := types.Record{
				Module:   test.module,
				Category: "browser",
				Data:     map[string]any{"url": "https://example.com"},
			}
			if err := writer.Write(t.Context(), record); err != nil {
				t.Fatalf("write record: %v", err)
			}
			if err := writer.Close(); err != nil {
				t.Fatalf("close multi-writer: %v", err)
			}
			closed = true

			path := filepath.Join(writer.baseDir, "browser", test.filename)
			var data []byte
			if test.compressed {
				data = readGzipFile(t, path)
			} else {
				var err error
				data, err = os.ReadFile(path)
				if err != nil {
					t.Fatalf("read %s: %v", path, err)
				}
			}

			var written types.Record
			if err := json.Unmarshal(data, &written); err != nil {
				t.Fatalf("decode %s: %v", path, err)
			}
			if written.Module != test.module {
				t.Errorf("module = %q, want %q", written.Module, test.module)
			}
		})
	}
}

func TestMultiWriterCloseArchivesDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	writer, err := newMultiWriter("test-host", time.Time{}, true, true, 0)
	if err != nil {
		t.Fatalf("newMultiWriter() error = %v", err)
	}
	if err := writer.Write(t.Context(), types.Record{Module: "test_module", Category: "test"}); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if _, err := os.Stat(writer.baseDir); !os.IsNotExist(err) {
		t.Errorf("output directory still exists after archiving; stat error = %v", err)
	}
	f, err := os.Open(writer.baseDir + ".tar")
	if err != nil {
		t.Fatalf("open archive: %v", err)
	}
	defer f.Close()
	var names []string
	for _, member := range readTar(t, f) {
		names = append(names, member.name)
	}
	want := writer.baseDir + "/test/test-module.json.gz"
	if !slices.Contains(names, want) {
		t.Errorf("archive members = %v, want %s", names, want)
	}
	if got, want := writer.Outcomes(), []Outcome{{Path: writer.baseDir + ".tar"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("Outcomes() = %+v, want %+v", got, want)
	}
}

// Without an archive, and when Kangal keeps the directory after a failure,
// the outcome names the directory, so the user can find the output.
func TestMultiWriterOutcomesNameKeptDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	writer, err := newMultiWriter("test-host", time.Time{}, true, false, 0)
	if err != nil {
		t.Fatalf("newMultiWriter() error = %v", err)
	}
	if err := writer.Write(t.Context(), types.Record{Module: "test_module", Category: "test"}); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if got, want := writer.Outcomes(), []Outcome{{Path: writer.baseDir}}; !reflect.DeepEqual(got, want) {
		t.Errorf("Outcomes() = %+v, want %+v", got, want)
	}
}

// A split archive gives one outcome for each part, in order.
func TestMultiWriterOutcomesNameEachArchivePart(t *testing.T) {
	t.Chdir(t.TempDir())
	writer, err := newMultiWriter("test-host", time.Time{}, false, true, 1024)
	if err != nil {
		t.Fatalf("newMultiWriter() error = %v", err)
	}
	record := types.Record{Module: "test_module", Category: "test", Data: map[string]any{"blob": strings.Repeat("x", 8192)}}
	if err := writer.Write(t.Context(), record); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	parts, err := filepath.Glob(writer.baseDir + ".tar.*")
	if err != nil || len(parts) < 2 {
		t.Fatalf("archive parts = %v (error %v), want at least 2", parts, err)
	}
	slices.Sort(parts)
	var got []string
	for _, outcome := range writer.Outcomes() {
		if outcome.Upload != nil || outcome.Deleted {
			t.Errorf("outcome %+v has upload fields without an upload", outcome)
		}
		got = append(got, outcome.Path)
	}
	if !slices.Equal(got, parts) {
		t.Errorf("outcome paths = %v, want %v", got, parts)
	}
}

func TestMultiWriterCloseKeepsDirectoryWhenModuleCloseFails(t *testing.T) {
	baseDir := t.TempDir()
	closeErr := errors.New("close failed")
	failing := &failingWriteCloser{closeErr: closeErr}
	writer := &multiWriter{
		baseDir: baseDir,
		archive: true,
		writers: map[string]moduleOutput{
			"module_a": {writer: &jsonWriter{w: bufio.NewWriter(failing), out: failing}, path: "system/module-a.json"},
		},
	}

	if err := writer.Close(); !errors.Is(err, closeErr) {
		t.Fatalf("Close() error = %v, want %v", err, closeErr)
	}
	if _, err := os.Stat(baseDir); err != nil {
		t.Errorf("output directory removed after a failed module close: %v", err)
	}
	if _, err := os.Stat(baseDir + ".tar"); !os.IsNotExist(err) {
		t.Errorf("archive created after a failed module close; stat error = %v", err)
	}
	if got, want := writer.Outcomes(), []Outcome{{Path: baseDir}}; !reflect.DeepEqual(got, want) {
		t.Errorf("Outcomes() = %+v, want %+v", got, want)
	}
}

func TestReserveBaseDirAvoidsExistingDirectoryAndArchive(t *testing.T) {
	t.Chdir(t.TempDir())
	const name = "20250101-000000-kangal"

	first, err := reserveBaseDir(name)
	if err != nil || first != name {
		t.Fatalf("reserveBaseDir() = %q, %v; want %q", first, err, name)
	}
	// A second run in the same second must not reuse the first directory.
	second, err := reserveBaseDir(name)
	if err != nil || second != name+"-2" {
		t.Fatalf("reserveBaseDir() = %q, %v; want %q", second, err, name+"-2")
	}
	// An archive left by an earlier run also makes its name unavailable.
	if err := os.WriteFile(name+"-3.tar.001", nil, 0600); err != nil {
		t.Fatal(err)
	}
	third, err := reserveBaseDir(name)
	if err != nil || third != name+"-4" {
		t.Fatalf("reserveBaseDir() = %q, %v; want %q", third, err, name+"-4")
	}
	if _, err := os.Stat(name + "-3"); !os.IsNotExist(err) {
		t.Errorf("reserveBaseDir() created a directory beside an existing archive; stat error = %v", err)
	}
}

func TestReserveBaseDirFailsWhenAllNamesAreTaken(t *testing.T) {
	t.Chdir(t.TempDir())
	const name = "20250101-000000-kangal"
	for attempt := 1; attempt <= maxBaseDirAttempts; attempt++ {
		if _, err := reserveBaseDir(name); err != nil {
			t.Fatalf("attempt %d: reserveBaseDir() error = %v", attempt, err)
		}
	}
	if _, err := reserveBaseDir(name); err == nil || !strings.Contains(err.Error(), "already exist") {
		t.Fatalf("reserveBaseDir() error = %v, want all-names-taken error", err)
	}
}
