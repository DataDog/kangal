// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/types"
)

type fakeUploader struct {
	names      []string
	data       []byte
	err        error
	unverified bool              // report an accepted but unverified upload
	during     func(path string) // runs during Upload, before it returns
}

const fakeUploadSHA1 = "fake-sha1"

func (f *fakeUploader) Upload(_ context.Context, file *os.File) (UploadResult, error) {
	f.names = append(f.names, file.Name())
	data, err := io.ReadAll(io.NewSectionReader(file, 0, math.MaxInt64))
	if err != nil {
		return UploadResult{}, err
	}
	f.data = data
	if f.during != nil {
		f.during(file.Name())
	}
	if f.err != nil {
		return UploadResult{}, f.err
	}
	return UploadResult{SHA1: fakeUploadSHA1, Verified: !f.unverified}, nil
}

func newUploadingWriter(t *testing.T, uploader Uploader, keepLocal bool) *multiWriter {
	t.Helper()
	t.Chdir(t.TempDir())
	w, err := NewWriter(Config{Hostname: "host", Uploader: uploader, KeepLocal: keepLocal})
	if err != nil {
		t.Fatalf("NewWriter() error = %v", err)
	}
	mw := w.(*multiWriter)
	if err := mw.Write(t.Context(), types.Record{Module: "test_module", Category: "test"}); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	return mw
}

func TestMultiWriterUploadsArchive(t *testing.T) {
	tests := []struct {
		name         string
		keepLocal    bool
		unverified   bool
		uploadErr    error
		wantErr      string
		wantLocalTar bool
		wantUpload   *UploadResult
	}{
		{name: "success deletes local archive", wantUpload: &UploadResult{SHA1: fakeUploadSHA1, Verified: true}},
		{name: "keep local", keepLocal: true, wantLocalTar: true, wantUpload: &UploadResult{SHA1: fakeUploadSHA1, Verified: true}},
		{name: "unverified upload keeps local archive", unverified: true, wantLocalTar: true, wantUpload: &UploadResult{SHA1: fakeUploadSHA1}},
		{name: "failure keeps local archive", uploadErr: errors.New("S3 returned 403"), wantErr: "S3 returned 403", wantLocalTar: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			uploader := &fakeUploader{err: test.uploadErr, unverified: test.unverified}
			mw := newUploadingWriter(t, uploader, test.keepLocal)
			archive := mw.baseDir + ".tar"

			err := mw.Close()
			if test.wantErr == "" && err != nil {
				t.Fatalf("Close() error = %v", err)
			}
			if test.wantErr != "" && (err == nil || !strings.Contains(err.Error(), test.wantErr) || !strings.Contains(err.Error(), archive+" (kept)")) {
				t.Fatalf("Close() error = %v, want %q and the kept path", err, test.wantErr)
			}
			if len(uploader.names) != 1 || uploader.names[0] != archive {
				t.Fatalf("uploaded %v, want [%s]", uploader.names, archive)
			}
			if len(uploader.data) == 0 {
				t.Error("uploader read an empty archive")
			}
			_, statErr := os.Stat(archive)
			if gotLocal := statErr == nil; gotLocal != test.wantLocalTar {
				t.Errorf("local archive exists = %v, want %v", gotLocal, test.wantLocalTar)
			}
			want := []Outcome{{Path: archive, Upload: test.wantUpload, Deleted: !test.wantLocalTar}}
			if got := mw.Outcomes(); !reflect.DeepEqual(got, want) {
				t.Errorf("Outcomes() = %v, want %v", got, want)
			}
		})
	}
}

// When only the removal of the source directory fails, the archive is
// complete and must still be uploaded.
func TestMultiWriterUploadsArchiveWhenSourceRemovalFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can remove files from a read-only directory")
	}
	uploader := &fakeUploader{}
	mw := newUploadingWriter(t, uploader, false)
	categoryDir := filepath.Join(mw.baseDir, "test")
	if err := os.Chmod(categoryDir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(categoryDir, 0700) })

	err := mw.Close()
	if err == nil || !strings.Contains(err.Error(), "remove source directory") {
		t.Fatalf("Close() error = %v, want the source removal error", err)
	}
	if len(uploader.names) != 1 {
		t.Fatalf("uploaded %d files, want 1", len(uploader.names))
	}
	if _, err := os.Stat(mw.baseDir + ".tar"); !os.IsNotExist(err) {
		t.Errorf("local archive not deleted after upload; stat error = %v", err)
	}
}

// When another process replaces the archive path, Kangal still uploads the
// bytes it wrote (from the open file) and does not delete the replacement.
func TestUploadArchiveUsesOpenFileAndKeepsReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run.tar")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if _, err := f.WriteString("real archive"); err != nil {
		t.Fatal(err)
	}
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("forged bytes"), 0600); err != nil {
		t.Fatal(err)
	}

	uploader := &fakeUploader{}
	mw := &multiWriter{baseDir: filepath.Join(dir, "run"), uploader: uploader}
	err = mw.uploadArchive([]archivePart{{path: path, info: info, file: f}})
	if err == nil || !strings.Contains(err.Error(), "not the file that Kangal created") {
		t.Fatalf("uploadArchive() error = %v, want the replaced-file error", err)
	}
	// The result line must not tell the user that the replacement is the
	// kept output.
	outcomes := mw.Outcomes()
	if len(outcomes) != 1 || outcomes[0].Deleted || outcomes[0].DeleteError != path+" is not the file that Kangal created" {
		t.Errorf("Outcomes() = %v, want one outcome with the delete error", outcomes)
	}
	if string(uploader.data) != "real archive" {
		t.Errorf("uploaded %q, want the real archive", uploader.data)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "forged bytes" {
		t.Errorf("file at path = %q, %v; want the replacement kept", data, err)
	}
}

func TestOutFileUpload(t *testing.T) {
	tests := []struct {
		name       string
		keepLocal  bool
		unverified bool
		uploadErr  error
		wantLocal  bool
		wantUpload *UploadResult
	}{
		{name: "verified upload deletes the file", wantUpload: &UploadResult{SHA1: fakeUploadSHA1, Verified: true}},
		{name: "keep local", keepLocal: true, wantLocal: true, wantUpload: &UploadResult{SHA1: fakeUploadSHA1, Verified: true}},
		{name: "unverified upload keeps the file", unverified: true, wantLocal: true, wantUpload: &UploadResult{SHA1: fakeUploadSHA1}},
		{name: "failed upload keeps the file", uploadErr: errors.New("S3 returned 403"), wantLocal: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "records.json.gz")
			uploader := &fakeUploader{err: test.uploadErr, unverified: test.unverified}
			w, err := NewWriter(Config{OutPath: path, Uploader: uploader, KeepLocal: test.keepLocal})
			if err != nil {
				t.Fatalf("NewWriter() error = %v", err)
			}
			if err := w.Write(t.Context(), types.Record{Module: "test_module", Category: "test"}); err != nil {
				t.Fatalf("Write() error = %v", err)
			}
			err = w.Close()
			if (err != nil) != (test.uploadErr != nil) {
				t.Fatalf("Close() error = %v, want error %v", err, test.uploadErr != nil)
			}

			gz, err := gzip.NewReader(bytes.NewReader(uploader.data))
			if err != nil {
				t.Fatalf("uploaded data is not gzip: %v", err)
			}
			if data, _ := io.ReadAll(gz); !strings.Contains(string(data), `"module":"test_module"`) {
				t.Errorf("uploaded records = %q, want the test record", data)
			}
			_, statErr := os.Stat(path)
			if gotLocal := statErr == nil; gotLocal != test.wantLocal {
				t.Errorf("local file exists = %v, want %v", gotLocal, test.wantLocal)
			}
			reporter, ok := w.(OutcomeReporter)
			if !ok {
				t.Fatal("the upload writer does not report outcomes")
			}
			want := []Outcome{{Path: path, Upload: test.wantUpload, Deleted: !test.wantLocal}}
			if got := reporter.Outcomes(); !reflect.DeepEqual(got, want) {
				t.Errorf("Outcomes() = %v, want %v", got, want)
			}
		})
	}
}

// When Close stops before the upload, the outcome still names the kept
// file, and Kangal does not upload it.
func TestOutFileUploadSkippedNamesKeptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.json.gz")
	uploader := &fakeUploader{}
	w, err := NewWriter(Config{OutPath: path, Uploader: uploader})
	if err != nil {
		t.Fatalf("NewWriter() error = %v", err)
	}
	if err := w.Write(t.Context(), types.Record{Module: "test_module", Category: "test"}); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	uw := w.(*uploadedFileWriter)
	// The first write to the file, the gzip header at the buffer flush,
	// then fails.
	if err := uw.file.Close(); err != nil {
		t.Fatalf("closing %s before Close() error = %v", path, err)
	}
	if err := w.Close(); !errors.Is(err, os.ErrClosed) || !strings.Contains(err.Error(), "upload skipped") {
		t.Fatalf("Close() error = %v, want upload skipped after os.ErrClosed", err)
	}
	if len(uploader.names) != 0 {
		t.Errorf("uploaded %v, want no upload", uploader.names)
	}
	if got, want := uw.Outcomes(), []Outcome{{Path: path}}; !reflect.DeepEqual(got, want) {
		t.Errorf("Outcomes() = %v, want %v", got, want)
	}
}

func TestNewWriterRejectsUploadWithoutOneArchive(t *testing.T) {
	tests := []struct {
		name   string
		config Config
	}{
		{name: "no archive", config: Config{Uploader: &fakeUploader{}, NoArchive: true}},
		{name: "tcp", config: Config{Uploader: &fakeUploader{}, TCPAddr: "127.0.0.1:9000"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			if _, err := NewWriter(test.config); err == nil {
				t.Fatal("NewWriter() error = nil, want error")
			}
			entries, err := os.ReadDir(".")
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Errorf("NewWriter() created %d entries before it failed", len(entries))
			}
		})
	}
}
