// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/types"

	"golang.org/x/sys/unix"
)

type fakeUploader struct {
	names      []string
	data       []byte
	err        error
	unverified bool              // report an accepted but unverified upload
	during     func(path string) // runs during Upload, before it returns
}

func (f *fakeUploader) Upload(_ context.Context, file *os.File) (bool, error) {
	f.names = append(f.names, file.Name())
	data, err := io.ReadAll(file)
	if err != nil {
		return false, err
	}
	f.data = data
	if f.during != nil {
		f.during(file.Name())
	}
	return f.err == nil && !f.unverified, f.err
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
	}{
		{name: "success deletes local archive"},
		{name: "keep local", keepLocal: true, wantLocalTar: true},
		{name: "unverified upload keeps local archive", unverified: true, wantLocalTar: true},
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
			if test.wantErr != "" && (err == nil || !strings.Contains(err.Error(), test.wantErr) || !strings.Contains(err.Error(), "kept at "+archive)) {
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

func TestUploadArchiveRejectsReplacedFile(t *testing.T) {
	tests := []struct {
		name    string
		replace func(t *testing.T, path string)
	}{
		{name: "other file", replace: func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("forged"), 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "same file with appended data", replace: func(t *testing.T, path string) {
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := f.WriteString("forged tail"); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "fifo", replace: func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := unix.Mkfifo(path, 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "symbolic link", replace: func(t *testing.T, path string) {
			if err := os.Rename(path, path+".moved"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Base(path)+".moved", path); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "run.tar")
			if err := os.WriteFile(path, []byte("real archive"), 0600); err != nil {
				t.Fatal(err)
			}
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			test.replace(t, path)

			uploader := &fakeUploader{}
			mw := &multiWriter{baseDir: filepath.Join(dir, "run"), uploader: uploader}
			err = mw.uploadArchive([]archivePart{{path: path, info: info}})
			if err == nil || !strings.Contains(err.Error(), "upload skipped") {
				t.Fatalf("uploadArchive() error = %v, want upload skipped", err)
			}
			if len(uploader.names) != 0 {
				t.Errorf("uploaded %v from a replaced file", uploader.names)
			}
			if _, err := os.Lstat(path); err != nil {
				t.Errorf("replaced file was deleted: %v", err)
			}
		})
	}
}

func TestUploadArchiveDoesNotDeleteFileReplacedDuringUpload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run.tar")
	if err := os.WriteFile(path, []byte("real archive"), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	uploader := &fakeUploader{during: func(p string) {
		if err := os.Remove(p); err != nil {
			t.Errorf("swap: %v", err)
		}
		if err := os.WriteFile(p, []byte("forged"), 0600); err != nil {
			t.Errorf("swap: %v", err)
		}
	}}
	mw := &multiWriter{baseDir: filepath.Join(dir, "run"), uploader: uploader}

	err = mw.uploadArchive([]archivePart{{path: path, info: info}})
	if err == nil || !strings.Contains(err.Error(), "not deleted") {
		t.Fatalf("uploadArchive() error = %v, want not deleted", err)
	}
	if string(uploader.data) != "real archive" {
		t.Errorf("uploaded %q, want the real archive", uploader.data)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "forged" {
		t.Errorf("file at path = %q, %v; want the replacement kept", data, err)
	}
}

func TestNewWriterRejectsUploadWithoutOneArchive(t *testing.T) {
	tests := []struct {
		name   string
		config Config
	}{
		{name: "no archive", config: Config{Uploader: &fakeUploader{}, NoArchive: true}},
		{name: "split archive", config: Config{Uploader: &fakeUploader{}, SplitSize: 1 << 20}},
		{name: "out path", config: Config{Uploader: &fakeUploader{}, OutPath: "records.json"}},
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
