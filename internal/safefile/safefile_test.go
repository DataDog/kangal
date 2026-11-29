// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safefile

import (
	"bytes"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestReadRegularNoFollowDoesNotFollowSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "secret")
	if err := os.WriteFile(target, []byte("ROOT-ONLY-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	raw, fi, err := ReadRegularNoFollow(link)
	if err == nil || len(raw) != 0 || !strings.Contains(err.Error(), "symbolic link") || !strings.Contains(err.Error(), target) {
		t.Fatalf("ReadRegularNoFollow(link) = %q, %v, want no bytes and an error that names the link target", raw, err)
	}
	var notRegular *NotRegularError
	if !errors.As(err, &notRegular) || !notRegular.IsSymlink() || notRegular.Target != target {
		t.Errorf("error = %#v, want a *NotRegularError for a symbolic link to %s", err, target)
	}
	if fi == nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("file info = %v, want the Lstat metadata of the link", fi)
	}
}

func TestReadRegularNoFollowDoesNotBlockOnFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := ReadRegularNoFollow(path)
		done <- err
	}()
	select {
	case err := <-done:
		var notRegular *NotRegularError
		if err == nil || !strings.Contains(err.Error(), "not a regular file") || !errors.As(err, &notRegular) || notRegular.IsSymlink() {
			t.Errorf("ReadRegularNoFollow(fifo) = %v, want a not a regular file *NotRegularError", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadRegularNoFollow blocked on a FIFO")
	}
}

func TestReadRegularSameKeepsPrefixOfLargeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(path, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseline, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := ReadRegularSame(path, baseline, 4)
	var truncated *TruncatedError
	if !errors.As(err, &truncated) || string(raw) != "0123" || string(truncated.Raw) != "0123" || truncated.Size != 10 || truncated.Limit != 4 {
		t.Fatalf("ReadRegularSame = %q, %#v, want the first 4 bytes and a TruncatedError", raw, err)
	}
	raw, _, err = ReadRegularSame(path, baseline, 10)
	if err != nil || string(raw) != "0123456789" {
		t.Errorf("ReadRegularSame at the limit = %q, %v, want all bytes", raw, err)
	}
}

// ReadAllSame reads the whole file of the baseline.
func TestReadAllSameReadsWholeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	content := bytes.Repeat([]byte("x"), 1<<20+1)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	baseline, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if raw, _, err := ReadAllSame(path, baseline); err != nil || !bytes.Equal(raw, content) {
		t.Fatalf("ReadAllSame = %d bytes, %v, want all %d bytes", len(raw), err, len(content))
	}
}

// TestReadRegularReadsWholeFileAtMaxInt64 checks that a limit of
// math.MaxInt64 reads the whole file. Before the fix, limit+1 overflowed to
// a negative number and the read returned no bytes and no error.
func TestReadRegularReadsWholeFileAtMaxInt64(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	baseline, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	reads := map[string]func() ([]byte, os.FileInfo, error){
		"ReadRegularNoFollow":    func() ([]byte, os.FileInfo, error) { return ReadRegularNoFollow(path) },
		"ReadAllAt":              func() ([]byte, os.FileInfo, error) { return ReadAllAt(d, "file", baseline) },
		"ReadRegularAt MaxInt":   func() ([]byte, os.FileInfo, error) { return ReadRegularAt(d, "file", nil, math.MaxInt64) },
		"ReadRegularSame MaxInt": func() ([]byte, os.FileInfo, error) { return ReadRegularSame(path, baseline, math.MaxInt64) },
	}
	for name, read := range reads {
		raw, _, err := read()
		if err != nil || string(raw) != "0123456789" {
			t.Errorf("%s = %q, %v, want all bytes", name, raw, err)
		}
	}
}

func TestAddUnparsedBytesKeepsRawAndParseError(t *testing.T) {
	data := map[string]any{}
	AddUnparsedBytes(data, "manifest", []byte("{x"), errors.New("bad"))
	if data["manifest_base64"] != "e3g=" || data["manifest_original_length"] != 2 || data["parse_error"] != "bad" || data["manifest_sha1"] == "" {
		t.Errorf("AddUnparsedBytes data = %v", data)
	}
}

// The descriptor that OpenRegularNoFollow opens has FD_CLOEXEC, so a child
// process of another module does not get it.
func TestOpenRegularNoFollowSetsCloseOnExec(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, _, err := OpenRegularNoFollow(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0)
	if err != nil {
		t.Fatal(err)
	}
	if flags&unix.FD_CLOEXEC == 0 {
		t.Error("FD_CLOEXEC is not set on the descriptor")
	}
}

// swapToRegular replaces the entry at path with a regular file.
func swapToRegular(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("SWAPPED-IN-FILE"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReadlinkSameReportsChangedLink(t *testing.T) {
	cases := []struct {
		name string
		swap func(t *testing.T, path string)
	}{
		{"same link", func(*testing.T, string) {}},
		{"regular file", swapToRegular},
		{"removed", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}},
		{"other link", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/other/target", path); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink("/first/target", path); err != nil {
				t.Fatal(err)
			}
			link, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			tc.swap(t, path)
			target, readlinkErr, changed := ReadlinkSame(path, link)
			if tc.name == "same link" {
				if changed != nil || readlinkErr != nil || target != "/first/target" {
					t.Fatalf("ReadlinkSame = %q, %v, %v, want the target of the same link", target, readlinkErr, changed)
				}
				return
			}
			if !errors.Is(changed, ErrLinkChanged) || target != "" || readlinkErr != nil {
				t.Fatalf("ReadlinkSame = %q, %v, %v, want ErrLinkChanged and no target", target, readlinkErr, changed)
			}
			if errors.Is(changed, os.ErrNotExist) {
				t.Errorf("changed = %v, must not match os.ErrNotExist: the link was there at the Lstat", changed)
			}
		})
	}
}

func TestOpenRegularNoFollowLinkSwappedAfterLstatIsChanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink("/first/target", path); err != nil {
		t.Fatal(err)
	}
	testAfterLstat = func(p string) { swapToRegular(t, p) }
	t.Cleanup(func() { testAfterLstat = nil })
	f, _, err := OpenRegularNoFollow(path)
	if f != nil {
		_ = f.Close()
	}
	var notRegular *NotRegularError
	if errors.As(err, &notRegular) {
		t.Fatalf("OpenRegularNoFollow = %v, want no *NotRegularError: the link changed after the Lstat", err)
	}
	if !errors.Is(err, ErrLinkChanged) {
		t.Fatalf("OpenRegularNoFollow = %v, want ErrLinkChanged", err)
	}
}

// A file that the caller's Lstat saw and that is removed after the Lstat
// of OpenRegularSame, before its open, is a changed file, not an absent
// file.
func TestReadRegularSameRemovedBeforeOpenIsChanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseline, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	testAfterLstat = func(p string) {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { testAfterLstat = nil })
	raw, fi, err := ReadRegularSame(path, baseline, 1<<20)
	if !errors.Is(err, ErrFileChanged) || errors.Is(err, fs.ErrNotExist) || raw != nil || fi != nil {
		t.Fatalf("ReadRegularSame(removed before open) = %q, %v, %v, want ErrFileChanged, not fs.ErrNotExist, and no bytes", raw, fi, err)
	}
}
