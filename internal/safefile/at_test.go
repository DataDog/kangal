// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safefile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func writeFile(t *testing.T, path, data string) os.FileInfo {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

// A baseline of another file gives ErrFileChanged before Kangal reads a
// byte.
func TestReadRegularSameRejectsOtherFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a")
	writeFile(t, path, "content")
	other := writeFile(t, filepath.Join(dir, "b"), "other")
	raw, fi, err := ReadRegularSame(path, other, 1<<20)
	if !errors.Is(err, ErrFileChanged) || raw != nil || fi != nil {
		t.Fatalf("ReadRegularSame() = %q, %v, %v, want ErrFileChanged and no bytes", raw, fi, err)
	}
	baseline, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadRegularSame(path, baseline, 1<<20); !errors.Is(err, ErrFileChanged) || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("ReadRegularSame(removed file) = %v, want ErrFileChanged and not fs.ErrNotExist", err)
	}
}

// A symbolic link at the baseline that another symbolic link replaces is
// not excluded as a link: it gives ErrFileChanged.
func TestReadRegularSameRejectsReplacedSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "link")
	if err := os.Symlink("first", path); err != nil {
		t.Fatal(err)
	}
	baseline, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := ReadRegularSame(path, baseline, 1<<20)
	var notRegular *NotRegularError
	if !errors.As(err, &notRegular) || notRegular.Target != "first" || raw != nil {
		t.Fatalf("ReadRegularSame(same link) = %q, %v, want a *NotRegularError for the link", raw, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("second", path); err != nil {
		t.Fatal(err)
	}
	_, _, err = ReadRegularSame(path, baseline, 1<<20)
	if !errors.Is(err, ErrFileChanged) || errors.As(err, &notRegular) {
		t.Fatalf("ReadRegularSame(replaced link) = %v, want ErrFileChanged and no *NotRegularError", err)
	}
}

// A directory that becomes a symbolic link or another directory after the
// Lstat gives ErrFileChanged.
func TestOpenDirSameRejectsReplacement(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "dir")
	other := filepath.Join(root, "other")
	for _, p := range []string{path, other} {
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	baseline, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	d, err := OpenDirSame(path, baseline)
	if err != nil {
		t.Fatalf("OpenDirSame(same dir) = %v", err)
	}
	_ = d.Close()
	if err := os.Rename(path, filepath.Join(root, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, path); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDirSame(path, baseline); !errors.Is(err, ErrFileChanged) || !errors.Is(err, unix.ELOOP) && !errors.Is(err, unix.ENOTDIR) {
		t.Fatalf("OpenDirSame(symlink) = %v, want ErrFileChanged with ELOOP or ENOTDIR", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDirSame(path, baseline); !errors.Is(err, ErrFileChanged) {
		t.Fatalf("OpenDirSame(other dir) = %v, want ErrFileChanged", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDirSame(path, baseline); !errors.Is(err, ErrFileChanged) || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("OpenDirSame(removed dir) = %v, want ErrFileChanged and not fs.ErrNotExist", err)
	}
}

// The entries of an open directory come from that directory, also after
// its path changes.
func TestAtFunctionsUseTheOpenDirectory(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "dir")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(path, "file"), "original")
	if err := os.Mkdir(filepath.Join(path, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target", filepath.Join(path, "link")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(path, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseline, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	d, err := OpenDirSame(path, baseline)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// The os package and LstatAt give the same mode, size and identity.
	for _, name := range []string{"file", "sub", "link", "fifo"} {
		want, err := os.Lstat(filepath.Join(path, name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := LstatAt(d, name)
		if err != nil {
			t.Fatalf("LstatAt(%s) = %v", name, err)
		}
		if got.Mode() != want.Mode() || got.Size() != want.Size() || !got.ModTime().Equal(want.ModTime()) || !SameFile(got, want) || got.Name() != name {
			t.Errorf("LstatAt(%s) = %v %d %v, want %v %d %v", name, got.Mode(), got.Size(), got.ModTime(), want.Mode(), want.Size(), want.ModTime())
		}
	}

	// Replace the directory at the path with another one.
	if err := os.Rename(path, filepath.Join(root, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(path, "file"), "replaced")

	raw, _, err := ReadRegularAt(d, "file", nil, 1<<20)
	if err != nil || string(raw) != "original" {
		t.Fatalf("ReadRegularAt() = %q, %v, want the bytes of the open directory", raw, err)
	}
	link, err := LstatAt(d, "link")
	if err != nil {
		t.Fatal(err)
	}
	target, readlinkErr, changed := ReadlinkSameAt(d, "link", link)
	if target != "target" || readlinkErr != nil || changed != nil {
		t.Fatalf("ReadlinkSameAt() = %q, %v, %v, want target", target, readlinkErr, changed)
	}
	_, _, err = ReadRegularAt(d, "link", nil, 1<<20)
	var notRegular *NotRegularError
	if !errors.As(err, &notRegular) || !notRegular.IsSymlink() || notRegular.Target != "target" {
		t.Fatalf("ReadRegularAt(link) = %v, want a *NotRegularError for the link", err)
	}
	sub, err := LstatAt(d, "sub")
	if err != nil {
		t.Fatal(err)
	}
	subDir, err := OpenDirAt(d, "sub", sub)
	if err != nil {
		t.Fatalf("OpenDirAt() = %v", err)
	}
	_ = subDir.Close()
	if _, err := OpenDirAt(d, "link", sub); !errors.Is(err, ErrFileChanged) {
		t.Fatalf("OpenDirAt(link with a directory baseline) = %v, want ErrFileChanged", err)
	}
	if _, err := OpenDirAt(d, "../dir", nil); err == nil {
		t.Fatal("OpenDirAt(../dir) = nil error, want an invalid path component")
	}
}
