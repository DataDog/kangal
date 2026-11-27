// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safefile

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/sysretry"
)

// entry is one directory entry: name in the directory of the descriptor
// dirfd. For a path, dirfd is AT_FDCWD and name is the path. display is the
// path in errors and in the name of an open file. Its open and stat calls
// repeat after EINTR (sysretry).
type entry struct {
	dirfd   int
	name    string
	display string
}

func pathEntry(path string) entry { return entry{dirfd: unix.AT_FDCWD, name: path, display: path} }

// entryAt returns the entry name of the open directory dir. name must be
// one path component.
func entryAt(dir *os.File, name string) (entry, error) {
	display := filepath.Join(dir.Name(), name)
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, os.PathSeparator) {
		return entry{}, &os.PathError{Op: "open", Path: display, Err: fmt.Errorf("invalid path component %q", name)}
	}
	return entry{dirfd: int(dir.Fd()), name: name, display: display}, nil
}

// lstat returns the Lstat metadata of the entry. For a path, it is the
// os.Lstat result.
func (e entry) lstat() (fs.FileInfo, error) {
	if e.dirfd == unix.AT_FDCWD {
		return os.Lstat(e.name)
	}
	var st unix.Stat_t
	if err := sysretry.Fstatat(context.Background(), e.dirfd, e.name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, &os.PathError{Op: "lstat", Path: e.display, Err: err}
	}
	return newStatInfo(e.name, &st), nil
}

func (e entry) readlink() (string, error) {
	if e.dirfd == unix.AT_FDCWD {
		return os.Readlink(e.name)
	}
	for size := 256; ; size *= 2 {
		buf := make([]byte, size)
		n, err := sysretry.Readlinkat(context.Background(), e.dirfd, e.name, buf)
		if err != nil {
			return "", &os.PathError{Op: "readlink", Path: e.display, Err: err}
		}
		if n < size {
			return string(buf[:n]), nil
		}
	}
}

// readlinkSame is ReadlinkSame for the entry.
func (e entry) readlinkSame(link fs.FileInfo) (target string, readlinkErr, changed error) {
	target, readlinkErr = e.readlink()
	after, lstatErr := e.lstat()
	switch {
	case link == nil || link.Mode()&fs.ModeSymlink == 0:
		changed = fmt.Errorf("%w: the first lstat did not show a symbolic link", ErrLinkChanged)
	case lstatErr != nil:
		changed = fmt.Errorf("%w: lstat: %v", ErrLinkChanged, lstatErr)
	case after.Mode()&fs.ModeSymlink == 0:
		changed = fmt.Errorf("%w: the path is now mode %s", ErrLinkChanged, after.Mode())
	case !SameFile(link, after):
		changed = fmt.Errorf("%w: the path is now a different symbolic link", ErrLinkChanged)
	}
	if changed == nil {
		return target, readlinkErr, nil
	}
	if readlinkErr != nil {
		changed = fmt.Errorf("%w (readlink: %v)", changed, readlinkErr)
	}
	return "", nil, &os.PathError{Op: "readlink", Path: e.display, Err: changed}
}

// errRemoved is the cause of the ErrFileChanged error of a path that the
// caller's Lstat saw and that is now absent. It does not wrap ENOENT, so
// that callers do not see an expected absence.
var errRemoved = errors.New("the path was removed after the lstat")

// changedError returns the error of an entry that is not the entry of the
// caller's Lstat. It wraps ErrFileChanged, and cause when it is not nil.
func (e entry) changedError(op string, cause error) error {
	err := ErrFileChanged
	if cause != nil {
		err = fmt.Errorf("%w: %w", ErrFileChanged, cause)
	}
	return &os.PathError{Op: op, Path: e.display, Err: err}
}

// openRegular opens the entry for reading without following a final
// symbolic link. When baseline is not nil, the Lstat of the entry must show
// the file of baseline. See OpenRegularNoFollow and OpenRegularSame.
func (e entry) openRegular(baseline fs.FileInfo) (*os.File, os.FileInfo, error) {
	before, err := e.lstat()
	if err != nil {
		if baseline != nil && errors.Is(err, unix.ENOENT) {
			// The caller's Lstat saw the file: it was removed after it.
			return nil, nil, e.changedError("open", errRemoved)
		}
		return nil, nil, err
	}
	if testAfterLstat != nil {
		testAfterLstat(e.display)
	}
	if baseline != nil && !SameFile(baseline, before) {
		return nil, nil, e.changedError("open", nil)
	}
	if before.Mode()&os.ModeSymlink != 0 {
		target, linkErr, changed := e.readlinkSame(before)
		if changed != nil {
			return nil, nil, changed
		}
		return nil, before, &os.PathError{Op: "open", Path: e.display, Err: &NotRegularError{Mode: before.Mode(), Target: target, ReadlinkErr: linkErr}}
	}
	if !before.Mode().IsRegular() {
		return nil, before, &os.PathError{Op: "open", Path: e.display, Err: &NotRegularError{Mode: before.Mode()}}
	}
	fd, err := sysretry.Openat(context.Background(), e.dirfd, e.name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if baseline != nil && errors.Is(err, unix.ENOENT) {
			// The caller's Lstat saw the file: it was removed after it.
			return nil, nil, e.changedError("open", errRemoved)
		}
		return nil, nil, &os.PathError{Op: "open", Path: e.display, Err: err}
	}
	f := os.NewFile(uintptr(fd), e.display)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fi, &os.PathError{Op: "open", Path: e.display, Err: &NotRegularError{Mode: fi.Mode()}}
	}
	if !SameFile(before, fi) {
		_ = f.Close()
		return nil, nil, e.changedError("open", nil)
	}
	return f, fi, nil
}

// openDir opens the entry as a directory without following a final
// symbolic link. baseline is the caller's Lstat of the directory. The open
// directory must be the directory of baseline.
func (e entry) openDir(baseline fs.FileInfo) (*os.File, error) {
	if testBeforeOpenDir != nil {
		testBeforeOpenDir(e.display)
	}
	fd, err := sysretry.Openat(context.Background(), e.dirfd, e.name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		if baseline != nil && baseline.IsDir() && (errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR)) {
			// The Lstat saw a directory: the path changed after it.
			return nil, e.changedError("open", err)
		}
		if baseline != nil && errors.Is(err, unix.ENOENT) {
			// The caller's Lstat saw the path: it was removed after it.
			return nil, e.changedError("open", errRemoved)
		}
		return nil, &os.PathError{Op: "open", Path: e.display, Err: err}
	}
	d := os.NewFile(uintptr(fd), e.display)
	fi, err := d.Stat()
	if err != nil {
		_ = d.Close()
		return nil, err
	}
	if !fi.IsDir() || baseline != nil && !SameFile(baseline, fi) {
		_ = d.Close()
		return nil, e.changedError("open", nil)
	}
	return d, nil
}

// testBeforeOpenDir is a test hook. When it is set, the directory opens
// call it before the open. Production leaves it nil.
var testBeforeOpenDir func(path string)

// OpenDirSame opens the directory at path without following a final
// symbolic link (R18). baseline is the caller's Lstat of the path. The open
// directory must be the directory of baseline. When it is not, for example
// because the path became a symbolic link, the error wraps ErrFileChanged.
// List the directory and open its entries through the returned file, with
// LstatAt, OpenDirAt and OpenRegularAt, so that a later change of the path
// has no effect.
func OpenDirSame(path string, baseline fs.FileInfo) (*os.File, error) {
	return pathEntry(path).openDir(baseline)
}

// OpenDirAt is OpenDirSame for the entry name of the open directory dir.
// name must be one path component.
func OpenDirAt(dir *os.File, name string, baseline fs.FileInfo) (*os.File, error) {
	e, err := entryAt(dir, name)
	if err != nil {
		return nil, err
	}
	return e.openDir(baseline)
}

// LstatAt returns the Lstat metadata of the entry name of the open
// directory dir. It does not follow a final symbolic link. Compare the
// result with SameFile, not with os.SameFile.
func LstatAt(dir *os.File, name string) (fs.FileInfo, error) {
	e, err := entryAt(dir, name)
	if err != nil {
		return nil, err
	}
	return e.lstat()
}

// ReadlinkSameAt is ReadlinkSame for the entry name of the open directory
// dir.
func ReadlinkSameAt(dir *os.File, name string, link fs.FileInfo) (target string, readlinkErr, changed error) {
	e, err := entryAt(dir, name)
	if err != nil {
		return "", nil, err
	}
	return e.readlinkSame(link)
}

// OpenRegularAt is OpenRegularNoFollow for the entry name of the open
// directory dir. When baseline is not nil, it is OpenRegularSame.
func OpenRegularAt(dir *os.File, name string, baseline fs.FileInfo) (*os.File, os.FileInfo, error) {
	e, err := entryAt(dir, name)
	if err != nil {
		return nil, nil, err
	}
	return e.openRegular(baseline)
}

// ReadAllAt reads all of the regular file name of the open directory dir,
// as ReadRegularNoFollow does. When baseline is not nil, the file must be
// the file of baseline, as for OpenRegularSame.
func ReadAllAt(dir *os.File, name string, baseline fs.FileInfo) ([]byte, os.FileInfo, error) {
	return ReadRegularAt(dir, name, baseline, math.MaxInt64)
}

// ReadRegularAt is ReadRegularSame for the entry name of the open directory
// dir. When baseline is nil, it does not compare the file with a baseline.
func ReadRegularAt(dir *os.File, name string, baseline fs.FileInfo, limit int64) ([]byte, os.FileInfo, error) {
	e, err := entryAt(dir, name)
	if err != nil {
		return nil, nil, err
	}
	return readOpened(e.display, limit)(e.openRegular(baseline))
}

// SameFile reports whether a and b describe the same file: the same device
// and inode. It accepts the file info of os.Lstat, os.Stat, (*os.File).Stat
// and LstatAt. It returns false when one of them is nil.
func SameFile(a, b fs.FileInfo) bool {
	if a == nil || b == nil {
		return false
	}
	sa, okA := a.Sys().(*syscall.Stat_t)
	sb, okB := b.Sys().(*syscall.Stat_t)
	return okA && okB && sa.Dev == sb.Dev && sa.Ino == sb.Ino
}

// statInfo is the fs.FileInfo of an Fstatat result. Sys returns a
// *syscall.Stat_t, as the file info of the os package does.
type statInfo struct {
	name string
	sys  syscall.Stat_t
}

func newStatInfo(name string, st *unix.Stat_t) *statInfo {
	ts := func(t unix.Timespec) syscall.Timespec { return syscall.Timespec{Sec: t.Sec, Nsec: t.Nsec} }
	return &statInfo{name: filepath.Base(name), sys: syscall.Stat_t{
		Dev: st.Dev, Mode: st.Mode, Nlink: st.Nlink, Ino: st.Ino, Uid: st.Uid, Gid: st.Gid, Rdev: st.Rdev,
		Atimespec: ts(st.Atim), Mtimespec: ts(st.Mtim), Ctimespec: ts(st.Ctim), Birthtimespec: ts(st.Btim),
		Size: st.Size, Blocks: st.Blocks, Blksize: st.Blksize, Flags: st.Flags, Gen: st.Gen,
	}}
}

func (s *statInfo) Name() string       { return s.name }
func (s *statInfo) Size() int64        { return s.sys.Size }
func (s *statInfo) ModTime() time.Time { return time.Unix(s.sys.Mtimespec.Sec, s.sys.Mtimespec.Nsec) }
func (s *statInfo) IsDir() bool        { return s.Mode().IsDir() }
func (s *statInfo) Sys() any           { return &s.sys }

// Mode converts st_mode as the os package does on darwin.
func (s *statInfo) Mode() fs.FileMode {
	m := s.sys.Mode
	mode := fs.FileMode(m & 0o777)
	switch m & syscall.S_IFMT {
	case syscall.S_IFBLK, syscall.S_IFWHT:
		mode |= fs.ModeDevice
	case syscall.S_IFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case syscall.S_IFDIR:
		mode |= fs.ModeDir
	case syscall.S_IFIFO:
		mode |= fs.ModeNamedPipe
	case syscall.S_IFLNK:
		mode |= fs.ModeSymlink
	case syscall.S_IFSOCK:
		mode |= fs.ModeSocket
	}
	if m&syscall.S_ISGID != 0 {
		mode |= fs.ModeSetgid
	}
	if m&syscall.S_ISUID != 0 {
		mode |= fs.ModeSetuid
	}
	if m&syscall.S_ISVTX != 0 {
		mode |= fs.ModeSticky
	}
	return mode
}
