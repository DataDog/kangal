// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package safefile reads files that a user can write, also when Kangal runs
// as root (R18, R19). It does not follow a final symbolic link, it does not
// open a FIFO, a device or a socket, and it reads at most a set number of
// bytes.
package safefile

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

// NotRegularError reports an entry that is not opened because it is not a
// regular file. Mode is the Lstat mode of the entry. For a symbolic link,
// Target is the link target, or ReadlinkErr is the error of Readlink.
// The functions of this package return it inside an *os.PathError.
type NotRegularError struct {
	Mode        fs.FileMode
	Target      string
	ReadlinkErr error
}

func (e *NotRegularError) Error() string {
	if e.Mode&fs.ModeSymlink != 0 {
		if e.ReadlinkErr != nil {
			return fmt.Sprintf("a symbolic link is not followed (readlink: %v)", e.ReadlinkErr)
		}
		return fmt.Sprintf("a symbolic link to %q is not followed", e.Target)
	}
	return fmt.Sprintf("not a regular file (mode %s)", e.Mode)
}

// IsSymlink reports whether the entry is a symbolic link.
func (e *NotRegularError) IsSymlink() bool { return e.Mode&fs.ModeSymlink != 0 }

// OpenRegularNoFollow opens path for reading without following a final
// symbolic link (R18). O_NONBLOCK stops the open from waiting on a FIFO. The
// open file must be a regular file and must be the file that Lstat saw before
// the open.
//
// A symbolic link or another entry that is not a regular file (a FIFO, a
// device or a socket) is not opened. The error then wraps a
// *NotRegularError, and the file info is the Lstat metadata of the entry.
func OpenRegularNoFollow(path string) (*os.File, os.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 {
		target, linkErr := os.Readlink(path)
		return nil, before, &os.PathError{Op: "open", Path: path, Err: &NotRegularError{Mode: before.Mode(), Target: target, ReadlinkErr: linkErr}}
	}
	if !before.Mode().IsRegular() {
		return nil, before, &os.PathError{Op: "open", Path: path, Err: &NotRegularError{Mode: before.Mode()}}
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fi, &os.PathError{Op: "open", Path: path, Err: &NotRegularError{Mode: fi.Mode()}}
	}
	if !os.SameFile(before, fi) {
		_ = f.Close()
		return nil, nil, &os.PathError{Op: "open", Path: path, Err: errors.New("the file changed between lstat and open")}
	}
	return f, fi, nil
}

// TruncatedError reports a file that is larger than the read limit. Raw
// keeps all the bytes that Kangal read, which is the first Limit bytes of
// the file (R16). Size is the file size, or the number of bytes seen when
// the file grew while Kangal read it.
type TruncatedError struct {
	Path  string
	Raw   []byte
	Size  int64
	Limit int64
}

func (e *TruncatedError) Error() string {
	return fmt.Sprintf("%s: the file is larger than the read limit of %d bytes; Kangal kept the first %d bytes", e.Path, e.Limit, len(e.Raw))
}

// ReadRegularNoFollow reads the regular file at path through
// OpenRegularNoFollow (R18). It reads at most limit bytes (BOUNDS). When the
// file is larger, it returns the first limit bytes and a *TruncatedError
// that keeps them.
func ReadRegularNoFollow(path string, limit int64) ([]byte, os.FileInfo, error) {
	f, fi, err := OpenRegularNoFollow(path)
	if err != nil {
		return nil, fi, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return raw, fi, err
	}
	if int64(len(raw)) > limit {
		size := max(fi.Size(), int64(len(raw)))
		raw = raw[:limit]
		return raw, fi, &TruncatedError{Path: path, Raw: raw, Size: size, Limit: limit}
	}
	return raw, fi, nil
}

// AddUnparsedBytes keeps raw on data as <field>_base64, <field>_sha1 and
// <field>_original_length, and keeps the decode error as parse_error (R16).
// The output writer splits a record that is too large into chunks.
func AddUnparsedBytes(data map[string]any, field string, raw []byte, parseErr error) {
	sum := sha1.Sum(raw)
	data[field+"_base64"] = base64.StdEncoding.EncodeToString(raw)
	data[field+"_sha1"] = hex.EncodeToString(sum[:])
	data[field+"_original_length"] = len(raw)
	if parseErr != nil {
		data["parse_error"] = parseErr.Error()
	}
}

// AddTruncatedBytes keeps the bytes of a file that is larger than the read
// limit on data (R16, R11). It writes <field>_base64, <field>_sha1 and
// <field>_original_length for the bytes that Kangal read, as
// AddUnparsedBytes does. It also writes <field>_file_size,
// <field>_truncated, skip_reason and evidence_partial.
func AddTruncatedBytes(data map[string]any, field string, te *TruncatedError) {
	AddUnparsedBytes(data, field, te.Raw, nil)
	data[field+"_file_size"] = te.Size
	data[field+"_truncated"] = true
	data["skip_reason"] = fmt.Sprintf("the file is larger than the read limit of %d bytes", te.Limit)
	data["evidence_partial"] = true
}
