// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package safefile reads files that a user can write, also when Kangal runs
// as root (R18, R19). It does not follow a final symbolic link, it does not
// open a FIFO, a device or a socket. The read functions read the whole
// file, or at most a set number of bytes when the caller gives a limit.
package safefile

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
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

// ErrFileChanged reports an open file that is not the file that Lstat saw
// before the open: the path changed between the two calls.
var ErrFileChanged = errors.New("the file changed between lstat and open")

// ErrLinkChanged reports a path that was a symbolic link at Lstat, but is
// not the same symbolic link after Readlink: the path changed between the
// two calls. The caller must not record the path as a symbolic link.
var ErrLinkChanged = errors.New("the symbolic link changed after lstat")

// testAfterLstat is a test hook. When it is set, OpenRegularNoFollow calls
// it after its Lstat. Production leaves it nil.
var testAfterLstat func(path string)

// ReadlinkSame reads the target of the symbolic link at path. link is the
// Lstat metadata that showed the link. After Readlink, it runs Lstat again,
// and the path must still be the same symbolic link. When it is not, changed
// is an *os.PathError that wraps ErrLinkChanged, and target and readlinkErr
// are empty. The text of changed keeps the Lstat and Readlink errors, but
// changed does not match them: a path that was a link at the first Lstat is
// not absent. readlinkErr is the error of a Readlink of the same link, for
// example EACCES.
func ReadlinkSame(path string, link fs.FileInfo) (target string, readlinkErr, changed error) {
	return pathEntry(path).readlinkSame(link)
}

// OpenRegularNoFollow opens path for reading without following a final
// symbolic link (R18). O_NONBLOCK stops the open from waiting on a FIFO. The
// open file must be a regular file and must be the file that Lstat saw before
// the open.
//
// A symbolic link or another entry that is not a regular file (a FIFO, a
// device or a socket) is not opened. The error then wraps a
// *NotRegularError, and the file info is the Lstat metadata of the entry.
// A symbolic link that changes between the Lstat and the Readlink is not a
// *NotRegularError: the error then wraps ErrLinkChanged (see ReadlinkSame).
func OpenRegularNoFollow(path string) (*os.File, os.FileInfo, error) {
	return pathEntry(path).openRegular(nil)
}

// OpenRegularSame is OpenRegularNoFollow for a path whose Lstat metadata
// the caller already has: baseline. The entry must still be the entry of
// baseline before Kangal opens it, so the content and the caller's
// metadata come from one file. When it is not, the error wraps
// ErrFileChanged and no file is opened. A symbolic link at baseline is not
// followed: the error wraps a *NotRegularError, or ErrLinkChanged when the
// link changed.
func OpenRegularSame(path string, baseline fs.FileInfo) (*os.File, os.FileInfo, error) {
	return pathEntry(path).openRegular(baseline)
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

// ReadRegularNoFollow reads all of the regular file at path through
// OpenRegularNoFollow (R18).
func ReadRegularNoFollow(path string) ([]byte, os.FileInfo, error) {
	return readOpened(path, math.MaxInt64)(OpenRegularNoFollow(path))
}

// ReadRegularSame reads the regular file at path through OpenRegularSame:
// the file must be the file of baseline, the caller's Lstat, before Kangal
// reads a byte. The bytes read before a read error come only from that
// file. It reads at most limit bytes. When the file is larger, it returns
// the first limit bytes and a *TruncatedError that keeps them.
func ReadRegularSame(path string, baseline fs.FileInfo, limit int64) ([]byte, os.FileInfo, error) {
	return readOpened(path, limit)(OpenRegularSame(path, baseline))
}

// readOpened returns a function that reads at most limit bytes of an open
// file and closes it. When the open failed, it returns the open error. A
// limit of math.MaxInt64 reads the whole file.
func readOpened(path string, limit int64) func(*os.File, os.FileInfo, error) ([]byte, os.FileInfo, error) {
	return func(f *os.File, fi os.FileInfo, err error) ([]byte, os.FileInfo, error) {
		if err != nil {
			return nil, fi, err
		}
		defer f.Close()
		// Read one byte more than limit to see a larger file. min keeps
		// limit+1 from overflowing, so math.MaxInt64 reads the whole file.
		// The buffer starts at the file size plus bytes.MinRead, so that
		// ReadFrom does not grow it for a file that does not change.
		n := min(limit, math.MaxInt64-1) + 1
		buf := bytes.NewBuffer(make([]byte, 0, min(max(fi.Size(), 0)+bytes.MinRead, n)))
		_, err = buf.ReadFrom(io.LimitReader(f, n))
		raw := buf.Bytes()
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
