// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/sysretry"
)

// partialFileReadError keeps bytes from a read that did not finish.
type partialFileReadError struct {
	cause          error
	raw            []byte
	originalLength int64
}

func (e *partialFileReadError) Error() string { return e.cause.Error() }
func (e *partialFileReadError) Unwrap() error { return e.cause }

// setTextField writes text to data[field] when it is valid UTF-8, and its
// bytes to data[field+"_base64"] when it is not, so no byte is lost.
func setTextField(data map[string]any, field, text string) {
	if utf8.ValidString(text) {
		data[field] = text
		return
	}
	data[field+"_base64"] = base64.StdEncoding.EncodeToString([]byte(text))
}

// setContent writes content_size and content_sha1 of all of content, and the
// content itself through setContentRaw. Kangal does not run or interpret it.
func setContent(data map[string]any, content []byte) {
	data["content_size"] = len(content)
	data["content_sha1"] = sha1Sum(content)
	setContentRaw(data, content)
}

// setContentRaw writes content to content_raw when it is valid UTF-8. When it
// is not, it sets content_binary and writes the bytes to content_base64, so no
// byte is lost.
func setContentRaw(data map[string]any, content []byte) {
	if utf8.Valid(content) {
		data["content_raw"] = string(content)
		return
	}
	data["content_binary"] = true
	data["content_base64"] = base64.StdEncoding.EncodeToString(content)
}

// addReadFailurePrefix keeps on data the bytes of a read that failed after
// some bytes (OUT-7): <field>_base64, <field>_prefix_sha1,
// <field>_original_length and <field>_truncated, through
// addPlistReadEvidence. Other errors keep no bytes.
func addReadFailurePrefix(data map[string]any, field string, err error) {
	var partial *partialFileReadError
	if errors.As(err, &partial) && len(partial.raw) > 0 {
		addPlistReadEvidence(data, field, nil, err)
	}
}

// readRegularFile follows symlinks for the plist and ZDOTDIR readers.
// It makes sure that the opened target is a regular file before reading bytes.
// It reads the whole file. A read error keeps partial bytes separate from the
// full-file return value.
func readRegularFile(path string) ([]byte, error) {
	content, _, err := readRegularFileInfo(path)
	return content, err
}

// readRegularFileInfo is readRegularFile that also returns the fstat of the
// opened descriptor, so that a caller can compare it with an earlier lstat.
func readRegularFileInfo(path string) ([]byte, os.FileInfo, error) {
	fd, err := sysretry.Open(context.Background(), path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, info, fmt.Errorf("read %s: target is not a regular file", path)
	}
	content, err := io.ReadAll(file)
	if err != nil {
		return nil, info, &partialFileReadError{cause: fmt.Errorf("read %s: %w", path, err), raw: content, originalLength: info.Size()}
	}
	return content, info, nil
}

// readFileNoFollow reads the whole regular file at path with O_NOFOLLOW and
// O_NONBLOCK, and refuses an opened entry that is not a regular file. It
// returns the integrity issues of the lstat and fstat comparison
// (atOpenedFileIntegrityIssues). A read that fails after some bytes returns a
// *partialFileReadError that keeps them.
func readFileNoFollow(path string, lstatInfo os.FileInfo) ([]byte, []string, error) {
	content, _, openIssues, err := readFileNoFollowInfo(path, lstatInfo)
	return content, openIssues, err
}

// readFileNoFollowInfo is readFileNoFollow that also returns the fstat of the
// opened descriptor when Kangal has it.
func readFileNoFollowInfo(path string, lstatInfo os.FileInfo) ([]byte, os.FileInfo, []string, error) {
	lstatSnap, ok := atFileStatSnapshotFrom(lstatInfo)
	if !ok {
		return nil, nil, nil, fmt.Errorf("missing lstat metadata for %s", path)
	}

	// O_NONBLOCK: a FIFO that replaced the file after the lstat does not
	// block the open. The fstat check below then refuses it.
	fd, err := sysretry.Open(context.Background(), path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open %s (O_NOFOLLOW): %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() {
		if cerr := f.Close(); cerr != nil {
			log.Debug().Err(cerr).Str("path", path).Msg("system: close of no-follow file failed")
		}
	}()

	fstatInfo, err := f.Stat()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("fstat %s: %w", path, err)
	}
	openedSnap, ok := atFileStatSnapshotFrom(fstatInfo)
	if !ok {
		return nil, fstatInfo, nil, fmt.Errorf("missing fstat metadata for %s", path)
	}
	openIssues := atOpenedFileIntegrityIssues(lstatSnap, openedSnap)
	if !fstatInfo.Mode().IsRegular() {
		return nil, fstatInfo, openIssues, fmt.Errorf("open %s: %w", path, errOpenedNotRegular)
	}

	content, err := io.ReadAll(f)
	if err != nil {
		return nil, fstatInfo, openIssues, &partialFileReadError{cause: fmt.Errorf("read %s: %w", path, err), raw: content, originalLength: fstatInfo.Size()}
	}
	return content, fstatInfo, openIssues, nil
}

// errOpenedNotRegular is the error of a no-follow read whose opened entry is
// not a regular file.
var errOpenedNotRegular = errors.New("the opened entry is not a regular file")
