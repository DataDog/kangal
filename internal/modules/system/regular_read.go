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
