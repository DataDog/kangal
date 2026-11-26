// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

// The previous recursive implementation is retained only as a test oracle and
// performance baseline. Production acquisition uses parallelFilesystemWalkDir.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/bulkattr"
)

// closeFilesystemDirectory closes a directory of the test walker. It never
// retries close: Darwin releases the descriptor before close returns EINTR.
func closeFilesystemDirectory(fd int, path string) error {
	if err := unix.Close(fd); err != nil && err != unix.EINTR {
		return fmt.Errorf("close filesystem directory %q: %w", path, err)
	}
	return nil
}

type filesystemBulkChild struct {
	path  string
	entry filesystemBulkDirEntry
}

// getattrlistbulkWalkDir is the Darwin native replacement for filepath.WalkDir.
// It keeps one fixed raw buffer and a bounded list of child directories from
// the current batch. It does not follow symlinks or retain a full directory.
func getattrlistbulkWalkDir(root string, fn fs.WalkDirFunc) error {
	return getattrlistbulkWalkDirWithReader(root, fn, bulkattr.Getattrlistbulk)
}

func getattrlistbulkWalkDirWithReader(
	root string,
	fn fs.WalkDirFunc,
	read filesystemBulkReader,
) error {
	if fn == nil {
		return fmt.Errorf("filesystem walk callback is required")
	}
	if read == nil {
		return fmt.Errorf("filesystem bulk reader is required")
	}

	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return normalizeFilesystemWalkCallbackError(root, true, fn(root, nil, err))
	}

	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		callbackErr := normalizeFilesystemWalkCallbackError(root, true, fn(root, nil, err))
		return errors.Join(callbackErr, closeFilesystemDirectory(fd, root))
	}
	metadata, err := filesystemMetadataFromStat(stat, "fstat")
	if err != nil {
		return errors.Join(fmt.Errorf("create root metadata for %q: %w", root, err), closeFilesystemDirectory(fd, root))
	}
	rootEntry := filesystemBulkDirEntry{
		name:      filepath.Base(root),
		entryType: filesystemModeFromUnix(stat.Mode),
		metadata:  metadata,
	}
	if err := fn(root, rootEntry, nil); err != nil {
		if errors.Is(err, filepath.SkipDir) {
			return closeFilesystemDirectory(fd, root)
		}
		return errors.Join(err, closeFilesystemDirectory(fd, root))
	}

	buffer := make([]byte, filesystemBulkBufferBytes)
	walkErr := getattrlistbulkWalkDirectory(root, fd, buffer, fn, read)
	return errors.Join(walkErr, closeFilesystemDirectory(fd, root))
}

func getattrlistbulkWalkDirectory(
	directoryPath string,
	directoryFD int,
	buffer []byte,
	fn fs.WalkDirFunc,
	read filesystemBulkReader,
) error {
	var children []filesystemBulkChild
	for {
		entryCount, err := read(
			directoryFD,
			filesystemBulkCommonAttributes,
			filesystemBulkDirectoryAttributes,
			filesystemBulkFileAttributes,
			buffer,
			filesystemBulkOptions,
		)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return normalizeFilesystemWalkCallbackError(directoryPath, true, fn(directoryPath, nil, err))
		}
		if entryCount == 0 {
			return nil
		}

		children = children[:0]
		err = visitFilesystemBulkEntries(buffer, entryCount, func(entry filesystemBulkDirEntry) error {
			path := filepath.Join(directoryPath, entry.Name())
			var classificationErr error
			entry, classificationErr = classifyFilesystemBulkEntry(context.Background(), directoryFD, entry)
			// Match the timeline base: one partial observation and typed error.
			callbackErr := fn(path, entry, classificationErr)
			if callbackErr != nil {
				if errors.Is(callbackErr, filepath.SkipDir) && entry.IsDir() {
					return nil
				}
				return callbackErr
			}
			if entry.IsDir() {
				children = append(children, filesystemBulkChild{path: path, entry: entry})
			}
			return nil
		}, func(recordErr error) error {
			walkErr := fmt.Errorf("getattrlistbulk result for %q: %w", directoryPath, recordErr)
			return normalizeFilesystemWalkCallbackError(directoryPath, true, fn(directoryPath, nil, walkErr))
		})
		if err != nil {
			var framingErr *filesystemBulkFramingError
			if !errors.As(err, &framingErr) {
				return fmt.Errorf("process getattrlistbulk results for %q: %w", directoryPath, err)
			}
			discardedRecords := entryCount - framingErr.recordIndex
			walkErr := fmt.Errorf(
				"getattrlistbulk result for %q discarded %d record(s) from a malformed batch: %w",
				directoryPath,
				discardedRecords,
				framingErr,
			)
			// Do not pass this callback error through framing classification.
			// A consumer error or cancellation must stop the walk immediately.
			if callbackErr := fn(directoryPath, nil, walkErr); callbackErr != nil {
				return callbackErr
			}
		}
		for _, child := range children {
			childFD, err := unix.Openat(
				directoryFD,
				child.entry.Name(),
				unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW,
				0,
			)
			if err != nil {
				if callbackErr := normalizeFilesystemWalkCallbackError(child.path, true, fn(child.path, child.entry, err)); callbackErr != nil {
					return callbackErr
				}
				continue
			}
			walkErr := getattrlistbulkWalkDirectory(child.path, childFD, buffer, fn, read)
			closeErr := closeFilesystemDirectory(childFD, child.path)
			if err := errors.Join(walkErr, closeErr); err != nil {
				return err
			}
		}
	}
}
