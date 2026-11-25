// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"fmt"

	"golang.org/x/sys/unix"
)

// getattrlistbulk(2) documents that SF_FIRMLINK and ATTR_DIR_MOUNTSTATUS
// identify entries whose bulk inode belongs to the underlying entry, not the
// target reached by open. Observe that target through the same parent before
// publishing discovery. Never replace the original metadata with target data.
func filesystemCaptureTransition(ctx context.Context, parent int, entry filesystemBulkDirEntry) (filesystemBulkDirEntry, error) {
	var stat unix.Stat_t
	if err := filesystemFstatat(ctx, parent, entry.Name(), &stat); err != nil {
		return entry, fmt.Errorf("observe directory transition target %q: %w", entry.Name(), err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return entry, fmt.Errorf("directory transition target %q is not a directory", entry.Name())
	}
	entry.targetIdentity = &filesystemDirectoryID{device: uint64(stat.Dev), inode: stat.Ino}
	return entry, nil
}

func validateFilesystemEntryIdentity(entry filesystemBulkDirEntry, stat unix.Stat_t, operation string) error {
	if entry.transition {
		if entry.targetIdentity == nil {
			return fmt.Errorf("directory transition target identity is unavailable")
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFDIR ||
			entry.targetIdentity.device != uint64(stat.Dev) || entry.targetIdentity.inode != stat.Ino {
			return fmt.Errorf("directory transition target identity changed between discovery and %s", operation)
		}
		return nil
	}
	return validateFilesystemBulkIdentity(entry.metadata, stat, operation)
}

// filesystemFstatat observes name below directoryFD without following a
// final symbolic link. It retries a call that a signal interrupted
// (filesystemEINTRRetries). The retry check runs only after EINTR.
func filesystemFstatat(ctx context.Context, directoryFD int, name string, stat *unix.Stat_t) error {
	err := unix.Fstatat(directoryFD, name, stat, unix.AT_SYMLINK_NOFOLLOW)
	for attempt := 0; err == unix.EINTR && attempt < filesystemEINTRRetries && context.Cause(ctx) == nil; attempt++ {
		err = unix.Fstatat(directoryFD, name, stat, unix.AT_SYMLINK_NOFOLLOW)
	}
	return err
}
