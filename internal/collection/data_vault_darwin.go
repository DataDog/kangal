// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package collection

import (
	"context"
	"encoding/binary"
	"fmt"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/bulkattr"
	"github.com/DataDog/kangal/internal/sysretry"
)

// entryFlagsBufferBytes is the getattrlistbulk buffer of EntryFlags. It is
// not a limit: the loop reads the whole parent directory.
const entryFlagsBufferBytes = 32 << 10

// entryFlagsAttributes are the common attributes of EntryFlags.
const entryFlagsAttributes = unix.ATTR_CMN_RETURNED_ATTRS | unix.ATTR_CMN_NAME | unix.ATTR_CMN_FLAGS

// Record layout of EntryFlags: length (4 bytes), returned attributes (20),
// name attrreference (8), flags (4).
const (
	entryFlagsReturnedOffset = 4
	entryFlagsNameOffset     = 24
	entryFlagsFlagsOffset    = 32
	entryFlagsFixedBytes     = 36
)

// EntryFlags returns the file flags of path from a getattrlistbulk listing
// of its parent directory. macOS gives the flags of a data vault in the
// listing of its parent, also when an lstat or open of the data vault itself
// fails with EPERM. Use it only on that failure path: it reads the whole
// parent directory. The parent is opened by path (a root-owned system
// directory such as /private/var/db or /Users for an account home), without
// following a final symbolic link. ctx stops the EINTR repeats and the
// listing.
func EntryFlags(ctx context.Context, path string) (uint32, error) {
	path = filepath.Clean(path)
	parent, name := PrivateAliasPath(filepath.Dir(path)), filepath.Base(path)
	fd, err := sysretry.Open(ctx, parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return 0, fmt.Errorf("open parent directory %q: %w (%w)", parent, err, cause)
		}
		return 0, fmt.Errorf("open parent directory %q: %w", parent, err)
	}
	defer unix.Close(fd)
	buffer := make([]byte, entryFlagsBufferBytes)
	read := func() (int, error) {
		return bulkattr.Getattrlistbulk(fd, entryFlagsAttributes, 0, 0, buffer, unix.FSOPT_PACK_INVAL_ATTRS)
	}
	for {
		if err := context.Cause(ctx); err != nil {
			return 0, err
		}
		count, err := read()
		if err == unix.EINTR {
			count, err = sysretry.AgainValue(ctx, read)
		}
		if err != nil {
			if cause := context.Cause(ctx); cause != nil {
				return 0, fmt.Errorf("getattrlistbulk %q: %w (%w)", parent, err, cause)
			}
			return 0, fmt.Errorf("getattrlistbulk %q: %w", parent, err)
		}
		if count == 0 {
			return 0, fmt.Errorf("entry %q is not in the listing of %q", name, parent)
		}
		flags, found, err := entryFlagsFromBulk(buffer, count, name)
		if err != nil {
			return 0, fmt.Errorf("getattrlistbulk %q: %w", parent, err)
		}
		if found {
			return flags, nil
		}
	}
}

// entryFlagsFromBulk finds name in count getattrlistbulk records. It frames
// the records with the checks of the filesystem walker (bulkattr).
func entryFlagsFromBulk(buffer []byte, count int, name string) (uint32, bool, error) {
	offset := 0
	for index := 0; index < count; index++ {
		length, err := bulkattr.RecordLength(buffer, offset, entryFlagsFixedBytes)
		if err != nil {
			return 0, false, fmt.Errorf("record %d %w", index, err)
		}
		record := buffer[offset : offset+length]
		offset += length
		returned := binary.LittleEndian.Uint32(record[entryFlagsReturnedOffset:])
		if returned&unix.ATTR_CMN_NAME == 0 {
			continue
		}
		// A record with a name that is not valid cannot be the entry.
		if recordName, err := bulkattr.Name(record, entryFlagsNameOffset, entryFlagsFixedBytes); err != nil || recordName != name {
			continue
		}
		if returned&unix.ATTR_CMN_FLAGS == 0 {
			return 0, false, fmt.Errorf("entry %q has no flags in the listing", name)
		}
		return binary.LittleEndian.Uint32(record[entryFlagsFlagsOffset:]), true, nil
	}
	return 0, false, nil
}
