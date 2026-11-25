// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package collection

/*
#include <errno.h>
#include <stdint.h>
#include <sys/attr.h>
#include <sys/unistd.h>

static int kangal_entry_flags_bulk(int directory_fd, void *buffer, size_t buffer_size, int *error_code) {
	struct attrlist attributes = {0};
	attributes.bitmapcount = ATTR_BIT_MAP_COUNT;
	attributes.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_FLAGS;
	int count = getattrlistbulk(directory_fd, &attributes, buffer, buffer_size, FSOPT_PACK_INVAL_ATTRS);
	*error_code = count < 0 ? (errno == 0 ? EIO : errno) : 0;
	return count;
}
*/
import "C"

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/unix"
)

// entryFlagsBufferBytes is the getattrlistbulk buffer of EntryFlags. It is
// not a limit: the loop reads the whole parent directory.
const entryFlagsBufferBytes = 32 << 10

// entryFlagsEINTRRetries is the largest number of times that EntryFlags
// repeats a getattrlistbulk call that a signal interrupted (EINTR). It is
// the same value as the retry count of the filesystem walker.
const entryFlagsEINTRRetries = 100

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
// following a final symbolic link.
func EntryFlags(path string) (uint32, error) {
	path = filepath.Clean(path)
	parent, name := PrivateAliasPath(filepath.Dir(path)), filepath.Base(path)
	fd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return 0, fmt.Errorf("open parent directory %q: %w", parent, err)
	}
	defer unix.Close(fd)
	buffer := make([]byte, entryFlagsBufferBytes)
	interrupted := 0
	for {
		var errorCode C.int
		count := C.kangal_entry_flags_bulk(C.int(fd), unsafe.Pointer(&buffer[0]), C.size_t(len(buffer)), &errorCode)
		if count < 0 {
			if unix.Errno(errorCode) == unix.EINTR && interrupted < entryFlagsEINTRRetries {
				interrupted++
				continue
			}
			return 0, fmt.Errorf("getattrlistbulk %q: %w", parent, unix.Errno(errorCode))
		}
		if count == 0 {
			return 0, fmt.Errorf("entry %q is not in the listing of %q", name, parent)
		}
		flags, found, err := entryFlagsFromBulk(buffer, int(count), name)
		if err != nil {
			return 0, fmt.Errorf("getattrlistbulk %q: %w", parent, err)
		}
		if found {
			return flags, nil
		}
	}
}

// entryFlagsFromBulk finds name in count getattrlistbulk records.
func entryFlagsFromBulk(buffer []byte, count int, name string) (uint32, bool, error) {
	offset := 0
	for index := 0; index < count; index++ {
		if len(buffer)-offset < entryFlagsFixedBytes {
			return 0, false, fmt.Errorf("record %d is shorter than %d bytes", index, entryFlagsFixedBytes)
		}
		length := int(binary.LittleEndian.Uint32(buffer[offset:]))
		if length < entryFlagsFixedBytes || length > len(buffer)-offset {
			return 0, false, fmt.Errorf("record %d has the invalid length %d", index, length)
		}
		record := buffer[offset : offset+length]
		offset += length
		returned := binary.LittleEndian.Uint32(record[entryFlagsReturnedOffset:])
		nameStart := entryFlagsNameOffset + int(int32(binary.LittleEndian.Uint32(record[entryFlagsNameOffset:])))
		nameLength := int(binary.LittleEndian.Uint32(record[entryFlagsNameOffset+4:]))
		if returned&unix.ATTR_CMN_NAME == 0 || nameLength < 1 || nameStart < entryFlagsFixedBytes || nameStart > length-nameLength {
			continue
		}
		// The name is NUL-terminated; the length counts the NUL.
		if string(record[nameStart:nameStart+nameLength-1]) != name {
			continue
		}
		if returned&unix.ATTR_CMN_FLAGS == 0 {
			return 0, false, fmt.Errorf("entry %q has no flags in the listing", name)
		}
		return binary.LittleEndian.Uint32(record[entryFlagsFlagsOffset:]), true, nil
	}
	return 0, false, nil
}
