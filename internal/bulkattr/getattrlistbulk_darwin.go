// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package bulkattr calls getattrlistbulk(2) and frames its records. The
// filesystem walker and the data-vault flag lookup share it.
package bulkattr

/*
#include <errno.h>
#include <stdint.h>
#include <sys/attr.h>
#include <sys/unistd.h>

static int kangal_getattrlistbulk(
	int directory_fd,
	uint32_t common_attributes,
	uint32_t directory_attributes,
	uint32_t file_attributes,
	void *buffer,
	size_t buffer_size,
	uint64_t options,
	int *error_code
) {
	struct attrlist attributes = {0};
	attributes.bitmapcount = ATTR_BIT_MAP_COUNT;
	attributes.commonattr = common_attributes;
	attributes.dirattr = directory_attributes;
	attributes.fileattr = file_attributes;

	int count = getattrlistbulk(
		directory_fd,
		&attributes,
		buffer,
		buffer_size,
		options
	);
	if (count < 0) {
		*error_code = errno == 0 ? EIO : errno;
	} else {
		*error_code = 0;
	}
	return count;
}
*/
import "C"

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Getattrlistbulk reads the next records of the open directory directoryFD
// into buffer with the requested attribute groups and options. It returns
// the record count, 0 at the end of the directory. It makes one call: an
// EINTR goes to the caller (see sysretry).
func Getattrlistbulk(
	directoryFD int,
	commonAttributes uint32,
	directoryAttributes uint32,
	fileAttributes uint32,
	buffer []byte,
	options uint64,
) (int, error) {
	if len(buffer) == 0 {
		return 0, errors.New("getattrlistbulk buffer must not be empty")
	}

	var errorCode C.int
	count := C.kangal_getattrlistbulk(
		C.int(directoryFD),
		C.uint32_t(commonAttributes),
		C.uint32_t(directoryAttributes),
		C.uint32_t(fileAttributes),
		unsafe.Pointer(&buffer[0]),
		C.size_t(len(buffer)),
		C.uint64_t(options),
		&errorCode,
	)
	if count < 0 {
		return 0, unix.Errno(errorCode)
	}
	return int(count), nil
}
