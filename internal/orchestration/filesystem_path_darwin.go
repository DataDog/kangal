// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

/*
#include <errno.h>
#include <sys/attr.h>
#include <unistd.h>

static int kangal_get_fullpath(const char *path, void *buffer, size_t size) {
	struct attrlist attributes = {0};
	attributes.bitmapcount = ATTR_BIT_MAP_COUNT;
	attributes.commonattr = ATTR_CMN_FULLPATH;
	if (getattrlist(path, &attributes, buffer, size, FSOPT_NOFOLLOW) < 0) {
		return errno == 0 ? EIO : errno;
	}
	return 0;
}
*/
import "C"

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/sysretry"
)

// canonicalFilesystemRoot asks the filesystem for its stored path spelling.
// Unlike EvalSymlinks, this also resolves case aliases. FSOPT_NOFOLLOW preserves
// a final symlink so that the normal root validation/open still rejects it.
// Call only for the small set of selected roots, never for individual entries.
func canonicalFilesystemRoot(path string) (string, error) {
	name, err := unix.BytePtrFromString(path)
	if err != nil {
		return "", err
	}
	// Returned length, attrreference (offset + length), then the path bytes.
	buffer := make([]byte, 12+unix.PathMax)
	getFullpath := func() unix.Errno {
		return unix.Errno(C.kangal_get_fullpath((*C.char)(unsafe.Pointer(name)), unsafe.Pointer(&buffer[0]), C.size_t(len(buffer))))
	}
	code := getFullpath()
	// A signal can interrupt getattrlist (EINTR). The caller has no context,
	// so only sysretry.Limit stops the repeats.
	if code == unix.EINTR {
		code = sysretry.AgainErrno(context.Background(), getFullpath)
	}
	if code != 0 {
		return "", code
	}
	return decodeFilesystemRootPath(buffer)
}

func decodeFilesystemRootPath(buffer []byte) (string, error) {
	if len(buffer) < 12 {
		return "", fmt.Errorf("short full-path attribute header")
	}
	length := int(binary.LittleEndian.Uint32(buffer[:4]))
	start := 4 + int(int32(binary.LittleEndian.Uint32(buffer[4:8])))
	size := int(binary.LittleEndian.Uint32(buffer[8:12]))
	if length < 12 || length > len(buffer) || start < 12 || start > length || size < 2 || size > length-start {
		return "", fmt.Errorf("invalid full-path attribute bounds")
	}
	value := buffer[start : start+size]
	if value[size-1] != 0 || bytes.IndexByte(value[:size-1], 0) >= 0 {
		return "", fmt.Errorf("invalid full-path attribute terminator")
	}
	resolved := string(value[:size-1])
	if !filepath.IsAbs(resolved) || filepath.Clean(resolved) != resolved {
		return "", fmt.Errorf("invalid full-path attribute path %q", resolved)
	}
	return resolved, nil
}
