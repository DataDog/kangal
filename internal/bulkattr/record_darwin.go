// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package bulkattr

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// RecordLength checks the framing of the record at offset in buffer and
// returns its length. A record starts with its 4-byte length. The length is
// at least minLength (the fixed attribute data), fits in the rest of buffer
// and is a multiple of eight. An error means that the records from offset
// on cannot be framed.
func RecordLength(buffer []byte, offset, minLength int) (int, error) {
	if len(buffer)-offset < 4 {
		return 0, errors.New("has no length field")
	}
	length := int(binary.LittleEndian.Uint32(buffer[offset : offset+4]))
	if length < minLength {
		return 0, fmt.Errorf("length %d is smaller than fixed data length %d", length, minLength)
	}
	if length > len(buffer)-offset {
		return 0, fmt.Errorf("length %d exceeds remaining buffer length %d", length, len(buffer)-offset)
	}
	if length%8 != 0 {
		return 0, fmt.Errorf("length %d is not eight-byte aligned", length)
	}
	return length, nil
}

// Name returns the ATTR_CMN_NAME value of record. reference is the offset of
// the name attrreference_t (a 4-byte offset from the reference, then the
// 4-byte length with the NUL). The name must start at or after dataEnd, the
// end of the fixed attribute data, and end inside record. The name is one
// directory entry name: not empty, not "." or "..", with no "/" or NUL.
func Name(record []byte, reference, dataEnd int) (string, error) {
	if reference < 0 || reference > len(record)-8 {
		return "", fmt.Errorf("name reference at %d is outside record length %d", reference, len(record))
	}
	nameOffset := int(int32(binary.LittleEndian.Uint32(record[reference : reference+4])))
	nameLength := int(binary.LittleEndian.Uint32(record[reference+4 : reference+8]))
	nameStart := reference + nameOffset
	if nameOffset < 0 || nameStart < dataEnd || nameStart > len(record) {
		return "", fmt.Errorf("name offset %d is outside record data", nameOffset)
	}
	if nameLength <= 1 || nameLength > len(record)-nameStart {
		return "", fmt.Errorf("name length %d is outside record data", nameLength)
	}
	nameBytes := record[nameStart : nameStart+nameLength]
	if nameBytes[len(nameBytes)-1] != 0 {
		return "", errors.New("name is not NUL-terminated")
	}
	name := string(nameBytes[:len(nameBytes)-1])
	if strings.IndexByte(name, 0) >= 0 {
		return "", errors.New("name contains an embedded NUL")
	}
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, filepath.Separator) {
		return "", fmt.Errorf("invalid directory entry name %q", name)
	}
	return name, nil
}
