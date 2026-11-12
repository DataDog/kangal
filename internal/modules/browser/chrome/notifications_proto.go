// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

// protoNextField reads one protobuf field from b.
// Returns (fieldNumber, wireType, fieldData, remainingBytes, ok).
// For wire type 2 (length-delimited), data contains the raw field bytes.
// For wire types 0/1/5, data contains the raw encoded bytes.
//
// Note: the returned data and rest slices alias the input b. Callers must not
// retain data after advancing rest (e.g. by converting to string, which copies).
func protoNextField(b []byte) (fieldNum, wireType int, data []byte, rest []byte, ok bool) {
	tag, n, err := readVarint(b)
	if err != nil || n == 0 {
		return 0, 0, nil, b, false
	}
	b = b[n:]
	fieldNum = int(tag >> 3)
	wireType = int(tag & 0x7)

	switch wireType {
	case 0: // varint
		_, n, err := readVarint(b)
		if err != nil {
			return 0, 0, nil, b, false
		}
		return fieldNum, wireType, b[:n], b[n:], true

	case 1: // 64-bit fixed
		if len(b) < 8 {
			return 0, 0, nil, b, false
		}
		return fieldNum, wireType, b[:8], b[8:], true

	case 2: // length-delimited
		size, n, err := readVarint(b)
		if err != nil {
			return 0, 0, nil, b, false
		}
		b = b[n:]
		if uint64(len(b)) < size {
			return 0, 0, nil, b, false
		}
		return fieldNum, wireType, b[:size], b[size:], true

	case 5: // 32-bit fixed
		if len(b) < 4 {
			return 0, 0, nil, b, false
		}
		return fieldNum, wireType, b[:4], b[4:], true

	default:
		// Wire types 3 and 4 (deprecated Start/End Group) are intentionally
		// unsupported: Chrome's PlatformNotificationData proto does not use
		// groups, and group parsing would require consuming bytes to find the
		// matching End Group tag. Returning false aborts the message parse.
		return 0, 0, nil, b, false
	}
}
