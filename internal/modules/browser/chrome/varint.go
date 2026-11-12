// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"encoding/binary"
	"errors"
)

// errVarintOverflow is returned by readVarint when the encoded value exceeds
// 64 bits, indicating a corrupt encoding rather than a truncated stream.
var errVarintOverflow = errors.New("varint overflow: value exceeds 64 bits")

// errTruncatedVarint is returned by readVarint when the input slice ends
// before the varint's final byte.
var errTruncatedVarint = errors.New("truncated varint")

// readVarint decodes a protobuf/LevelDB varint (7 bits per byte, LSB first).
// Returns (value, bytesConsumed, error).
func readVarint(b []byte) (uint64, int, error) {
	val, n := binary.Uvarint(b)
	if n > 0 {
		return val, n, nil
	}
	if n < 0 {
		return 0, 0, errVarintOverflow
	}
	// n == 0: buffer is empty or ended while every byte so far had its
	// continuation bit set. If all 10 bytes were continuation bytes that is
	// overflow (an 11th byte cannot fit in uint64); otherwise it is truncated.
	for i := 0; i < len(b) && i < 10; i++ {
		if b[i]&0x80 == 0 {
			return 0, 0, errTruncatedVarint
		}
	}
	if len(b) >= 10 {
		return 0, 0, errVarintOverflow
	}
	return 0, 0, errTruncatedVarint
}
