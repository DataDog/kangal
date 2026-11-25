// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package bulkattr

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestRecordLength(t *testing.T) {
	record := func(length uint32, size int) []byte {
		buffer := make([]byte, size)
		binary.LittleEndian.PutUint32(buffer, length)
		return buffer
	}
	if length, err := RecordLength(record(40, 48), 0, 36); err != nil || length != 40 {
		t.Fatalf("RecordLength = %d, %v; want 40", length, err)
	}
	for _, tc := range []struct {
		name   string
		buffer []byte
		want   string
	}{
		{"no length field", []byte{1, 2}, "has no length field"},
		{"shorter than the fixed data", record(32, 48), "smaller than fixed data length 36"},
		{"past the buffer", record(56, 48), "exceeds remaining buffer length 48"},
		{"not aligned", record(44, 48), "not eight-byte aligned"},
	} {
		if _, err := RecordLength(tc.buffer, 0, 36); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestName(t *testing.T) {
	// Reference at 4: offset 8 (name at 12), then the length with the NUL.
	record := func(offset int32, name string) []byte {
		buffer := make([]byte, 12+len(name))
		binary.LittleEndian.PutUint32(buffer[4:], uint32(offset))
		binary.LittleEndian.PutUint32(buffer[8:], uint32(len(name)))
		copy(buffer[12:], name)
		return buffer
	}
	if name, err := Name(record(8, "entry\x00"), 4, 12); err != nil || name != "entry" {
		t.Fatalf("Name = %q, %v; want entry", name, err)
	}
	for _, tc := range []struct {
		name   string
		record []byte
		want   string
	}{
		{"in the fixed data", record(4, "entry\x00"), "name offset 4 is outside record data"},
		{"no NUL", record(8, "entry"), "not NUL-terminated"},
		{"embedded NUL", record(8, "en\x00ry\x00"), "embedded NUL"},
		{"dot dot", record(8, "..\x00"), "invalid directory entry name"},
		{"slash", record(8, "a/b\x00"), "invalid directory entry name"},
	} {
		if _, err := Name(tc.record, 4, 12); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.want)
		}
	}
	// A reference that does not fit in the record is an error, not a panic.
	for _, reference := range []int{-1, 5, 12} {
		if _, err := Name(make([]byte, 12), reference, 12); err == nil || !strings.Contains(err.Error(), "name reference") {
			t.Errorf("reference %d: error = %v, want the reference bounds error", reference, err)
		}
	}
}
