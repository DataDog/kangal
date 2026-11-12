// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"testing"
)

// --- LevelDB WAL fixture builders (mirror the on-disk format the parser reads) ---

// maskCRC applies the LevelDB CRC mask, inverse of unmaskCRC in leveldb.go.
// Mask(crc) = ((crc >> 15) | (crc << 17)) + kMaskDelta.
func maskCRC(crc uint32) uint32 {
	return ((crc >> 15) | (crc << 17)) + ldbCRCMaskDelta
}

// frameRecord builds one LevelDB WAL physical record: header + payload.
// header = [4 masked CRC][2 length LE][1 type].
func frameRecord(recType ldbRecordType, payload []byte) []byte {
	computed := crc32.Update(0, getCRCTable(), []byte{byte(recType)})
	computed = crc32.Update(computed, getCRCTable(), payload)

	hdr := make([]byte, ldbHeaderSize)
	binary.LittleEndian.PutUint32(hdr[0:4], maskCRC(computed))
	binary.LittleEndian.PutUint16(hdr[4:6], uint16(len(payload)))
	hdr[6] = byte(recType)
	return append(hdr, payload...)
}

func frameFragmentedRecord(payload []byte) []byte {
	maxPayload := ldbBlockSize - ldbHeaderSize
	if len(payload) <= maxPayload {
		return frameRecord(ldbRecordFull, payload)
	}
	var out []byte
	remaining := payload
	first := true
	for len(remaining) > 0 {
		chunkLen := min(maxPayload, len(remaining))
		chunk := remaining[:chunkLen]
		remaining = remaining[chunkLen:]
		recType := ldbRecordMid
		switch {
		case first:
			recType = ldbRecordFirst
		case len(remaining) == 0:
			recType = ldbRecordLast
		}
		out = append(out, frameRecord(recType, chunk)...)
		first = false
	}
	return out
}

// buildWriteBatch builds a WriteBatch payload: [8 seq][4 count][entries...].
func buildWriteBatch(seq uint64, entries []byte, count uint32) []byte {
	out := make([]byte, 12)
	binary.LittleEndian.PutUint64(out[0:8], seq)
	binary.LittleEndian.PutUint32(out[8:12], count)
	return append(out, entries...)
}

// putEntry builds a single WriteBatch value entry: op(0x01) + varint(len)+key + varint(len)+val.
func putEntry(key, val []byte) []byte {
	out := []byte{ldbOpValue}
	out = binary.AppendUvarint(out, uint64(len(key)))
	out = append(out, key...)
	out = binary.AppendUvarint(out, uint64(len(val)))
	out = append(out, val...)
	return out
}

// putDeletion builds a single WriteBatch deletion entry: op(0x00) + varint(len)+key.
func putDeletion(key []byte) []byte {
	out := []byte{ldbOpDeletion}
	out = binary.AppendUvarint(out, uint64(len(key)))
	out = append(out, key...)
	return out
}

func collectEntries(t *testing.T, wal []byte) []ldbEntry {
	t.Helper()
	var got []ldbEntry
	err := parseLevelDBLog(t.Context(), bytes.NewReader(wal), "test.log", func(e ldbEntry) error {
		// Clone slices: the parser reuses buffers across iterations.
		entry := e // copies all scalar fields by value
		entry.key = bytes.Clone(e.key)
		entry.value = bytes.Clone(e.value)
		entry.raw = bytes.Clone(e.raw)
		entry.rawFragment = bytes.Clone(e.rawFragment)
		entry.rawCurrent = bytes.Clone(e.rawCurrent)
		got = append(got, entry)
		return nil
	})
	if err != nil {
		t.Fatalf("parseLevelDBLog returned error: %v", err)
	}
	return got
}

// --- readVarint ---

func TestReadVarint(t *testing.T) {
	tests := []struct {
		name    string
		input   []byte
		wantVal uint64
		wantN   int
		wantErr error
	}{
		{"single byte", []byte{0x01}, 1, 1, nil},
		{"two bytes", []byte{0xAC, 0x02}, 300, 2, nil},
		{"max single", []byte{0x7F}, 127, 1, nil},
		{"empty", []byte{}, 0, 0, errTruncatedVarint},
		{"truncated", []byte{0x80, 0x80}, 0, 0, errTruncatedVarint},
		{"overflow", bytes.Repeat([]byte{0x80}, 11), 0, 0, errVarintOverflow},
		// 10th byte (index 9) with value > 1 overflows uint64.
		{"overflow 10th byte value", append(bytes.Repeat([]byte{0x80}, 9), 0x02), 0, 0, errVarintOverflow},
		// 10th byte with continuation bit set also overflows.
		{"overflow 10th byte continuation", append(bytes.Repeat([]byte{0x80}, 9), 0x80), 0, 0, errVarintOverflow},
		// Max valid uint64: nine 0xFF continuation bytes then 0x01 high bit.
		{"max uint64", append(bytes.Repeat([]byte{0xFF}, 9), 0x01), ^uint64(0), 10, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			val, n, err := readVarint(tt.input)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if val != tt.wantVal || n != tt.wantN {
				t.Errorf("val=%d n=%d, want val=%d n=%d", val, n, tt.wantVal, tt.wantN)
			}
		})
	}
}

// --- readVarBytes offset reporting ---

// TestReadVarBytesOffsetReporting asserts that error messages produced by
// readVarBytes reference the field's starting position, not the post-varint
// position. This was a latent bug: pos += n ran before two of the three error
// format strings, making the reported offset point past the length varint.
func TestReadVarBytesOffsetReporting(t *testing.T) {
	t.Run("length exceeds maximum - offset is field start", func(t *testing.T) {
		// 8 bytes of prefix padding, then a multi-byte varint encoding ldbMaxFieldSize+1.
		// The field starts at offset 8. After reading the varint, pos advances by
		// several bytes. The error must report offset 8 (field start), not the
		// advanced position.
		const fieldStart = 8
		bigLen := binary.AppendUvarint(nil, uint64(ldbMaxFieldSize)+1)
		data := make([]byte, fieldStart+len(bigLen))
		copy(data[fieldStart:], bigLen)
		_, _, err := readVarBytes(data, fieldStart, "test_field")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		wantSubstr := fmt.Sprintf("offset %d", fieldStart)
		if !bytes.Contains([]byte(err.Error()), []byte(wantSubstr)) {
			t.Fatalf("error %q does not contain %q", err.Error(), wantSubstr)
		}
	})

	t.Run("length exceeds data - offset is field start", func(t *testing.T) {
		// 3 bytes of prefix, then varint(100), but data is only 8 bytes total.
		// Field starts at 3. After varint (1 byte) pos=4; 4+100>8 → error.
		// The reported offset must be 3 (field start), not 4.
		const fieldStart = 3
		data := make([]byte, 8)
		data[fieldStart] = 100 // varint(100), 1 byte, value 100
		_, _, err := readVarBytes(data, fieldStart, "test_field")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		wantSubstr := fmt.Sprintf("offset %d", fieldStart)
		if !bytes.Contains([]byte(err.Error()), []byte(wantSubstr)) {
			t.Fatalf("error %q does not contain %q", err.Error(), wantSubstr)
		}
	})
}

// --- unmaskCRC round-trip ---

func TestUnmaskCRCRoundTrip(t *testing.T) {
	// ldbCRCMaskDelta must match LevelDB's kMaskDelta from util/crc32c.h.
	if ldbCRCMaskDelta != uint32(0xa282ead8) {
		t.Fatalf("ldbCRCMaskDelta = %#x, want 0xa282ead8 (pinned from LevelDB util/crc32c.h)", ldbCRCMaskDelta)
	}
	for _, crc := range []uint32{0, 1, 0xDEADBEEF, 0xFFFFFFFF, 0x12345678} {
		crc := crc
		t.Run(fmt.Sprintf("crc=%#x", crc), func(t *testing.T) {
			if got := unmaskCRC(maskCRC(crc)); got != crc {
				t.Errorf("unmask(mask(%#x)) = %#x, want %#x", crc, got, crc)
			}
		})
	}
}

// --- protoNextField ---

func TestProtoNextField(t *testing.T) {
	t.Run("length-delimited", func(t *testing.T) {
		b := protoLenField(1, []byte("hello"))
		num, wire, data, _, ok := protoNextField(b)
		if !ok {
			t.Fatalf("protoNextField(%q) ok = false, want true", b)
		}
		if num != 1 {
			t.Errorf("protoNextField() fieldNum = %d, want 1", num)
		}
		if wire != 2 {
			t.Errorf("protoNextField() wireType = %d, want 2", wire)
		}
		if got := string(data); got != "hello" {
			t.Errorf("protoNextField() data = %q, want \"hello\"", got)
		}
	})
	t.Run("varint", func(t *testing.T) {
		b := protoVarintField(2, 300)
		num, wire, _, _, ok := protoNextField(b)
		if !ok {
			t.Fatalf("protoNextField(%q) ok = false, want true", b)
		}
		if num != 2 {
			t.Errorf("protoNextField() fieldNum = %d, want 2", num)
		}
		if wire != 0 {
			t.Errorf("protoNextField() wireType = %d, want 0", wire)
		}
	})
	t.Run("64-bit", func(t *testing.T) {
		b := append(binary.AppendUvarint(nil, uint64(3)<<3|1), make([]byte, 8)...)
		num, wire, data, _, ok := protoNextField(b)
		if !ok {
			t.Fatalf("protoNextField(%q) ok = false, want true", b)
		}
		if num != 3 {
			t.Errorf("protoNextField() fieldNum = %d, want 3", num)
		}
		if wire != 1 {
			t.Errorf("protoNextField() wireType = %d, want 1", wire)
		}
		if len(data) != 8 {
			t.Errorf("protoNextField() len(data) = %d, want 8", len(data))
		}
	})
	t.Run("32-bit", func(t *testing.T) {
		b := append(binary.AppendUvarint(nil, uint64(4)<<3|5), make([]byte, 4)...)
		num, wire, data, _, ok := protoNextField(b)
		if !ok {
			t.Fatalf("protoNextField(%q) ok = false, want true", b)
		}
		if num != 4 {
			t.Errorf("protoNextField() fieldNum = %d, want 4", num)
		}
		if wire != 5 {
			t.Errorf("protoNextField() wireType = %d, want 5", wire)
		}
		if len(data) != 4 {
			t.Errorf("protoNextField() len(data) = %d, want 4", len(data))
		}
	})
	t.Run("truncated length-delimited", func(t *testing.T) {
		// Claim length 10 but provide fewer bytes.
		b := append(binary.AppendUvarint(nil, uint64(1)<<3|2), 0x0A, 0x01, 0x02)
		if _, _, _, _, ok := protoNextField(b); ok {
			t.Fatal("expected ok=false for truncated field")
		}
	})
	t.Run("unsupported group wire type", func(t *testing.T) {
		b := binary.AppendUvarint(nil, uint64(1)<<3|3) // wire type 3 (start group)
		if _, _, _, _, ok := protoNextField(b); ok {
			t.Fatal("expected ok=false for group wire type")
		}
	})
}

// --- parseLevelDBLog ---

func TestLevelDBRealCRCGoldenVector(t *testing.T) {
	// These literal WAL bytes encode one FULL physical record carrying a valid WriteBatch.
	// The batch has seq=1, count=1, op=value, key="k", value="v".
	wal, err := hex.DecodeString("e75a4d0011000101000000000000000100000001016b0176")
	if err != nil {
		t.Fatal(err)
	}

	got := collectEntries(t, wal)
	if len(got) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(got))
	}
	if got[0].parseStatus != "" {
		t.Fatalf("parseStatus = %q, want empty", got[0].parseStatus)
	}
	if got[0].opType != "write" {
		t.Fatalf("opType = %q, want write", got[0].opType)
	}
	if got[0].seq != 1 {
		t.Fatalf("seq = %d, want 1", got[0].seq)
	}
	if string(got[0].key) != "k" {
		t.Fatalf("key = %q, want k", got[0].key)
	}
	if string(got[0].value) != "v" {
		t.Fatalf("value = %q, want v", got[0].value)
	}
}

func TestParseLevelDBLogFullRecords(t *testing.T) {
	key1 := notificationKey("DATA", "https_news.example.com_0", "https://news.example.com/n#a")
	val1 := notificationValue("Title A", "", "Body A", "tag-a", "https://news.example.com/i.png")
	key2 := notificationKey("DATA", "https_news.example.com_0", "https://news.example.com/n#b")

	batchEntries := append(putEntry(key1, val1), putDeletion(key2)...)
	batch := buildWriteBatch(42, batchEntries, 2)
	wal := frameRecord(ldbRecordFull, batch)

	entries := collectEntries(t, wal)
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if got, want := entries[0].opType, "write"; got != want {
		t.Errorf("entries[0].opType = %q, want %q", got, want)
	}
	if got, want := entries[0].seq, uint64(42); got != want {
		t.Errorf("entries[0].seq = %d, want %d", got, want)
	}
	if entries[0].value == nil {
		t.Error("entries[0].value = nil, want non-nil")
	}
	if !bytes.Equal(entries[0].key, key1) {
		t.Errorf("entry[0].key = %q, want %q", entries[0].key, key1)
	}
	if got, want := entries[1].opType, "delete"; got != want {
		t.Errorf("entries[1].opType = %q, want %q", got, want)
	}
	if entries[1].value != nil {
		t.Errorf("entries[1].value = %v, want nil", entries[1].value)
	}
}

func TestParseLevelDBLogFragmentReassembly(t *testing.T) {
	key := notificationKey("DATA", "https_x.com_0", "https://x.com/n#1")
	val := notificationValue("T", "", "B", "g", "https://x.com/i.png")
	batch := buildWriteBatch(7, putEntry(key, val), 1)

	// Split the batch across FIRST and LAST physical records.
	mid := len(batch) / 2
	wal := frameRecord(ldbRecordFirst, batch[:mid])
	wal = append(wal, frameRecord(ldbRecordLast, batch[mid:])...)

	got := collectEntries(t, wal)
	if len(got) != 1 {
		t.Fatalf("expected 1 reassembled entry, got %d", len(got))
	}
	if got[0].seq != 7 || !bytes.Equal(got[0].key, key) {
		t.Errorf("reassembled entry mismatch: %+v", got[0])
	}
}

func TestParseLevelDBLogFragmentReassemblyWithMiddle(t *testing.T) {
	key := notificationKey("DATA", "https_middle.example.com_0", "https://middle.example.com/n#1")
	val := notificationValue("Middle", "", "Body", "tag", "https://middle.example.com/i.png")
	batch := buildWriteBatch(8, putEntry(key, val), 1)

	firstEnd := len(batch) / 3
	midEnd := firstEnd + len(batch)/3
	wal := frameRecord(ldbRecordFirst, batch[:firstEnd])
	wal = append(wal, make([]byte, ldbBlockSize-len(wal))...)
	wal = append(wal, frameRecord(ldbRecordMid, batch[firstEnd:midEnd])...)
	wal = append(wal, frameRecord(ldbRecordLast, batch[midEnd:])...)

	got := collectEntries(t, wal)
	if len(got) != 1 {
		t.Fatalf("expected 1 FIRST/MIDDLE/LAST reassembled entry, got %d", len(got))
	}
	if got[0].parseStatus != "" {
		t.Fatalf("parseStatus = %q, want empty", got[0].parseStatus)
	}
	if got, want := got[0].opType, "write"; got != want {
		t.Errorf("opType = %q, want %q", got, want)
	}
	if got, want := got[0].seq, uint64(8); got != want {
		t.Errorf("seq = %d, want %d", got, want)
	}
	if !bytes.Equal(got[0].key, key) {
		t.Errorf("key = %q, want %q", got[0].key, key)
	}
	if !bytes.Equal(got[0].value, val) {
		t.Errorf("value = %q, want %q", got[0].value, val)
	}
}

func TestParseLevelDBLogTrailingPartialHeaderDiagnostic(t *testing.T) {
	got := collectEntries(t, []byte{0xAA, 0xBB, 0xCC})
	if len(got) != 1 {
		t.Fatalf("expected 1 trailing partial header diagnostic, got %d", len(got))
	}
	if got[0].parseStatus != "trailing_partial_header" {
		t.Fatalf("parseStatus = %q, want trailing_partial_header", got[0].parseStatus)
	}
	if got[0].opType != "malformed" {
		t.Fatalf("opType = %q, want malformed", got[0].opType)
	}
	if !bytes.Equal(got[0].raw, []byte{0xAA, 0xBB, 0xCC}) {
		t.Fatalf("raw = % X, want AA BB CC", got[0].raw)
	}
}

func TestParseLevelDBLogCRCMismatchDiagnostic(t *testing.T) {
	batch := buildWriteBatch(1, putEntry([]byte("k"), []byte("v")), 1)
	wal := frameRecord(ldbRecordFull, batch)
	wal[0] ^= 0xFF // corrupt the stored CRC

	got := collectEntries(t, wal)
	if len(got) != 1 {
		t.Fatalf("expected 1 diagnostic entry for CRC mismatch, got %d", len(got))
	}
	if got[0].parseStatus != "crc_mismatch" {
		t.Errorf("parseStatus = %q, want crc_mismatch", got[0].parseStatus)
	}
	if got[0].opType != "malformed" {
		t.Errorf("opType = %q, want malformed", got[0].opType)
	}
	if !bytes.Equal(got[0].raw, wal) {
		t.Fatalf("raw bytes = % X, want full physical WAL record % X", got[0].raw, wal)
	}
}

func TestParseLevelDBLogMalformedBatchSkipped(t *testing.T) {
	// Valid header + seq/count, but an unknown op byte in the entry stream.
	batch := buildWriteBatch(1, []byte{0x09, 0x01, 0x02}, 1)
	wal := frameRecord(ldbRecordFull, batch)

	// Malformed WriteBatch must be surfaced as a diagnostic entry, not returned as an error.
	entries := collectEntries(t, wal)
	if len(entries) != 1 {
		t.Fatalf("expected 1 diagnostic entry from malformed batch, got %d", len(entries))
	}
	if got, want := entries[0].parseStatus, "malformed_write_batch"; got != want {
		t.Errorf("ldbEntry.parseStatus = %q, want %q", got, want)
	}
	if got, want := entries[0].batchOffset, 0; got != want {
		t.Errorf("ldbEntry.batchOffset = %d, want %d", got, want)
	}
	if got, want := len(entries[0].raw), 3; got != want {
		t.Errorf("len(ldbEntry.raw) = %d, want %d", got, want)
	}
}

func TestParseLevelDBLogShortBatchDiagnostic(t *testing.T) {
	wal := frameRecord(ldbRecordFull, []byte{0x01, 0x02})

	entries := collectEntries(t, wal)
	if len(entries) != 1 {
		t.Fatalf("expected 1 short-batch diagnostic, got %d", len(entries))
	}
	if got, want := entries[0].parseStatus, "short_write_batch"; got != want {
		t.Errorf("ldbEntry.parseStatus = %q, want %q", got, want)
	}
	if got, want := len(entries[0].raw), 2; got != want {
		t.Errorf("len(ldbEntry.raw) = %d, want %d", got, want)
	}
}

func TestParseLevelDBLogEmptyKeyDeletionDiagnostic(t *testing.T) {
	batch := buildWriteBatch(1, []byte{ldbOpDeletion, 0x00}, 1)
	wal := frameRecord(ldbRecordFull, batch)

	entries := collectEntries(t, wal)
	if len(entries) != 1 {
		t.Fatalf("expected 1 empty-key deletion diagnostic, got %d", len(entries))
	}
	if got, want := entries[0].parseStatus, "empty_key_deletion"; got != want {
		t.Errorf("ldbEntry.parseStatus = %q, want %q", got, want)
	}
	if got, want := entries[0].opType, "malformed"; got != want {
		t.Errorf("ldbEntry.opType = %q, want %q", got, want)
	}
}

func TestParseLevelDBLogCallbackErrorPropagates(t *testing.T) {
	batch := buildWriteBatch(1, putEntry([]byte("k"), []byte("v")), 1)
	wal := frameRecord(ldbRecordFull, batch)

	sentinel := errors.New("stop")
	err := parseLevelDBLog(t.Context(), bytes.NewReader(wal), "test.log", func(ldbEntry) error {
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want sentinel", err)
	}
}

func TestParseLevelDBLogEmptyReader(t *testing.T) {
	got := collectEntries(t, nil)
	if len(got) != 0 {
		t.Fatalf("expected 0 entries from empty reader, got %d", len(got))
	}
}

func TestParseLevelDBLogOrphanedMIDDiagnostic(t *testing.T) {
	batch := buildWriteBatch(1, putEntry([]byte("k"), []byte("v")), 1)
	// MID record with no preceding FIRST — must emit diagnostic, not silently drop.
	wal := frameRecord(ldbRecordMid, batch)

	got := collectEntries(t, wal)
	if len(got) != 1 {
		t.Fatalf("expected 1 diagnostic entry for orphaned MID, got %d", len(got))
	}
	if got[0].parseStatus != "orphaned_fragment" {
		t.Errorf("parseStatus = %q, want orphaned_fragment", got[0].parseStatus)
	}
	if got[0].opType != "malformed" {
		t.Errorf("opType = %q, want malformed", got[0].opType)
	}
	if len(got[0].raw) == 0 {
		t.Errorf("raw = nil, want non-empty (orphaned bytes should be preserved)")
	}
}

func TestParseLevelDBLogOrphanedLASTDiagnostic(t *testing.T) {
	batch := buildWriteBatch(1, putEntry([]byte("k"), []byte("v")), 1)
	// LAST record with no preceding FIRST — must emit diagnostic, not silently drop.
	wal := frameRecord(ldbRecordLast, batch)

	got := collectEntries(t, wal)
	if len(got) != 1 {
		t.Fatalf("expected 1 diagnostic entry for orphaned LAST, got %d", len(got))
	}
	if got[0].parseStatus != "orphaned_fragment" {
		t.Errorf("parseStatus = %q, want orphaned_fragment", got[0].parseStatus)
	}
	if len(got[0].raw) == 0 {
		t.Errorf("raw = nil, want non-empty (orphaned bytes should be preserved)")
	}
}

func TestParseLevelDBLogFULLInterruptsFragmentDiagnostic(t *testing.T) {
	batch := buildWriteBatch(1, putEntry([]byte("k"), []byte("v")), 1)
	mid := len(batch) / 2
	// FIRST fragment starts assembly, then a FULL record interrupts it.
	wal := frameRecord(ldbRecordFirst, batch[:mid])
	wal = append(wal, frameRecord(ldbRecordFull, batch)...)

	got := collectEntries(t, wal)
	// Expect: 1 interrupted_fragment diagnostic + 1 real entry from the FULL record.
	if len(got) != 2 {
		t.Fatalf("expected 2 entries (1 diagnostic + 1 write), got %d", len(got))
	}
	if got[0].parseStatus != "interrupted_fragment" {
		t.Errorf("got[0].parseStatus = %q, want interrupted_fragment", got[0].parseStatus)
	}
	if got[0].opType != "malformed" {
		t.Errorf("got[0].opType = %q, want malformed", got[0].opType)
	}
	if len(got[0].raw) == 0 {
		t.Errorf("got[0].raw = nil, want non-empty (assembled fragment bytes should be preserved)")
	}
	if got[1].opType != "write" {
		t.Errorf("got[1].opType = %q, want write", got[1].opType)
	}
}

func TestLevelDBFirstInterruptsFirst(t *testing.T) {
	firstBatch := buildWriteBatch(1, putEntry([]byte("discard"), []byte("old")), 1)
	secondBatch := buildWriteBatch(2, putEntry([]byte("k"), []byte("v")), 1)
	firstMid := len(firstBatch) / 2
	secondMid := len(secondBatch) / 2

	wal := frameRecord(ldbRecordFirst, firstBatch[:firstMid])
	wal = append(wal, frameRecord(ldbRecordFirst, secondBatch[:secondMid])...)
	wal = append(wal, frameRecord(ldbRecordLast, secondBatch[secondMid:])...)

	got := collectEntries(t, wal)
	if len(got) != 2 {
		t.Fatalf("expected interrupted-fragment diagnostic plus write, got %d", len(got))
	}
	if got[0].parseStatus != "interrupted_fragment" {
		t.Fatalf("got[0].parseStatus = %q, want interrupted_fragment", got[0].parseStatus)
	}
	if got[0].opType != "malformed" {
		t.Fatalf("got[0].opType = %q, want malformed", got[0].opType)
	}
	if !bytes.Equal(got[0].raw, firstBatch[:firstMid]) {
		t.Fatalf("discarded raw fragment = %x, want %x", got[0].raw, firstBatch[:firstMid])
	}
	if got, want := got[1].opType, "write"; got != want {
		t.Errorf("reassembled opType = %q, want %q", got, want)
	}
	if got, want := got[1].seq, uint64(2); got != want {
		t.Errorf("reassembled seq = %d, want %d", got, want)
	}
	if got, want := string(got[1].key), "k"; got != want {
		t.Errorf("reassembled key = %q, want %q", got, want)
	}
	if got, want := string(got[1].value), "v"; got != want {
		t.Errorf("reassembled value = %q, want %q", got, want)
	}
}

func TestParseLevelDBLogUnterminatedFragmentDiagnostic(t *testing.T) {
	batch := buildWriteBatch(1, putEntry([]byte("k"), []byte("v")), 1)
	wal := frameRecord(ldbRecordFirst, batch[:len(batch)/2])

	entries := collectEntries(t, wal)
	if len(entries) != 1 {
		t.Fatalf("expected 1 diagnostic entry for unterminated fragment, got %d", len(entries))
	}
	if got, want := entries[0].parseStatus, "unterminated_fragment"; got != want {
		t.Errorf("ldbEntry.parseStatus = %q, want %q", got, want)
	}
	if got, want := entries[0].opType, "malformed"; got != want {
		t.Errorf("ldbEntry.opType = %q, want %q", got, want)
	}
	if len(entries[0].raw) == 0 {
		t.Error("raw = nil, want accumulated fragment bytes")
	}
}

func TestParseLevelDBLogUnknownRecordTypeDiagnostic(t *testing.T) {
	wal := frameRecord(ldbRecordType(9), []byte("future"))

	entries := collectEntries(t, wal)
	if len(entries) != 1 {
		t.Fatalf("expected 1 diagnostic entry for unknown record type, got %d", len(entries))
	}
	if got, want := entries[0].parseStatus, "unknown_record_type"; got != want {
		t.Errorf("ldbEntry.parseStatus = %q, want %q", got, want)
	}
	if got, want := entries[0].opType, "malformed"; got != want {
		t.Errorf("ldbEntry.opType = %q, want %q", got, want)
	}
	if string(entries[0].raw) != "future" {
		t.Fatalf("raw = %q, want future", entries[0].raw)
	}
}

func TestParseLevelDBLogZeroRecordWithPayloadDiagnostic(t *testing.T) {
	wal := frameRecord(ldbRecordZero, []byte("not-padding"))

	entries := collectEntries(t, wal)
	if len(entries) != 1 {
		t.Fatalf("expected 1 diagnostic entry for zero record payload, got %d", len(entries))
	}
	if got, want := entries[0].parseStatus, "zero_record_with_payload"; got != want {
		t.Errorf("ldbEntry.parseStatus = %q, want %q", got, want)
	}
	if got, want := entries[0].opType, "malformed"; got != want {
		t.Errorf("ldbEntry.opType = %q, want %q", got, want)
	}
	if len(entries[0].raw) == 0 {
		t.Error("raw = nil, want raw record tail")
	}
}

func TestParseLevelDBLogZeroRecordWithNonZeroTailDiagnostic(t *testing.T) {
	wal := append(make([]byte, ldbHeaderSize), []byte("not-padding")...)

	entries := collectEntries(t, wal)
	if len(entries) != 1 {
		t.Fatalf("expected 1 diagnostic entry for zero header with non-zero tail, got %d", len(entries))
	}
	if got, want := entries[0].parseStatus, "zero_record_with_nonzero_tail"; got != want {
		t.Fatalf("parseStatus = %q, want %q", got, want)
	}
	if got, want := entries[0].opType, "malformed"; got != want {
		t.Fatalf("opType = %q, want %q", got, want)
	}
	if !bytes.Equal(entries[0].raw, wal) {
		t.Fatalf("raw = %x, want %x", entries[0].raw, wal)
	}
}

func TestParseLevelDBLogRecordExceedsBlockDiagnostic(t *testing.T) {
	hdr := make([]byte, ldbHeaderSize)
	binary.LittleEndian.PutUint16(hdr[4:6], 100)
	hdr[6] = byte(ldbRecordFull)
	tail := []byte{0xaa, 0xbb, 0xcc}
	raw := append(hdr, tail...)

	got := collectEntries(t, raw)
	if len(got) != 1 {
		t.Fatalf("expected 1 diagnostic entry for boundary overflow, got %d", len(got))
	}
	if got[0].parseStatus != "record_exceeds_block" || got[0].opType != "malformed" {
		t.Fatalf("diagnostic entry = %+v", got[0])
	}
	if !bytes.Equal(got[0].raw, raw) {
		t.Fatalf("raw = %x, want full available tail %x", got[0].raw, raw)
	}
}

func TestParseLevelDBLogWriteBatchCountMismatchDiagnostic(t *testing.T) {
	wal := frameRecord(ldbRecordFull, buildWriteBatch(1, putEntry([]byte("k"), []byte("v")), 2))

	got := collectEntries(t, wal)
	if len(got) != 2 {
		t.Fatalf("expected write plus count-mismatch diagnostic, got %d", len(got))
	}
	if got[0].opType != "write" {
		t.Fatalf("got[0].opType = %q, want write", got[0].opType)
	}
	if got[1].parseStatus != "write_batch_count_mismatch" || got[1].opType != "malformed" {
		t.Fatalf("diagnostic entry = %+v", got[1])
	}
}

// --- parseNotificationKey ---

func TestParseNotificationKey(t *testing.T) {
	tests := []struct {
		name        string
		key         []byte
		wantOK      bool
		wantType    string
		wantOrigin  string
		wantURLTail string
	}{
		{
			name:        "data record",
			key:         notificationKey("DATA", "https_news.example.com_0", "https://news.example.com/path#abc"),
			wantOK:      true,
			wantType:    "DATA",
			wantOrigin:  "https://news.example.com",
			wantURLTail: "https://news.example.com/path#abc",
		},
		{
			name:       "resources record",
			key:        notificationKey("RESOURCES", "https_x.com_0", "https://x.com/#1"),
			wantOK:     true,
			wantType:   "RESOURCES",
			wantOrigin: "https://x.com",
		},
		{
			name:       "file scheme",
			key:        notificationKey("DATA", "file___0", "file:///Users/x/page.html#n"),
			wantOK:     true,
			wantType:   "DATA",
			wantOrigin: "file://",
		},
		{"no null byte", []byte("DATA:nonull#https://x.com/"), false, "", "", ""},
		{"no colon", append([]byte("noColon"), append([]byte{0x00}, []byte("p#https://x.com/")...)...), false, "", "", ""},
		{"no hash", append([]byte("DATA:enc"), append([]byte{0x00}, []byte("nohash")...)...), false, "", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pn, ok := parseNotificationKey(tt.key)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if !ok {
				return
			}
			if pn.recordType != tt.wantType {
				t.Errorf("recordType = %q, want %q", pn.recordType, tt.wantType)
			}
			if pn.origin != tt.wantOrigin {
				t.Errorf("origin = %q, want %q", pn.origin, tt.wantOrigin)
			}
			if tt.wantURLTail != "" && pn.notificationURL != tt.wantURLTail {
				t.Errorf("notificationURL = %q, want %q", pn.notificationURL, tt.wantURLTail)
			}
		})
	}
}

func TestParseNotificationKeyNotificationIDParts(t *testing.T) {
	tests := []struct {
		name       string
		key        []byte
		wantKind   string
		wantStatus string
		wantField  string
		wantValue  any
	}{
		{
			name:      "persistent developer tag",
			key:       notificationKey("DATA", "https_x.com_0", "https://x.com/#1tag"),
			wantKind:  "persistent",
			wantField: "developer_tag",
			wantValue: "tag",
		},
		{
			name:      "browser shown persistent id",
			key:       notificationKeyWithType("DATA", "https_x.com_0", "pb", "https://x.com/#0123"),
			wantKind:  "persistent",
			wantField: "shown_by_browser",
			wantValue: true,
		},
		{
			name:      "non persistent token",
			key:       notificationKeyWithType("DATA", "https_x.com_0", "n", "https://x.com/#token-1"),
			wantKind:  "non_persistent",
			wantField: "token",
			wantValue: "token-1",
		},
		{
			name:       "invalid persistent tag flag",
			key:        notificationKey("DATA", "https_x.com_0", "https://x.com/#xtag"),
			wantKind:   "persistent",
			wantStatus: "unexpected_persistent_tag_flag",
			wantField:  "tail",
			wantValue:  "xtag",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pn, ok := parseNotificationKey(tt.key)
			if !ok {
				t.Fatal("parseNotificationKey ok=false, want true")
			}
			if got := pn.idParts["kind"]; got != tt.wantKind {
				t.Fatalf("kind = %v, want %q", got, tt.wantKind)
			}
			if tt.wantStatus != "" && pn.idParts["parse_status"] != tt.wantStatus {
				t.Fatalf("parse_status = %v, want %q", pn.idParts["parse_status"], tt.wantStatus)
			}
			if got := pn.idParts[tt.wantField]; got != tt.wantValue {
				t.Fatalf("%s = %v, want %v", tt.wantField, got, tt.wantValue)
			}
		})
	}
}

// --- parseNotificationValue ---

func TestParseNotificationValue(t *testing.T) {
	t.Run("all string fields and direction", func(t *testing.T) {
		val := notificationValue("My Title", "en-US", "My Body", "my-tag", "https://x.com/icon.png")
		parsed := parseNotificationValue(val)
		if parsed.title != "My Title" || parsed.lang != "en-US" || parsed.body != "My Body" ||
			parsed.tag != "my-tag" || parsed.iconURL != "https://x.com/icon.png" {
			t.Fatalf("got title=%q lang=%q body=%q tag=%q icon=%q",
				parsed.title, parsed.lang, parsed.body, parsed.tag, parsed.iconURL)
		}
		if !parsed.hasTitle || !parsed.hasLang || !parsed.hasBody || !parsed.hasTag || !parsed.hasIconURL {
			t.Fatalf("presence flags = title:%v lang:%v body:%v tag:%v icon:%v, want all true",
				parsed.hasTitle, parsed.hasLang, parsed.hasBody, parsed.hasTag, parsed.hasIconURL)
		}
		direction := parsed.fields["direction"].(map[string]any)
		if direction["name"] != "right_to_left" {
			t.Fatalf("direction = %+v", direction)
		}
	})
	t.Run("empty lang omitted from proto", func(t *testing.T) {
		val := notificationValue("T", "", "B", "g", "i")
		parsed := parseNotificationValue(val)
		if parsed.hasLang || parsed.lang != nil {
			t.Fatalf("lang = %q hasLang=%v, want absent", parsed.lang, parsed.hasLang)
		}
	})
	t.Run("garbage input returns absent fields without panic", func(t *testing.T) {
		parsed := parseNotificationValue([]byte{0xFF, 0xFF, 0xFF})
		if parsed.hasTitle || parsed.hasLang || parsed.hasBody || parsed.hasIconURL || parsed.hasTag {
			t.Fatalf("expected all content fields absent, got title:%v lang:%v body:%v icon:%v tag:%v",
				parsed.hasTitle, parsed.hasLang, parsed.hasBody, parsed.hasIconURL, parsed.hasTag)
		}
		if len(parsed.parseErrors) == 0 {
			t.Fatal("expected parse error metadata")
		}
	})
}
