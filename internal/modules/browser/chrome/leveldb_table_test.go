// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"testing"

	"github.com/golang/snappy"
)

// --- LevelDB SSTable fixture builder (mirrors the on-disk table format) ---

// tableKV is one SSTable entry: a user key, the sequence number and the
// value type of the internal key, and the value.
type tableKV struct {
	key   []byte
	seq   uint64
	kind  byte // 1 value, 0 deletion
	value []byte
}

func internalKey(kv tableKV) []byte {
	out := bytes.Clone(kv.key)
	return binary.LittleEndian.AppendUint64(out, kv.seq<<8|uint64(kv.kind))
}

// buildTableBlock encodes block entries with prefix compression and a
// restart point every second entry.
func buildTableBlock(keys, values [][]byte) []byte {
	var out []byte
	var restarts []uint32
	var prev []byte
	for i, key := range keys {
		shared := 0
		if i%2 == 0 {
			restarts = append(restarts, uint32(len(out)))
		} else {
			for shared < len(prev) && shared < len(key) && prev[shared] == key[shared] {
				shared++
			}
		}
		out = binary.AppendUvarint(out, uint64(shared))
		out = binary.AppendUvarint(out, uint64(len(key)-shared))
		out = binary.AppendUvarint(out, uint64(len(values[i])))
		out = append(out, key[shared:]...)
		out = append(out, values[i]...)
		prev = key
	}
	if len(restarts) == 0 {
		restarts = []uint32{0}
	}
	for _, r := range restarts {
		out = binary.LittleEndian.AppendUint32(out, r)
	}
	return binary.LittleEndian.AppendUint32(out, uint32(len(restarts)))
}

// appendTableBlock appends a block with its 5-byte trailer (compression
// type and masked CRC32C) and returns the new table and the block handle.
func appendTableBlock(table, contents []byte, compress bool) ([]byte, uint64, uint64) {
	kind := byte(0)
	if compress {
		contents = snappy.Encode(nil, contents)
		kind = 1
	}
	offset := uint64(len(table))
	table = append(table, contents...)
	crc := crc32.Update(0, getCRCTable(), contents)
	crc = crc32.Update(crc, getCRCTable(), []byte{kind})
	table = append(table, kind)
	table = binary.LittleEndian.AppendUint32(table, maskCRC(crc))
	return table, offset, uint64(len(contents))
}

// testTable is an SSTable fixture with the file offsets of its data blocks.
type testTable struct {
	data         []byte
	blockOffsets []uint64
	blockSizes   []uint64
}

func buildTable(blocks [][]tableKV, compress bool) testTable {
	var contents, lastKeys [][]byte
	for _, block := range blocks {
		var keys, values [][]byte
		for _, kv := range block {
			keys = append(keys, internalKey(kv))
			values = append(values, kv.value)
		}
		contents = append(contents, buildTableBlock(keys, values))
		lastKeys = append(lastKeys, keys[len(keys)-1])
	}
	return assembleTable(contents, lastKeys, compress)
}

// assembleTable writes the data blocks, an empty metaindex block, the index
// block and the footer.
func assembleTable(contents, lastKeys [][]byte, compress bool) testTable {
	var tt testTable
	var indexValues [][]byte
	for _, block := range contents {
		var off, size uint64
		tt.data, off, size = appendTableBlock(tt.data, block, compress)
		tt.blockOffsets = append(tt.blockOffsets, off)
		tt.blockSizes = append(tt.blockSizes, size)
		handle := binary.AppendUvarint(nil, off)
		indexValues = append(indexValues, binary.AppendUvarint(handle, size))
	}
	var metaOff, metaSize, indexOff, indexSize uint64
	tt.data, metaOff, metaSize = appendTableBlock(tt.data, buildTableBlock(nil, nil), false)
	tt.data, indexOff, indexSize = appendTableBlock(tt.data, buildTableBlock(lastKeys, indexValues), false)
	footer := binary.AppendUvarint(nil, metaOff)
	footer = binary.AppendUvarint(footer, metaSize)
	footer = binary.AppendUvarint(footer, indexOff)
	footer = binary.AppendUvarint(footer, indexSize)
	footer = append(footer, make([]byte, 40-len(footer))...)
	footer = binary.LittleEndian.AppendUint64(footer, ldbTableMagic)
	tt.data = append(tt.data, footer...)
	return tt
}

func collectTableEntries(t *testing.T, table []byte) ([]ldbEntry, error) {
	t.Helper()
	var got []ldbEntry
	err := parseLevelDBTable(t.Context(), bytes.NewReader(table), int64(len(table)), "test.ldb", func(e ldbEntry) error {
		got = append(got, e)
		return nil
	})
	return got, err
}

func TestParseLevelDBTableValuesAndDeletions(t *testing.T) {
	for _, compress := range []bool{false, true} {
		table := buildTable([][]tableKV{{
			{key: []byte("DATA:a"), seq: 7, kind: 1, value: []byte("value-a")},
			{key: []byte("DATA:ab"), seq: 9, kind: 0},
			{key: []byte("DATA:ab"), seq: 3, kind: 1, value: []byte("old-ab")},
		}}, compress)
		got, err := collectTableEntries(t, table.data)
		if err != nil {
			t.Fatalf("compress %v: parseLevelDBTable error: %v", compress, err)
		}
		if len(got) != 3 {
			t.Fatalf("compress %v: entries = %+v, want 3", compress, got)
		}
		if got[0].opType != "write" || got[0].seq != 7 || string(got[0].key) != "DATA:a" || string(got[0].value) != "value-a" {
			t.Errorf("compress %v: entry 0 = %+v", compress, got[0])
		}
		if got[1].opType != "delete" || got[1].seq != 9 || string(got[1].key) != "DATA:ab" || got[1].value != nil {
			t.Errorf("compress %v: tombstone = %+v", compress, got[1])
		}
		if got[2].opType != "write" || got[2].seq != 3 || string(got[2].value) != "old-ab" {
			t.Errorf("compress %v: older version = %+v", compress, got[2])
		}
		for _, e := range got {
			if e.blockOffset != int64(table.blockOffsets[0]) || e.evidencePartial {
				t.Errorf("compress %v: entry block offset %d partial %v, want %d and false", compress, e.blockOffset, e.evidencePartial, table.blockOffsets[0])
			}
		}
	}
}

func TestParseLevelDBTableChecksumMismatchKeepsOtherBlocks(t *testing.T) {
	table := buildTable([][]tableKV{
		{{key: []byte("k1"), seq: 1, kind: 1, value: []byte("v1")}},
		{{key: []byte("k2"), seq: 2, kind: 1, value: []byte("v2")}},
		{{key: []byte("k3"), seq: 3, kind: 1, value: []byte("v3")}},
	}, true)
	bad := table.blockOffsets[1]
	table.data[bad] ^= 0xff
	got, err := collectTableEntries(t, table.data)
	if err != nil {
		t.Fatalf("parseLevelDBTable error: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("entries = %+v, want block 1, a diagnostic and block 3", got)
	}
	if string(got[0].key) != "k1" || string(got[2].key) != "k3" {
		t.Errorf("good blocks lost: %+v", got)
	}
	diag := got[1]
	// All raw bytes of the block are kept, so the diagnostic is not partial.
	if diag.opType != "malformed" || diag.parseStatus != "block_checksum_mismatch" || diag.evidencePartial || diag.blockOffset != int64(bad) {
		t.Errorf("diagnostic = %+v, want block_checksum_mismatch, not partial", diag)
	}
	if want := table.data[bad : bad+table.blockSizes[1]+ldbBlockTrailerSize]; !bytes.Equal(diag.raw, want) {
		t.Errorf("diagnostic raw = %x, want the block and its trailer %x", diag.raw, want)
	}
}

func TestParseLevelDBTableMalformedEntryKeepsPrefix(t *testing.T) {
	contents := buildTableBlock(
		[][]byte{internalKey(tableKV{key: []byte("k1"), seq: 1, kind: 1})},
		[][]byte{[]byte("v1")},
	)
	// Put a bad entry (shared 9 with a 10-byte previous key, non-shared
	// 200) in front of the restart array.
	trailer := bytes.Clone(contents[len(contents)-8:])
	contents = append(contents[:len(contents)-8], 9, 200, 1, 'x')
	contents = append(contents, trailer...)
	table := assembleTable([][]byte{contents}, [][]byte{[]byte("k9")}, false)

	got, err := collectTableEntries(t, table.data)
	if err != nil {
		t.Fatalf("parseLevelDBTable error: %v", err)
	}
	if len(got) != 2 || string(got[0].key) != "k1" || got[0].opType != "write" {
		t.Fatalf("entries = %+v, want the k1 prefix and one diagnostic", got)
	}
	if got[1].parseStatus != "malformed_block_entry" || got[1].evidencePartial || !bytes.Equal(got[1].raw, []byte{9, 200, 1, 'x'}) {
		t.Errorf("diagnostic = %+v", got[1])
	}
}

func TestParseLevelDBTableUnknownValueTypeKeepsRawBytes(t *testing.T) {
	table := buildTable([][]tableKV{{{key: []byte("k1"), seq: 4, kind: 7, value: []byte("v1")}}}, false)
	got, err := collectTableEntries(t, table.data)
	if err != nil || len(got) != 1 {
		t.Fatalf("entries = %+v, err = %v", got, err)
	}
	e := got[0]
	if e.parseStatus != "unknown_value_type" || e.evidencePartial || !bytes.Equal(e.raw, internalKey(tableKV{key: []byte("k1"), seq: 4, kind: 7})) || string(e.rawValue) != "v1" {
		t.Errorf("entry = %+v", e)
	}
}

func TestParseLevelDBTableBadFooterReturnsError(t *testing.T) {
	for name, data := range map[string][]byte{
		"too small": []byte("sstable bytes"),
		"bad magic": make([]byte, 64),
	} {
		got, err := collectTableEntries(t, data)
		if err == nil || !errors.Is(err, errLevelDBTableUnreadable) || len(got) != 0 {
			t.Errorf("%s: entries = %+v, err = %v, want errLevelDBTableUnreadable", name, got, err)
		}
	}
}

type failingReaderAt struct {
	data   []byte
	failAt int64
}

func (r failingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off == r.failAt {
		return 0, io.ErrUnexpectedEOF
	}
	return bytes.NewReader(r.data).ReadAt(p, off)
}

func TestParseLevelDBTableReadErrorStopsAfterPrefix(t *testing.T) {
	table := buildTable([][]tableKV{
		{{key: []byte("k1"), seq: 1, kind: 1, value: []byte("v1")}},
		{{key: []byte("k2"), seq: 2, kind: 1, value: []byte("v2")}},
	}, false)
	var got []ldbEntry
	err := parseLevelDBTable(t.Context(), failingReaderAt{data: table.data, failAt: int64(table.blockOffsets[1])}, int64(len(table.data)), "test.ldb", func(e ldbEntry) error {
		got = append(got, e)
		return nil
	})
	if err == nil || len(got) != 1 || string(got[0].key) != "k1" {
		t.Fatalf("entries = %+v, err = %v, want k1 and a read error", got, err)
	}
	if errors.Is(err, errLevelDBTableUnreadable) {
		t.Errorf("err = %v, want a data block read error, not errLevelDBTableUnreadable", err)
	}
}

// A crafted index can point many times to the same data block. Kangal
// parses the block one time and records the repeats in one diagnostic.
func TestParseLevelDBTableDuplicateHandleParsedOnce(t *testing.T) {
	block := buildTableBlock([][]byte{internalKey(tableKV{key: []byte("k1"), seq: 1, kind: 1})}, [][]byte{[]byte("v1")})
	var data []byte
	data, off, size := appendTableBlock(data, block, false)
	handle := binary.AppendUvarint(binary.AppendUvarint(nil, off), size)
	const repeats = 4
	var keys, values [][]byte
	for i := range repeats {
		keys = append(keys, []byte{byte('a' + i)})
		values = append(values, handle)
	}
	var metaOff, metaSize, indexOff, indexSize uint64
	data, metaOff, metaSize = appendTableBlock(data, buildTableBlock(nil, nil), false)
	data, indexOff, indexSize = appendTableBlock(data, buildTableBlock(keys, values), false)
	footer := binary.AppendUvarint(binary.AppendUvarint(binary.AppendUvarint(binary.AppendUvarint(nil, metaOff), metaSize), indexOff), indexSize)
	footer = append(footer, make([]byte, 40-len(footer))...)
	data = append(data, binary.LittleEndian.AppendUint64(footer, ldbTableMagic)...)

	got, err := collectTableEntries(t, data)
	if err != nil {
		t.Fatalf("parse error = %v, want nil", err)
	}
	if len(got) != 2 || string(got[0].key) != "k1" {
		t.Fatalf("entries = %+v, want k1 one time and one duplicate_block_handle diagnostic", got)
	}
	diag := got[1]
	if diag.parseStatus != "duplicate_block_handle" || diag.blockOffset != int64(off) || diag.evidencePartial ||
		!bytes.Contains([]byte(diag.parseError), []byte("3 more")) {
		t.Errorf("diagnostic = %+v, want duplicate_block_handle at offset %d with 3 more index entries and evidencePartial false", diag, off)
	}
}
