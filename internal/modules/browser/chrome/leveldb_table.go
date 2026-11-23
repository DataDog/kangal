// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"

	"github.com/golang/snappy"
	"github.com/rs/zerolog/log"
)

// LevelDB table (SSTable, .ldb) format constants. Source: LevelDB
// doc/table_format.md and table/format.h. ldbTableMagic is the last 8
// bytes of a table file.
const ldbTableMagic uint64 = 0xdb4775248b80fb57

const (
	ldbTableFooterSize    = 48
	ldbBlockTrailerSize   = 5 // 1 compression type + 4 masked CRC32C
	ldbInternalKeyTrailer = 8 // sequence number << 8 | value type
)

const (
	ldbCompressionNone   byte = 0
	ldbCompressionSnappy byte = 1

	// ldbValueTypeDeletion and ldbValueTypeValue are the value types in the
	// internal key trailer.
	ldbValueTypeDeletion byte = 0
	ldbValueTypeValue    byte = 1
)

// errLevelDBTableUnreadable is returned when the footer or the index block
// of a table cannot be read. Then Kangal cannot find the data blocks.
var errLevelDBTableUnreadable = errors.New("leveldb table unreadable")

// ldbBlockHandle points to one block in a table file.
type ldbBlockHandle struct {
	offset, size uint64
}

// decodeBlockHandle reads a block handle (two varints) from b.
func decodeBlockHandle(b []byte) (ldbBlockHandle, int, error) {
	offset, n1, err := readVarint(b)
	if err != nil {
		return ldbBlockHandle{}, 0, fmt.Errorf("block handle offset: %w", err)
	}
	size, n2, err := readVarint(b[n1:])
	if err != nil {
		return ldbBlockHandle{}, 0, fmt.Errorf("block handle size: %w", err)
	}
	return ldbBlockHandle{offset: offset, size: size}, n1 + n2, nil
}

// parseLevelDBTable reads one LevelDB table from r, which holds size bytes,
// and calls fn for each entry in each data block. It reads only through r:
// it opens no other file and writes nothing. Each block is read with ReadAt
// when it is needed, so memory is one block at a time.
//
// A footer or an index block that cannot be read returns an error that
// wraps errLevelDBTableUnreadable. A data block with a checksum mismatch, a
// decompression error or a bad entry gives a "malformed" ldbEntry with all
// of its raw bytes, and the parse continues with the next block. That entry
// has evidencePartial false: the raw bytes are kept (R4), as for a WAL
// crc_mismatch record. A block handle outside the file has no raw bytes and
// gives evidencePartial true. A read error returns the error; the entries
// before it were already given to fn.
func parseLevelDBTable(ctx context.Context, r io.ReaderAt, size int64, path string, fn func(ldbEntry) error) error {
	if size < ldbTableFooterSize {
		return fmt.Errorf("%w: %s: file size %d is less than the %d-byte footer", errLevelDBTableUnreadable, path, size, ldbTableFooterSize)
	}
	footer := make([]byte, ldbTableFooterSize)
	if _, err := r.ReadAt(footer, size-ldbTableFooterSize); err != nil {
		return fmt.Errorf("%w: %s: read footer: %w", errLevelDBTableUnreadable, path, err)
	}
	if magic := binary.LittleEndian.Uint64(footer[40:]); magic != ldbTableMagic {
		return fmt.Errorf("%w: %s: bad footer magic 0x%016x", errLevelDBTableUnreadable, path, magic)
	}
	_, n, err := decodeBlockHandle(footer) // metaindex: only the filter block, no entries
	if err != nil {
		return fmt.Errorf("%w: %s: footer metaindex handle: %w", errLevelDBTableUnreadable, path, err)
	}
	indexHandle, _, err := decodeBlockHandle(footer[n:])
	if err != nil {
		return fmt.Errorf("%w: %s: footer index handle: %w", errLevelDBTableUnreadable, path, err)
	}

	index, problem, err := readTableBlock(r, size, indexHandle)
	if err != nil {
		return fmt.Errorf("%w: %s: read index block: %w", errLevelDBTableUnreadable, path, err)
	}
	if problem != nil {
		return fmt.Errorf("%w: %s: index block at offset %d: %s: %s", errLevelDBTableUnreadable, path, indexHandle.offset, problem.status, problem.message)
	}
	// Chrome writes each data block handle one time. A crafted index can
	// repeat a handle many times to make many copies of the same records.
	// Kangal parses each block one time and counts the repeats.
	var handles []ldbBlockHandle
	repeats := make(map[ldbBlockHandle]int)
	indexErr := iterateTableBlock(index, func(_ int, _, value []byte) error {
		h, _, err := decodeBlockHandle(value)
		if err != nil {
			return err
		}
		if n, seen := repeats[h]; seen {
			repeats[h] = n + 1
			return nil
		}
		repeats[h] = 0
		handles = append(handles, h)
		return nil
	})
	if indexErr != nil {
		return fmt.Errorf("%w: %s: index block at offset %d: %w", errLevelDBTableUnreadable, path, indexHandle.offset, indexErr)
	}

	for _, h := range handles {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := parseTableDataBlock(r, size, path, h, fn); err != nil {
			return err
		}
		if n := repeats[h]; n > 0 {
			blockOffset := int64(h.offset) //nolint:gosec // diagnostic offset; an out-of-range handle was already reported
			if err := fn(ldbEntry{
				opType:      "malformed",
				parseStatus: "duplicate_block_handle",
				parseError:  fmt.Sprintf("the index has %d more entries for the block at offset %d size %d; Kangal parsed the block one time", n, h.offset, h.size),
				blockOffset: blockOffset,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// tableBlockProblem is a data block that was read but is not valid.
type tableBlockProblem struct {
	status, message string
	raw             []byte
}

// readTableBlock reads the block of h and its trailer, verifies the CRC32C
// and decompresses it. A read error returns err. A block that was read but
// is not valid returns problem with the raw bytes.
func readTableBlock(r io.ReaderAt, size int64, h ldbBlockHandle) (contents []byte, problem *tableBlockProblem, err error) {
	if h.offset > uint64(size) || h.size > uint64(size)-h.offset || uint64(size)-h.offset-h.size < ldbBlockTrailerSize {
		return nil, &tableBlockProblem{
			status:  "block_handle_out_of_range",
			message: fmt.Sprintf("block offset %d size %d with trailer is outside the %d-byte file", h.offset, h.size, size),
		}, nil
	}
	raw := make([]byte, h.size+ldbBlockTrailerSize)
	if _, err := r.ReadAt(raw, int64(h.offset)); err != nil {
		return nil, nil, fmt.Errorf("read block at offset %d: %w", h.offset, err)
	}
	data := raw[:h.size]
	compression := raw[h.size]
	stored := unmaskCRC(binary.LittleEndian.Uint32(raw[h.size+1:]))
	computed := crc32.Update(0, getCRCTable(), raw[:h.size+1])
	if computed != stored {
		return nil, &tableBlockProblem{
			status:  "block_checksum_mismatch",
			message: fmt.Sprintf("stored CRC 0x%08x != computed CRC 0x%08x", stored, computed),
			raw:     raw,
		}, nil
	}
	switch compression {
	case ldbCompressionNone:
		return data, nil, nil
	case ldbCompressionSnappy:
		n, err := snappy.DecodedLen(data)
		if err == nil && n > ldbMaxFragmentSize {
			err = fmt.Errorf("decoded length %d is more than %d", n, ldbMaxFragmentSize)
		}
		if err == nil {
			contents, err = snappy.Decode(nil, data)
		}
		if err != nil {
			return nil, &tableBlockProblem{status: "block_decompress_failed", message: "snappy: " + err.Error(), raw: raw}, nil
		}
		return contents, nil, nil
	default:
		return nil, &tableBlockProblem{
			status:  "unknown_block_compression",
			message: fmt.Sprintf("unknown block compression type %d", compression),
			raw:     raw,
		}, nil
	}
}

// errTableBlockEntry is a block entry that does not decode.
type errTableBlockEntry struct {
	offset int
	reason string
}

func (e *errTableBlockEntry) Error() string {
	return fmt.Sprintf("block entry at offset %d: %s", e.offset, e.reason)
}

// iterateTableBlock calls fn with the offset, the full key and the value of
// each entry in a decompressed block. The keys use prefix compression. A
// bad restart array or a bad entry returns *errTableBlockEntry; the entries
// before it were already given to fn.
func iterateTableBlock(block []byte, fn func(offset int, key, value []byte) error) error {
	if len(block) < 4 {
		return &errTableBlockEntry{offset: 0, reason: fmt.Sprintf("block is %d bytes; the restart count needs 4", len(block))}
	}
	numRestarts := uint64(binary.LittleEndian.Uint32(block[len(block)-4:]))
	if numRestarts*4+4 > uint64(len(block)) {
		return &errTableBlockEntry{offset: len(block) - 4, reason: fmt.Sprintf("restart count %d does not fit in the %d-byte block", numRestarts, len(block))}
	}
	end := len(block) - 4 - int(numRestarts)*4
	var key []byte
	for pos := 0; pos < end; {
		start := pos
		var fields [3]uint64
		for i := range fields {
			v, n, err := readVarint(block[pos:end])
			if err != nil {
				return &errTableBlockEntry{offset: start, reason: "entry header: " + err.Error()}
			}
			fields[i] = v
			pos += n
		}
		shared, nonShared, valueLen := fields[0], fields[1], fields[2]
		if shared > uint64(len(key)) {
			return &errTableBlockEntry{offset: start, reason: fmt.Sprintf("shared key length %d is more than the previous key length %d", shared, len(key))}
		}
		if nonShared > uint64(end-pos) || valueLen > uint64(end-pos)-nonShared {
			return &errTableBlockEntry{offset: start, reason: fmt.Sprintf("key length %d and value length %d are more than the %d bytes left", nonShared, valueLen, end-pos)}
		}
		key = append(key[:shared], block[pos:pos+int(nonShared)]...)
		pos += int(nonShared)
		value := block[pos : pos+int(valueLen)]
		pos += int(valueLen)
		if err := fn(start, key, value); err != nil {
			return err
		}
	}
	return nil
}

// parseTableDataBlock reads one data block and calls fn for each entry.
func parseTableDataBlock(r io.ReaderAt, size int64, path string, h ldbBlockHandle, fn func(ldbEntry) error) error {
	blockOffset := int64(h.offset) //nolint:gosec // readTableBlock checks the offset against the file size first
	contents, problem, err := readTableBlock(r, size, h)
	if err != nil {
		return err
	}
	if problem != nil {
		log.Debug().Str("path", path).Int64("block_offset", blockOffset).Str("status", problem.status).Msg("chrome: SSTable data block not valid; emitting diagnostic with raw bytes")
		return fn(ldbEntry{
			opType:          "malformed",
			parseStatus:     problem.status,
			parseError:      problem.message,
			blockOffset:     blockOffset,
			raw:             problem.raw,
			evidencePartial: problem.raw == nil, // no block bytes were read
		})
	}
	iterErr := iterateTableBlock(contents, func(offset int, ikey, value []byte) error {
		return fn(tableEntry(blockOffset, offset, ikey, value))
	})
	var entryErr *errTableBlockEntry
	if errors.As(iterErr, &entryErr) {
		log.Debug().Str("path", path).Int64("block_offset", blockOffset).Err(iterErr).Msg("chrome: SSTable block entry does not decode; emitting diagnostic with raw bytes")
		return fn(ldbEntry{
			opType:      "malformed",
			parseStatus: "malformed_block_entry",
			parseError:  entryErr.Error(),
			blockOffset: blockOffset,
			batchOffset: entryErr.offset,
			raw:         bytes.Clone(blockEntryRemainder(contents, entryErr.offset)),
		})
	}
	return iterErr
}

// blockEntryRemainder returns the bytes of a decompressed block from offset
// to the start of the restart array, or to the block end when the restart
// array is not valid.
func blockEntryRemainder(block []byte, offset int) []byte {
	end := len(block)
	if len(block) >= 4 {
		if n := uint64(binary.LittleEndian.Uint32(block[len(block)-4:])); n*4+4 <= uint64(len(block)) {
			end = len(block) - 4 - int(n)*4
		}
	}
	if offset > end {
		return block[offset:]
	}
	return block[offset:end]
}

// tableEntry converts one table entry (internal key and value) to an
// ldbEntry. The internal key is the user key and an 8-byte trailer with the
// sequence number and the value type.
func tableEntry(blockOffset int64, offset int, ikey, value []byte) ldbEntry {
	if len(ikey) < ldbInternalKeyTrailer {
		return ldbEntry{
			opType:      "malformed",
			parseStatus: "short_internal_key",
			parseError:  fmt.Sprintf("internal key is %d bytes; the trailer needs %d", len(ikey), ldbInternalKeyTrailer),
			blockOffset: blockOffset,
			batchOffset: offset,
			raw:         bytes.Clone(ikey),
			rawValue:    bytes.Clone(value),
		}
	}
	userKey := ikey[:len(ikey)-ldbInternalKeyTrailer]
	trailer := binary.LittleEndian.Uint64(ikey[len(ikey)-ldbInternalKeyTrailer:])
	seq, kind := trailer>>8, byte(trailer)
	switch kind {
	case ldbValueTypeValue:
		return ldbEntry{seq: seq, opType: "write", key: bytes.Clone(userKey), value: bytes.Clone(value), blockOffset: blockOffset, batchOffset: offset}
	case ldbValueTypeDeletion:
		e := ldbEntry{seq: seq, opType: "delete", key: bytes.Clone(userKey), blockOffset: blockOffset, batchOffset: offset}
		if len(value) > 0 {
			// A deletion has an empty value. Keep any bytes that are there.
			e.value = bytes.Clone(value)
		}
		return e
	default:
		return ldbEntry{
			seq:         seq,
			opType:      "malformed",
			parseStatus: "unknown_value_type",
			parseError:  fmt.Sprintf("unknown internal key value type %d", kind),
			blockOffset: blockOffset,
			batchOffset: offset,
			raw:         bytes.Clone(ikey),
			rawValue:    bytes.Clone(value),
		}
	}
}
