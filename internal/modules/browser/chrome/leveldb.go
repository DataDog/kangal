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
	"github.com/rs/zerolog/log"
	"hash/crc32"
	"io"
	"sync"
)

// ldbRecordType is the frame type byte in a LevelDB WAL block header.
type ldbRecordType byte

const (
	ldbRecordZero  ldbRecordType = iota // 0 — padding / block tail
	ldbRecordFull                       // 1 — single complete record
	ldbRecordFirst                      // 2 — first fragment of a multi-block record
	ldbRecordMid                        // 3 — middle fragment
	ldbRecordLast                       // 4 — last fragment
)

const (
	ldbBlockSize  = 32768
	ldbHeaderSize = 7 // 4 CRC32C + 2 length + 1 type

	// LevelDB WriteBatch op codes.
	ldbOpValue    byte = 0x01
	ldbOpDeletion byte = 0x00

	// ldbMaxFragmentSize caps the size of a multi-frame reassembly buffer.
	// Protects against OOM on malformed or adversarially-crafted WAL files.
	ldbMaxFragmentSize = 64 * 1024 * 1024 // 64 MiB

	// ldbMaxFieldSize caps individual key/value lengths in readVarBytes.
	// Guards against uint64→int narrowing overflow on malformed length varints.
	ldbMaxFieldSize = 64 * 1024 * 1024 // 64 MiB

	// ldbCRCMaskDelta is the kMaskDelta constant from LevelDB's util/crc32c.h.
	// Used to mask CRC values before storage and unmask them when reading.
	ldbCRCMaskDelta uint32 = 0xa282ead8
)

// getCRCTable returns the CRC32C (Castagnoli) table, initialised at most once.
var getCRCTable = sync.OnceValue(func() *crc32.Table { return crc32.MakeTable(crc32.Castagnoli) })

// errMalformedBatch is returned by parseWriteBatch when the binary data is
// structurally corrupt. parseLevelDBLog treats this as a non-fatal parse error
// (log and skip), while fn callback errors are propagated as-is.
var errMalformedBatch = errors.New("malformed WriteBatch")

// ldbEntry represents one key-value or deletion from a LevelDB WriteBatch.
type ldbEntry struct {
	seq         uint64
	opType      string // "write" | "delete" | "malformed"
	key         []byte
	value       []byte // nil for deletions
	parseStatus string
	parseError  string
	batchOffset int
	raw         []byte
	rawFragment []byte
	rawCurrent  []byte
	// The fields below are set only for SSTable entries. blockOffset is the
	// file offset of the data block; batchOffset is then the entry offset in
	// the decompressed block. rawValue keeps the value of an entry that does
	// not decode. evidencePartial means that entries in the block were not
	// decoded and their raw bytes are not kept.
	blockOffset     int64
	rawValue        []byte
	evidencePartial bool
}

// parseLevelDBLog reads a LevelDB WAL stream from r and calls fn for each
// WriteBatch entry. Read errors include path. The caller opens and closes the file.
func parseLevelDBLog(ctx context.Context, r io.Reader, path string, fn func(ldbEntry) error) error {
	blockBuf := make([]byte, ldbBlockSize)
	var fragment []byte // accumulates FIRST/MIDDLE fragments

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, readErr := io.ReadFull(r, blockBuf)
		if n == 0 {
			if readErr == nil || errors.Is(readErr, io.EOF) {
				break // EOF or truly empty read
			}
			return fmt.Errorf("read ldb block from %s: %w", path, readErr)
		}
		block := blockBuf[:n]

		pos := 0
		for pos+ldbHeaderSize <= len(block) {
			if err := ctx.Err(); err != nil {
				return err
			}
			recordStart := pos
			maskedCRC := binary.LittleEndian.Uint32(block[pos : pos+4])
			// length is a uint16; valid payloads always fit within one block
			// (max 32768 - 7 = 32761 bytes). Values exceeding the remaining block
			// are caught by the bounds check below.
			length := int(binary.LittleEndian.Uint16(block[pos+4 : pos+6]))
			recType := ldbRecordType(block[pos+6])
			pos += ldbHeaderSize

			if recType == ldbRecordZero {
				if maskedCRC == 0 && length == 0 && !allZeroBytes(block[recordStart:]) {
					log.Debug().Str("path", path).Int("tail_size", len(block)-recordStart).Msg("chrome: zero-type record followed by non-zero tail; emitting diagnostic")
					if err := fn(ldbEntry{
						opType:      "malformed",
						parseStatus: "zero_record_with_nonzero_tail",
						parseError:  fmt.Sprintf("zero-type padding header at block pos %d is followed by non-zero bytes", recordStart),
						batchOffset: recordStart,
						raw:         bytes.Clone(block[recordStart:]),
					}); err != nil {
						return err
					}
				}
				if maskedCRC != 0 || length != 0 {
					log.Debug().Str("path", path).Msg("chrome: zero-type record has payload/header data; emitting diagnostic")
					if err := fn(ldbEntry{
						opType:      "malformed",
						parseStatus: "zero_record_with_payload",
						parseError:  fmt.Sprintf("zero-type record has length %d and masked CRC 0x%08x at block pos %d", length, maskedCRC, recordStart),
						batchOffset: recordStart,
						raw:         bytes.Clone(block[recordStart:]),
					}); err != nil {
						return err
					}
				}
				pos = len(block)
				break // padding / zeroed tail of block — any zero-type record signals end of used data
			}

			if pos+length > len(block) {
				log.Debug().Str("path", path).Int("block_size", len(block)).Msg("chrome: record exceeds block boundary; emitting diagnostic with raw tail")
				if err := fn(ldbEntry{
					opType:      "malformed",
					parseStatus: "record_exceeds_block",
					parseError:  fmt.Sprintf("record length %d exceeds block boundary at block pos %d (block size %d)", length, recordStart, len(block)),
					batchOffset: recordStart,
					raw:         bytes.Clone(block[recordStart:]),
				}); err != nil {
					return err
				}
				pos = len(block)
				break
			}

			payload := block[pos : pos+length]
			pos += length

			// Verify CRC32C: stored value is masked; actual CRC covers [type_byte || payload].
			storedCRC := unmaskCRC(maskedCRC)
			// Fixed-size array may avoid a heap allocation compared to a
			// []byte{byte(recType)} literal, subject to escape analysis.
			recTypeBuf := [1]byte{byte(recType)}
			computed := crc32.Update(0, getCRCTable(), recTypeBuf[:])
			computed = crc32.Update(computed, getCRCTable(), payload)
			if computed != storedCRC {
				log.Debug().Str("path", path).Msg("chrome: CRC32C mismatch in WAL record; emitting diagnostic with raw bytes")
				if err := fn(ldbEntry{
					opType:      "malformed",
					parseStatus: "crc_mismatch",
					parseError:  fmt.Sprintf("stored CRC 0x%08x != computed CRC 0x%08x at block pos %d", storedCRC, computed, recordStart),
					batchOffset: recordStart,
					raw:         bytes.Clone(block[recordStart:pos]),
				}); err != nil {
					return err
				}
				if fragment != nil {
					if err := fn(ldbEntry{
						opType:      "malformed",
						parseStatus: "fragment_interrupted_by_crc_error",
						parseError:  fmt.Sprintf("in-progress fragment (%d bytes) abandoned after CRC mismatch at block pos %d", len(fragment), recordStart),
						batchOffset: recordStart,
						raw:         bytes.Clone(fragment),
					}); err != nil {
						return err
					}
					fragment = nil
				}
				continue
			}

			switch recType {
			case ldbRecordFull:
				if fragment != nil {
					log.Debug().Str("path", path).Int("accumulated_bytes", len(fragment)).Msg("chrome: FULL record interrupted in-progress fragment; emitting diagnostic")
					if err := fn(ldbEntry{
						opType:      "malformed",
						parseStatus: "interrupted_fragment",
						parseError:  "FULL record arrived while FIRST/MID fragment was being assembled",
						batchOffset: recordStart,
						raw:         bytes.Clone(fragment),
					}); err != nil {
						return err
					}
					fragment = nil
				}
				seq, declaredCount, rest, ok := extractWriteBatchHeader(payload)
				if !ok {
					log.Debug().Str("path", path).Int("payload_size", len(payload)).Msg("chrome: WriteBatch payload too short for header; emitting short_write_batch diagnostic")
					if err := fn(shortWriteBatchEntry(payload)); err != nil {
						return err
					}
					continue
				}
				if err := parseWriteBatch(seq, declaredCount, rest, fn); err != nil {
					if errors.Is(err, errMalformedBatch) {
						// already emitted as a diagnostic ldbEntry via fn; continue scanning
						log.Debug().Err(errMalformedBatch).Msg("chrome: malformed WriteBatch; continuing scan")
						continue
					}
					return err // fn callback error — propagate immediately
				}

			case ldbRecordFirst:
				if fragment != nil {
					log.Debug().Str("path", path).Int("accumulated_bytes", len(fragment)).Msg("chrome: FIRST record interrupted in-progress fragment; emitting diagnostic")
					if err := fn(ldbEntry{
						opType:      "malformed",
						parseStatus: "interrupted_fragment",
						parseError:  "FIRST record arrived while FIRST/MID fragment was being assembled",
						batchOffset: recordStart,
						raw:         bytes.Clone(fragment),
					}); err != nil {
						return err
					}
				}
				if len(payload) > ldbMaxFragmentSize {
					log.Debug().Str("path", path).Int("fragment_size", len(payload)).Int("limit", ldbMaxFragmentSize).Msg("chrome: oversized FIRST fragment; emitting diagnostic")
					if err := fn(ldbEntry{
						opType:      "malformed",
						parseStatus: "oversized_fragment",
						parseError:  fmt.Sprintf("FIRST fragment size %d exceeds limit %d", len(payload), ldbMaxFragmentSize),
						batchOffset: recordStart,
						raw:         bytes.Clone(payload),
					}); err != nil {
						return err
					}
					fragment = nil
					continue
				}
				fragment = bytes.Clone(payload)

			case ldbRecordMid:
				if fragment == nil {
					log.Debug().Str("path", path).Int("orphan_size", len(payload)).Msg("chrome: MID record without preceding FIRST; emitting diagnostic with raw bytes")
					if err := fn(ldbEntry{
						opType:      "malformed",
						parseStatus: "orphaned_fragment",
						parseError:  "MID record arrived without preceding FIRST fragment",
						batchOffset: recordStart,
						raw:         bytes.Clone(payload),
					}); err != nil {
						return err
					}
					continue
				}
				if len(fragment)+len(payload) > ldbMaxFragmentSize {
					log.Debug().Str("path", path).Int("accumulated", len(fragment)+len(payload)).Int("limit", ldbMaxFragmentSize).Msg("chrome: fragment assembly exceeds size cap; emitting diagnostic")
					if err := fn(ldbEntry{
						opType:      "malformed",
						parseStatus: "oversized_fragment",
						parseError:  fmt.Sprintf("assembled fragment size %d exceeds limit %d", len(fragment)+len(payload), ldbMaxFragmentSize),
						batchOffset: recordStart,
						rawFragment: bytes.Clone(fragment),
						rawCurrent:  bytes.Clone(payload),
					}); err != nil {
						return err
					}
					fragment = nil
					continue
				}
				fragment = append(fragment, payload...)

			case ldbRecordLast:
				if fragment == nil {
					log.Debug().Str("path", path).Int("orphan_size", len(payload)).Msg("chrome: LAST record without preceding FIRST; emitting diagnostic with raw bytes")
					if err := fn(ldbEntry{
						opType:      "malformed",
						parseStatus: "orphaned_fragment",
						parseError:  "LAST record arrived without preceding FIRST fragment",
						batchOffset: recordStart,
						raw:         bytes.Clone(payload),
					}); err != nil {
						return err
					}
					continue
				}
				if len(fragment)+len(payload) > ldbMaxFragmentSize {
					log.Debug().Str("path", path).Int("accumulated", len(fragment)+len(payload)).Int("limit", ldbMaxFragmentSize).Msg("chrome: LAST fragment assembly exceeds size cap; emitting diagnostic")
					if err := fn(ldbEntry{
						opType:      "malformed",
						parseStatus: "oversized_fragment",
						parseError:  fmt.Sprintf("LAST fragment assembled size %d exceeds limit %d", len(fragment)+len(payload), ldbMaxFragmentSize),
						batchOffset: recordStart,
						rawFragment: bytes.Clone(fragment),
						rawCurrent:  bytes.Clone(payload),
					}); err != nil {
						return err
					}
					fragment = nil
					continue
				}
				fragment = append(fragment, payload...)
				seq, declaredCount, rest, ok := extractWriteBatchHeader(fragment)
				if !ok {
					log.Debug().Str("path", path).Int("payload_size", len(fragment)).Msg("chrome: reassembled WriteBatch fragment too short for header; emitting short_write_batch diagnostic")
					if err := fn(shortWriteBatchEntry(fragment)); err != nil {
						return err
					}
					fragment = nil
					continue
				}
				if err := parseWriteBatch(seq, declaredCount, rest, fn); err != nil {
					if errors.Is(err, errMalformedBatch) {
						// already emitted as a diagnostic ldbEntry via fn; continue scanning
						log.Debug().Err(errMalformedBatch).Msg("chrome: malformed WriteBatch; continuing scan")
						fragment = nil
						continue
					}
					return err // fn callback error — propagate immediately
				}
				fragment = nil

			default:
				log.Debug().Str("path", path).Int("payload_size", len(payload)).Msg("chrome: unknown WAL record type; emitting diagnostic with raw bytes")
				if err := fn(ldbEntry{
					opType:      "malformed",
					parseStatus: "unknown_record_type",
					parseError:  fmt.Sprintf("unknown WAL record type %d at block pos %d", recType, recordStart),
					batchOffset: recordStart,
					raw:         bytes.Clone(payload),
				}); err != nil {
					return err
				}
			}
		}

		if pos < len(block) && !allZeroBytes(block[pos:]) {
			log.Debug().Str("path", path).Int("trailer_size", len(block)-pos).Msg("chrome: trailing partial record header; emitting diagnostic with raw bytes")
			if err := fn(ldbEntry{
				opType:      "malformed",
				parseStatus: "trailing_partial_header",
				parseError:  fmt.Sprintf("trailing %d byte partial WAL record header at block pos %d", len(block)-pos, pos),
				batchOffset: pos,
				raw:         bytes.Clone(block[pos:]),
			}); err != nil {
				return err
			}
		}

		// A partial block (n < ldbBlockSize) means end-of-file: io.ReadFull returns
		// io.ErrUnexpectedEOF for partial reads, which is normal here.
		// Any other non-nil readErr on a partial block is a real I/O failure.
		if n < ldbBlockSize {
			if readErr != nil && !errors.Is(readErr, io.ErrUnexpectedEOF) {
				return fmt.Errorf("read ldb block from %s: %w", path, readErr)
			}
			break
		}
		if readErr != nil {
			return fmt.Errorf("read ldb block from %s: %w", path, readErr)
		}
	}

	if fragment != nil {
		log.Debug().Str("path", path).Int("accumulated_bytes", len(fragment)).Msg("chrome: EOF with unterminated fragment; emitting diagnostic")
		if err := fn(ldbEntry{
			opType:      "malformed",
			parseStatus: "unterminated_fragment",
			parseError:  "EOF before LAST fragment",
			raw:         bytes.Clone(fragment),
		}); err != nil {
			return err
		}
	}

	return nil
}

func allZeroBytes(data []byte) bool {
	for _, b := range data {
		if b != 0 {
			return false
		}
	}
	return true
}

func shortWriteBatchEntry(payload []byte) ldbEntry {
	return ldbEntry{
		opType:      "malformed",
		parseStatus: "short_write_batch",
		parseError:  fmt.Sprintf("WriteBatch payload is %d bytes; header requires 12 bytes", len(payload)),
		batchOffset: 0,
		raw:         bytes.Clone(payload),
	}
}

// unmaskCRC reverses the LevelDB CRC mask applied before storage.
// LevelDB source: util/crc32c.h — kMaskDelta = ldbCRCMaskDelta.
// Mask(crc) = ((crc >> 15) | (crc << 17)) + kMaskDelta
// Therefore Unmask(m) = rotate_right_17(m - kMaskDelta).
func unmaskCRC(masked uint32) uint32 {
	rot := masked - ldbCRCMaskDelta
	return (rot >> 17) | (rot << 15)
}

// extractWriteBatchHeader reads the 12-byte WriteBatch header (seq + count) and
// returns the sequence number, declared entry count, and remaining payload bytes.
func extractWriteBatchHeader(payload []byte) (seq uint64, declaredCount uint32, rest []byte, ok bool) {
	if len(payload) < 12 {
		return 0, 0, nil, false
	}
	seq = binary.LittleEndian.Uint64(payload[0:8])
	declaredCount = binary.LittleEndian.Uint32(payload[8:12])
	return seq, declaredCount, payload[12:], true
}

// readVarBytes reads a varint-length-prefixed byte slice from data starting at pos.
// Returns the slice, the new position after the slice, and any structural error
// wrapped in errMalformedBatch. Guards against uint64→int narrowing overflow.
func readVarBytes(data []byte, pos int, desc string) ([]byte, int, error) {
	startPos := pos
	length, n, err := readVarint(data[pos:])
	if err != nil {
		return nil, pos, fmt.Errorf("%w: read %s length varint at offset %d: %w", errMalformedBatch, desc, startPos, err)
	}
	pos += n
	// Guard against uint64→int narrowing overflow and unreasonably large records.
	if length > ldbMaxFieldSize {
		return nil, pos, fmt.Errorf("%w: %s length %d exceeds maximum at offset %d", errMalformedBatch, desc, length, startPos)
	}
	if pos+int(length) > len(data) {
		return nil, pos, fmt.Errorf("%w: %s length %d exceeds batch data at offset %d", errMalformedBatch, desc, length, startPos)
	}
	return data[pos : pos+int(length)], pos + int(length), nil
}

// parseWriteBatch iterates key-value entries in a WriteBatch payload (after the
// 12-byte header). Structural parse errors emit one diagnostic entry with the
// remaining raw bytes, then stop that batch because safe resynchronization is
// not available. fn callback errors are returned as-is.
func parseWriteBatch(seq uint64, declaredCount uint32, data []byte, fn func(ldbEntry) error) error {
	pos := 0
	var parsedEntries uint32
	for pos < len(data) {
		entryOffset := pos
		opByte := data[pos]
		pos++

		switch opByte {
		case ldbOpValue:
			key, newPos, err := readVarBytes(data, pos, "key")
			if err != nil {
				return emitMalformedWriteBatch(seq, data, entryOffset, err, fn)
			}
			pos = newPos
			val, newPos, err := readVarBytes(data, pos, "value")
			if err != nil {
				return emitMalformedWriteBatch(seq, data, entryOffset, err, fn)
			}
			pos = newPos
			if err := fn(ldbEntry{seq: seq, opType: "write", key: bytes.Clone(key), value: bytes.Clone(val)}); err != nil {
				return err // callback error — propagate as-is
			}
			parsedEntries++

		case ldbOpDeletion:
			// Note: ldbOpDeletion == 0x00, which also matches zero-padding bytes
			// that can appear at the tail of a WriteBatch payload. A spurious 0x00
			// would produce a zero-length key varint (length=0) and an empty key.
			// Surface this as a diagnostic entry instead of treating it as a real
			// tombstone or dropping it without trace.
			key, newPos, err := readVarBytes(data, pos, "key")
			if err != nil {
				return emitMalformedWriteBatch(seq, data, entryOffset, err, fn)
			}
			pos = newPos
			if len(key) == 0 {
				log.Debug().Msg("chrome: empty deletion key in WriteBatch; possible padding — emitting empty_key_deletion diagnostic")
				if err := fn(ldbEntry{
					seq:         seq,
					opType:      "malformed",
					parseStatus: "empty_key_deletion",
					parseError:  "empty LevelDB deletion key; possible WriteBatch padding",
					batchOffset: entryOffset,
					raw:         bytes.Clone(data[entryOffset:pos]),
				}); err != nil {
					return err
				}
				parsedEntries++
				continue
			}
			if err := fn(ldbEntry{seq: seq, opType: "delete", key: bytes.Clone(key)}); err != nil {
				return err // callback error — propagate as-is
			}
			parsedEntries++

		default:
			err := fmt.Errorf("%w: unknown op byte 0x%02x at offset %d", errMalformedBatch, opByte, entryOffset)
			return emitMalformedWriteBatch(seq, data, entryOffset, err, fn)
		}
	}
	if parsedEntries != declaredCount {
		if err := fn(ldbEntry{
			seq:         seq,
			opType:      "malformed",
			parseStatus: "write_batch_count_mismatch",
			parseError:  fmt.Sprintf("WriteBatch declared %d entries but parsed %d", declaredCount, parsedEntries),
			batchOffset: len(data),
			raw:         bytes.Clone(data),
		}); err != nil {
			return err // fn callback error — propagate
		}
		return errMalformedBatch // structural error — callers can continue scanning
	}
	return nil
}

func emitMalformedWriteBatch(seq uint64, data []byte, offset int, err error, fn func(ldbEntry) error) error {
	if offset < 0 || offset > len(data) {
		offset = len(data)
	}
	if fnErr := fn(ldbEntry{
		seq:         seq,
		opType:      "malformed",
		parseStatus: "malformed_write_batch",
		parseError:  err.Error(),
		batchOffset: offset,
		raw:         bytes.Clone(data[offset:]),
	}); fnErr != nil {
		return fnErr
	}
	return errMalformedBatch
}
