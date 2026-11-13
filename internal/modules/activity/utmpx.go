// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package activity holds modules that collect user activity evidence.
package activity

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	utmpxName     = "utmpx"
	utmpxCategory = "activity"
	// utmpxSourcePath is the canonical /private form of _PATH_UTMPX.
	utmpxSourcePath = "/private/var/run/utmpx"
	utmpxSignature  = "utmpx-1.00"
	utmpxEntryBytes = 628 // on-disk struct utmpx (32-bit timeval), not a limit

	maxUtmpxFileBytes  = 8 << 20 // BOUNDS: bytes read to parse one artifact file
	maxUtmpxEntryCount = 4096    // BOUNDS: items per artifact
)

// On-disk field offsets of one utmpx entry (little-endian), from <utmpx.h>
// with the 32-bit timeval the file uses.
const (
	utmpxUserOffset     = 0
	utmpxIDOffset       = 256
	utmpxLineOffset     = 260
	utmpxPIDOffset      = 292
	utmpxTypeOffset     = 296
	utmpxAlignOffset    = 298
	utmpxSecOffset      = 300
	utmpxUsecOffset     = 304
	utmpxHostOffset     = 308
	utmpxReservedOffset = 564
)

// utmpxTypeLabels maps ut_type codes to their <utmpx.h> names.
var utmpxTypeLabels = map[int16]string{
	0:  "EMPTY",
	1:  "RUN_LVL",
	2:  "BOOT_TIME",
	3:  "OLD_TIME",
	4:  "NEW_TIME",
	5:  "INIT_PROCESS",
	6:  "LOGIN_PROCESS",
	7:  "USER_PROCESS",
	8:  "DEAD_PROCESS",
	9:  "ACCOUNTING",
	10: "SIGNATURE",
	11: "SHUTDOWN_TIME",
}

type utmpxModule struct {
	fixtureRoot string // ACQ-8 test seam set only by tests; "" reads from "/"
	// readFile is an ACQ-8 test seam set only by tests; nil uses readUtmpxFile.
	readFile func(context.Context, io.Reader) ([]byte, int64, []byte, error)
}

var _ registry.Module = utmpxModule{}

func (m utmpxModule) Name() string { return utmpxName }
func (m utmpxModule) Description() string {
	return "Login, session and boot entries from the macOS utmpx file (/var/run/utmpx)"
}
func (m utmpxModule) Category() string { return utmpxCategory }

// Plan declares no shared resource: the module reads one known file.
func (m utmpxModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{}
}

func init() { registry.Register(utmpxModule{}) }

type utmpxStats struct {
	recordsEmitted   int
	artifactsSkipped int
	parseErrors      int
	entriesSkipped   int
	signatureValid   *bool
	fileTruncated    bool
	partial          bool
	sourceErrors     map[string]string
}

type utmpxCallbackError struct{ err error }

func (e utmpxCallbackError) Error() string { return e.err.Error() }
func (e utmpxCallbackError) Unwrap() error { return e.err }

type utmpxEnvelope struct {
	hostname    string
	collectedAt time.Time
}

func newUtmpxEnvelope(run *collection.Run) utmpxEnvelope {
	snapshot := run.Snapshot()
	return utmpxEnvelope{hostname: snapshot.Hostname(), collectedAt: snapshot.StartedAt().UTC()}
}

func newUtmpxRecord(envelope utmpxEnvelope, sourcePath string, eventTime time.Time, eventTimeDesc string, data map[string]any) types.Record {
	return types.Record{
		Module:        utmpxName,
		Category:      utmpxCategory,
		Hostname:      envelope.hostname,
		Username:      "", // ut_user is a login name, not a directory-service account (DEC-RISK-03)
		Collected:     envelope.collectedAt,
		EventTime:     eventTime.UTC(),
		EventTimeDesc: eventTimeDesc,
		SourcePath:    sourcePath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

func emitUtmpx(fn func(types.Record) error, stats *utmpxStats, rec types.Record) error {
	if err := fn(rec); err != nil {
		return utmpxCallbackError{err: err}
	}
	stats.recordsEmitted++
	return nil
}

func (m utmpxModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	envelope := newUtmpxEnvelope(run)
	stats := &utmpxStats{sourceErrors: map[string]string{}}
	err := m.collect(ctx, envelope, stats, fn)
	return finalizeUtmpx(ctx, fn, envelope, stats, err)
}

func (m utmpxModule) root() string {
	if m.fixtureRoot != "" {
		return m.fixtureRoot
	}
	return "/"
}

func finalizeUtmpx(ctx context.Context, fn func(types.Record) error, envelope utmpxEnvelope, stats *utmpxStats, err error) error {
	var callbackErr utmpxCallbackError
	if errors.As(err, &callbackErr) {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		return callbackErr.err
	}
	termination := "completed"
	switch {
	case ctx.Err() != nil:
		termination = "cancelled"
	case err != nil:
		termination = "failed"
	}
	data := map[string]any{
		"record_kind":       "collection_status",
		"termination":       termination,
		"partial":           stats.partial || termination != "completed",
		"records_emitted":   stats.recordsEmitted,
		"artifacts_skipped": stats.artifactsSkipped,
		"parse_errors":      stats.parseErrors,
		"entries_skipped":   stats.entriesSkipped,
	}
	if stats.signatureValid != nil {
		data["signature_valid"] = *stats.signatureValid
	}
	if stats.fileTruncated {
		data["file_truncated"] = true
	}
	if len(stats.sourceErrors) > 0 {
		data["source_errors"] = stats.sourceErrors
	}
	status := newUtmpxRecord(envelope, "", envelope.collectedAt, "collection_time (status record)", data)
	if emitErr := fn(status); emitErr != nil {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		return fmt.Errorf("write collection status: %w", emitErr)
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return err
}

// emitUtmpxSourceError records a whole-file failure (OUT-7).
func emitUtmpxSourceError(envelope utmpxEnvelope, stats *utmpxStats, fn func(types.Record) error, path string, err error, extra map[string]any) error {
	stats.partial = true
	stats.sourceErrors[utmpxName] = err.Error()
	data := map[string]any{
		"record_kind": "collection_error",
		"source":      utmpxName,
		"path":        path,
		"error":       err.Error(),
	}
	for k, v := range extra {
		data[k] = v
	}
	return emitUtmpx(fn, stats, newUtmpxRecord(envelope, path, envelope.collectedAt, "collection_time (source error)", data))
}

func (m utmpxModule) collect(ctx context.Context, envelope utmpxEnvelope, stats *utmpxStats, fn func(types.Record) error) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	path := filepath.Join(m.root(), utmpxSourcePath)
	// /private/var/run is root-owned, so a no-follow open of the final
	// component is the ACQ-2 check for this known path.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			stats.artifactsSkipped++
			log.Debug().Str("path", path).Msg("utmpx: the file is not there")
			return nil
		}
		var extra map[string]any
		if errors.Is(err, unix.ELOOP) {
			if target, linkErr := os.Readlink(path); linkErr == nil {
				extra = map[string]any{"symlink_target": target}
			}
		}
		return emitUtmpxSourceError(envelope, stats, fn, path, fmt.Errorf("open: %w", err), extra)
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return emitUtmpxSourceError(envelope, stats, fn, path, fmt.Errorf("fstat: %w", err), nil)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return emitUtmpxSourceError(envelope, stats, fn, path,
			fmt.Errorf("not a regular file (mode %#o)", uint32(st.Mode)), nil)
	}

	readFile := m.readFile
	if readFile == nil {
		readFile = readUtmpxFile
	}
	content, total, sum, readErr := readFile(ctx, file)
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if readErr != nil && st.Size > total {
		// The read stopped early: the file length from fstat is the length
		// to report, and its unread slots count in entries_skipped.
		total = st.Size
	}
	fileData := map[string]any{
		"file_original_length": total,
		"file_device":          int64(st.Dev),
		"file_inode":           st.Ino,
		"file_uid":             st.Uid,
		"file_gid":             st.Gid,
		"file_mode":            fmt.Sprintf("%#o", uint32(st.Mode)),
		"file_modified_time":   time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC().Format(time.RFC3339Nano),
		"file_modified_raw":    st.Mtim.Sec*int64(time.Second) + st.Mtim.Nsec,
	}
	if readErr == nil {
		fileData["file_sha1"] = hex.EncodeToString(sum)
	}
	if total > maxUtmpxFileBytes {
		fileData["file_truncated"] = true
		stats.fileTruncated = true
		stats.partial = true
	}

	if err := m.emitEntries(ctx, envelope, stats, fn, path, content, total, fileData); err != nil {
		return err
	}
	if readErr != nil {
		return emitUtmpxSourceError(envelope, stats, fn, path, fmt.Errorf("read: %w", readErr), nil)
	}
	log.Debug().Int("records_emitted", stats.recordsEmitted).Msg("utmpx: collected records")
	return nil
}

// readUtmpxFile retains at most the parse limit and hashes the whole file,
// checking ctx between reads (ACQ-8). It returns the retained bytes, the file
// length read, and the SHA-1 of every byte read.
func readUtmpxFile(ctx context.Context, file io.Reader) ([]byte, int64, []byte, error) {
	hasher := sha1.New()
	var content []byte
	var total int64
	buf := make([]byte, 64<<10) // read buffer, not a limit
	for {
		if ctx.Err() != nil {
			return content, total, nil, context.Cause(ctx)
		}
		n, err := file.Read(buf)
		if n > 0 {
			hasher.Write(buf[:n])
			if keep := maxUtmpxFileBytes - len(content); keep > 0 {
				content = append(content, buf[:min(n, keep)]...)
			}
			total += int64(n)
		}
		if errors.Is(err, io.EOF) {
			return content, total, hasher.Sum(nil), nil
		}
		if err != nil {
			return content, total, nil, err
		}
	}
}

// emitEntries emits each retained slot. total is the whole file length, so
// entries_skipped counts every slot not emitted, including slots past the
// retained prefix (BOUNDS).
func (m utmpxModule) emitEntries(ctx context.Context, envelope utmpxEnvelope, stats *utmpxStats, fn func(types.Record) error, path string, content []byte, total int64, fileData map[string]any) error {
	whole := len(content) / utmpxEntryBytes
	fileSlots := int((total + utmpxEntryBytes - 1) / utmpxEntryBytes)
	emitted := 0
	defer func() {
		if skipped := fileSlots - emitted; skipped > 0 && total > 0 {
			stats.entriesSkipped += skipped
			stats.partial = true
		}
	}()
	for index := 0; index*utmpxEntryBytes < len(content); index++ {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if index >= maxUtmpxEntryCount {
			break
		}
		offset := index * utmpxEntryBytes
		end := min(offset+utmpxEntryBytes, len(content))
		rec := decodeUtmpxEntry(envelope, stats, path, index, offset, content[offset:end], fileData)
		emitted++
		if err := emitUtmpx(fn, stats, rec); err != nil {
			return err
		}
	}
	if whole == 0 {
		invalid := false
		stats.signatureValid = &invalid
	}
	return nil
}

func decodeUtmpxEntry(envelope utmpxEnvelope, stats *utmpxStats, path string, index, offset int, raw []byte, fileData map[string]any) types.Record {
	sum := sha1.Sum(raw)
	data := map[string]any{
		"record_kind":           "utmpx_entry",
		"source_path":           path,
		"entry_index":           index,
		"entry_offset":          offset,
		"entry_base64":          base64.StdEncoding.EncodeToString(raw),
		"entry_sha1":            hex.EncodeToString(sum[:]),
		"entry_original_length": len(raw),
	}
	for k, v := range fileData {
		data[k] = v
	}
	if len(raw) < utmpxEntryBytes {
		stats.parseErrors++
		stats.partial = true
		data["parse_error"] = fmt.Sprintf("the last %d bytes of the file are less than one %d-byte utmpx entry", len(raw), utmpxEntryBytes)
		data["evidence_partial"] = true
		return newUtmpxRecord(envelope, path, envelope.collectedAt, "collection_time (Kangal did not decode this slot because it is not full)", data)
	}

	user := addUtmpxText(data, "user", raw[utmpxUserOffset:utmpxIDOffset])
	// ut_id is 4 raw bytes (for example "/\x00\x01\x01" for console): always
	// keep them, plus the printable text before the first NUL.
	id := raw[utmpxIDOffset:utmpxLineOffset]
	data["id_base64"] = base64.StdEncoding.EncodeToString(id)
	if text, _, _ := bytes.Cut(id, []byte{0}); utf8.Valid(text) {
		data["id"] = string(text)
	}
	addUtmpxText(data, "line", raw[utmpxLineOffset:utmpxPIDOffset])
	addUtmpxText(data, "host", raw[utmpxHostOffset:utmpxReservedOffset])
	data["pid"] = int32(binary.LittleEndian.Uint32(raw[utmpxPIDOffset:]))
	utType := int16(binary.LittleEndian.Uint16(raw[utmpxTypeOffset:]))
	data["ut_type"] = utType
	if label, ok := utmpxTypeLabels[utType]; ok {
		data["ut_type_label"] = label
	} else {
		data["ut_type_label"] = "unknown"
	}
	addUtmpxResidue(data, "alignment_padding", raw[utmpxAlignOffset:utmpxSecOffset])
	addUtmpxResidue(data, "reserved", raw[utmpxReservedOffset:])

	if index == 0 {
		valid := utType == 10 && user == utmpxSignature
		stats.signatureValid = &valid
		if !valid {
			stats.parseErrors++
			stats.partial = true
			data["parse_error"] = "slot 0 is not the utmpx-1.00 SIGNATURE entry. The decoded fields can be incorrect for this file layout"
			data["evidence_partial"] = true
		}
	}

	sec := int32(binary.LittleEndian.Uint32(raw[utmpxSecOffset:]))
	usec := int32(binary.LittleEndian.Uint32(raw[utmpxUsecOffset:]))
	data["entry_time_raw"] = sec
	data["entry_time_usec_raw"] = usec
	if sec == 0 && usec == 0 {
		return newUtmpxRecord(envelope, path, envelope.collectedAt, "collection_time (the entry has no time value)", data)
	}
	if usec < 0 || usec > 999999 {
		data["entry_time_error"] = "out of range"
		return newUtmpxRecord(envelope, path, envelope.collectedAt, "collection_time (the entry time value is out of range)", data)
	}
	eventTime := time.Unix(int64(sec), int64(usec)*int64(time.Microsecond)).UTC()
	data["entry_time"] = eventTime.Format(time.RFC3339Nano)
	return newUtmpxRecord(envelope, path, eventTime,
		"utmpx ut_tv: the last time when a program wrote this slot (login for USER_PROCESS, logout for DEAD_PROCESS, boot for BOOT_TIME)", data)
}

// addUtmpxText emits the NUL-terminated text of a fixed char field as
// <name> (valid UTF-8) or <name>_base64, and the bytes from the terminator
// on, when any is non-zero, as <name>_residue_base64. It returns the text.
func addUtmpxText(data map[string]any, name string, field []byte) string {
	text := field
	if i := bytes.IndexByte(field, 0); i >= 0 {
		text = field[:i]
		addUtmpxResidue(data, name+"_residue", field[i:])
	}
	if utf8.Valid(text) {
		data[name] = string(text)
		return string(text)
	}
	data[name+"_base64"] = base64.StdEncoding.EncodeToString(text)
	return ""
}

// addUtmpxResidue keeps bytes that should be zero when any is non-zero.
func addUtmpxResidue(data map[string]any, name string, field []byte) {
	for _, b := range field {
		if b != 0 {
			data[name+"_base64"] = base64.StdEncoding.EncodeToString(field)
			return
		}
	}
}
