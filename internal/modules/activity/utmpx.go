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
	"maps"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/sysretry"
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

// utmpxStats holds the run state that the status record reports.
type utmpxStats struct {
	st             *collection.Status
	signatureValid *bool
}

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

func (m utmpxModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	envelope := newUtmpxEnvelope(run)
	// The status Collected and EventTime are the snapshot start, the same
	// Collected value as every other record of the module.
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      utmpxName,
		Category:    utmpxCategory,
		Hostname:    envelope.hostname,
		CollectedAt: envelope.collectedAt,
	}, fn)
	st.Add("artifacts_excluded", 0)
	st.Add("entries_unparsed_count", 0)
	st.Add("entries_skipped", 0)
	stats := &utmpxStats{st: st}
	err := m.collect(ctx, envelope, stats)
	if stats.signatureValid != nil {
		st.Set("signature_valid", *stats.signatureValid)
	}
	return st.Finish(ctx, err)
}

func (m utmpxModule) root() string {
	if m.fixtureRoot != "" {
		return m.fixtureRoot
	}
	return "/"
}

// emitUtmpxSourceError records a whole-file failure (R1). The file path is
// the source_errors key (R3).
func emitUtmpxSourceError(stats *utmpxStats, path, stage string, err error) error {
	return stats.st.SourceFailure(path, path, stage, err)
}

func (m utmpxModule) collect(ctx context.Context, envelope utmpxEnvelope, stats *utmpxStats) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	path := filepath.Join(m.root(), utmpxSourcePath)
	// /private/var/run is root-owned, so a no-follow open of the final
	// component is the ACQ-2 check for this known path.
	fd, err := sysretry.Open(ctx, path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			stats.st.Add("artifacts_excluded", 1)
			log.Debug().Str("path", path).Msg("utmpx: the file is not there")
			return nil
		}
		if errors.Is(err, unix.ELOOP) {
			// Kangal does not follow the symbolic link. The error text keeps
			// the link target as evidence.
			if target, linkErr := os.Readlink(path); linkErr == nil {
				err = fmt.Errorf("%w (symbolic link to %q)", err, target)
			}
		}
		return emitUtmpxSourceError(stats, path, "open", err)
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()

	var st unix.Stat_t
	if err := sysretry.Fstat(ctx, fd, &st); err != nil {
		return emitUtmpxSourceError(stats, path, "fstat", err)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return emitUtmpxSourceError(stats, path, "fstat",
			fmt.Errorf("not a regular file (mode %#o)", uint32(st.Mode)))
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
	// The file object describes the descriptor that Kangal read (ACQ-2).
	options := collection.FileObjectOptions{}
	if readErr == nil {
		options.SHA1 = hex.EncodeToString(sum)
	}
	fileData := map[string]any{
		"file_original_length": total,
		"file":                 collection.FileObject(path, collection.FileSourceFstat, utmpxFileMetadata(&st), options),
	}
	if total > maxUtmpxFileBytes {
		fileData["file_truncated"] = true
		// entries_skipped counts the slots past the limit, so the status
		// is partial.
		stats.st.Set("file_truncated", true)
	}

	if err := m.emitEntries(ctx, envelope, stats, path, content, total, fileData); err != nil {
		return err
	}
	if readErr != nil {
		return emitUtmpxSourceError(stats, path, "read", readErr)
	}
	log.Debug().Str("path", path).Msg("utmpx: collected records")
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
func (m utmpxModule) emitEntries(ctx context.Context, envelope utmpxEnvelope, stats *utmpxStats, path string, content []byte, total int64, fileData map[string]any) error {
	whole := len(content) / utmpxEntryBytes
	fileSlots := int((total + utmpxEntryBytes - 1) / utmpxEntryBytes)
	emitted := 0
	defer func() {
		if skipped := fileSlots - emitted; skipped > 0 && total > 0 {
			stats.st.Add("entries_skipped", skipped)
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
		if err := stats.st.Emit(rec); err != nil {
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
		if file, ok := v.(map[string]any); ok {
			// Each record has its own copy of the file object, so a
			// consumer that changes one record does not change the others.
			v = maps.Clone(file)
		}
		data[k] = v
	}
	// A slot that Kangal cannot decode keeps all its raw bytes in
	// entry_base64, so it is a neutral count and does not set partial (R4).
	if len(raw) < utmpxEntryBytes {
		stats.st.Add("entries_unparsed_count", 1)
		data["parse_error"] = fmt.Sprintf("the last %d bytes of the file are less than one %d-byte utmpx entry", len(raw), utmpxEntryBytes)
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
			stats.st.Add("entries_unparsed_count", 1)
			data["parse_error"] = "slot 0 is not the utmpx-1.00 SIGNATURE entry. The decoded fields can be incorrect for this file layout"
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

// utmpxFileMetadata returns the metadata of an fstat result for the shared
// file object. The Darwin write generation and the vnode type do not come
// from a stat; the object type comes from the mode.
func utmpxFileMetadata(st *unix.Stat_t) collection.FilesystemMetadata {
	identity := collection.FileIdentity{
		Device: uint64(st.Dev), Inode: st.Ino, Generation: st.Gen, Mode: uint32(st.Mode),
		LinkCount: uint64(st.Nlink), UID: st.Uid, GID: st.Gid, Size: st.Size, Flags: st.Flags,
		ATimeSec: st.Atim.Sec, ATimeNsec: st.Atim.Nsec,
		MTimeSec: st.Mtim.Sec, MTimeNsec: st.Mtim.Nsec,
		CTimeSec: st.Ctim.Sec, CTimeNsec: st.Ctim.Nsec,
		BTimeSec: st.Btim.Sec, BTimeNsec: st.Btim.Nsec,
	}
	available := collection.FilesystemMetadataDevice | collection.FilesystemMetadataInode |
		collection.FilesystemMetadataStatGeneration | collection.FilesystemMetadataAccessMask |
		collection.FilesystemMetadataMode | collection.FilesystemMetadataLinkCount |
		collection.FilesystemMetadataUID | collection.FilesystemMetadataGID |
		collection.FilesystemMetadataLogicalSize | collection.FilesystemMetadataFlags |
		collection.FilesystemMetadataAccessTime | collection.FilesystemMetadataModificationTime |
		collection.FilesystemMetadataChangeTime | collection.FilesystemMetadataBirthTime
	// The source is set and the write generation is not available, so the
	// constructor cannot fail.
	metadata, _ := collection.NewFilesystemMetadata(collection.FileSourceFstat, identity, 0, 0, available)
	return metadata
}
