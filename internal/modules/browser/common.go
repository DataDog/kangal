// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package browser provides shared utilities for browser artifact collection modules.
package browser

import (
	"context"
	"crypto/sha1"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

// --- File Operations ---

// OpenRegularNoFollow opens path for reading without following a final
// symbolic link (R18). O_NONBLOCK stops the open from waiting on a FIFO. The
// open file must be a regular file and must be the file that Lstat saw before
// the open.
//
// A symbolic link or another entry that is not a regular file (a FIFO, a
// device or a socket) is not opened. The error then names the entry type,
// and for a link it also names the link target.
func OpenRegularNoFollow(path string) (*os.File, os.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 {
		target, linkErr := os.Readlink(path)
		if linkErr != nil {
			return nil, before, &os.PathError{Op: "open", Path: path, Err: fmt.Errorf("a symbolic link is not followed (readlink: %w)", linkErr)}
		}
		return nil, before, &os.PathError{Op: "open", Path: path, Err: fmt.Errorf("a symbolic link to %q is not followed", target)}
	}
	if !before.Mode().IsRegular() {
		return nil, before, &os.PathError{Op: "open", Path: path, Err: fmt.Errorf("not a regular file (mode %s)", before.Mode())}
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, &os.PathError{Op: "open", Path: path, Err: fmt.Errorf("not a regular file (mode %s)", fi.Mode())}
	}
	if !os.SameFile(before, fi) {
		_ = f.Close()
		return nil, nil, &os.PathError{Op: "open", Path: path, Err: errors.New("the file changed between lstat and open")}
	}
	return f, fi, nil
}

// TruncatedError reports a file that is larger than the read limit. Raw
// keeps all the bytes that Kangal read, which is the first Limit bytes of
// the file (R16). Size is the file size, or the number of bytes seen when
// the file grew while Kangal read it.
type TruncatedError struct {
	Path  string
	Raw   []byte
	Size  int64
	Limit int64
}

func (e *TruncatedError) Error() string {
	return fmt.Sprintf("%s: the file is larger than the read limit of %d bytes; Kangal kept the first %d bytes", e.Path, e.Limit, len(e.Raw))
}

// ReadRegularNoFollow reads the regular file at path through
// OpenRegularNoFollow (R18). It reads at most limit bytes (BOUNDS). When the
// file is larger, it returns the first limit bytes and a *TruncatedError
// that keeps them.
func ReadRegularNoFollow(path string, limit int64) ([]byte, os.FileInfo, error) {
	f, fi, err := OpenRegularNoFollow(path)
	if err != nil {
		return nil, fi, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return raw, fi, err
	}
	if int64(len(raw)) > limit {
		size := max(fi.Size(), int64(len(raw)))
		raw = raw[:limit]
		return raw, fi, &TruncatedError{Path: path, Raw: raw, Size: size, Limit: limit}
	}
	return raw, fi, nil
}

// AddTruncatedBytes keeps the bytes of a file that is larger than the read
// limit on data (R16, R11). It writes <field>_base64, <field>_sha1 and
// <field>_original_length for the bytes that Kangal read, as
// AddUnparsedBytes does. It also writes <field>_file_size,
// <field>_truncated, skip_reason and evidence_partial.
func AddTruncatedBytes(data map[string]any, field string, te *TruncatedError) {
	AddUnparsedBytes(data, field, te.Raw, nil)
	data[field+"_file_size"] = te.Size
	data[field+"_truncated"] = true
	data["skip_reason"] = fmt.Sprintf("the file is larger than the read limit of %d bytes", te.Limit)
	data["evidence_partial"] = true
}

// QuoteIdentifier quotes name as a SQLite identifier. It puts name in
// double quotes and doubles each double quote in it. Use it for every
// table or column name in SQL text, also for names that come from the
// database.
func QuoteIdentifier(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// CopyFile copies the regular file src to the new file dst and syncs dst.
// It does not follow a symbolic link at src, and it does not overwrite an
// existing dst (R18).
func CopyFile(src, dst string) error {
	in, _, err := OpenRegularNoFollow(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}

// SidecarCopyError is one SQLite sidecar file (-wal, -shm or -journal)
// that Kangal could not copy. Without it, SQLite can miss rows.
type SidecarCopyError struct {
	Path string
	Err  error
}

func (e SidecarCopyError) Error() string { return e.Path + ": " + e.Err.Error() }

// CopyDBWithSidecars copies a SQLite database and its -wal, -shm and
// -journal sidecars into a new temporary directory. The prefix names the
// directory (for example "kangal_chrome_history"). It returns the path of
// the copy, a cleanup function that removes the directory, and one
// SidecarCopyError for each sidecar that exists but did not copy. An absent
// sidecar is not an error.
func CopyDBWithSidecars(srcPath, prefix string) (string, func(), []SidecarCopyError, error) {
	tmpDir, err := os.MkdirTemp("", prefix+"_*")
	if err != nil {
		return "", func() {}, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }
	tmpPath := filepath.Join(tmpDir, "copy.db")

	if err := CopyFile(srcPath, tmpPath); err != nil {
		cleanup()
		return "", func() {}, nil, err
	}

	var sidecarErrs []SidecarCopyError
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		sidecarSrc := srcPath + suffix
		if _, err := os.Lstat(sidecarSrc); err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				sidecarErrs = append(sidecarErrs, SidecarCopyError{Path: sidecarSrc, Err: err})
			}
			continue
		}
		if err := CopyFile(sidecarSrc, tmpPath+suffix); err != nil {
			log.Debug().Err(err).Str("file", sidecarSrc).Msg("browser: failed copying sidecar")
			_ = os.Remove(tmpPath + suffix)
			sidecarErrs = append(sidecarErrs, SidecarCopyError{Path: sidecarSrc, Err: err})
			continue
		}
		log.Debug().Str("file", sidecarSrc).Msg("browser: copied sidecar")
	}
	return tmpPath, cleanup, sidecarErrs, nil
}

// SidecarCopyErrorsCounter counts the SQLite sidecar files that did not
// copy. Each one also becomes an issue of kind sidecar_copy.
const SidecarCopyErrorsCounter = "sidecar_copy_errors"

// RecordSidecarCopyErrors adds each sidecar that did not copy to the
// sidecar_copy_errors counter and to the issues (kind sidecar_copy). Both
// set partial, because SQLite can miss rows without the sidecar.
func RecordSidecarCopyErrors(st *collection.Status, errs []SidecarCopyError) {
	for _, e := range errs {
		st.Add(SidecarCopyErrorsCounter, 1)
		st.Issue(collection.Issue{Kind: "sidecar_copy", Path: e.Path, Error: e.Err.Error()})
	}
}

// --- Raw Bytes ---

// UnparsedError reports bytes that Kangal read but could not decode. Raw
// keeps all the bytes, so that the caller can keep them on the item record
// (R16).
type UnparsedError struct {
	Raw []byte
	Err error
}

func (e *UnparsedError) Error() string { return e.Err.Error() }
func (e *UnparsedError) Unwrap() error { return e.Err }

// AddUnparsedBytes keeps raw on data as <field>_base64, <field>_sha1 and
// <field>_original_length, and keeps the decode error as parse_error (R16).
// The output writer splits a record that is too large into chunks.
func AddUnparsedBytes(data map[string]any, field string, raw []byte, parseErr error) {
	sum := sha1.Sum(raw)
	data[field+"_base64"] = base64.StdEncoding.EncodeToString(raw)
	data[field+"_sha1"] = hex.EncodeToString(sum[:])
	data[field+"_original_length"] = len(raw)
	if parseErr != nil {
		data["parse_error"] = parseErr.Error()
	}
}

// --- SQLite Utilities ---

// ColumnInfo holds metadata about a database column.
type ColumnInfo struct {
	Name   string
	DBType string
}

// GetTableColumns uses PRAGMA table_info to get all column metadata for a table.
func GetTableColumns(ctx context.Context, db *sql.DB, tableName string) ([]ColumnInfo, error) {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info("+QuoteIdentifier(tableName)+")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var columns []ColumnInfo
	for rows.Next() {
		var cid int
		var name string
		var typeStr string
		var notNull int
		var dfltValue sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &typeStr, &notNull, &dfltValue, &pk); err != nil {
			return nil, err
		}
		columns = append(columns, ColumnInfo{
			Name:   name,
			DBType: typeStr,
		})
	}
	return columns, rows.Err()
}

// JoinSelectParts joins SELECT column parts with proper formatting.
// All parts must be validated with IsSafeSQLIdentifier before use to prevent SQL injection.
func JoinSelectParts(parts []string) string {
	if len(parts) == 0 {
		return "*"
	}
	return strings.Join(parts, ", ")
}

// IsSafeSQLIdentifier reports whether s is a safe unquoted SQLite identifier.
// Safe identifiers match [A-Za-z_][A-Za-z0-9_]* and must not be empty.
// Use this to validate column/table names before interpolating into raw SQL.
func IsSafeSQLIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_':
			// valid in any position
		case r >= '0' && r <= '9':
			if i == 0 {
				return false // identifiers must not start with a digit
			}
		default:
			return false
		}
	}
	return true
}

// --- Binary Data Formatting ---

// FormatBinaryData creates a structured representation of binary data for forensic output.
func FormatBinaryData(data []byte) map[string]any {
	return map[string]any{
		"value":  string(data),
		"hex":    fmt.Sprintf("%X", data),
		"base64": base64.StdEncoding.EncodeToString(data),
		"length": len(data),
	}
}

// FormatNullBlob creates a structured representation of a NULL BLOB.
func FormatNullBlob() map[string]any {
	return map[string]any{
		"value":  nil,
		"hex":    nil,
		"base64": nil,
		"length": 0,
	}
}

// --- User Home Discovery ---

// BuildCandidateHomes returns the list of user home directories to probe for browser data.
// If envOverride is set and non-empty, it will be used (comma-separated paths).
// Otherwise, it scans /Users and the current user's HOME.
func BuildCandidateHomes(envOverride string) []string {
	homes := make([]string, 0, 8)
	dedup := map[string]struct{}{}

	if envOverride != "" {
		log.Debug().Str("env", envOverride).Msg("browser: using env override for homes")
		for _, p := range strings.Split(envOverride, ",") {
			h := strings.TrimSpace(p)
			if h == "" {
				continue
			}
			if _, seen := dedup[h]; !seen {
				homes = append(homes, h)
				dedup[h] = struct{}{}
			}
		}
		return homes
	}

	// Try HOME env first
	if home := os.Getenv("HOME"); strings.HasPrefix(home, "/Users/") {
		if _, seen := dedup[home]; !seen {
			homes = append(homes, home)
			dedup[home] = struct{}{}
		}
	} else if u, _ := user.Current(); u != nil && strings.HasPrefix(u.HomeDir, "/Users/") {
		if _, seen := dedup[u.HomeDir]; !seen {
			homes = append(homes, u.HomeDir)
			dedup[u.HomeDir] = struct{}{}
		}
	}

	// Scan all /Users directories
	if ents, err := os.ReadDir("/Users"); err == nil {
		for _, e := range ents {
			if !e.IsDir() {
				continue
			}
			name := e.Name()
			if name == "Shared" {
				continue
			}
			h := filepath.Join("/Users", name)
			if _, seen := dedup[h]; !seen {
				homes = append(homes, h)
				dedup[h] = struct{}{}
			}
		}
	}
	return homes
}

// --- User Iterator ---

// UserIterator holds the candidate user home directories to visit.
type UserIterator struct {
	Homes    []string
	Hostname string
}

// NewUserIterator creates a new iterator over user home directories.
func NewUserIterator(envOverride string) UserIterator {
	hostname, _ := os.Hostname()
	return UserIterator{
		Homes:    BuildCandidateHomes(envOverride),
		Hostname: hostname,
	}
}

// ForEach calls fn with (home, username, hostname) for each user home. It stops
// at and returns the first context or fn error.
func (ui UserIterator) ForEach(ctx context.Context, fn func(home, username, hostname string) error) error {
	for _, home := range ui.Homes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fn(home, filepath.Base(home), ui.Hostname); err != nil {
			return err
		}
	}
	return nil
}

// --- Record Building ---

// RecordBuilder is a helper for creating consistent Record structures.
type RecordBuilder struct {
	ModuleName string
	Category   string
}

// NewRecordBuilder creates a new record builder for a specific module.
func NewRecordBuilder(moduleName, category string) RecordBuilder {
	return RecordBuilder{
		ModuleName: moduleName,
		Category:   category,
	}
}

// BuildRecord creates a Record with common fields populated.
func (rb RecordBuilder) BuildRecord(sourcePath, hostname, username string, eventTime time.Time, eventTimeDesc string, data map[string]any) types.Record {
	return types.Record{
		Module:        rb.ModuleName,
		Category:      rb.Category,
		Hostname:      hostname,
		Username:      username,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventTimeDesc,
		SourcePath:    sourcePath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// BuildMetadataRecord creates a metadata-only record for when artifact cannot be decoded.
func (rb RecordBuilder) BuildMetadataRecord(sourcePath, hostname, username string, fi os.FileInfo) types.Record {
	mt := fi.ModTime().UTC()
	return rb.BuildRecord(sourcePath, hostname, username, mt, "artifact file mtime", map[string]any{
		"path":       sourcePath,
		"size_bytes": fi.Size(),
		"mod_time":   mt.Format(time.RFC3339Nano),
	})
}

// --- Bit Utilities ---

// BitPositions returns the zero-based bit positions set in n.
func BitPositions(n int64) []int {
	if n == 0 {
		return []int{}
	}
	out := make([]int, 0, 8)
	pos := 0
	for n != 0 {
		if (n & 1) == 1 {
			out = append(out, pos)
		}
		n >>= 1
		pos++
	}
	return out
}
