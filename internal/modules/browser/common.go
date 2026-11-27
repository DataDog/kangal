// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package browser provides shared utilities for browser artifact collection modules.
package browser

import (
	"context"
	"database/sql"
	"encoding/base64"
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
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

// --- File Operations ---

// OpenRegularNoFollow opens path without following a final symbolic link.
// It is a wrapper for safefile.OpenRegularNoFollow (R19).
func OpenRegularNoFollow(path string) (*os.File, os.FileInfo, error) {
	return safefile.OpenRegularNoFollow(path)
}

// ReadRegularNoFollow reads all of the regular file at path. It is a
// wrapper for safefile.ReadRegularNoFollow (R19).
func ReadRegularNoFollow(path string) ([]byte, os.FileInfo, error) {
	return safefile.ReadRegularNoFollow(path)
}

// QuoteIdentifier quotes name as a SQLite identifier. It puts name in
// double quotes and doubles each double quote in it. Use it for every
// table or column name in SQL text, also for names that come from the
// database.
func QuoteIdentifier(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// --- Symbolic Links ---

// SymlinksExcludedCounter counts the artifact paths that are symbolic links.
// Kangal does not follow a symbolic link at an artifact path, by design
// (R6, R18). The counter does not set partial.
const SymlinksExcludedCounter = "symlinks_excluded"

// SymlinkExcludedReason is the excluded_entry reason of an artifact path
// that is a symbolic link.
const SymlinkExcludedReason = "symlink not followed"

// LinkAtLstat returns the *safefile.NotRegularError in err when the Lstat
// of safefile.OpenRegularNoFollow saw a symbolic link at the path. Then the
// link was there before the open, so the path is excluded by design. It
// returns nil for every other error, also for a path that became a symbolic
// link after a regular Lstat (ELOOP): that is an opened_file_mismatch.
func LinkAtLstat(err error) *safefile.NotRegularError {
	var notRegular *safefile.NotRegularError
	if errors.As(err, &notRegular) && notRegular.IsSymlink() {
		return notRegular
	}
	return nil
}

// ChangedAfterLstat wraps err as an opened_file_mismatch when the path was
// not a symbolic link at the Lstat of the caller, but the open found a
// symbolic link or another file. A path that changes between the Lstat and
// the open is not excluded by design: the content is missing, so the
// failure sets partial. It returns every other error as it is.
//
// A symbolic link that changes between the Lstat and the Readlink
// (safefile.ErrLinkChanged) is an opened_file_mismatch too. The function
// does not add the prefix to an error that already has it.
func ChangedAfterLstat(err error) error {
	var mismatch *openedFileMismatchError
	if errors.As(err, &mismatch) {
		return err
	}
	if LinkAtLstat(err) != nil || errors.Is(err, unix.ELOOP) || errors.Is(err, safefile.ErrFileChanged) || errors.Is(err, safefile.ErrLinkChanged) {
		return &openedFileMismatchError{err: err}
	}
	return err
}

// openedFileMismatchError is an error that ChangedAfterLstat marked as an
// opened_file_mismatch.
type openedFileMismatchError struct{ err error }

func (e *openedFileMismatchError) Error() string {
	return "opened_file_mismatch: the path changed after lstat: " + e.err.Error()
}

func (e *openedFileMismatchError) Unwrap() error { return e.err }

// SymlinkExclusion describes one artifact path that is a symbolic link.
// Target is the link target, or ReadlinkErr is the error of Readlink. Link
// is the Lstat metadata of the link, or nil. LinkSource is the stat that
// gave Link (a collection.FileSource value); empty means lstat. File, when
// set, is the file object of the link that the caller built from its own
// stat, with the link target in it; Link, Target and ReadlinkErr are then
// not used. Username is the account of the artifact. Fields are more keys
// of the excluded_entry record.
type SymlinkExclusion struct {
	Path, Username, Target string
	ReadlinkErr            error
	Link                   os.FileInfo
	LinkSource             string
	File                   map[string]any
	Fields                 map[string]any
}

// ExcludeSymlink records one artifact path that is a symbolic link, which
// Kangal does not follow by design (R6, R18). It adds 1 to
// symlinks_excluded and emits an excluded_entry record with the reason
// SymlinkExcludedReason. The record has file, the file object of the link
// (collection.FileObject) with symlink_target, or symlink_target_error when
// Readlink failed. Without a stat of the link, file is a not_observed
// object and the record keeps symlink_target or symlink_target_error at
// its top level. It does not set partial and does not add to
// source_errors. It returns only a sink error.
func ExcludeSymlink(st *collection.Status, e SymlinkExclusion) error {
	fields := make(map[string]any, len(e.Fields)+2)
	for k, v := range e.Fields {
		fields[k] = v
	}
	switch {
	case e.File != nil:
		fields["file"] = e.File
	case e.Link != nil:
		source := e.LinkSource
		if source == "" {
			source = collection.FileSourceLstat
		}
		options := collection.FileObjectOptions{SymlinkTarget: e.Target}
		if e.ReadlinkErr != nil {
			options = collection.FileObjectOptions{SymlinkTargetError: e.ReadlinkErr.Error()}
		}
		fields["file"] = collection.FileObjectFromInfo(e.Path, source, e.Link, options)
	default:
		// No stat of the link: the not_observed object has no
		// symlink_target, so the record keeps the Readlink result.
		fields["file"] = collection.FileObjectNotObserved(e.Path)
		if e.ReadlinkErr != nil {
			fields["symlink_target_error"] = e.ReadlinkErr.Error()
		} else {
			fields["symlink_target"] = e.Target
		}
	}
	log.Debug().Str("path", e.Path).Msg("browser: artifact path is a symbolic link; not followed")
	return st.Exclude(collection.Exclusion{
		Counter: SymlinksExcludedCounter, Path: e.Path, Reason: SymlinkExcludedReason,
		Username: e.Username, Fields: fields,
	})
}

// ExcludeSymlinkPath is ExcludeSymlink for a path whose Lstat metadata link
// shows a symbolic link. It reads the link target with
// safefile.ReadlinkSame. When the path is not the same symbolic link after
// the Readlink, the path changed after the Lstat: it is not excluded, and
// ExcludeSymlinkPath returns failed of an opened_file_mismatch error. failed
// must record the failed source (R1), which sets partial. Otherwise it
// returns only a sink error.
func ExcludeSymlinkPath(st *collection.Status, path, username string, link os.FileInfo, fields map[string]any, failed func(error) error) error {
	target, readlinkErr, changed := safefile.ReadlinkSame(path, link)
	return excludeOrFail(st, path, username, link, collection.FileSourceLstat, fields, failed, target, readlinkErr, changed)
}

// ExcludeSymlinkAt is ExcludeSymlinkPath for the entry name of the open
// directory dir, whose Lstat metadata link comes from an Lstat relative to
// dir (safefile.LstatAt, an fstatat). It reads the link target relative to
// dir (safefile.ReadlinkSameAt), so the link is the link of that directory,
// also when the path of dir changed.
func ExcludeSymlinkAt(st *collection.Status, dir *os.File, name, username string, link os.FileInfo, fields map[string]any, failed func(error) error) error {
	target, readlinkErr, changed := safefile.ReadlinkSameAt(dir, name, link)
	return excludeOrFail(st, filepath.Join(dir.Name(), name), username, link, collection.FileSourceFstatat, fields, failed, target, readlinkErr, changed)
}

// excludeOrFail records a ReadlinkSame result for the link at path, as
// ExcludeSymlinkPath describes.
func excludeOrFail(st *collection.Status, path, username string, link os.FileInfo, linkSource string, fields map[string]any, failed func(error) error, target string, readlinkErr, changed error) error {
	if changed != nil {
		log.Debug().Err(changed).Str("path", path).Msg("browser: symbolic link changed after lstat; recording the failed source")
		return failed(ChangedAfterLstat(changed))
	}
	return ExcludeSymlink(st, SymlinkExclusion{Path: path, Username: username, Target: target, ReadlinkErr: readlinkErr, Link: link, LinkSource: linkSource, Fields: fields})
}

// ExcludeLinkError is ExcludeSymlink for an error of
// safefile.OpenRegularNoFollow whose Lstat saw a symbolic link (see
// LinkAtLstat). link is the file info that safefile returned, or nil.
// linkSource is the stat that gave link: lstat for a path, fstatat for an
// entry of an open directory (the *At functions of safefile).
func ExcludeLinkError(st *collection.Status, path, username string, link os.FileInfo, linkSource string, notRegular *safefile.NotRegularError, fields map[string]any) error {
	return ExcludeSymlink(st, SymlinkExclusion{Path: path, Username: username, Target: notRegular.Target, ReadlinkErr: notRegular.ReadlinkErr, Link: link, LinkSource: linkSource, Fields: fields})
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
// that Kangal could not copy. Without it, SQLite can miss rows. Link is set
// when the Lstat of the sidecar saw a symbolic link: Kangal does not follow
// it, by design, and Err then wraps the *safefile.NotRegularError.
type SidecarCopyError struct {
	Path string
	Err  error
	Link os.FileInfo
}

func (e SidecarCopyError) Error() string { return e.Path + ": " + e.Err.Error() }

// CopyDBWithSidecars copies a SQLite database and its -wal, -shm and
// -journal sidecars into a new temporary directory. The prefix names the
// directory (for example "kangal_chrome_history"). It returns the path of
// the copy, a cleanup function that removes the directory, and one
// SidecarCopyError for each sidecar that exists but did not copy. An absent
// sidecar is not an error. A sidecar that is a symbolic link is not copied:
// its SidecarCopyError has Link set.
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
		fi, err := os.Lstat(sidecarSrc)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				sidecarErrs = append(sidecarErrs, SidecarCopyError{Path: sidecarSrc, Err: err})
			}
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, linkErr, changed := safefile.ReadlinkSame(sidecarSrc, fi)
			if changed != nil {
				// The sidecar changed after the Lstat: it is not an
				// excluded link, and its rows can be missing.
				sidecarErrs = append(sidecarErrs, SidecarCopyError{Path: sidecarSrc, Err: ChangedAfterLstat(changed)})
				continue
			}
			notRegular := &safefile.NotRegularError{Mode: fi.Mode(), Target: target, ReadlinkErr: linkErr}
			sidecarErrs = append(sidecarErrs, SidecarCopyError{Path: sidecarSrc, Err: &os.PathError{Op: "open", Path: sidecarSrc, Err: notRegular}, Link: fi})
			continue
		}
		if err := CopyFile(sidecarSrc, tmpPath+suffix); err != nil {
			err = ChangedAfterLstat(err)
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
// set partial, because SQLite can miss rows without the sidecar. A sidecar
// that is a symbolic link is excluded by design: it becomes an
// excluded_entry record with the account username and counts in
// symlinks_excluded, which does not set partial (see ExcludeSymlink). fields
// are more keys of that record. It returns only a sink error.
func RecordSidecarCopyErrors(st *collection.Status, username string, errs []SidecarCopyError, fields map[string]any) error {
	for _, e := range errs {
		if notRegular := LinkAtLstat(e.Err); e.Link != nil && notRegular != nil {
			if err := ExcludeLinkError(st, e.Path, username, e.Link, collection.FileSourceLstat, notRegular, fields); err != nil {
				return err
			}
			continue
		}
		st.Add(SidecarCopyErrorsCounter, 1)
		st.Issue(collection.Issue{Kind: "sidecar_copy", Path: e.Path, Error: e.Err.Error()})
	}
	return nil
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

// AddUnparsedBytes keeps raw and the decode error on data. It is a wrapper
// for safefile.AddUnparsedBytes (R19).
func AddUnparsedBytes(data map[string]any, field string, raw []byte, parseErr error) {
	safefile.AddUnparsedBytes(data, field, raw, parseErr)
}

// ReadError reports a read that stopped with an error after Kangal read
// some bytes. Raw keeps those bytes, so that the caller can keep them on the
// record (R16).
type ReadError struct {
	Raw []byte
	Err error
}

func (e *ReadError) Error() string { return e.Err.Error() }
func (e *ReadError) Unwrap() error { return e.Err }

// KeepReadBytes returns err as a *ReadError when raw has bytes. Else it
// returns err.
func KeepReadBytes(raw []byte, err error) error {
	if len(raw) == 0 {
		return err
	}
	return &ReadError{Raw: raw, Err: err}
}

// AddReadBytes keeps the bytes of a *ReadError in err on data, as
// AddUnparsedBytes does. It reports whether err has bytes.
func AddReadBytes(data map[string]any, field string, err error) bool {
	var readErr *ReadError
	if !errors.As(err, &readErr) {
		return false
	}
	AddUnparsedBytes(data, field, readErr.Raw, nil)
	return true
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

// BuildMetadataRecord creates a metadata-only record for when artifact
// cannot be decoded. fi is the stat of sourcePath, and source names that
// stat (a collection.FileSource value). The record has path and file, the
// file object of fi. The event time is the modification time of fi.
func (rb RecordBuilder) BuildMetadataRecord(sourcePath, hostname, username, source string, fi os.FileInfo) types.Record {
	return rb.BuildRecord(sourcePath, hostname, username, fi.ModTime().UTC(), "artifact file mtime", map[string]any{
		"path": sourcePath,
		"file": collection.FileObjectFromInfo(sourcePath, source, fi, collection.FileObjectOptions{}),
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
